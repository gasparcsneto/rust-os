//! `cargo xtask medicao medida` — o iniciador mede o kernel no PCR 8
//! (R13-BOOT, I2).
//!
//! # Para que serve
//!
//! O iniciador estende o PCR 8 do TPM com um evento que diz **qual código**
//! ele conferiu (`atualizacao::medicao`), depois de conferir o kernel, em todo
//! caminho que carrega um — o slot bom, a tentativa, o slot sem controle e a
//! ESP —, e **uma vez só** por boot. Este comando sobe a máquina pelo firmware
//! (OVMF, AAVMF) com o `swtpm`, um disco por caso, e confere do lado de fora,
//! pelo leitor do registro (`registro_tcg`) e pelos PCR que o TPM devolve:
//!
//! - o PCR 8 tem **um** evento no registro, do tipo e com os bytes que o
//!   disco manda (o M do manifesto do slot que bootou, ou o resumo do ELF da
//!   ESP, no domínio dele);
//! - o resumo desse evento, em cada banco, é o hash dos bytes dele, e o PCR 8
//!   que o TPM devolve é a extensão desse resumo sobre zero — conta feita
//!   aqui, sem confiar no que o iniciador diz;
//! - o PCR 8 estava zerado antes da medição (o relatório de antes), e o
//!   registro reproduz os 16 PCR de todo banco depois dela;
//! - o que o iniciador copiou para o kernel (`copia em=... eventos=N`) é o
//!   registro que ele mesmo despejou.
//!
//! # Os casos
//!
//! - `bom`: o slot A, pelo controle; o evento é o M do A.
//! - `tentativa-boa`: uma tentativa do B, que carrega; o evento é o M do B.
//! - `tentativa-recusada-no-resumo` e `tentativa-recusada-no-elf`: a tentativa
//!   do B é recusada — o kernel não bate com o manifesto, ou bate e não é um
//!   ELF —, o iniciador volta para o A **no mesmo boot**, e o PCR 8 tem **um**
//!   evento só, o do A, e nenhum byte do M do B. É a parte da I2 do caso
//!   `a_volta_abre_a_ativa`: quem mede antes de conferir deixa dois eventos.
//! - `sem-controle`: o controle manda o A, o kernel do A não bate, e o B
//!   carrega pelo caminho sem controle; o evento é o M do B.
//! - `esp`: um disco sem as partições da atualização; o kernel vem da ESP, e o
//!   evento é o do domínio da ESP, com o resumo do ELF — nunca o do
//!   manifesto.
//! - `sem-tpm`: a máquina sem TPM; o iniciador diz que não mediu e **boota**:
//!   recusar seria decidir o que vale uma máquina sem boot medido.
//!
//! O caminho do `HashLogExtendEvent` que falha, com o TPM presente, não tem
//! caso: o `swtpm` não o faz falhar.
//!
//! # A imagem do PCR 4
//!
//! O firmware mede o iniciador no PCR 4 pelo resumo PE/COFF Authenticode da
//! imagem, e a plataforma aprovada da I6 (`/etc/duke/plataforma/iniciador`)
//! guarda esse resumo. [`conferir_a_imagem_do_pcr4`] confere, em todo caso
//! com TPM, que a **única** imagem do PCR 4 do registro é o Authenticode
//! SHA-256 do `.efi` construído, calculado aqui por `plataforma` — nas duas
//! arquiteturas (o OVMF e o AAVMF `secboot`). É a prova do cálculo contra a
//! medição real: a I0 só tinha observado a convenção.
//!
//! A mesma conferência roda na bancada do iniciador (`cargo xtask
//! iniciador`), no boot do kernel de verdade.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use atualizacao::cabecalho::{self, KERNEL_EM, TAM_CABECALHO};
use atualizacao::controle::{Controle, Falha};
use atualizacao::manifesto::resumo_do_manifesto;
use atualizacao::medicao::{self, Origem};
use atualizacao::{Arquitetura as ArqDoSlot, Slot};

use super::medicao::{Cenario, Swtpm, analisar, campo, comando, extrair};
use super::registro_tcg::{
    self as reg, ALG_SHA256, ALG_SHA384, ALG_SHA512, EV_EFI_BOOT_SERVICES_APPLICATION,
};
use super::{Arquitetura, Extras, raiz_do_projeto, slots};

/// Quanto um caso leva, no máximo, até o iniciador saltar para o kernel: no
/// x86 emulado, o firmware e a conferência de um kernel de depuração.
const TETO_DO_CASO: Duration = Duration::from_secs(300);

/// A linha com que o iniciador diz que saiu dos serviços de boot e vai
/// saltar: depois da medição, depois de todo o resto.
const MARCA_DO_SALTO: &str = "a maquina e do Duke";

const fn arq_do_slot(arch: Arquitetura) -> ArqDoSlot {
    match arch {
        Arquitetura::X86_64 => ArqDoSlot::X86_64,
        Arquitetura::Aarch64 => ArqDoSlot::Aarch64,
    }
}

/// O que o PCR 8 tem de ter depois do boot.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Esperado {
    pub origem: Origem,
    pub resumo: [u8; 32],
}

/// O M do manifesto que o slot `s` do disco guarda: o BLAKE2s do manifesto
/// do cabeçalho, como o iniciador o lê.
pub(crate) fn m_do_slot(disco: &Path, s: Slot) -> Result<[u8; 32], String> {
    let b = slots::ler_em(disco, super::disco::slot_em(s) * 512, TAM_CABECALHO)?;
    let c = cabecalho::ler(&b).map_err(|e| format!("o cabeçalho do slot {}: {e}", s.nome()))?;
    Ok(resumo_do_manifesto(c.manifesto))
}

/// Confere o que o iniciador fez com o PCR 8 num boot, pelo texto da serial.
///
/// `esperado` é `None` na máquina sem TPM: o iniciador não mede, e diz.
/// `proibidos` são resumos que não podem estar em lugar nenhum do registro
/// — o M de um kernel recusado. Devolve as linhas do que foi conferido, ou
/// os problemas.
pub(crate) fn conferir(
    texto: &str,
    esperado: Option<&Esperado>,
    arch: Arquitetura,
    proibidos: &[[u8; 32]],
) -> Result<Vec<String>, Vec<String>> {
    let mut falhas: Vec<String> = Vec::new();
    let mut notas: Vec<String> = Vec::new();

    let c1 = match extrair(texto) {
        Ok(c) => c,
        Err(e) => return Err(vec![format!("o relatório de antes não se lê: {e}")]),
    };
    let linhas_de_depois: Vec<&str> = texto
        .lines()
        .filter(|l| l.contains("iniciador: medicao: "))
        .collect();

    let Some(e) = esperado else {
        if c1.ausente.is_none() {
            falhas.push("a máquina sem TPM: o relatório de antes não diz `ausente`".into());
        }
        if !linhas_de_depois
            .iter()
            .any(|l| l.contains("medicao: sem tcg2"))
        {
            falhas.push("sem TPM, o iniciador não disse que bootou sem a medição".into());
        }
        if linhas_de_depois.iter().any(|l| {
            l.contains("medicao: evento ")
                || l.contains("medicao: registro")
                || l.contains("medicao: copia")
        }) {
            falhas.push("sem TPM, o iniciador relatou uma medição ou uma cópia".into());
        }
        if !texto.contains(MARCA_DO_SALTO) {
            falhas.push("sem TPM, o iniciador não bootou o kernel".into());
        }
        return if falhas.is_empty() {
            Ok(vec![
                "sem TPM: o iniciador disse que não mediu, e bootou o kernel".into(),
            ])
        } else {
            Err(falhas)
        };
    };

    if linhas_de_depois.is_empty() {
        return Err(vec![
            "o iniciador não mediu: nenhuma linha `medicao:` depois de conferir o kernel".into(),
        ]);
    }

    // O relatório de depois, no formato do de antes.
    let marca = "iniciador: medicao: ";
    let de_depois: String = linhas_de_depois
        .iter()
        .filter_map(|l| {
            l.find(marca)
                .map(|i| format!("iniciador: tcg2: {}\n", &l[i + marca.len()..]))
        })
        .collect();
    let mut c2 = match extrair(&de_depois) {
        Ok(c) => c,
        Err(er) => return Err(vec![format!("o relatório de depois não se lê: {er}")]),
    };
    c2.presente = c1.presente;
    c2.capacidade = c1.capacidade.clone();
    if !c2.completo {
        falhas.push("o relatório de depois da medição não chegou ao fim".into());
    }
    let (a1, a2) = match (analisar(&c1), analisar(&c2)) {
        (Ok(a1), Ok(a2)) => (a1, a2),
        (r1, r2) => {
            for (nome, r) in [("de antes", r1), ("de depois", r2)] {
                if let Err(er) = r {
                    falhas.push(format!("a análise do relatório {nome}: {er}"));
                }
            }
            return Err(falhas);
        }
    };
    for p in a1.problemas() {
        falhas.push(format!("antes da medição: {p}"));
    }
    for p in a2.problemas() {
        falhas.push(format!("depois da medição: {p}"));
    }

    // O PCR 8 estava zerado: a medição é a primeira extensão dele.
    for b in &a1.bancos {
        if let Some(v) = b.lidos.get(&medicao::PCR)
            && v.iter().any(|x| *x != 0)
        {
            falhas.push(format!(
                "o PCR 8 do banco {} já não era zero antes da medição",
                reg::nome_do_algoritmo(b.alg)
            ));
        }
    }

    // O evento que o disco manda.
    let dado = medicao::evento(e.origem, arq_do_slot(arch), &e.resumo);
    let dado = dado.bytes();

    // Um evento só no PCR 8, e é o esperado.
    let do_pcr8: Vec<_> = a2
        .registro
        .eventos
        .iter()
        .filter(|ev| ev.pcr == medicao::PCR)
        .collect();
    if do_pcr8.len() != 1 {
        falhas.push(format!(
            "o PCR 8 tem {} eventos no registro, e devia ter 1",
            do_pcr8.len()
        ));
    }
    if let Some(ev) = do_pcr8.first() {
        if ev.tipo != medicao::TIPO_DO_EVENTO {
            falhas.push(format!(
                "o evento do PCR 8 é do tipo {:#x}, e devia ser {:#x}",
                ev.tipo,
                medicao::TIPO_DO_EVENTO
            ));
        }
        if ev.dado != dado {
            falhas.push(format!(
                "o evento do PCR 8 não é o do disco:\n      veio     {}\n      esperado {}",
                reg::hex(&ev.dado),
                reg::hex(dado)
            ));
        }
        for alg in [ALG_SHA256, ALG_SHA384, ALG_SHA512] {
            let Some(r) = ev.resumo(alg) else { continue };
            match reg::resumir(alg, &[dado]) {
                Ok(h) if h == r => {}
                Ok(_) => falhas.push(format!(
                    "o resumo do evento no banco {} não é o hash dos bytes dele",
                    reg::nome_do_algoritmo(alg)
                )),
                Err(_) => {}
            }
        }
    }

    // O PCR 8 do TPM: a extensão do hash do evento sobre zero, calculada
    // aqui. É a conta que o selo do kernel vai fazer.
    for b in &a2.bancos {
        let Some(lido) = b.lidos.get(&medicao::PCR) else {
            continue;
        };
        let Ok(h) = reg::resumir(b.alg, &[dado]) else {
            continue;
        };
        let zero = vec![0u8; h.len()];
        match reg::resumir(b.alg, &[&zero, &h]) {
            Ok(esperado_do_tpm) if &esperado_do_tpm == lido => notas.push(format!(
                "o PCR 8 do banco {} é a extensão do evento sobre zero",
                reg::nome_do_algoritmo(b.alg)
            )),
            Ok(esperado_do_tpm) => falhas.push(format!(
                "o PCR 8 do banco {} é {}, e o do evento esperado é {}",
                reg::nome_do_algoritmo(b.alg),
                reg::hex(lido),
                reg::hex(&esperado_do_tpm)
            )),
            Err(_) => {}
        }
    }

    // O que o iniciador diz de si.
    match linhas_de_depois
        .iter()
        .find(|l| l.contains("medicao: evento "))
    {
        None => falhas.push("o iniciador não relatou o evento que mediu".into()),
        Some(l) => {
            let bytes = campo(l, "bytes").and_then(reg::de_hex).unwrap_or_default();
            if bytes != dado {
                falhas.push("o evento que o iniciador diz ter medido não é o esperado".into());
            }
            if campo(l, "status") != Some("0x0") {
                falhas.push(format!(
                    "o HashLogExtendEvent devolveu {:?}",
                    campo(l, "status")
                ));
            }
            let origem = if e.origem == Origem::Manifesto {
                "manifesto"
            } else {
                "esp"
            };
            if campo(l, "origem") != Some(origem) {
                falhas.push(format!(
                    "a origem do evento é {:?}, e devia ser {origem}",
                    campo(l, "origem")
                ));
            }
        }
    }
    // A cópia que vai ao kernel é o registro que ele despejou.
    match linhas_de_depois
        .iter()
        .find(|l| l.contains("medicao: copia "))
    {
        None => falhas.push("o iniciador não copiou o registro para o kernel".into()),
        Some(l) => {
            let eventos = campo(l, "eventos").and_then(super::medicao::numero);
            let despejado = c2.registro.as_ref().map(|r| r.len() as u64);
            if eventos != despejado || eventos.is_none() {
                falhas.push(format!(
                    "a cópia do registro tem {eventos:?} bytes, e o despejo {despejado:?}"
                ));
            }
        }
    }

    conferir_os_finais(
        c1.eventos_finais.as_deref(),
        c2.eventos_finais.as_deref(),
        &linhas_de_depois,
        &mut falhas,
    );

    // O que um kernel recusado deixaria.
    if let Some(r) = &c2.registro {
        for p in proibidos {
            if r.windows(p.len()).any(|w| w == p) {
                falhas.push(format!(
                    "o registro tem o resumo {} de um kernel que foi recusado",
                    reg::hex(p)
                ));
            }
        }
    }
    if !texto.contains(MARCA_DO_SALTO) {
        falhas.push("o iniciador não chegou ao salto para o kernel".into());
    }

    if falhas.is_empty() {
        notas.insert(
            0,
            format!(
                "um evento no PCR 8, de {} bytes, do domínio {}",
                dado.len(),
                String::from_utf8_lossy(e.origem.dominio())
            ),
        );
        Ok(notas)
    } else {
        Err(falhas)
    }
}

/// Confere, pelo registro do relatório de antes da medição (o do firmware,
/// antes de o iniciador mexer em qualquer PCR), que a imagem medida no PCR 4
/// **é** o Authenticode SHA-256 `authenticode` do iniciador: uma imagem só
/// (`EV_EFI_BOOT_SERVICES_APPLICATION`), com esse resumo no banco SHA-256,
/// num registro que reproduz os PCR do TPM. Devolve a linha do que foi
/// conferido — o resumo medido e o calculado —, ou os problemas.
pub(crate) fn conferir_a_imagem_do_pcr4(
    texto: &str,
    authenticode: &[u8; 32],
) -> Result<String, Vec<String>> {
    let c1 = extrair(texto).map_err(|e| vec![format!("o relatório de antes não se lê: {e}")])?;
    let a1 = analisar(&c1).map_err(|e| vec![format!("a análise do relatório de antes: {e}")])?;
    let mut falhas: Vec<String> = a1
        .problemas()
        .into_iter()
        .map(|p| format!("antes da medição: {p}"))
        .collect();
    let imagens: Vec<_> = a1
        .registro
        .eventos
        .iter()
        .filter(|e| e.pcr == 4 && e.tipo == EV_EFI_BOOT_SERVICES_APPLICATION)
        .collect();
    let calculado = reg::hex(authenticode);
    let mut medido = String::from("nenhum");
    match imagens.as_slice() {
        [uma] => match uma.resumo(ALG_SHA256) {
            Some(r) => {
                medido = reg::hex(r);
                if r != authenticode.as_slice() {
                    falhas.push(format!(
                        "a imagem do PCR 4 é {medido}, e o Authenticode do .efi construído é {calculado}"
                    ));
                }
            }
            None => falhas.push("a imagem do PCR 4 não traz o resumo SHA-256".into()),
        },
        outras => falhas.push(format!(
            "o PCR 4 tem {} imagens no registro (EV_EFI_BOOT_SERVICES_APPLICATION), e devia ter 1",
            outras.len()
        )),
    }
    if falhas.is_empty() {
        Ok(format!(
            "a imagem do PCR 4 é o Authenticode do .efi: medido {medido}, calculado {calculado}"
        ))
    } else {
        Err(falhas)
    }
}

/// A tabela dos eventos finais (`EFI_TCG2_FINAL_EVENTS_TABLE`): um firmware
/// com o TCG2 a publica na tabela de configuração — o EDK II sempre, o OVMF e o
/// AAVMF desta bancada inclusive —, e é dela que o kernel vai tirar os eventos
/// do `ExitBootServices`, que a cópia do registro não tem. O `GetEventLog` do
/// relatório de antes a liga: o evento do Duke entra nela, e a contagem cresce.
///
/// Sem esta conferência, um GUID errado no iniciador fazia a tabela parecer
/// ausente nos dois firmwares, e a entrega ia sem ela (`finais=0 vivos=0x0`),
/// em silêncio (adversário da I2).
fn conferir_os_finais(
    antes: Option<&[u8]>,
    depois: Option<&[u8]>,
    linhas_de_depois: &[&str],
    falhas: &mut Vec<String>,
) {
    let contagem =
        |h: &[u8]| -> Option<u64> { Some(u64::from_le_bytes(h.get(8..16)?.try_into().ok()?)) };
    let (Some(antes), Some(depois)) = (antes, depois) else {
        falhas.push(
            "o firmware tem o TCG2 e o iniciador não achou a tabela dos eventos finais na tabela \
             de configuração"
                .into(),
        );
        return;
    };
    match (contagem(antes), contagem(depois)) {
        (Some(a), Some(d)) if d > a => {}
        (a, d) => falhas.push(format!(
            "a tabela dos eventos finais não ganhou o evento do Duke: {a:?} eventos antes, {d:?} \
             depois"
        )),
    }
    let viva = linhas_de_depois.iter().find_map(|l| {
        let r = &l[l.find("medicao: eventos finais em ")? + "medicao: eventos finais em ".len()..];
        super::medicao::numero(r.split_whitespace().next()?)
    });
    let Some(copia) = linhas_de_depois
        .iter()
        .find(|l| l.contains("medicao: copia "))
    else {
        return;
    };
    let finais = campo(copia, "finais").and_then(super::medicao::numero);
    let vivos = campo(copia, "vivos").and_then(super::medicao::numero);
    if vivos.is_none() || vivos != viva {
        falhas.push(format!(
            "a entrega aponta a tabela viva em {vivos:?}, e o firmware a publicou em {viva:?}"
        ));
    }
    if !finais.is_some_and(|n| n > 16) {
        falhas.push(format!(
            "a cópia da tabela dos eventos finais tem {finais:?} bytes: nem o evento do Duke"
        ));
    }
}

// ---------------------------------------------------------------------
// Os discos de cada caso.
// ---------------------------------------------------------------------

/// A base: um disco com a ESP, o iniciador e o slot A, e o kernel que vai
/// nos slots.
struct Base {
    arch: Arquitetura,
    dir: PathBuf,
    disco: PathBuf,
    /// O kernel, sem a tabela de símbolos: o que vai para o slot e para a ESP.
    kernel: PathBuf,
    kernel_bytes: Vec<u8>,
    m_a: [u8; 32],
    /// O Authenticode SHA-256 do `.efi` do iniciador que está na ESP: o que o
    /// firmware tem de medir no PCR 4.
    authenticode: [u8; 32],
}

fn preparar(arch: Arquitetura, release: bool) -> Result<Base, String> {
    let dir = raiz_do_projeto()
        .join("target")
        .join("medida")
        .join(arch.nome());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let efi = super::build_do_iniciador(arch, release)?;
    // O kernel de produção basta: ele não roda aqui, só é conferido e medido.
    super::build(arch, release, false)?;
    let kernel = super::kernel_para_a_esp(&super::caminho_elf(arch, release))?;
    let kernel_bytes = std::fs::read(&kernel).map_err(|e| format!("{}: {e}", kernel.display()))?;
    let disco = dir.join("base").join("disco.img");
    super::montar_disco(&disco, &[], Extras::Nenhum)?;
    super::instalar_so_o_iniciador(arch, &disco, &efi)?;
    let (_, authenticode) = super::plataforma::arquivo_do_iniciador(&efi)?;
    let m_a = slots::instalar_no_slot_a(arch, &disco, &kernel)?;
    Ok(Base {
        arch,
        dir,
        disco,
        kernel,
        kernel_bytes,
        m_a,
        authenticode,
    })
}

impl Base {
    /// Uma cópia esparsa da base, para um caso mexer à vontade.
    fn copia(&self, nome: &str) -> Result<PathBuf, String> {
        let destino = self.dir.join(nome).join("disco.img");
        std::fs::create_dir_all(destino.parent().ok_or("sem diretório")?)
            .map_err(|e| format!("{}: {e}", destino.display()))?;
        let saida = Command::new("cp")
            .args(["--sparse=always"])
            .arg(&self.disco)
            .arg(&destino)
            .output()
            .map_err(|e| format!("cp: {e}"))?;
        if !saida.status.success() {
            return Err(format!("cp: {}", String::from_utf8_lossy(&saida.stderr)));
        }
        Ok(destino)
    }

    /// Escreve no slot B uma imagem com `kernel`, e devolve o M dela.
    fn imagem_no_b(&self, disco: &Path, kernel: &[u8], geracao: u64) -> Result<[u8; 32], String> {
        let chaves = super::chaves::Chaves::garantir()?;
        let pacote = slots::pacote_vazio();
        let i = slots::imagem(
            &slots::Pedido {
                arch: self.arch,
                kernel,
                pacote: &pacote,
                versao: "bancada-b",
                geracao,
                estado: (slots::FORMATO_DO_ESTADO, slots::FORMATO_DO_ESTADO),
            },
            &chaves.atualizacao,
        )?;
        slots::escrever_no_slot(disco, Slot::B, &i.bytes)?;
        Ok(i.resumo)
    }

    /// Um controle, na cópia 0, e a cópia 1 apagada.
    fn controle(
        &self,
        disco: &Path,
        bom: Slot,
        tentativa: Option<Slot>,
        manifestos: [[u8; 32]; 2],
    ) -> Result<(), String> {
        let c = Controle {
            sequencia: 5,
            bom,
            tentativa,
            restantes: if tentativa.is_some() { 3 } else { 0 },
            falha: Falha::Nenhuma,
            manifestos,
            sintetizado: false,
        };
        slots::escrever_copia(disco, 0, &c)?;
        slots::escrever_em(
            disco,
            super::disco::CONTROLE_EM * 512 + atualizacao::disco::COPIA_EM[1],
            &[0u8; 512],
        )
    }

    /// Estraga um byte do kernel do slot `s`: o resumo não bate mais.
    fn estragar_o_kernel(&self, disco: &Path, s: Slot) -> Result<(), String> {
        let em = super::disco::slot_em(s) * 512 + KERNEL_EM + 4096;
        let mut b = slots::ler_em(disco, em, 1)?;
        b[0] ^= 0xFF;
        slots::escrever_em(disco, em, &b)
    }
}

/// O que um caso monta: o disco, o que se espera do PCR 8, o que o iniciador
/// tem de dizer pelo caminho, e o que não pode estar no registro.
struct Preparado {
    disco: PathBuf,
    esperado: Option<Esperado>,
    /// Pedaços de linha que o iniciador tem de ter dito.
    exige: Vec<&'static str>,
    proibidos: Vec<[u8; 32]>,
    sem_tpm: bool,
}

type Montar = fn(&Base) -> Result<Preparado, String>;

/// A linha com que o kernel diz, depois do fecho, o que conferiu do boot
/// medido (R13-BOOT, I3) — ver `kernel/src/registro_tcg.rs`.
pub(crate) const MARCA_DO_BOOT_MEDIDO: &str = "boot medido: ";

/// O PCR 8 de um boot que mediu o kernel do M `m`, a configuração `c` e
/// fechou: `E(E(E(0, H(ev(M))), H(ev(C))), H(fecho))` (R13-I4, I4.1), a
/// conta feita aqui, do M e do `C` dos arquivos do disco
/// ([`c_da_configuracao`]), e não do que o kernel ou o registro dizem.
pub(crate) fn pcr8_fechado(arch: Arquitetura, m: &[u8; 32], c: &[u8; 32]) -> Vec<u8> {
    let ev = medicao::evento(Origem::Manifesto, arq_do_slot(arch), m);
    let ev_c =
        medicao::evento_do_kernel(medicao::OrigemDoKernel::Configuracao, arq_do_slot(arch), c);
    let sha = |partes: &[&[u8]]| reg::resumir(ALG_SHA256, partes).expect("o SHA-256 se calcula");
    let medido = sha(&[&[0u8; 32], &sha(&[ev.bytes()])]);
    let com_c = sha(&[&medido, &sha(&[ev_c.bytes()])]);
    sha(&[&com_c, &sha(&[medicao::FECHO])])
}

/// O `C` da configuração de um disco que o `xtask` monta, dos `arquivos` da
/// raiz dele (o caminho relativo à raiz e os bytes): os de `etc/duke/`, com
/// os diretórios que os caminhos pedem, na forma de
/// `atualizacao::configuracao` — a mesma função do kernel. Sem arquivo
/// nenhum lá, a raiz ausente.
pub(crate) fn c_da_configuracao(arquivos: &[(String, Vec<u8>)]) -> [u8; 32] {
    use atualizacao::configuracao::{self as forma, Entrada, Estado, Raiz, Tipo};
    use std::collections::BTreeMap;
    let mut arvore: BTreeMap<String, Option<&[u8]>> = BTreeMap::new();
    for (nome, bytes) in arquivos {
        let Some(relativo) = nome.strip_prefix("etc/duke/") else {
            continue;
        };
        let nomes: Vec<&str> = relativo.split('/').collect();
        for i in 1..nomes.len() {
            arvore.entry(nomes[..i].join("/")).or_insert(None);
        }
        arvore.insert(relativo.to_string(), Some(bytes));
    }
    if arvore.is_empty() {
        return forma::canonica(&Raiz::Ausente).expect("a raiz ausente tem forma");
    }
    let entradas: Vec<Entrada> = arvore
        .iter()
        .map(|(caminho, bytes)| Entrada {
            caminho: caminho.as_bytes(),
            tipo: if bytes.is_some() {
                Tipo::Arquivo
            } else {
                Tipo::Diretorio
            },
            estado: Estado::Legivel {
                tamanho: bytes.map_or(0, |b| b.len() as u32),
                resumo: bytes.map_or([0; 32], forma::resumo_do_arquivo),
            },
        })
        .collect();
    forma::canonica(&Raiz::Listada(&entradas)).expect("os caminhos do disco tem forma")
}

/// Confere, pela linha do kernel na serial, que ele fez o fecho, conferiu o
/// registro de eventos contra os PCR e leu o PCR 8 fechado do M `m` — o
/// valor conferido com a conta feita aqui.
pub(crate) fn conferir_o_boot_medido(
    texto: &str,
    arch: Arquitetura,
    m: &[u8; 32],
    c: &[u8; 32],
) -> Result<String, String> {
    let linha = texto
        .lines()
        .find(|l| l.contains(MARCA_DO_BOOT_MEDIDO))
        .ok_or("o kernel não disse o que conferiu do boot medido (`boot medido: `)")?;
    let resto =
        &linha[linha.find(MARCA_DO_BOOT_MEDIDO).expect("achada") + MARCA_DO_BOOT_MEDIDO.len()..];
    let valor = |chave: &str| -> Option<&str> {
        resto
            .split_whitespace()
            .find_map(|p| p.strip_prefix(chave)?.strip_prefix('='))
    };
    let mut falhas = Vec::new();
    for (chave, esperado) in [
        ("fecho", "done"),
        ("registro", "verified"),
        ("pcr8", "expected"),
    ] {
        if valor(chave) != Some(esperado) {
            falhas.push(format!("{chave}={:?}, e não {esperado}", valor(chave)));
        }
    }
    let conta = reg::hex(&pcr8_fechado(arch, m, c));
    if valor("pcr8_lido") != Some(conta.as_str()) {
        falhas.push(format!(
            "o PCR 8 lido pelo kernel é {:?}, e E(E(E(0, ev(M)), ev(C)), fecho) dá {conta}",
            valor("pcr8_lido")
        ));
    }
    if !falhas.is_empty() {
        return Err(format!("{} — `{}`", falhas.join("; "), linha.trim()));
    }
    Ok(format!(
        "o kernel fez o fecho, conferiu o registro contra os PCR, e o PCR 8 lido é E(E(E(0, ev(M)), ev(C)), fecho) = {}…",
        &conta[..16]
    ))
}

fn do_manifesto(m: [u8; 32]) -> Option<Esperado> {
    Some(Esperado {
        origem: Origem::Manifesto,
        resumo: m,
    })
}

fn caso_bom(b: &Base) -> Result<Preparado, String> {
    Ok(Preparado {
        disco: b.copia("bom")?,
        esperado: do_manifesto(b.m_a),
        exige: vec!["slot a: kernel lido"],
        proibidos: vec![],
        sem_tpm: false,
    })
}

fn caso_tentativa_boa(b: &Base) -> Result<Preparado, String> {
    let d = b.copia("tentativa-boa")?;
    let m_b = b.imagem_no_b(&d, &b.kernel_bytes, 2)?;
    b.controle(&d, Slot::A, Some(Slot::B), [b.m_a, m_b])?;
    Ok(Preparado {
        disco: d,
        esperado: do_manifesto(m_b),
        exige: vec!["tentativa do slot b", "slot b: kernel lido"],
        proibidos: vec![b.m_a],
        sem_tpm: false,
    })
}

fn caso_recusada_no_resumo(b: &Base) -> Result<Preparado, String> {
    let d = b.copia("recusada-no-resumo")?;
    let m_b = b.imagem_no_b(&d, &b.kernel_bytes, 2)?;
    b.estragar_o_kernel(&d, Slot::B)?;
    b.controle(&d, Slot::A, Some(Slot::B), [b.m_a, m_b])?;
    Ok(Preparado {
        disco: d,
        esperado: do_manifesto(b.m_a),
        exige: vec![
            "tentativa do slot b",
            "ERRO slot b (tentativa): o kernel do slot nao bate com o manifesto",
            "slot a: kernel lido",
        ],
        proibidos: vec![m_b],
        sem_tpm: false,
    })
}

fn caso_recusada_no_elf(b: &Base) -> Result<Preparado, String> {
    let d = b.copia("recusada-no-elf")?;
    // Um kernel que o manifesto confere — o resumo bate, é o dele — e que
    // não é um ELF: recusado só depois da conferência do resumo.
    let m_b = b.imagem_no_b(&d, &vec![0x5Au8; 64 * 1024], 2)?;
    b.controle(&d, Slot::A, Some(Slot::B), [b.m_a, m_b])?;
    Ok(Preparado {
        disco: d,
        esperado: do_manifesto(b.m_a),
        exige: vec![
            "tentativa do slot b",
            "ERRO slot b (tentativa): nao e um ELF64 little-endian",
            "slot a: kernel lido",
        ],
        proibidos: vec![m_b],
        sem_tpm: false,
    })
}

fn caso_sem_controle(b: &Base) -> Result<Preparado, String> {
    let d = b.copia("sem-controle")?;
    let m_b = b.imagem_no_b(&d, &b.kernel_bytes, 2)?;
    // O controle manda o A, e o kernel do A não bate: o caminho sem
    // controle tenta os slots, e o B carrega.
    b.estragar_o_kernel(&d, Slot::A)?;
    b.controle(&d, Slot::A, None, [b.m_a, m_b])?;
    Ok(Preparado {
        disco: d,
        esperado: do_manifesto(m_b),
        exige: vec![
            "ERRO slot a (normal): o kernel do slot nao bate com o manifesto",
            "slot b: kernel lido",
            "modo sem-controle",
        ],
        proibidos: vec![b.m_a],
        sem_tpm: false,
    })
}

fn caso_esp(b: &Base) -> Result<Preparado, String> {
    let d = b.copia("esp")?;
    // Sem o controle e os slots: o disco de antes da atualização A/B.
    super::ferramenta(
        "sgdisk",
        &["-d", "5", "-d", "6", "-d", "7", &d.display().to_string()],
    )?;
    let imagem = format!("{}@@1M", d.display());
    super::ferramenta(
        "mcopy",
        &[
            "-o",
            "-i",
            &imagem,
            &b.kernel.display().to_string(),
            super::KERNEL_NA_ESP,
        ],
    )?;
    Ok(Preparado {
        disco: d,
        esperado: Some(Esperado {
            origem: Origem::Esp,
            resumo: atualizacao::resumo(&b.kernel_bytes),
        }),
        exige: vec![
            "o disco nao tem as particoes; o kernel vem da esp",
            "esp: duke.elf aberto",
        ],
        proibidos: vec![b.m_a],
        sem_tpm: false,
    })
}

fn caso_sem_tpm(b: &Base) -> Result<Preparado, String> {
    Ok(Preparado {
        disco: b.copia("sem-tpm")?,
        esperado: None,
        exige: vec!["slot a: kernel lido"],
        proibidos: vec![],
        sem_tpm: true,
    })
}

const CASOS: &[(&str, Montar)] = &[
    ("bom", caso_bom),
    ("tentativa-boa", caso_tentativa_boa),
    ("tentativa-recusada-no-resumo", caso_recusada_no_resumo),
    ("tentativa-recusada-no-elf", caso_recusada_no_elf),
    ("sem-controle", caso_sem_controle),
    ("esp", caso_esp),
    ("sem-tpm", caso_sem_tpm),
];

// ---------------------------------------------------------------------
// A máquina.
// ---------------------------------------------------------------------

/// Sobe a máquina do caso até o iniciador saltar, e devolve a serial.
fn subir(b: &Base, nome: &str, p: &Preparado) -> Result<String, String> {
    let (codigo, modelo) = super::achar_o_firmware(b.arch)?;
    std::fs::create_dir_all(b.dir.join(nome))
        .map_err(|e| format!("{}: {e}", b.dir.join(nome).display()))?;
    let vars = b.dir.join(nome).join("vars.fd");
    std::fs::copy(&modelo, &vars).map_err(|e| format!("{}: {e}", vars.display()))?;
    let tpm = if p.sem_tpm {
        None
    } else {
        Some(Swtpm::ligar(&b.dir.join(nome).join("tpm"))?)
    };
    // O mesmo piso de memória do ARM pelo firmware que a bancada inteira usa
    // (ver `super::MEMORIA_DO_ARM_PELO_FIRMWARE_MIB`): com 128 MiB o AAVMF que
    // mede ocupa o endereço fixo do kernel.
    let c = match b.arch {
        Arquitetura::Aarch64 => {
            Cenario::base("medida").com_memoria(super::MEMORIA_DO_ARM_PELO_FIRMWARE_MIB)
        }
        Arquitetura::X86_64 => Cenario::base("medida"),
    };
    let mut q = comando(b.arch, &p.disco, &c, tpm.as_ref(), &vars, &codigo)?;
    let log = b.dir.join(nome).join("serial.log");
    let arquivo = std::fs::File::create(&log).map_err(|e| format!("{}: {e}", log.display()))?;
    q.stdout(arquivo)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit());
    let mut filho = q
        .spawn()
        .map_err(|e| format!("não foi possível iniciar o {}: {e}", b.arch.qemu()))?;
    let inicio = Instant::now();
    let mut chegou = false;
    while inicio.elapsed() < TETO_DO_CASO {
        if let Ok(bytes) = std::fs::read(&log)
            && String::from_utf8_lossy(&bytes).contains(MARCA_DO_SALTO)
        {
            chegou = true;
            break;
        }
        if let Ok(Some(_)) = filho.try_wait() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = filho.kill();
    let _ = filho.wait();
    drop(tpm);
    let texto = std::fs::read_to_string(&log).unwrap_or_default();
    if !chegou {
        let fim: Vec<&str> = texto.lines().rev().take(6).collect();
        return Err(format!(
            "o iniciador não chegou ao salto em {}s no caso `{nome}`; as últimas linhas: {fim:?} \
             (ver {})",
            TETO_DO_CASO.as_secs(),
            log.display()
        ));
    }
    Ok(texto)
}

/// `medicao medida [--arch A] [--release] [--casos a,b]`.
pub(crate) fn rodar(
    arch: Arquitetura,
    release: bool,
    escolhidos: Option<&str>,
) -> Result<ExitCode, String> {
    for ferramenta in ["swtpm", "sgdisk", "mkfs.btrfs", "mcopy"] {
        if super::which(ferramenta).is_none() {
            return Err(format!("`{ferramenta}` não foi encontrado no PATH"));
        }
    }
    let lista: Vec<&(&str, Montar)> = match escolhidos {
        None => CASOS.iter().collect(),
        Some(nomes) => {
            let pedidos: Vec<&str> = nomes.split(',').map(str::trim).collect();
            for p in &pedidos {
                if !CASOS.iter().any(|(n, _)| n == p) {
                    return Err(format!(
                        "caso desconhecido `{p}`; os casos: {}",
                        CASOS.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
                    ));
                }
            }
            CASOS.iter().filter(|(n, _)| pedidos.contains(n)).collect()
        }
    };
    println!(
        "[medida] {}: o iniciador mede o kernel no PCR 8 — {} casos",
        arch.nome(),
        lista.len()
    );
    let base = preparar(arch, release)?;
    let mut falhou = false;
    for (nome, montar) in lista {
        let p = montar(&base)?;
        let texto = subir(&base, nome, &p)?;
        let mut problemas = Vec::new();
        for trecho in &p.exige {
            if !texto.contains(trecho) {
                problemas.push(format!("o iniciador não disse `{trecho}`"));
            }
        }
        let mut notas = match conferir(&texto, p.esperado.as_ref(), arch, &p.proibidos) {
            Ok(notas) => notas,
            Err(mais) => {
                problemas.extend(mais);
                Vec::new()
            }
        };
        // A imagem do PCR 4 é o iniciador construído (a I6.2a): só com TPM.
        if p.esperado.is_some() {
            match conferir_a_imagem_do_pcr4(&texto, &base.authenticode) {
                Ok(nota) => notas.push(nota),
                Err(mais) => problemas.extend(mais),
            }
        }
        if problemas.is_empty() {
            println!("[medida] {nome}: ok");
            for n in notas {
                println!("    {n}");
            }
        }
        if !problemas.is_empty() {
            falhou = true;
            eprintln!("[medida] {nome}: FALHOU");
            for pr in problemas {
                eprintln!("    {pr}");
            }
        }
        // O disco do caso não fica: são alguns GB, e o próximo o refaz.
        let _ = std::fs::remove_file(&p.disco);
    }
    if falhou {
        Ok(ExitCode::FAILURE)
    } else {
        println!("[medida] {}: todos os casos conferem", arch.nome());
        Ok(ExitCode::SUCCESS)
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::medicao::crc32;

    const ARQ: Arquitetura = Arquitetura::X86_64;
    const M: [u8; 32] = [0x11; 32];

    fn sha(partes: &[&[u8]]) -> Vec<u8> {
        reg::resumir(ALG_SHA256, partes).unwrap()
    }

    /// O vetor do PCR 8 fechado, calculado fora (o `hashlib` do Python): o M
    /// `00..1f` e o `C` `22..22` no x86_64 — `E(E(E(0, H(ev(M))),
    /// H(ev(C))), H(fecho))` (R13-I4, I4.1; o `54b25464…` da I3 era sem o
    /// `ev(C)`).
    #[test]
    fn o_pcr_8_fechado_tem_o_vetor_de_fora() {
        let m: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            reg::hex(&pcr8_fechado(Arquitetura::X86_64, &m, &[0x22; 32])),
            "655f6c762b7f1651e1f5832fe19bb0b13c22714624e96193d7b6812188341f69"
        );
    }

    /// O `C` de um disco pelos arquivos dele: os diretórios que os caminhos
    /// pedem, as exceções fora, o que não é de `etc/duke/` fora — o vetor
    /// típico do `atualizacao::configuracao`, calculado fora.
    #[test]
    fn o_c_do_disco_pelos_arquivos() {
        let a = |n: &str, b: &[u8]| (n.to_string(), b.to_vec());
        let arquivos = vec![
            a("etc/duke/privado/pessoas", b"p\n"),
            a("etc/duke/administradores", b"adm\n"),
            a("etc/duke/imagem", b"bancada"),
            a("bin/x", b"elf"),
            a("etc/duke/politica", b""),
            a("etc/duke/atualizacao", b"upd\n"),
            a("etc/duke/rede", b"dhcp"),
        ];
        assert_eq!(
            reg::hex(&c_da_configuracao(&arquivos)),
            "1ce22f5469df406ef5a6810c5829bab561e8a1de4f2db79cabdabbb02d271157"
        );
        assert_eq!(
            c_da_configuracao(&[a("bin/x", b"")]),
            atualizacao::configuracao::canonica(&atualizacao::configuracao::Raiz::Ausente).unwrap()
        );
        // Um arquivo a mais, ou um byte, muda o C.
        let mut mais = arquivos.clone();
        mais.push(a("etc/duke/x", b""));
        assert_ne!(c_da_configuracao(&mais), c_da_configuracao(&arquivos));
    }

    #[test]
    fn a_linha_do_boot_medido_e_conferida() {
        const C: [u8; 32] = [0x33; 32];
        let bom = reg::hex(&pcr8_fechado(ARQ, &M, &C));
        let linha = |fecho: &str, registro: &str, pcr8: &str, lido: &str| {
            format!(
                "[ 1.0] INFO  medicao: boot medido: fecho={fecho} registro={registro} pcr8={pcr8} \
                 pcr8_lido={lido} eventos=30 finais_somados=2 eventos_do_pcr8=1 — registro: conferido\n"
            )
        };
        assert!(
            conferir_o_boot_medido(&linha("done", "verified", "expected", &bom), ARQ, &M, &C)
                .is_ok()
        );
        for (f, r, p, l) in [
            ("failed", "verified", "expected", bom.as_str()),
            ("done", "mismatch", "expected", bom.as_str()),
            ("done", "verified", "unexpected", bom.as_str()),
            ("done", "verified", "expected", &"0".repeat(64)),
        ] {
            assert!(conferir_o_boot_medido(&linha(f, r, p, l), ARQ, &M, &C).is_err());
        }
        // O M de outro kernel, ou de outra arquitetura, não confere.
        assert!(
            conferir_o_boot_medido(
                &linha("done", "verified", "expected", &bom),
                ARQ,
                &[0x12; 32],
                &C
            )
            .is_err()
        );
        // Outro C — a configuração mexida — também não.
        assert!(
            conferir_o_boot_medido(
                &linha("done", "verified", "expected", &bom),
                ARQ,
                &M,
                &[0x34; 32]
            )
            .is_err()
        );
        assert!(
            conferir_o_boot_medido(
                &linha("done", "verified", "expected", &bom),
                Arquitetura::Aarch64,
                &M,
                &C
            )
            .is_err()
        );
        assert!(conferir_o_boot_medido("nada", ARQ, &M, &C).is_err());
    }

    fn spec_id() -> Vec<u8> {
        let mut d = b"Spec ID Event03\0".to_vec();
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&[0, 2, 0, 2]);
        d.extend_from_slice(&1u32.to_le_bytes());
        d.extend_from_slice(&ALG_SHA256.to_le_bytes());
        d.extend_from_slice(&32u16.to_le_bytes());
        d.push(0);
        d
    }

    fn primeiro() -> Vec<u8> {
        let dado = spec_id();
        let mut e = Vec::new();
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&3u32.to_le_bytes());
        e.extend_from_slice(&[0u8; 20]);
        e.extend_from_slice(&(dado.len() as u32).to_le_bytes());
        e.extend_from_slice(&dado);
        e
    }

    /// Um evento medido, com o resumo do dado.
    fn evento(pcr: u32, tipo: u32, dado: &[u8]) -> Vec<u8> {
        evento_com(pcr, tipo, &sha(&[dado]), dado)
    }

    fn evento_com(pcr: u32, tipo: u32, resumo: &[u8], dado: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&pcr.to_le_bytes());
        e.extend_from_slice(&tipo.to_le_bytes());
        e.extend_from_slice(&1u32.to_le_bytes());
        e.extend_from_slice(&ALG_SHA256.to_le_bytes());
        e.extend_from_slice(resumo);
        e.extend_from_slice(&(dado.len() as u32).to_le_bytes());
        e.extend_from_slice(dado);
        e
    }

    fn do_evento_do_duke(origem: Origem, m: &[u8; 32]) -> Vec<u8> {
        evento(
            medicao::PCR,
            medicao::TIPO_DO_EVENTO,
            medicao::evento(origem, arq_do_slot(ARQ), m).bytes(),
        )
    }

    /// Os 16 PCR do banco SHA-256 que o registro `eventos` deixa.
    fn pcrs_de(registro: &[u8]) -> Vec<Vec<u8>> {
        let r = reg::ler(registro).unwrap();
        reg::reproduzir(&r, ALG_SHA256).unwrap()
    }

    fn resposta(pcrs: &[Vec<u8>], grupo: usize) -> Vec<u8> {
        let mut corpo = Vec::new();
        corpo.extend_from_slice(&0u32.to_be_bytes());
        corpo.extend_from_slice(&1u32.to_be_bytes());
        corpo.extend_from_slice(&ALG_SHA256.to_be_bytes());
        corpo.push(3);
        let mut mascara = [0u8; 3];
        mascara[grupo] = 0xFF;
        corpo.extend_from_slice(&mascara);
        corpo.extend_from_slice(&8u32.to_be_bytes());
        for p in &pcrs[grupo * 8..grupo * 8 + 8] {
            corpo.extend_from_slice(&32u16.to_be_bytes());
            corpo.extend_from_slice(p);
        }
        let mut r = Vec::new();
        r.extend_from_slice(&0x8001u16.to_be_bytes());
        r.extend_from_slice(&((10 + corpo.len()) as u32).to_be_bytes());
        r.extend_from_slice(&0u32.to_be_bytes());
        r.extend_from_slice(&corpo);
        r
    }

    /// O bloco do relatório de um registro, com o rótulo dado. `pcr8` troca o
    /// PCR 8 que o TPM devolve (para a mentira).
    fn bloco(rotulo: &str, registro: &[u8], pcr8: Option<Vec<u8>>, finais: Option<u64>) -> String {
        let mut pcrs = pcrs_de(registro);
        if let Some(v) = pcr8 {
            pcrs[8] = v;
        }
        let mut t = String::new();
        t.push_str(&format!(
            "iniciador: {rotulo}: bancos ativos status=0x0 mascara=0x2\n"
        ));
        t.push_str(&format!(
            "iniciador: {rotulo}: registro formato=2 status=0x0 local=0x1000 ultimo=0x1040 truncado=0\n"
        ));
        t.push_str(&format!(
            "iniciador: {rotulo}: registro bytes={}\n",
            registro.len()
        ));
        for (i, p) in registro.chunks(32).enumerate() {
            t.push_str(&format!(
                "iniciador: {rotulo}: registro {:04x} {}\n",
                i * 32,
                reg::hex(p)
            ));
        }
        t.push_str(&format!(
            "iniciador: {rotulo}: registro fim bytes={} crc32={:#010x}\n",
            registro.len(),
            crc32(registro)
        ));
        for g in 0..2 {
            t.push_str(&format!(
                "iniciador: {rotulo}: pcr banco=0x000b grupo={g} status=0x0 resposta={}\n",
                reg::hex(&resposta(&pcrs, g))
            ));
        }
        if let Some(n) = finais {
            let mut cab = 1u64.to_le_bytes().to_vec();
            cab.extend_from_slice(&n.to_le_bytes());
            t.push_str(&format!(
                "iniciador: {rotulo}: eventos finais em 0x7000 cabecalho={}\n",
                reg::hex(&cab)
            ));
        }
        t.push_str(&format!("iniciador: {rotulo}: fim do tcg2\n"));
        t
    }

    fn antes() -> Vec<u8> {
        let mut r = primeiro();
        r.extend(evento(1, 0x8000_0007, b"acao"));
        r.extend(evento(7, 4, &[0, 0, 0, 0]));
        r
    }

    /// Um boot inteiro: o relatório de antes, a linha do evento, a cópia, o
    /// relatório de depois e o salto.
    fn boot(depois: &[Vec<u8>], dado_dito: &[u8], pcr8: Option<Vec<u8>>) -> String {
        boot_com_finais(
            depois,
            dado_dito,
            pcr8,
            Some((0, 1)),
            "finais=88 vivos=0x7000",
        )
    }

    /// `finais`: a contagem da tabela dos eventos finais antes e depois, ou
    /// nenhuma tabela; `copia`: o fim da linha da cópia.
    fn boot_com_finais(
        depois: &[Vec<u8>],
        dado_dito: &[u8],
        pcr8: Option<Vec<u8>>,
        finais: Option<(u64, u64)>,
        copia: &str,
    ) -> String {
        let a = antes();
        let mut d = a.clone();
        for e in depois {
            d.extend_from_slice(e);
        }
        let mut cap = vec![0u8; 36];
        cap[0] = 36;
        cap[16] = 1;
        cap[32] = 0x02;
        let mut t = String::new();
        t.push_str("iniciador: tcg2: presente\n");
        t.push_str(&format!(
            "iniciador: tcg2: capacidade status=0x0 bytes={}\n",
            reg::hex(&cap)
        ));
        t.push_str(&bloco("tcg2", &a, None, finais.map(|f| f.0)));
        t.push_str(&format!(
            "iniciador: medicao: evento origem=manifesto pcr=8 status=0x0 bytes={}\n",
            reg::hex(dado_dito)
        ));
        t.push_str(&format!(
            "iniciador: medicao: copia em=0x9000 eventos={} {copia}\n",
            d.len()
        ));
        t.push_str(&bloco("medicao", &d, pcr8, finais.map(|f| f.1)));
        t.push_str("iniciador: a maquina e do Duke; saltando para 0x1\n");
        t
    }

    fn o_evento() -> Vec<u8> {
        medicao::evento(Origem::Manifesto, arq_do_slot(ARQ), &M)
            .bytes()
            .to_vec()
    }

    fn esperado() -> Esperado {
        Esperado {
            origem: Origem::Manifesto,
            resumo: M,
        }
    }

    /// O relatório de antes de um firmware que mediu `imagens` no PCR 4.
    fn antes_com_imagens(imagens: &[[u8; 32]], pcr8: Option<Vec<u8>>) -> String {
        let mut r = primeiro();
        r.extend(evento(1, 0x8000_0007, b"acao"));
        r.extend(evento(
            4,
            0x8000_0007,
            b"Calling EFI Application from Boot Option",
        ));
        r.extend(evento(4, 4, &[0, 0, 0, 0]));
        for i in imagens {
            r.extend(evento_com(
                4,
                EV_EFI_BOOT_SERVICES_APPLICATION,
                i,
                b"imagem",
            ));
        }
        r.extend(evento(7, 4, &[0, 0, 0, 0]));
        format!(
            "iniciador: tcg2: presente\n{}",
            bloco("tcg2", &r, pcr8, None)
        )
    }

    #[test]
    fn a_imagem_do_pcr_4_que_e_o_authenticode_confere() {
        let a = [0x5a; 32];
        let n = conferir_a_imagem_do_pcr4(&antes_com_imagens(&[a], None), &a).unwrap();
        assert!(n.contains(&reg::hex(&a)), "{n}");
        assert!(n.contains("medido") && n.contains("calculado"), "{n}");
    }

    #[test]
    fn a_imagem_do_pcr_4_que_nao_e_o_authenticode_reprova() {
        let a = [0x5a; 32];
        let mut b = a;
        b[31] ^= 1;
        let e = conferir_a_imagem_do_pcr4(&antes_com_imagens(&[b], None), &a).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.contains(&reg::hex(&a)) && m.contains(&reg::hex(&b))),
            "{e:?}"
        );
    }

    #[test]
    fn o_pcr_4_sem_imagem_ou_com_duas_reprova() {
        let a = [0x5a; 32];
        for imagens in [vec![], vec![a, a], vec![a, [1; 32]]] {
            let e = conferir_a_imagem_do_pcr4(&antes_com_imagens(&imagens, None), &a).unwrap_err();
            assert!(
                e.iter().any(|m| m.contains("imagens no registro")),
                "{} imagens: {e:?}",
                imagens.len()
            );
        }
    }

    #[test]
    fn o_registro_que_nao_reproduz_o_tpm_reprova_mesmo_com_a_imagem() {
        let a = [0x5a; 32];
        let e =
            conferir_a_imagem_do_pcr4(&antes_com_imagens(&[a], Some(vec![9; 32])), &a).unwrap_err();
        assert!(e.iter().any(|m| m.contains("NÃO reproduz")), "{e:?}");
        assert!(conferir_a_imagem_do_pcr4("nada", &a).is_err());
    }

    #[test]
    fn um_boot_com_o_evento_certo_confere() {
        let t = boot(
            &[do_evento_do_duke(Origem::Manifesto, &M)],
            &o_evento(),
            None,
        );
        let notas = conferir(&t, Some(&esperado()), ARQ, &[]).expect("confere");
        assert!(notas[0].contains("Duke manifesto v1"), "{notas:?}");
    }

    #[test]
    fn dois_eventos_no_pcr_8_reprovam() {
        let outro = [0x22u8; 32];
        let t = boot(
            &[
                do_evento_do_duke(Origem::Manifesto, &outro),
                do_evento_do_duke(Origem::Manifesto, &M),
            ],
            &o_evento(),
            None,
        );
        let e = conferir(&t, Some(&esperado()), ARQ, &[outro]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("2 eventos")), "{e:?}");
        assert!(
            e.iter()
                .any(|m| m.contains("de um kernel que foi recusado"))
        );
    }

    #[test]
    fn o_evento_com_outro_m_reprova() {
        let outro = [0x22u8; 32];
        let t = boot(
            &[do_evento_do_duke(Origem::Manifesto, &outro)],
            &o_evento(),
            None,
        );
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("não é o do disco")), "{e:?}");
    }

    #[test]
    fn o_evento_no_dominio_da_esp_no_lugar_do_do_manifesto_reprova() {
        let t = boot(&[do_evento_do_duke(Origem::Esp, &M)], &o_evento(), None);
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("não é o do disco")), "{e:?}");
    }

    #[test]
    fn sem_evento_no_pcr_8_reprova() {
        let t = boot(&[], &o_evento(), None);
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("0 eventos")), "{e:?}");
    }

    #[test]
    fn o_pcr_8_do_tpm_que_nao_e_a_extensao_reprova() {
        let t = boot(
            &[do_evento_do_duke(Origem::Manifesto, &M)],
            &o_evento(),
            Some(vec![0x77; 32]),
        );
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("PCR 8")), "{e:?}");
    }

    #[test]
    fn o_evento_que_o_iniciador_diz_ter_medido_e_conferido() {
        let t = boot(
            &[do_evento_do_duke(Origem::Manifesto, &M)],
            &[0u8; 50],
            None,
        );
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("diz ter medido")), "{e:?}");
    }

    #[test]
    fn o_iniciador_que_nao_mede_com_o_tpm_presente_reprova() {
        let t = boot(
            &[do_evento_do_duke(Origem::Manifesto, &M)],
            &o_evento(),
            None,
        );
        // Tudo o que é de depois da medição some: o caminho que não mede.
        let sem_medir: String = t
            .lines()
            .filter(|l| !l.contains("iniciador: medicao: "))
            .map(|l| format!("{l}\n"))
            .collect();
        let e = conferir(&sem_medir, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e[0].contains("não mediu"), "{e:?}");
    }

    /// O GUID errado da tabela dos eventos finais: o firmware a publica e o
    /// iniciador não a acha (adversário da I2).
    #[test]
    fn sem_a_tabela_dos_eventos_finais_reprova() {
        let duke = [do_evento_do_duke(Origem::Manifesto, &M)];
        let t = boot_com_finais(&duke, &o_evento(), None, None, "finais=0 vivos=0x0");
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("não achou a tabela")), "{e:?}");
    }

    #[test]
    fn a_tabela_dos_finais_sem_o_evento_do_duke_reprova() {
        let duke = [do_evento_do_duke(Origem::Manifesto, &M)];
        let t = boot_com_finais(
            &duke,
            &o_evento(),
            None,
            Some((2, 2)),
            "finais=88 vivos=0x7000",
        );
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("não ganhou")), "{e:?}");
    }

    #[test]
    fn a_entrega_sem_a_tabela_viva_ou_sem_a_copia_dela_reprova() {
        let duke = [do_evento_do_duke(Origem::Manifesto, &M)];
        let t = boot_com_finais(&duke, &o_evento(), None, Some((0, 1)), "finais=0 vivos=0x0");
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("tabela viva")), "{e:?}");
        assert!(
            e.iter().any(|m| m.contains("nem o evento do Duke")),
            "{e:?}"
        );
        let t = boot_com_finais(
            &duke,
            &o_evento(),
            None,
            Some((0, 1)),
            "finais=88 vivos=0x8000",
        );
        let e = conferir(&t, Some(&esperado()), ARQ, &[]).unwrap_err();
        assert!(e.iter().any(|m| m.contains("tabela viva")), "{e:?}");
    }

    #[test]
    fn sem_tpm_o_iniciador_diz_que_nao_mediu_e_boota() {
        let t = "iniciador: tcg2: ausente (o firmware devolveu 0x8000000000000014)\n\
                 iniciador: medicao: sem tcg2: o kernel de manifesto boota sem a medicao\n\
                 iniciador: a maquina e do Duke; saltando para 0x1\n";
        assert!(conferir(t, None, ARQ, &[]).is_ok());
        let com_evento = format!("{t}iniciador: medicao: evento origem=manifesto\n");
        assert!(conferir(&com_evento, None, ARQ, &[]).is_err());
        let sem_salto = t.replace("a maquina e do Duke", "parou");
        assert!(conferir(&sem_salto, None, ARQ, &[]).is_err());
    }

    /// O relatório do AAVMF 2025.11 `no-secboot` do Ubuntu 26.04 (o da CI
    /// 610), que não publica o TCG2 com o `tpm-tis-device`: o `ausente` sem o
    /// código do firmware, a tabela dos finais vazia e o fim. É o caminho sem
    /// a medição — o do caso `sem-tpm` —, e pelo caminho com a medição
    /// reprova. A bancada do iniciador não o aceita: ela escolhe a variante
    /// que mede (ver `FIRMWARES_ARM`) e exige o TCG2.
    #[test]
    fn o_aavmf_sem_tcg2_da_ci_e_o_caminho_sem_a_medicao() {
        let t = "iniciador: tcg2: ausente\n\
                 iniciador: tcg2: eventos finais: nenhum na tabela de configuracao\n\
                 iniciador: tcg2: fim do tcg2\n\
                 iniciador: medicao: sem tcg2: o kernel de manifesto boota sem a medicao\n\
                 iniciador: a maquina e do Duke; saltando para 0x40080000\n";
        assert!(conferir(t, None, Arquitetura::Aarch64, &[]).is_ok());
        // Pelo caminho com a medição, é a reprovação da CI 610.
        assert!(conferir(t, Some(&esperado()), Arquitetura::Aarch64, &[]).is_err());
    }
}
