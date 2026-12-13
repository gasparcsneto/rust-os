//! `cargo xtask medicao` — o que o firmware e o TPM entregam (R13-BOOT, I0).
//!
//! # Para que serve
//!
//! Antes de qualquer selo medido, é preciso saber, **com dados**, o que o
//! firmware mede, em que PCR, e se isso é estável: um PCR que muda a cada
//! boot não serve numa política, e um banco que o firmware aloca e não
//! estende deixa os PCR em zero — reproduzíveis por qualquer máquina. O
//! iniciador **relata** (`iniciador/src/tcg2.rs`: o protocolo TCG2, os
//! bancos, o registro de eventos e os PCR, na serial) e este comando lê o
//! relatório, confere e mede. Nada aqui estende um PCR, sela, abre ou muda
//! uma política: a medição é só leitura.
//!
//! # Os usos
//!
//! - `cargo xtask medicao ler <log> [--eventos] [--pcr-max N]`: lê um log
//!   serial que tenha o relatório do iniciador — o de uma máquina de verdade
//!   (`target/iniciador.log`, o de uma bancada) ou o de uma rodada abaixo —,
//!   lista os eventos dos PCR 0 a `N` (8 por padrão), **reproduz os PCR** de
//!   cada banco a partir do registro e confere com os que o TPM devolveu.
//! - `cargo xtask medicao rodar [--arch A] [--release] [--cenarios a,b]
//!   [--vezes N]`: sobe a máquina pelo firmware em cada cenário — o TPM por
//!   TIS ou CRB, a placa de rede com e sem a ROM, o disco, a memória, outro
//!   iniciador — `N` vezes (2 por padrão), com um `swtpm` novo a cada boot, e
//!   mede. A máquina é enxuta de propósito: o firmware vê o mesmo que na
//!   bancada (os mesmos dispositivos que ele enumera), sem o kernel, que
//!   aqui não é preciso — o iniciador relata antes de procurá-lo.
//! - `cargo xtask medicao acrescimo --arch aarch64` (I6.7): a regra do
//!   acréscimo de `super::assinaturas` contra o AAVMF — o programa EFI de
//!   bancada grava um `dbx`, acrescenta um pacote duas vezes e compara a
//!   variável lida de volta com a prevista
//!   ([`super::bancada_efi::conferir_o_acrescimo`]). Só no ARM: o OVMF da
//!   bancada do x86 não tem o Secure Boot.
//!
//! # Os casos
//!
//! - `registro_de_eventos_confere`: o protocolo TCG2 existe, o registro é um
//!   Spec ID válido, e a reprodução dele bate, PCR a PCR, com o que o TPM
//!   devolve, em todo banco que o leitor calcula;
//! - `medicao_estavel_por_cenario`: o mesmo cenário, em boots diferentes,
//!   dá os mesmos PCR.
//!
//! Um dado — o firmware não ter TCG2, um banco não estendido — **não**
//! reprova: é o que se queria saber, e vai para o relatório. Reprova o
//! relatório mal formado, o registro que não reproduz os PCR e a medição que
//! muda entre dois boots do mesmo cenário.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use super::registro_tcg::{
    self as reg, ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512, LeituraDePcr, Registro,
};
use super::{Arquitetura, Extras, raiz_do_projeto};

/// O prefixo das linhas do relatório do iniciador.
const PREFIXO: &str = "iniciador: tcg2: ";

/// Quanto o relatório demora, no máximo, a aparecer: o firmware sozinho
/// leva dezenas de segundos no emulador, sem aceleração.
const TETO_DO_BOOT: Duration = Duration::from_secs(180);

/// Os bancos de PCR do `EFI_TCG2_PROTOCOL`, em bits, com o algoritmo do TPM.
const BANCOS: [(u32, u16); 5] = [
    (0x1, ALG_SHA1),
    (0x2, ALG_SHA256),
    (0x4, ALG_SHA384),
    (0x8, ALG_SHA512),
    (0x10, reg::ALG_SM3),
];

// ---------------------------------------------------------------------
// O relatório do iniciador, lido da serial.
// ---------------------------------------------------------------------

/// O CRC-32 (o do Ethernet, o `zlib`): o que o iniciador escreve no fim do
/// registro, para quem lê perceber uma linha perdida ou trocada na serial.
pub(crate) fn crc32(dados: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for b in dados {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A estrutura de capacidades do `GetCapability`: 36 bytes, com o
/// alinhamento natural (o `BOOLEAN` em 16, os `UINT16` em 18 e 20, e os
/// `UINT32` em 8, 12, 24, 28 e 32 — medido no EDK II).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Capacidade {
    pub tamanho: u8,
    pub estrutura: (u8, u8),
    pub protocolo: (u8, u8),
    pub algoritmos: u32,
    pub registros: u32,
    pub tpm_presente: bool,
    pub maior_comando: u16,
    pub maior_resposta: u16,
    pub fabricante: u32,
    pub numero_de_bancos: u32,
    pub ativos: u32,
}

/// O tamanho da estrutura de capacidades.
const TAMANHO_DA_CAPACIDADE: usize = 36;

impl Capacidade {
    pub(crate) fn ler(b: &[u8]) -> Result<Capacidade, String> {
        if b.len() < TAMANHO_DA_CAPACIDADE {
            return Err(format!(
                "capacidade de {} bytes, menos que os {TAMANHO_DA_CAPACIDADE}",
                b.len()
            ));
        }
        if b[0] as usize != b.len() {
            return Err(format!(
                "a capacidade diz ter {} bytes e o relatório trouxe {}",
                b[0],
                b.len()
            ));
        }
        let u32_em = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let u16_em = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Ok(Capacidade {
            tamanho: b[0],
            estrutura: (b[1], b[2]),
            protocolo: (b[3], b[4]),
            algoritmos: u32_em(8),
            registros: u32_em(12),
            tpm_presente: b[16] != 0,
            maior_comando: u16_em(18),
            maior_resposta: u16_em(20),
            fabricante: u32_em(24),
            numero_de_bancos: u32_em(28),
            ativos: u32_em(32),
        })
    }
}

/// O que o relatório do iniciador diz do `GetEventLog`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct InfoDoRegistro {
    pub status: u64,
    pub local: u64,
    pub ultimo: u64,
    pub truncado: bool,
}

/// O relatório do iniciador, tirado de um log serial.
#[derive(Debug, Clone, Default)]
pub(crate) struct Captura {
    /// `Some(motivo)` se o firmware não tem o protocolo TCG2.
    pub ausente: Option<String>,
    /// O protocolo existe.
    pub presente: bool,
    pub capacidade: Option<(u64, Vec<u8>)>,
    /// O status e a máscara dos bancos ativos.
    pub bancos_ativos: Option<(u64, u32)>,
    pub info_do_registro: Option<InfoDoRegistro>,
    /// Os bytes do registro, conferidos contra a contagem e o CRC.
    pub registro: Option<Vec<u8>>,
    /// As respostas do `PCR_Read`: o banco do pedido, o grupo (0: PCR 0 a
    /// 7; 1: 8 a 15), o status do `SubmitCommand` e os bytes.
    pub respostas: Vec<(u16, u8, u64, Vec<u8>)>,
    /// O cabeçalho (versão e contagem) da tabela dos eventos finais.
    pub eventos_finais: Option<Vec<u8>>,
    /// O relatório chegou até a última linha.
    pub completo: bool,
    /// Avisos do iniciador (`o ultimo evento tem forma desconhecida` etc.).
    pub avisos: Vec<String>,
}

/// O número de `chave=0x...` ou `chave=...` numa linha.
pub(crate) fn campo<'a>(linha: &'a str, chave: &str) -> Option<&'a str> {
    let alvo = format!("{chave}=");
    let i = linha.find(&alvo)? + alvo.len();
    let resto = &linha[i..];
    let fim = resto.find(' ').unwrap_or(resto.len());
    Some(&resto[..fim])
}

pub(crate) fn numero(texto: &str) -> Option<u64> {
    match texto.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => texto.parse().ok(),
    }
}

/// Lê o relatório do iniciador de um log serial. Recusa o relatório mal
/// formado: um hexadecimal ímpar, o registro fora de ordem, a contagem ou o
/// CRC que não batem. Um log sem nenhuma linha do relatório dá uma captura
/// vazia — `completo` falso.
pub(crate) fn extrair(texto: &str) -> Result<Captura, String> {
    let mut c = Captura::default();
    let mut pedacos: Option<(usize, Vec<u8>)> = None; // (bytes declarados, o lido)
    for bruta in texto.lines() {
        let Some(i) = bruta.find(PREFIXO) else {
            continue;
        };
        let linha = bruta[i + PREFIXO.len()..].trim_end_matches('\r');
        if let Some(motivo) = linha.strip_prefix("ausente") {
            c.ausente = Some(motivo.trim().to_string());
        } else if linha == "presente" {
            c.presente = true;
        } else if let Some(r) = linha.strip_prefix("capacidade ") {
            let status = campo(r, "status")
                .and_then(numero)
                .ok_or("capacidade sem status")?;
            let bytes = campo(r, "bytes")
                .and_then(reg::de_hex)
                .ok_or("capacidade com hexadecimal inválido")?;
            c.capacidade = Some((status, bytes));
        } else if let Some(r) = linha.strip_prefix("bancos ativos ") {
            let status = campo(r, "status")
                .and_then(numero)
                .ok_or("bancos sem status")?;
            let mascara = campo(r, "mascara")
                .and_then(numero)
                .ok_or("bancos sem máscara")?;
            c.bancos_ativos = Some((status, mascara as u32));
        } else if let Some(r) = linha.strip_prefix("registro formato=") {
            c.info_do_registro = Some(InfoDoRegistro {
                status: campo(&format!("formato={r}"), "status")
                    .and_then(numero)
                    .ok_or("registro sem status")?,
                local: campo(r, "local")
                    .and_then(numero)
                    .ok_or("registro sem local")?,
                ultimo: campo(r, "ultimo")
                    .and_then(numero)
                    .ok_or("registro sem último")?,
                truncado: campo(r, "truncado")
                    .and_then(numero)
                    .ok_or("registro sem truncado")?
                    != 0,
            });
        } else if let Some(r) = linha.strip_prefix("registro bytes=") {
            let n: usize = r
                .trim()
                .parse()
                .map_err(|_| "registro com tamanho inválido")?;
            if n > reg::MAIOR_REGISTRO {
                return Err(format!("o registro declara {n} bytes, acima do teto"));
            }
            pedacos = Some((n, Vec::with_capacity(n)));
        } else if let Some(r) = linha.strip_prefix("registro fim ") {
            let (n, lido) = pedacos.take().ok_or("o fim do registro vem sem o começo")?;
            let declarado = campo(r, "bytes")
                .and_then(numero)
                .ok_or("fim sem tamanho")? as usize;
            let crc = campo(r, "crc32").and_then(numero).ok_or("fim sem crc")? as u32;
            if declarado != n || lido.len() != n {
                return Err(format!(
                    "o registro declara {n} bytes, o fim diz {declarado}, e chegaram {}: linhas \
                     perdidas na serial",
                    lido.len()
                ));
            }
            if crc32(&lido) != crc {
                return Err(format!(
                    "o CRC-32 do registro não bate (o iniciador diz {crc:#010x}, o lido dá {:#010x}): \
                     linhas trocadas na serial",
                    crc32(&lido)
                ));
            }
            c.registro = Some(lido);
        } else if let Some(r) = linha.strip_prefix("registro ") {
            // `registro <deslocamento hex> <hex>`: um pedaço.
            let Some((acumulado, lido)) = pedacos.as_mut() else {
                return Err("um pedaço do registro vem antes do tamanho".into());
            };
            let (desl, hex) = r
                .split_once(' ')
                .ok_or("pedaço do registro sem hexadecimal")?;
            let desl = usize::from_str_radix(desl, 16).map_err(|_| "deslocamento inválido")?;
            if desl != lido.len() {
                return Err(format!(
                    "pedaço do registro fora de ordem: veio o {desl:#x}, esperava-se o {:#x}",
                    lido.len()
                ));
            }
            let bytes =
                reg::de_hex(hex.trim()).ok_or("pedaço do registro com hexadecimal inválido")?;
            if lido.len() + bytes.len() > *acumulado {
                return Err("o registro passa do tamanho que declarou".into());
            }
            lido.extend(bytes);
        } else if let Some(r) = linha.strip_prefix("pcr ") {
            let banco = campo(r, "banco").and_then(numero).ok_or("pcr sem banco")? as u16;
            let grupo = campo(r, "grupo").and_then(numero).ok_or("pcr sem grupo")? as u8;
            let status = campo(r, "status")
                .and_then(numero)
                .ok_or("pcr sem status")?;
            let bytes = match campo(r, "resposta") {
                Some(h) => reg::de_hex(h).ok_or("pcr com hexadecimal inválido")?,
                None => Vec::new(),
            };
            c.respostas.push((banco, grupo, status, bytes));
        } else if let Some(r) = linha.strip_prefix("eventos finais em ") {
            let h = campo(r, "cabecalho")
                .and_then(reg::de_hex)
                .ok_or("eventos finais sem cabeçalho")?;
            c.eventos_finais = Some(h);
        } else if linha == "fim do tcg2" {
            c.completo = true;
        } else if linha.starts_with("o ultimo evento") || linha.starts_with("registro maior") {
            c.avisos.push(linha.to_string());
        }
    }
    if pedacos.is_some() {
        return Err("o registro começou e não terminou: a serial perdeu o fim dele".into());
    }
    Ok(c)
}

// ---------------------------------------------------------------------
// A análise: o registro, reproduzido, contra os PCR do TPM.
// ---------------------------------------------------------------------

/// O resultado de um banco: os PCR lidos, os reproduzidos e quais diferem.
#[derive(Debug, Clone)]
pub(crate) struct DoBanco {
    pub alg: u16,
    /// Os PCR 0 a 15 que o TPM devolveu.
    pub lidos: BTreeMap<u32, Vec<u8>>,
    /// Os 24 PCR reproduzidos do registro; `Err` se o leitor não calcula o
    /// banco.
    pub reproduzidos: Result<Vec<Vec<u8>>, reg::Erro>,
    /// Os PCR lidos que diferem do reproduzido.
    pub diferem: Vec<u32>,
    /// O banco está ativo, segundo o `GetActivePcrBanks`.
    pub ativo: bool,
    /// Quantos dos PCR lidos (0 a 15) são diferentes de zero.
    pub nao_zerados: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct Analise {
    pub registro: Registro,
    pub bancos: Vec<DoBanco>,
}

/// Os PCR lidos do banco `alg`, de todas as respostas dele.
fn lidos_do_banco(c: &Captura, alg: u16) -> Result<BTreeMap<u32, Vec<u8>>, String> {
    let mut lidos = BTreeMap::new();
    for (banco, grupo, status, bytes) in &c.respostas {
        if *banco != alg {
            continue;
        }
        if *status != 0 {
            return Err(format!(
                "o SubmitCommand do PCR_Read ({}, grupo {grupo}) devolveu {status:#x}",
                reg::nome_do_algoritmo(alg)
            ));
        }
        let LeituraDePcr { banco, pcrs } = reg::ler_resposta_de_pcr(bytes)
            .map_err(|e| format!("PCR_Read de {}: {e}", reg::nome_do_algoritmo(alg)))?;
        if banco != alg {
            return Err(format!(
                "o PCR_Read de {alg:#06x} respondeu o banco {banco:#06x}"
            ));
        }
        for (pcr, valor) in pcrs {
            lidos.insert(pcr, valor);
        }
    }
    Ok(lidos)
}

/// Analisa uma captura: lê o registro, reproduz cada banco ativo e compara.
pub(crate) fn analisar(c: &Captura) -> Result<Analise, String> {
    let bytes = c
        .registro
        .as_ref()
        .ok_or("o relatório não traz o registro")?;
    let registro = reg::ler(bytes).map_err(|e| format!("o registro não se lê: {e}"))?;
    let (_, mascara) = c
        .bancos_ativos
        .ok_or("o relatório não traz os bancos ativos")?;
    let mut bancos = Vec::new();
    for (bit, alg) in BANCOS {
        let ativo = mascara & bit != 0;
        let lidos = lidos_do_banco(c, alg)?;
        if !ativo && lidos.is_empty() {
            continue;
        }
        let reproduzidos = reg::reproduzir(&registro, alg);
        let diferem = match &reproduzidos {
            Ok(r) => lidos
                .iter()
                .filter(|(pcr, v)| r.get(**pcr as usize) != Some(*v))
                .map(|(pcr, _)| *pcr)
                .collect(),
            Err(_) => Vec::new(),
        };
        let nao_zerados = lidos.values().filter(|v| v.iter().any(|b| *b != 0)).count();
        bancos.push(DoBanco {
            alg,
            lidos,
            reproduzidos,
            diferem,
            ativo,
            nao_zerados,
        });
    }
    Ok(Analise { registro, bancos })
}

impl Analise {
    pub(crate) fn banco(&self, alg: u16) -> Option<&DoBanco> {
        self.bancos.iter().find(|b| b.alg == alg)
    }

    /// Os problemas do caso `registro_de_eventos_confere`: vazio se o
    /// registro reproduz os PCR de todo banco que o leitor calcula, e o
    /// banco SHA-256 está lá.
    pub(crate) fn problemas(&self) -> Vec<String> {
        let mut p = Vec::new();
        for b in &self.bancos {
            let nome = reg::nome_do_algoritmo(b.alg);
            if b.lidos.is_empty() {
                p.push(format!("banco {nome}: nenhum PCR lido do TPM"));
            }
            match &b.reproduzidos {
                Ok(_) if !b.diferem.is_empty() => p.push(format!(
                    "banco {nome}: o registro NÃO reproduz o(s) PCR {:?}",
                    b.diferem
                )),
                Ok(_) => {}
                Err(reg::Erro::SemHash(_)) => {}
                Err(e) => p.push(format!("banco {nome}: {e}")),
            }
        }
        if self.banco(ALG_SHA256).is_none() {
            p.push("o banco SHA-256 não está nem ativo nem no registro".into());
        }
        p
    }
}

// ---------------------------------------------------------------------
// O texto.
// ---------------------------------------------------------------------

/// Os oito primeiros bytes de um valor, em hexadecimal: o bastante para
/// comparar à vista numa tabela.
fn curto(v: &[u8]) -> String {
    reg::hex(&v[..v.len().min(6)])
}

fn nome_dos_bancos(mascara: u32) -> String {
    let nomes: Vec<String> = BANCOS
        .iter()
        .filter(|(bit, _)| mascara & bit != 0)
        .map(|(_, alg)| reg::nome_do_algoritmo(*alg))
        .collect();
    if nomes.is_empty() {
        "nenhum".into()
    } else {
        nomes.join("+")
    }
}

/// O resumo do relatório, em linhas.
pub(crate) fn resumo(c: &Captura, a: Option<&Analise>) -> Vec<String> {
    let mut l = Vec::new();
    if let Some(m) = &c.ausente {
        l.push(format!("TCG2: AUSENTE {m}"));
        return l;
    }
    if !c.presente {
        l.push("TCG2: o log não traz o relatório do iniciador".into());
        return l;
    }
    l.push("TCG2: presente".into());
    if let Some((status, bytes)) = &c.capacidade {
        match Capacidade::ler(bytes) {
            Ok(k) => l.push(format!(
                "capacidade (status {status:#x}): tamanho {}, estrutura {}.{}, protocolo {}.{}, \
                 algoritmos {:#x}, registros {:#x}, tpm {}, comando<={} resposta<={}, \
                 fabricante {:#010x}, bancos {}, ativos {:#x} ({})",
                k.tamanho,
                k.estrutura.0,
                k.estrutura.1,
                k.protocolo.0,
                k.protocolo.1,
                k.algoritmos,
                k.registros,
                if k.tpm_presente {
                    "presente"
                } else {
                    "AUSENTE"
                },
                k.maior_comando,
                k.maior_resposta,
                k.fabricante,
                k.numero_de_bancos,
                k.ativos,
                nome_dos_bancos(k.ativos)
            )),
            Err(e) => l.push(format!("capacidade ilegível: {e}")),
        }
    }
    if let Some((status, m)) = c.bancos_ativos {
        l.push(format!(
            "bancos ativos (GetActivePcrBanks, status {status:#x}): {m:#x} = {}",
            nome_dos_bancos(m)
        ));
    }
    if let Some(i) = &c.info_do_registro {
        l.push(format!(
            "registro (formato 2): status {:#x}, local {:#x}, último {:#x}, truncado {}",
            i.status, i.local, i.ultimo, i.truncado
        ));
    }
    if let Some(a) = a {
        let s = &a.registro.spec;
        l.push(format!(
            "Spec ID: versão {}.{} errata {}, UINTN de {} bits, classe {}, algoritmos [{}], \
             fabricante {:?}; {} eventos",
            s.maior,
            s.menor,
            s.errata,
            u32::from(s.tamanho_do_uintn) * 32,
            s.classe_da_plataforma,
            s.algoritmos
                .iter()
                .map(|(a, t)| format!("{}:{t}", reg::nome_do_algoritmo(*a)))
                .collect::<Vec<_>>()
                .join(","),
            String::from_utf8_lossy(&s.fabricante),
            a.registro.eventos.len()
        ));
        for b in &a.bancos {
            let nome = reg::nome_do_algoritmo(b.alg);
            let veredito = match &b.reproduzidos {
                Ok(_) if b.diferem.is_empty() && !b.lidos.is_empty() => {
                    format!("o registro reproduz os {} PCR lidos", b.lidos.len())
                }
                Ok(_) => format!("o registro NÃO reproduz o(s) PCR {:?}", b.diferem),
                Err(e) => format!("não reproduzido: {e}"),
            };
            l.push(format!(
                "banco {nome} ({}): {} de {} PCR lidos são não-zero; {veredito}",
                if b.ativo { "ativo" } else { "inativo" },
                b.nao_zerados,
                b.lidos.len()
            ));
            // O banco alocado e não estendido: os PCR 0 a 7 em zero, que
            // qualquer máquina reproduz (C-4, item 3). Um dado, e um alerta.
            if b.ativo && (0..8).all(|p| b.lidos.get(&p).is_some_and(|v| v.iter().all(|x| *x == 0)))
            {
                l.push(format!(
                    "ALERTA: o banco {nome} está ativo e os PCR 0 a 7 estão em zero: o firmware \
                     não o estendeu"
                ));
            }
        }
    }
    if let Some(h) = &c.eventos_finais {
        l.push(format!(
            "tabela de eventos finais: cabeçalho {}",
            reg::hex(h)
        ));
    }
    for av in &c.avisos {
        l.push(format!("aviso do iniciador: {av}"));
    }
    l
}

/// A lista dos eventos dos PCR 0 a `ate`: o deslocamento, o PCR, o tipo, o
/// resumo SHA-256 (ou o do primeiro banco que o evento traz) e o dado, se
/// legível.
pub(crate) fn listar_eventos(r: &Registro, ate: u32) -> Vec<String> {
    let mut l = Vec::new();
    for e in &r.eventos {
        if e.pcr > ate && e.tipo != reg::EV_NO_ACTION {
            continue;
        }
        if e.tipo == reg::EV_NO_ACTION && e.pcr > ate {
            continue;
        }
        let (alg, resumo) = e
            .resumo(ALG_SHA256)
            .map(|r| (ALG_SHA256, r))
            .or_else(|| e.resumos.first().map(|(a, r)| (*a, r.as_slice())))
            .unwrap_or((0, &[]));
        l.push(format!(
            "  {:5x}  pcr {:2}  {:<34} {}={}  {}",
            e.deslocamento,
            e.pcr,
            reg::nome_do_tipo(e.tipo),
            reg::nome_do_algoritmo(alg),
            curto(resumo),
            reg::dado_legivel(e.tipo, &e.dado)
        ));
    }
    l
}

// ---------------------------------------------------------------------
// `medicao ler`.
// ---------------------------------------------------------------------

/// Lê o log, resume, lista e confere. Sai com falha se o relatório é mal
/// formado ou o registro não reproduz os PCR.
pub(crate) fn ler(arquivo: &Path, eventos: bool, ate: u32) -> Result<ExitCode, String> {
    let bytes = std::fs::read(arquivo)
        .map_err(|e| format!("não foi possível ler {}: {e}", arquivo.display()))?;
    let texto = String::from_utf8_lossy(&bytes);
    let captura = extrair(&texto)?;
    let analise = if captura.registro.is_some() && captura.bancos_ativos.is_some() {
        Some(analisar(&captura)?)
    } else {
        None
    };
    for linha in resumo(&captura, analise.as_ref()) {
        println!("[medicao] {linha}");
    }
    let Some(analise) = analise else {
        println!("[medicao] sem registro para conferir");
        return Ok(if captura.presente || captura.ausente.is_some() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    };
    if eventos {
        println!("[medicao] eventos dos PCR 0 a {ate}:");
        for l in listar_eventos(&analise.registro, ate) {
            println!("{l}");
        }
    }
    let problemas = analise.problemas();
    for p in &problemas {
        eprintln!("[medicao] PROBLEMA: {p}");
    }
    if problemas.is_empty() {
        println!("[medicao] registro_de_eventos_confere: ok");
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

// ---------------------------------------------------------------------
// O driver benigno (o caso `um_driver_antes`).
// ---------------------------------------------------------------------

/// Onde o driver fica na ESP (para o `mcopy`) e o caminho dele na opção de
/// carga (o do firmware, com a barra invertida).
const CAMINHO_DO_DRIVER: &str = "::/EFI/drv/nulo.efi";
const CAMINHO_NA_OPCAO: &str = "\\EFI\\drv\\nulo.efi";

/// Um driver UEFI que não faz nada — o PE/COFF mínimo, de um segmento só,
/// subsistema `EFI_BOOT_SERVICE_DRIVER` (11), cuja entrada devolve
/// `EFI_SUCCESS`: `xor eax, eax; ret` no x86, `mov w0, wzr; ret` no ARM. Sem
/// relocações (o código é independente de posição) e sem nenhuma chamada ao
/// firmware: o que o firmware mede dele é só a imagem.
pub(crate) fn pe_do_driver(arch: Arquitetura) -> Vec<u8> {
    let (maquina, codigo): (u16, &[u8]) = match arch {
        Arquitetura::X86_64 => (0x8664, &[0x31, 0xC0, 0xC3]),
        Arquitetura::Aarch64 => (0xAA64, &[0xE0, 0x03, 0x1F, 0x2A, 0xC0, 0x03, 0x5F, 0xD6]),
    };
    let mut b = vec![0u8; 0x400];
    let u16_em = |b: &mut Vec<u8>, i: usize, v: u16| b[i..i + 2].copy_from_slice(&v.to_le_bytes());
    let u32_em = |b: &mut Vec<u8>, i: usize, v: u32| b[i..i + 4].copy_from_slice(&v.to_le_bytes());
    let u64_em = |b: &mut Vec<u8>, i: usize, v: u64| b[i..i + 8].copy_from_slice(&v.to_le_bytes());
    b[0..2].copy_from_slice(b"MZ");
    u32_em(&mut b, 0x3C, 0x40);
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    // O cabeçalho COFF.
    u16_em(&mut b, 0x44, maquina);
    u16_em(&mut b, 0x46, 1); // uma seção
    u16_em(&mut b, 0x54, 0xF0); // o tamanho do cabeçalho opcional
    u16_em(&mut b, 0x56, 0x0022); // executável, endereços grandes
    // O cabeçalho opcional PE32+.
    let o = 0x58;
    u16_em(&mut b, o, 0x20B);
    u32_em(&mut b, o + 4, 0x200); // o código
    u32_em(&mut b, o + 16, 0x1000); // a entrada
    u32_em(&mut b, o + 20, 0x1000); // a base do código
    u64_em(&mut b, o + 24, 0x1_0000_0000); // a base preferida
    u32_em(&mut b, o + 32, 0x1000); // o alinhamento das seções
    u32_em(&mut b, o + 36, 0x200); // o alinhamento do arquivo
    u32_em(&mut b, o + 56, 0x2000); // o tamanho da imagem
    u32_em(&mut b, o + 60, 0x200); // o tamanho dos cabeçalhos
    u16_em(&mut b, o + 68, 11); // EFI_BOOT_SERVICE_DRIVER
    u64_em(&mut b, o + 72, 0x10_0000);
    u64_em(&mut b, o + 80, 0x1000);
    u64_em(&mut b, o + 88, 0x10_0000);
    u64_em(&mut b, o + 96, 0x1000);
    u32_em(&mut b, o + 108, 16); // as entradas do diretório de dados
    // A seção `.text`.
    let s = o + 0xF0;
    b[s..s + 5].copy_from_slice(b".text");
    u32_em(&mut b, s + 8, 0x10); // o tamanho virtual
    u32_em(&mut b, s + 12, 0x1000); // o endereço virtual
    u32_em(&mut b, s + 16, 0x200); // o tamanho no arquivo
    u32_em(&mut b, s + 20, 0x200); // onde o arquivo a tem
    u32_em(&mut b, s + 36, 0x6000_0020); // código, executável, legível
    b[0x200..0x200 + codigo.len()].copy_from_slice(codigo);
    b
}

/// O GUID `a-b-c-d` nos 16 bytes que o UEFI grava: os três primeiros campos
/// em little-endian.
fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[0..4].copy_from_slice(&a.to_le_bytes());
    g[4..6].copy_from_slice(&b.to_le_bytes());
    g[6..8].copy_from_slice(&c.to_le_bytes());
    g[8..16].copy_from_slice(&d);
    g
}

/// A primeira partição do disco (a ESP), pela GPT: o GUID único dela, o
/// primeiro setor e quantos setores.
fn esp_da_gpt(disco: &[u8]) -> Result<([u8; 16], u64, u64), String> {
    let entrada = disco
        .get(1024..1024 + 128)
        .ok_or("o disco não tem a tabela de partições")?;
    if disco.get(512..520) != Some(b"EFI PART") {
        return Err("o disco não tem GPT".into());
    }
    let unico: [u8; 16] = entrada[16..32].try_into().map_err(|_| "GPT curta")?;
    let inicio = u64::from_le_bytes(entrada[32..40].try_into().map_err(|_| "GPT curta")?);
    let fim = u64::from_le_bytes(entrada[40..48].try_into().map_err(|_| "GPT curta")?);
    if fim < inicio {
        return Err("a primeira partição da GPT é inválida".into());
    }
    Ok((unico, inicio, fim - inicio + 1))
}

/// A opção de carga (`EFI_LOAD_OPTION`) de um driver na primeira partição
/// do disco, com o caminho dado.
fn opcao_de_carga(disco: &[u8], caminho: &str) -> Result<Vec<u8>, String> {
    let (unico, inicio, tamanho) = esp_da_gpt(disco)?;
    let mut lista = Vec::new();
    // O nó do disco rígido: o número da partição, onde começa, quanto
    // ocupa, o GUID, e os tipos (GPT, GUID).
    lista.extend_from_slice(&[0x04, 0x01]);
    lista.extend_from_slice(&42u16.to_le_bytes());
    lista.extend_from_slice(&1u32.to_le_bytes());
    lista.extend_from_slice(&inicio.to_le_bytes());
    lista.extend_from_slice(&tamanho.to_le_bytes());
    lista.extend_from_slice(&unico);
    lista.extend_from_slice(&[0x02, 0x02]);
    // O nó do arquivo.
    let nome: Vec<u8> = caminho
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    lista.extend_from_slice(&[0x04, 0x04]);
    lista.extend_from_slice(&((4 + nome.len()) as u16).to_le_bytes());
    lista.extend_from_slice(&nome);
    // O fim do caminho.
    lista.extend_from_slice(&[0x7F, 0xFF, 0x04, 0x00]);

    let mut o = Vec::new();
    o.extend_from_slice(&1u32.to_le_bytes()); // LOAD_OPTION_ACTIVE
    o.extend_from_slice(&(lista.len() as u16).to_le_bytes());
    o.extend("driver-benigno\0".encode_utf16().flat_map(u16::to_le_bytes));
    o.extend_from_slice(&lista);
    Ok(o)
}

/// Acrescenta uma variável global (NV, de boot e de execução) ao fim da
/// loja de variáveis do `vars` ([`acrescentar_variavel_com`]).
fn acrescentar_variavel(vars: &mut [u8], nome: &str, valor: &[u8]) -> Result<(), String> {
    let global = guid(
        0x8be4_df61,
        0x93ca,
        0x11d2,
        [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
    );
    acrescentar_variavel_com(vars, &global, nome, 7, valor)
}

/// Acrescenta a variável `nome` do fornecedor `fornecedor`, com os
/// `atributos`, ao fim da loja de variáveis autenticadas do `vars` — o
/// `OVMF_VARS`. A loja é a que começa no GUID
/// `gEfiAuthenticatedVariableGuid`; as variáveis vêm depois do cabeçalho de
/// 28 bytes, cada uma com o cabeçalho de 60 — o contador monotônico, a hora
/// e o índice da chave zerados —, o nome, o valor e o alinhamento de 4. O
/// `dbx` dos cenários da C-3 (p) do PCR 7 no x86 entra por aqui
/// ([`super::bancada_efi`]).
pub(crate) fn acrescentar_variavel_com(
    vars: &mut [u8],
    fornecedor: &[u8; 16],
    nome: &str,
    atributos: u32,
    valor: &[u8],
) -> Result<(), String> {
    let loja = guid(
        0xaaf3_2c78,
        0x947b,
        0x439a,
        [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
    );
    let base = vars
        .windows(16)
        .position(|w| w == loja)
        .ok_or("o arquivo de variáveis não tem a loja autenticada")?;
    let tam_da_loja = u32::from_le_bytes(
        vars.get(base + 16..base + 20)
            .ok_or("loja cortada")?
            .try_into()
            .map_err(|_| "loja cortada")?,
    ) as usize;
    let fim_da_loja = base
        .checked_add(tam_da_loja)
        .filter(|f| *f <= vars.len())
        .ok_or("o tamanho da loja passa do arquivo")?;
    // Percorre as variáveis que já estão lá, até a primeira posição vazia.
    let mut em = base + 28;
    while em + 60 <= fim_da_loja && vars[em] == 0xAA && vars[em + 1] == 0x55 {
        let tam_nome = u32::from_le_bytes(vars[em + 36..em + 40].try_into().unwrap()) as usize;
        let tam_dado = u32::from_le_bytes(vars[em + 40..em + 44].try_into().unwrap()) as usize;
        em = (em + 60 + tam_nome + tam_dado + 3) & !3;
    }
    let nome_u: Vec<u8> = nome
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    let total = 60 + nome_u.len() + valor.len();
    if em + total > fim_da_loja || vars[em..(em + total)].iter().any(|b| *b != 0xFF) {
        return Err("não há espaço livre na loja de variáveis".into());
    }
    let v = &mut vars[em..em + total];
    v[0] = 0xAA;
    v[1] = 0x55; // StartId
    v[2] = 0x3F; // VAR_ADDED
    v[3] = 0;
    v[4..8].copy_from_slice(&atributos.to_le_bytes());
    v[8..36].fill(0); // o contador monotônico, a hora e o índice da chave
    v[36..40].copy_from_slice(&(nome_u.len() as u32).to_le_bytes());
    v[40..44].copy_from_slice(&(valor.len() as u32).to_le_bytes());
    v[44..60].copy_from_slice(fornecedor);
    v[60..60 + nome_u.len()].copy_from_slice(&nome_u);
    v[60 + nome_u.len()..].copy_from_slice(valor);
    Ok(())
}

/// Registra o driver da ESP do `disco` como `Driver0000`, e a ordem
/// `DriverOrder = [0]`, nas variáveis `vars`.
pub(crate) fn registrar_o_driver(
    vars: &mut [u8],
    disco: &[u8],
    caminho: &str,
) -> Result<(), String> {
    let opcao = opcao_de_carga(disco, caminho)?;
    acrescentar_variavel(vars, "Driver0000", &opcao)?;
    acrescentar_variavel(vars, "DriverOrder", &0u16.to_le_bytes())
}

/// Põe o driver benigno na ESP do `disco` e devolve as variáveis do
/// firmware `modelo` com ele registrado como `Driver0000`: o caso
/// `um_driver_antes` numa máquina de outro cenário (a troca do iniciador da
/// I6.3), que sobe com elas.
pub(crate) fn variaveis_com_o_driver(
    arch: Arquitetura,
    disco: &Path,
    modelo: &Path,
    destino: &Path,
) -> Result<(), String> {
    let driver = destino.with_extension("nulo.efi");
    std::fs::write(&driver, pe_do_driver(arch))
        .map_err(|e| format!("{}: {e}", driver.display()))?;
    let imagem = format!("{}@@1M", disco.display());
    let _ = Command::new("mmd")
        .args(["-i", &imagem, "::/EFI/drv"])
        .output();
    super::ferramenta(
        "mcopy",
        &[
            "-o",
            "-i",
            &imagem,
            &driver.display().to_string(),
            CAMINHO_DO_DRIVER,
        ],
    )?;
    let _ = std::fs::remove_file(&driver);
    let mut vars = std::fs::read(modelo).map_err(|e| format!("{}: {e}", modelo.display()))?;
    let bytes = std::fs::read(disco).map_err(|e| format!("{}: {e}", disco.display()))?;
    registrar_o_driver(&mut vars, &bytes, CAMINHO_NA_OPCAO)?;
    std::fs::write(destino, vars).map_err(|e| format!("{}: {e}", destino.display()))
}

// ---------------------------------------------------------------------
// `medicao rodar`: os cenários.
// ---------------------------------------------------------------------

/// A placa de rede de um cenário.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rede {
    /// A virtio da bancada, com a ROM que o emulador traz por padrão.
    Virtio,
    /// A virtio com `romfile=`: sem ROM.
    VirtioSemRom,
    /// A 82574L (e1000e) com a ROM padrão.
    IntelComRom,
    /// A 82574L com `romfile=`: a da bancada.
    IntelSemRom,
    /// Nenhuma.
    Nenhuma,
}

/// Um cenário: o que muda na máquina entre uma medição e outra.
#[derive(Debug, Clone)]
pub(crate) struct Cenario {
    pub(crate) nome: &'static str,
    /// O TPM pela interface CRB, e não pelo TIS (só no x86).
    crb: bool,
    rede: Rede,
    nvme: bool,
    memoria_mib: u32,
    /// Outro disco montado de novo: os GUIDs das partições mudam.
    outro_disco: bool,
    /// O iniciador do outro perfil (release, se o padrão é debug).
    outro_iniciador: bool,
    /// Um `Driver0000` benigno na ESP, que o firmware carrega antes do
    /// iniciador (o caso `um_driver_antes`).
    driver: bool,
    /// As variáveis do firmware (o NVRAM) **persistem** entre os boots do
    /// cenário: o que uma máquina de verdade faz, e o que o `Boot####` do
    /// primeiro boot muda no segundo.
    vars_persistentes: bool,
    /// O `dbx` com a lista de [`DBX_DA_MEDICAO`] nas variáveis, pelo programa
    /// EFI de bancada ([`super::bancada_efi`], a I6.4): o PCR 7 muda, e só
    /// ele. Os registros dele são os do `dbx` dos testes da previsão do PCR
    /// 7 (`atualizacao/tests/registros/*-dbx.*`).
    dbx: bool,
    /// Núcleos.
    nucleos: u32,
}

impl Cenario {
    /// O mesmo cenário, com `mib` MiB de memória.
    pub(crate) fn com_memoria(mut self, mib: u32) -> Cenario {
        self.memoria_mib = mib;
        self
    }

    pub(crate) const fn base(nome: &'static str) -> Cenario {
        Cenario {
            nome,
            crb: false,
            rede: Rede::Virtio,
            nvme: false,
            memoria_mib: 128,
            outro_disco: false,
            outro_iniciador: false,
            driver: false,
            vars_persistentes: false,
            dbx: false,
            nucleos: 4,
        }
    }
}

/// Os cenários de uma arquitetura. O primeiro é a base.
fn cenarios(arch: Arquitetura) -> Vec<Cenario> {
    let mut v = vec![
        Cenario::base("base"),
        Cenario {
            rede: Rede::VirtioSemRom,
            ..Cenario::base("virtio-sem-rom")
        },
        Cenario {
            rede: Rede::IntelComRom,
            ..Cenario::base("intel-com-rom")
        },
        Cenario {
            rede: Rede::IntelSemRom,
            ..Cenario::base("intel-sem-rom")
        },
        Cenario {
            rede: Rede::Nenhuma,
            ..Cenario::base("sem-rede")
        },
        Cenario {
            nvme: true,
            ..Cenario::base("nvme")
        },
        Cenario {
            memoria_mib: 512,
            ..Cenario::base("memoria-512")
        },
        Cenario {
            nucleos: 1,
            ..Cenario::base("um-nucleo")
        },
        Cenario {
            outro_disco: true,
            ..Cenario::base("outro-disco")
        },
        Cenario {
            outro_iniciador: true,
            ..Cenario::base("outro-iniciador")
        },
        Cenario {
            driver: true,
            ..Cenario::base("um-driver-antes")
        },
        Cenario {
            vars_persistentes: true,
            ..Cenario::base("vars-persistidas")
        },
        Cenario {
            dbx: true,
            ..Cenario::base("dbx")
        },
    ];
    if arch == Arquitetura::X86_64 {
        v.insert(
            1,
            Cenario {
                crb: true,
                ..Cenario::base("crb")
            },
        );
    }
    v
}

/// As sementes do `dbx` do cenário `dbx`: a lista de resumos que
/// [`super::bancada_efi::lista_de_resumos`] monta com elas são os bytes que
/// os testes da previsão do PCR 7 declaram.
pub(crate) const DBX_DA_MEDICAO: [&[u8]; 2] =
    [b"duke: o dbx da medicao, 1", b"duke: o dbx da medicao, 2"];

/// Os bytes do `dbx` do cenário `dbx`.
pub(crate) fn dbx_da_medicao() -> Vec<u8> {
    super::bancada_efi::lista_de_resumos(&DBX_DA_MEDICAO)
}

/// O que um boot de um cenário deu.
struct Boot {
    captura: Captura,
    analise: Option<Analise>,
}

/// Um `swtpm` com o estado num diretório novo, e o socket de controle.
pub(crate) struct Swtpm {
    filho: Child,
    pub(crate) socket: PathBuf,
    dir: PathBuf,
}

impl Swtpm {
    pub(crate) fn ligar(dir: &Path) -> Result<Swtpm, String> {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir.join("estado"))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let socket = dir.join("c.sock");
        if socket.as_os_str().len() >= 104 {
            return Err(format!(
                "o caminho do socket é longo demais: {}",
                socket.display()
            ));
        }
        let filho = Command::new("swtpm")
            .args([
                "socket",
                "--tpm2",
                "--tpmstate",
                &format!("dir={}", dir.join("estado").display()),
                "--ctrl",
                &format!("type=unixio,path={}", socket.display()),
                "--log",
                &format!("file={},level=1", dir.join("swtpm.log").display()),
            ])
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| format!("não foi possível iniciar o swtpm: {e}"))?;
        let mut s = Swtpm {
            filho,
            socket: socket.clone(),
            dir: dir.to_path_buf(),
        };
        let limite = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            if Instant::now() >= limite {
                return Err("o swtpm não abriu o socket em 10s".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = &mut s;
        Ok(s)
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.filho.kill();
        let _ = self.filho.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Os discos e iniciadores de uma rodada.
struct Insumos {
    arch: Arquitetura,
    dir: PathBuf,
    /// O disco principal, e o outro (montado de novo), com o iniciador do
    /// perfil escolhido.
    disco: PathBuf,
    outro_disco: PathBuf,
    /// O mesmo disco principal com o iniciador do outro perfil.
    disco_do_outro_iniciador: PathBuf,
    /// O disco principal, montado de novo, com o driver benigno na ESP.
    disco_com_driver: PathBuf,
}

/// Monta um disco com a ESP e o iniciador, sem kernel e sem programas.
fn montar(arch: Arquitetura, dir: &Path, efi: &Path) -> Result<PathBuf, String> {
    let _ = std::fs::remove_dir_all(dir);
    let disco = dir.join("disco.img");
    super::montar_disco(&disco, &[], Extras::Nenhum)?;
    super::instalar_so_o_iniciador(arch, &disco, efi)?;
    Ok(disco)
}

fn preparar(arch: Arquitetura, release: bool) -> Result<Insumos, String> {
    let dir = raiz_do_projeto()
        .join("target")
        .join("medicao")
        .join(arch.nome());
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let efi = super::build_do_iniciador(arch, release)?;
    let efi_outro = super::build_do_iniciador(arch, !release)?;
    // O do outro perfil, copiado antes que o próximo build o sobrescreva —
    // o cargo guarda os dois perfis em diretórios diferentes, mas o `xtask`
    // devolve só o caminho.
    let copia = dir.join("outro-iniciador.efi");
    std::fs::copy(&efi_outro, &copia).map_err(|e| format!("{}: {e}", copia.display()))?;
    let principal = dir.join("iniciador.efi");
    std::fs::copy(&efi, &principal).map_err(|e| format!("{}: {e}", principal.display()))?;
    let disco = montar(arch, &dir.join("disco-a"), &principal)?;
    let outro_disco = montar(arch, &dir.join("disco-b"), &principal)?;
    let disco_do_outro_iniciador = montar(arch, &dir.join("disco-c"), &copia)?;
    let disco_com_driver = montar(arch, &dir.join("disco-d"), &principal)?;
    let driver = dir.join("nulo.efi");
    std::fs::write(&driver, pe_do_driver(arch))
        .map_err(|e| format!("{}: {e}", driver.display()))?;
    let imagem = format!("{}@@1M", disco_com_driver.display());
    let _ = Command::new("mmd")
        .args(["-i", &imagem, "::/EFI/drv"])
        .output();
    super::ferramenta(
        "mcopy",
        &[
            "-o",
            "-i",
            &imagem,
            &driver.display().to_string(),
            CAMINHO_DO_DRIVER,
        ],
    )?;
    Ok(Insumos {
        arch,
        dir,
        disco,
        outro_disco,
        disco_do_outro_iniciador,
        disco_com_driver,
    })
}

/// O comando do emulador de um cenário: a máquina que o firmware vê é a da
/// bancada (`comando_qemu`), sem o que só o kernel enxerga.
pub(crate) fn comando(
    arch: Arquitetura,
    disco: &Path,
    c: &Cenario,
    tpm: Option<&Swtpm>,
    vars: &Path,
    codigo: &Path,
) -> Result<Command, String> {
    let mut q = Command::new(arch.qemu());
    match arch {
        Arquitetura::X86_64 => {
            q.args(super::argumentos_do_cpu_do_x86());
        }
        Arquitetura::Aarch64 => {
            q.args(["-machine", "virt,acpi=off", "-cpu", "cortex-a72"]);
        }
    }
    q.args([
        "-drive",
        &format!("if=pflash,format=raw,readonly=on,file={}", codigo.display()),
        "-drive",
        &format!("if=pflash,format=raw,file={}", vars.display()),
        "-smp",
        &c.nucleos.to_string(),
        "-m",
        &format!("{}M", c.memoria_mib),
    ]);
    // Os discos: o do boot leva a ordem, e só ele — ver `argumentos_dos_discos`.
    let unidade = format!(
        "format=raw,file={},if=none,id=disco0,file.locking=off",
        disco.display()
    );
    let boot = if arch == Arquitetura::X86_64 && !c.nvme {
        super::DiscoDoBoot::Ide(disco)
    } else {
        super::DiscoDoBoot::Disco0
    };
    q.args(super::argumentos_dos_discos(boot, &unidade, c.nvme));
    // A rede.
    match c.rede {
        Rede::Nenhuma => {}
        outra => {
            q.args(["-netdev", "user,id=rede0"]);
            let dispositivo = match (outra, arch) {
                (Rede::Virtio, _) => "virtio-net-pci,netdev=rede0".to_string(),
                (Rede::VirtioSemRom, _) => "virtio-net-pci,netdev=rede0,romfile=".to_string(),
                (Rede::IntelComRom, _) => "e1000e,netdev=rede0".to_string(),
                (Rede::IntelSemRom, _) => "e1000e,netdev=rede0,romfile=".to_string(),
                (Rede::Nenhuma, _) => unreachable!(),
            };
            q.args(["-device", &dispositivo]);
        }
    }
    q.args(["-device", "virtio-rng-pci"]);
    if arch == Arquitetura::Aarch64 {
        // As duas telas da bancada: o `bochs` do kernel e o `ramfb` que o
        // firmware sabe dirigir.
        q.args(["-device", "bochs-display,id=video0", "-device", "ramfb"]);
        q.args([
            "-device",
            "virtio-keyboard-pci",
            "-device",
            "virtio-tablet-pci",
        ]);
    }
    // O TPM.
    if let Some(tpm) = tpm {
        q.args([
            "-chardev",
            &format!("socket,id=tpm0chr,path={}", tpm.socket.display()),
            "-tpmdev",
            "emulator,id=tpm0,chardev=tpm0chr",
            "-device",
            match arch {
                Arquitetura::X86_64 if c.crb => "tpm-crb,tpmdev=tpm0",
                Arquitetura::X86_64 => "tpm-tis,tpmdev=tpm0",
                Arquitetura::Aarch64 => "tpm-tis-device,tpmdev=tpm0",
            },
        ]);
    }
    q.args(["-serial", "stdio", "-display", "none", "-net", "none"]);
    Ok(q)
}

/// Sobe a máquina do cenário, espera o relatório e a desliga.
fn um_boot(ins: &Insumos, c: &Cenario, vez: u32) -> Result<(Boot, String), String> {
    let (codigo, modelo) = super::achar_o_firmware(ins.arch)?;
    let vars = ins.dir.join("vars.fd");
    // As variáveis: um modelo novo a cada boot — o NVRAM de fábrica —, ou, no
    // cenário que as persiste, o do boot anterior.
    if vez == 0 || !c.vars_persistentes {
        std::fs::copy(&modelo, &vars).map_err(|e| format!("{}: {e}", vars.display()))?;
        if c.driver {
            let mut bytes = std::fs::read(&vars).map_err(|e| format!("{}: {e}", vars.display()))?;
            let disco = std::fs::read(&ins.disco_com_driver)
                .map_err(|e| format!("{}: {e}", ins.disco_com_driver.display()))?;
            registrar_o_driver(&mut bytes, &disco, CAMINHO_NA_OPCAO)?;
            std::fs::write(&vars, bytes).map_err(|e| format!("{}: {e}", vars.display()))?;
        }
        if c.dbx {
            let feito = super::bancada_efi::variaveis_com_o_dbx(
                ins.arch,
                &codigo,
                &modelo,
                &dbx_da_medicao(),
                &vars,
                &ins.dir.join("bancada-efi"),
            )?;
            println!("[medicao]   {feito}");
        }
    }
    let tpm = Swtpm::ligar(&ins.dir.join(format!("tpm-{}-{vez}", c.nome)))?;
    let disco = if c.outro_disco {
        &ins.outro_disco
    } else if c.outro_iniciador {
        &ins.disco_do_outro_iniciador
    } else if c.driver {
        &ins.disco_com_driver
    } else {
        &ins.disco
    };
    let mut q = comando(ins.arch, disco, c, Some(&tpm), &vars, &codigo)?;
    let log = ins.dir.join(format!("serial-{}-{vez}.log", c.nome));
    let arquivo = std::fs::File::create(&log).map_err(|e| format!("{}: {e}", log.display()))?;
    q.stdout(arquivo)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit());
    let mut filho = q
        .spawn()
        .map_err(|e| format!("não foi possível iniciar o {}: {e}", ins.arch.qemu()))?;
    let inicio = Instant::now();
    let mut terminou = false;
    while inicio.elapsed() < TETO_DO_BOOT {
        if let Ok(b) = std::fs::read(&log)
            && String::from_utf8_lossy(&b).contains(&format!("{PREFIXO}fim do tcg2"))
        {
            terminou = true;
            break;
        }
        if let Ok(Some(_)) = filho.try_wait() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = filho.kill();
    let _ = filho.wait();
    let texto = std::fs::read_to_string(&log).unwrap_or_default();
    if !terminou {
        let fim: Vec<&str> = texto.lines().rev().take(6).collect();
        return Err(format!(
            "o relatório do iniciador não chegou ao fim em {}s no cenário `{}`; as últimas linhas \
             da serial: {:?} (ver {})",
            TETO_DO_BOOT.as_secs(),
            c.nome,
            fim,
            log.display()
        ));
    }
    let captura = extrair(&texto).map_err(|e| format!("cenário `{}`: {e}", c.nome))?;
    let analise = if captura.registro.is_some() && captura.bancos_ativos.is_some() {
        Some(analisar(&captura).map_err(|e| format!("cenário `{}`: {e}", c.nome))?)
    } else {
        None
    };
    Ok((Boot { captura, analise }, texto))
}

/// Os PCR 0 a 15 de um banco, como o TPM os devolveu.
fn pcrs_do_boot(b: &Boot, alg: u16) -> BTreeMap<u32, Vec<u8>> {
    b.analise
        .as_ref()
        .and_then(|a| a.banco(alg))
        .map(|d| d.lidos.clone())
        .unwrap_or_default()
}

/// Os PCR do SHA-256 de cada boot de um cenário, pelo nome dele.
type MedidasDoCenario = (&'static str, Vec<BTreeMap<u32, Vec<u8>>>);

/// `cargo xtask medicao rodar`.
pub(crate) fn rodar(
    arch: Arquitetura,
    release: bool,
    escolhidos: Option<&str>,
    vezes: u32,
) -> Result<ExitCode, String> {
    for ferramenta in ["swtpm", "sgdisk", "mkfs.btrfs", "mcopy"] {
        if super::which(ferramenta).is_none() {
            return Err(format!("`{ferramenta}` não foi encontrado no PATH"));
        }
    }
    let todos = cenarios(arch);
    let lista: Vec<Cenario> = match escolhidos {
        None => todos,
        Some(nomes) => {
            let pedidos: Vec<&str> = nomes.split(',').map(str::trim).collect();
            for p in &pedidos {
                if !todos.iter().any(|c| c.nome == *p) {
                    return Err(format!(
                        "cenário desconhecido `{p}`; os de {}: {}",
                        arch.nome(),
                        todos.iter().map(|c| c.nome).collect::<Vec<_>>().join(", ")
                    ));
                }
            }
            todos
                .into_iter()
                .filter(|c| pedidos.contains(&c.nome))
                .collect()
        }
    };
    let ins = preparar(arch, release)?;
    let mut falhas: Vec<String> = Vec::new();
    // Por cenário: os PCR do SHA-256 de cada boot.
    let mut medidas: Vec<MedidasDoCenario> = Vec::new();
    let mut registro_mostrado = false;
    for c in &lista {
        let mut por_boot = Vec::new();
        for vez in 0..vezes {
            println!(
                "[medicao] {}: cenário `{}`, boot {}/{vezes}",
                arch.nome(),
                c.nome,
                vez + 1
            );
            let (b, _) = um_boot(&ins, c, vez)?;
            if !registro_mostrado {
                registro_mostrado = true;
                for l in resumo(&b.captura, b.analise.as_ref()) {
                    println!("[medicao]   {l}");
                }
            }
            if b.captura.ausente.is_some() {
                println!(
                    "[medicao]   TCG2 ausente no cenário `{}`: {}",
                    c.nome,
                    b.captura.ausente.as_deref().unwrap_or("")
                );
                // Todo cenário daqui tem o TPM: sem o TCG2, a medição não foi
                // exercitada, e "confere" seria um ok vazio — ver
                // [`super::FIRMWARES_ARM`] para o AAVMF que não o publica.
                falhas.push(format!(
                    "`{}` boot {}: o firmware não oferece o TCG2 com o TPM ligado — a medição \
                     não foi exercitada",
                    c.nome,
                    vez + 1
                ));
            }
            if let Some(a) = &b.analise {
                for p in a.problemas() {
                    falhas.push(format!("`{}` boot {}: {p}", c.nome, vez + 1));
                }
            } else if b.captura.ausente.is_none() {
                falhas.push(format!(
                    "`{}` boot {}: relatório sem registro",
                    c.nome,
                    vez + 1
                ));
            }
            por_boot.push(pcrs_do_boot(&b, ALG_SHA256));
        }
        medidas.push((c.nome, por_boot));
    }
    // A tabela: os PCR 0 a 8 do SHA-256, por cenário, e o que difere da base.
    println!(
        "[medicao] {} — PCR (SHA-256, 6 primeiros bytes), boot 1 de cada cenário:",
        arch.nome()
    );
    let base = medidas
        .first()
        .and_then(|(_, b)| b.first())
        .cloned()
        .unwrap_or_default();
    for (nome, boots) in &medidas {
        let Some(primeiro) = boots.first() else {
            continue;
        };
        let mut linha = format!("  {nome:<18}");
        for pcr in 0..=8u32 {
            let v = primeiro.get(&pcr);
            let marca = match (v, base.get(&pcr)) {
                (Some(a), Some(b)) if a == b => ' ',
                _ => '*',
            };
            linha.push_str(&format!(
                " {pcr}:{}{marca}",
                v.map(|v| curto(v)[..8].to_string())
                    .unwrap_or_else(|| "-".into())
            ));
        }
        println!("[medicao]{linha}");
    }
    println!("[medicao]   (* = difere da base)");
    // O caso um_driver_antes: um `Driver0000` benigno carregado antes do
    // iniciador muda o PCR 2 e não o PCR 4 (o iniciador é o mesmo arquivo).
    let primeiro_de = |nome: &str| {
        medidas
            .iter()
            .find(|(n, _)| *n == nome)
            .and_then(|(_, b)| b.first())
    };
    if let (Some(base), Some(com)) = (primeiro_de("base"), primeiro_de("um-driver-antes")) {
        let muda = |p: u32| base.get(&p) != com.get(&p);
        println!(
            "[medicao] um_driver_antes: o PCR 2 {}, o PCR 4 {}",
            if muda(2) { "muda" } else { "não muda" },
            if muda(4) { "MUDA" } else { "não muda" }
        );
        if muda(4) {
            falhas.push(
                "um_driver_antes: o PCR 4 mudou, e o iniciador é o mesmo arquivo".to_string(),
            );
        }
    }
    // O caso medicao_estavel_por_cenario: o mesmo cenário, o mesmo PCR.
    for (nome, boots) in &medidas {
        if boots.len() < 2 {
            continue;
        }
        let mut instaveis = Vec::new();
        for pcr in 0..=15u32 {
            let valores: Vec<_> = boots.iter().map(|b| b.get(&pcr)).collect();
            if valores.iter().any(|v| v != &valores[0]) {
                instaveis.push(pcr);
            }
        }
        if instaveis.is_empty() {
            println!(
                "[medicao] medicao_estavel_por_cenario `{nome}`: ok ({} boots iguais)",
                boots.len()
            );
        } else {
            println!(
                "[medicao] medicao_estavel_por_cenario `{nome}`: INSTÁVEL nos PCR {instaveis:?}"
            );
            falhas.push(format!(
                "`{nome}`: os PCR {instaveis:?} mudam entre boots do mesmo cenário"
            ));
        }
    }
    if falhas.is_empty() {
        println!("[medicao] registro_de_eventos_confere: ok em todo cenário e boot");
        Ok(ExitCode::SUCCESS)
    } else {
        for f in &falhas {
            eprintln!("[medicao] FALHOU: {f}");
        }
        Ok(ExitCode::FAILURE)
    }
}

/// O ponto de entrada: `medicao ler ...` ou `medicao rodar ...`.
pub(crate) fn medicao(
    arch: Arquitetura,
    release: bool,
    posicionais: &[&str],
    args: &[String],
) -> Result<ExitCode, String> {
    let valor = |nome: &str| super::extrair_valor(args, nome);
    match posicionais.get(1).copied() {
        Some("ler") => {
            let arquivo = posicionais
                .get(2)
                .ok_or("uso: cargo xtask medicao ler <log> [--eventos] [--pcr-max N]")?;
            let ate = match valor("--pcr-max") {
                None => 8,
                Some(t) => t
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n < 24)
                    .ok_or("--pcr-max vai de 0 a 23")?,
            };
            ler(Path::new(arquivo), args.iter().any(|a| a == "--eventos"), ate)
        }
        Some("rodar") => {
            let vezes = match valor("--vezes") {
                None => 2,
                Some(t) => t
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=10).contains(n))
                    .ok_or("--vezes vai de 1 a 10")?,
            };
            rodar(arch, release, valor("--cenarios"), vezes)
        }
        Some("medida") => super::medida::rodar(arch, release, valor("--casos")),
        Some("acrescimo") => {
            super::bancada_efi::conferir_o_acrescimo(arch)?;
            Ok(ExitCode::SUCCESS)
        }
        _ => Err("uso: cargo xtask medicao ler <log> [--eventos] [--pcr-max N] | rodar [--arch A] [--release] [--cenarios a,b] [--vezes N] | medida [--arch A] [--release] [--casos a,b] | acrescimo --arch aarch64".into()),
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn o_crc32_e_o_do_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    /// Um relatório do iniciador, montado à mão.
    fn relatorio(registro: &[u8]) -> String {
        let mut t = String::new();
        t.push_str("firmware: texto qualquer\r\n");
        t.push_str("iniciador: tcg2: presente\r\n");
        let mut cap = vec![0u8; 36];
        cap[0] = 36;
        cap[1] = 1;
        cap[2] = 1;
        cap[3] = 1;
        cap[4] = 1;
        cap[16] = 1;
        cap[32] = 0x03;
        t.push_str(&format!(
            "iniciador: tcg2: capacidade status=0x0 bytes={}\r\n",
            reg::hex(&cap)
        ));
        t.push_str("iniciador: tcg2: bancos ativos status=0x0 mascara=0x3\r\n");
        t.push_str("iniciador: tcg2: registro formato=2 status=0x0 local=0x1000 ultimo=0x1040 truncado=0\r\n");
        t.push_str(&format!(
            "iniciador: tcg2: registro bytes={}\r\n",
            registro.len()
        ));
        for (i, p) in registro.chunks(32).enumerate() {
            t.push_str(&format!(
                "iniciador: tcg2: registro {:04x} {}\r\n",
                i * 32,
                reg::hex(p)
            ));
        }
        t.push_str(&format!(
            "iniciador: tcg2: registro fim bytes={} crc32={:#010x}\r\n",
            registro.len(),
            crc32(registro)
        ));
        t.push_str("iniciador: tcg2: fim do tcg2\r\n");
        t
    }

    #[test]
    fn extrai_o_relatorio_inteiro() {
        let reg_bytes: Vec<u8> = (0..100u8).collect();
        let c = extrair(&relatorio(&reg_bytes)).unwrap();
        assert!(c.presente && c.completo);
        assert_eq!(c.registro.as_deref(), Some(&reg_bytes[..]));
        assert_eq!(c.bancos_ativos, Some((0, 3)));
        let cap = Capacidade::ler(&c.capacidade.as_ref().unwrap().1).unwrap();
        assert!(cap.tpm_presente);
        assert_eq!(cap.ativos, 3);
        assert_eq!(c.info_do_registro.as_ref().unwrap().ultimo, 0x1040);
    }

    #[test]
    fn recusa_o_registro_com_linha_perdida_trocada_ou_fora_de_ordem() {
        let reg_bytes: Vec<u8> = (0..100u8).collect();
        let bom = relatorio(&reg_bytes);
        // Uma linha de pedaço perdida.
        let sem: Vec<&str> = bom
            .lines()
            .filter(|l| !l.contains("registro 0020 "))
            .collect();
        assert!(
            extrair(&sem.join("\n"))
                .unwrap_err()
                .contains("fora de ordem")
        );
        // Um byte trocado: o CRC acusa.
        let trocado = bom.replacen("registro 0000 000102", "registro 0000 0f0102", 1);
        assert!(extrair(&trocado).unwrap_err().contains("CRC"));
        // O fim ausente.
        let sem_fim: Vec<&str> = bom
            .lines()
            .filter(|l| !l.contains("registro fim"))
            .collect();
        assert!(
            extrair(&sem_fim.join("\n"))
                .unwrap_err()
                .contains("não terminou")
        );
        // Hexadecimal ímpar.
        let impar = bom.replacen("registro 0000 000102", "registro 0000 00010", 1);
        assert!(extrair(&impar).is_err());
        // Um tamanho absurdo.
        let grande = bom.replacen("registro bytes=100", "registro bytes=99999999", 1);
        assert!(extrair(&grande).unwrap_err().contains("teto"));
        // O pedaço que passa do declarado.
        let passa = bom.replacen("registro bytes=100", "registro bytes=40", 1);
        assert!(extrair(&passa).unwrap_err().contains("passa do tamanho"));
        // O último pedaço perdido: o fim acusa a falta.
        let sem_ultimo: Vec<&str> = bom
            .lines()
            .filter(|l| !l.contains("registro 0060 "))
            .collect();
        assert!(
            extrair(&sem_ultimo.join("\n"))
                .unwrap_err()
                .contains("perdidas")
        );
    }

    #[test]
    fn um_log_sem_relatorio_da_captura_vazia_e_a_ausencia_e_um_dado() {
        let c = extrair("nada de tcg2 aqui\n").unwrap();
        assert!(!c.presente && !c.completo && c.ausente.is_none());
        let c = extrair("iniciador: tcg2: ausente (o firmware devolveu 0x800000000000000e)\niniciador: tcg2: fim do tcg2\n").unwrap();
        assert!(c.ausente.is_some() && c.completo);
        assert!(resumo(&c, None)[0].contains("AUSENTE"));
    }

    #[test]
    fn a_capacidade_curta_e_recusada() {
        assert!(Capacidade::ler(&[0; 35]).is_err());
        // O primeiro byte tem de dizer o tamanho do que veio.
        assert!(Capacidade::ler(&[0; 36]).is_err());
        let mut ok = [0u8; 36];
        ok[0] = 36;
        assert!(Capacidade::ler(&ok).is_ok());
    }

    /// Um registro de SHA-256 só, com os PCR que ele dá, para a análise.
    fn registro_de_verdade() -> (Vec<u8>, Vec<Vec<u8>>) {
        use sha2::{Digest, Sha256};
        let mut spec = Vec::new();
        spec.extend_from_slice(b"Spec ID Event03\0");
        spec.extend_from_slice(&0u32.to_le_bytes());
        spec.extend_from_slice(&[0, 2, 0, 2]);
        spec.extend_from_slice(&1u32.to_le_bytes());
        spec.extend_from_slice(&ALG_SHA256.to_le_bytes());
        spec.extend_from_slice(&32u16.to_le_bytes());
        spec.push(0);
        let mut r = Vec::new();
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&3u32.to_le_bytes());
        r.extend_from_slice(&[0; 20]);
        r.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        r.extend_from_slice(&spec);
        let mut pcrs = vec![vec![0u8; 32]; 24];
        for (pcr, dado) in [(0u32, &b"a"[..]), (2, b"b"), (2, b"c"), (7, b"d")] {
            let resumo = Sha256::digest(dado).to_vec();
            r.extend_from_slice(&pcr.to_le_bytes());
            r.extend_from_slice(&1u32.to_le_bytes());
            r.extend_from_slice(&1u32.to_le_bytes());
            r.extend_from_slice(&ALG_SHA256.to_le_bytes());
            r.extend_from_slice(&resumo);
            r.extend_from_slice(&1u32.to_le_bytes());
            r.extend_from_slice(dado);
            let novo = Sha256::digest([&pcrs[pcr as usize][..], &resumo].concat()).to_vec();
            pcrs[pcr as usize] = novo;
        }
        (r, pcrs)
    }

    /// A resposta do `PCR_Read` do grupo 0 com os PCR dados.
    fn resposta_do_tpm(pcrs: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        r.extend_from_slice(&1u32.to_be_bytes());
        r.extend_from_slice(&1u32.to_be_bytes());
        r.extend_from_slice(&ALG_SHA256.to_be_bytes());
        r.extend_from_slice(&[3, 0xFF, 0, 0]);
        r.extend_from_slice(&8u32.to_be_bytes());
        for v in &pcrs[..8] {
            r.extend_from_slice(&32u16.to_be_bytes());
            r.extend_from_slice(v);
        }
        let n = r.len() as u32;
        r[2..6].copy_from_slice(&n.to_be_bytes());
        r
    }

    fn captura_de(registro: Vec<u8>, pcrs: &[Vec<u8>]) -> Captura {
        let mut cap = Captura {
            presente: true,
            completo: true,
            bancos_ativos: Some((0, 0x2)),
            registro: Some(registro),
            ..Captura::default()
        };
        cap.respostas
            .push((ALG_SHA256, 0, 0, resposta_do_tpm(pcrs)));
        cap
    }

    #[test]
    fn o_registro_que_reproduz_os_pcr_confere() {
        let (r, pcrs) = registro_de_verdade();
        let a = analisar(&captura_de(r, &pcrs)).unwrap();
        assert!(a.problemas().is_empty(), "{:?}", a.problemas());
        let b = a.banco(ALG_SHA256).unwrap();
        assert_eq!(b.nao_zerados, 3); // os PCR 0, 2 e 7
        assert!(b.diferem.is_empty());
        // A lista dos eventos mostra os dos PCR 0 a 8.
        assert_eq!(listar_eventos(&a.registro, 8).len(), 5);
        assert_eq!(listar_eventos(&a.registro, 1).len(), 2); // o Spec ID e o PCR 0
    }

    #[test]
    fn o_pcr_que_o_registro_nao_reproduz_e_apontado() {
        let (r, mut pcrs) = registro_de_verdade();
        pcrs[2][0] ^= 1;
        let a = analisar(&captura_de(r, &pcrs)).unwrap();
        let p = a.problemas();
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("[2]"), "{p:?}");
    }

    #[test]
    fn a_analise_recusa_resposta_do_tpm_com_erro_ou_banco_trocado() {
        let (r, pcrs) = registro_de_verdade();
        let mut c = captura_de(r.clone(), &pcrs);
        c.respostas[0].2 = 0x8000_0000_0000_0007;
        assert!(analisar(&c).unwrap_err().contains("devolveu"));
        let mut c = captura_de(r, &pcrs);
        let mut resp = c.respostas[0].3.clone();
        resp[18] = 0x00;
        resp[19] = 0x04; // o banco da resposta é outro
        c.respostas[0].3 = resp;
        assert!(analisar(&c).is_err());
    }

    #[test]
    fn um_banco_ativo_sem_pcr_lido_e_problema() {
        let (r, _) = registro_de_verdade();
        let c = Captura {
            presente: true,
            bancos_ativos: Some((0, 0x2)),
            registro: Some(r),
            ..Captura::default()
        };
        let a = analisar(&c).unwrap();
        assert!(a.problemas().iter().any(|p| p.contains("nenhum PCR lido")));
    }

    #[test]
    fn o_pe_do_driver_tem_a_forma_de_um_driver_uefi() {
        for (arch, maquina) in [
            (Arquitetura::X86_64, 0x8664u16),
            (Arquitetura::Aarch64, 0xAA64),
        ] {
            let pe = pe_do_driver(arch);
            assert_eq!(&pe[0..2], b"MZ");
            let e = u32::from_le_bytes(pe[0x3C..0x40].try_into().unwrap()) as usize;
            assert_eq!(&pe[e..e + 4], b"PE\0\0");
            assert_eq!(
                u16::from_le_bytes(pe[e + 4..e + 6].try_into().unwrap()),
                maquina
            );
            // O subsistema, no cabeçalho opcional: 11, o driver de serviços de boot.
            assert_eq!(
                u16::from_le_bytes(pe[e + 24 + 68..e + 24 + 70].try_into().unwrap()),
                11
            );
            // A entrada cai dentro da seção, que está no arquivo.
            assert_eq!(
                u32::from_le_bytes(pe[e + 24 + 16..e + 24 + 20].try_into().unwrap()),
                0x1000
            );
            assert!(pe[0x200..0x208].iter().any(|b| *b != 0));
        }
    }

    /// Um disco mínimo: só a GPT, com a primeira partição.
    fn disco_de_mentira() -> Vec<u8> {
        let mut d = vec![0u8; 2048];
        d[512..520].copy_from_slice(b"EFI PART");
        d[1024 + 16..1024 + 32].copy_from_slice(&[0xAB; 16]);
        d[1024 + 32..1024 + 40].copy_from_slice(&2048u64.to_le_bytes());
        d[1024 + 40..1024 + 48].copy_from_slice(&99_327u64.to_le_bytes());
        d
    }

    /// Uma loja de variáveis vazia, no formato do `OVMF_VARS`.
    fn vars_de_mentira() -> Vec<u8> {
        let mut v = vec![0xFFu8; 4096];
        let loja = guid(
            0xaaf3_2c78,
            0x947b,
            0x439a,
            [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
        );
        v[72..88].copy_from_slice(&loja);
        v[88..92].copy_from_slice(&(4096u32 - 72).to_le_bytes());
        v
    }

    /// Lê de volta as variáveis da loja: o nome, o valor.
    fn variaveis(v: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut r = Vec::new();
        let mut em = 72 + 28;
        while em + 60 <= v.len() && v[em] == 0xAA && v[em + 1] == 0x55 {
            let n = u32::from_le_bytes(v[em + 36..em + 40].try_into().unwrap()) as usize;
            let d = u32::from_le_bytes(v[em + 40..em + 44].try_into().unwrap()) as usize;
            let nome: Vec<u16> = v[em + 60..em + 60 + n]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            r.push((
                String::from_utf16(&nome[..nome.len() - 1]).unwrap(),
                v[em + 60 + n..em + 60 + n + d].to_vec(),
            ));
            em = (em + 60 + n + d + 3) & !3;
        }
        r
    }

    #[test]
    fn registra_o_driver_nas_variaveis_e_le_de_volta() {
        let mut v = vars_de_mentira();
        registrar_o_driver(&mut v, &disco_de_mentira(), CAMINHO_NA_OPCAO).unwrap();
        let lidas = variaveis(&v);
        assert_eq!(lidas.len(), 2);
        assert_eq!(lidas[0].0, "Driver0000");
        assert_eq!(lidas[1], ("DriverOrder".to_string(), vec![0, 0]));
        // A opção: ativa, com o nó do disco (o GUID da partição, o começo e o
        // tamanho) e o do arquivo.
        let o = &lidas[0].1;
        assert_eq!(&o[0..4], &1u32.to_le_bytes());
        assert!(o.windows(16).any(|w| w == [0xAB; 16]));
        assert!(o.windows(8).any(|w| w == 2048u64.to_le_bytes()));
        assert!(o.windows(8).any(|w| w == 97_280u64.to_le_bytes()));
        assert!(o.ends_with(&[0x7F, 0xFF, 0x04, 0x00]));
        // A loja cheia recusa, e um arquivo sem loja também.
        let mut cheia = vars_de_mentira();
        cheia[200..].fill(0);
        assert!(registrar_o_driver(&mut cheia, &disco_de_mentira(), CAMINHO_NA_OPCAO).is_err());
        assert!(
            registrar_o_driver(&mut vec![0xFF; 4096], &disco_de_mentira(), CAMINHO_NA_OPCAO)
                .is_err()
        );
        assert!(registrar_o_driver(&mut vars_de_mentira(), &[0; 2048], CAMINHO_NA_OPCAO).is_err());
        assert!(registrar_o_driver(&mut vars_de_mentira(), &[0; 10], CAMINHO_NA_OPCAO).is_err());
    }

    #[test]
    fn o_banco_ativo_com_os_pcr_em_zero_gera_alerta() {
        // Um registro só com o Spec ID: nenhum evento medido, os PCR em zero.
        let (r, _) = registro_de_verdade();
        // O primeiro evento: 32 bytes de cabeçalho e os 33 do Spec ID.
        let so_spec = r[..32 + 33].to_vec();
        let zeros = vec![vec![0u8; 32]; 24];
        let c = captura_de(so_spec, &zeros);
        let a = analisar(&c).unwrap();
        let texto = resumo(&c, Some(&a)).join("\n");
        assert!(texto.contains("ALERTA"), "{texto}");
        // E um registro que mede não gera.
        let (r, pcrs) = registro_de_verdade();
        let c = captura_de(r, &pcrs);
        let a = analisar(&c).unwrap();
        assert!(!resumo(&c, Some(&a)).join("\n").contains("ALERTA"));
    }
}
