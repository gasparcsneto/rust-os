//! A bancada da identidade do Duke: `cargo xtask identidade`.
//!
//! A identidade de uma máquina nasce no primeiro boot, selada no TPM dela
//! em dois estágios presos à medição do boot — ver `kernel/src/selo.rs`,
//! `ancora::estagios` e `ancora::area` (R13-I4, I4.3). Esta bancada é a
//! imagem do `provisionar`, sem chave do Duke nenhuma, pelo firmware com o
//! TCG2, nas duas arquiteturas, num disco novo e num TPM novo a cada
//! cenário, e confere o que acontece com a identidade em cada coisa que pode
//! acontecer a uma máquina: o primeiro boot, os seguintes, a energia caindo
//! em cada passo do nascimento, uma cópia do selo estragada e as duas, a
//! máquina sem TPM, o disco clonado noutra máquina, e a reinstalação — com o
//! TPM limpo e sem ele.
//!
//! **O kernel é o das imagens de bancada** (`quedas`): ele nasce pelo
//! mínimo da I4, e só relata a (g) da C-4. Na compilação de produção, o
//! nascimento exige a (g) — a cadeia de medições com a partida medida em
//! hardware (R13-I6, I6.1) —, que nenhum firmware do QEMU dá: o QEMU parte
//! da localidade 0. Os cenários da produção sobem o kernel sem feature
//! nenhuma sobre o mesmo disco: ele recusa nascer **pelo motivo exato** —
//! só a localidade 0, pelo OVMF e pelo AAVMF `secboot`; pelo AAVMF
//! `no-secboot`, o registro que falta (o 2025.11) ou a imagem que ele não
//! mede (o 2024.02) — e recusa a chave em arquivo; o de bancada lê a chave
//! em arquivo. O molde leva o iniciador declarado
//! (`/etc/duke/plataforma/iniciador`), como o `provisionar`.
//!
//! O que a máquina mostra é lido como o operador o lê: o `system.info`,
//! campo `identity`, pela serial — o console. O agente `sistema` do
//! operador entra fixando a pública que ela mostrou, e lê a auditoria. Numa
//! máquina sem identidade nenhum agente entra, e a recusa na auditoria é
//! lida pela serial: a política desta bancada é a do exemplo de produção
//! com a serial `sistema`, e não `observador`. A área do selo é lida e
//! estragada no arquivo do disco, entre um boot e outro; a energia que cai
//! com o cache do disco por descarregar é a do disco hostil — ver
//! `xtask/src/disco_hostil.rs`.
//!
//! A atualização A/B com a identidade nascida — a versão nova que se
//! confirma, e a que cai na tentativa e volta — é da bancada da
//! atualização: `cargo xtask atualizacao`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use ancora::area::{Area, Leitura, Recusa, SETORES_DA_COPIA, TAM_COPIA};

use super::disco_hostil::{Corte, DiscoHostil, Gatilho};
use super::persistencia::{self as p, Ligada, ponto};
use super::{AgenteNaPorta, Ambiente, Arquitetura, Artefato, disco, producao};
use atualizacao::cadeia_tcg::Falha;

/// Quanto esperar o aviso de uma queda no primeiro boot.
const ESPERA_PELA_QUEDA: Duration = Duration::from_secs(120);

/// O aviso da abertura sem estado anterior (R13-I4, A2 (b)), como o
/// `system.info` e a auditoria o dizem — `kernel/src/selo.rs`.
const SEM_ESTADO: &str = "aberta sem estado anterior: reinstalacao ou injecao";

/// O aviso do nascimento.
const NASCIDA: &str = "nascida neste boot";

/// A recusa do nascimento na compilação de produção sem a (g) válida (a
/// (f1)) — `kernel/src/boot_medido.rs`, `INVALIDO`.
const INVALIDO: &str = "o boot medido nao e valido: a identidade nao nasce";

/// O critério do firmware que não entregou o registro —
/// `kernel/src/registro_tcg.rs`, `SEM_REGISTRO` —, e a forma curta dele.
const SEM_REGISTRO: (&str, &str) = (
    "o firmware nao entregou o registro de eventos",
    "registro=ausente",
);

/// Um critério da (g) que falhou: o texto do `system.info` e a forma curta
/// do detalhe da auditoria (`atualizacao::cadeia_tcg::Codigo`).
fn criterio(f: Falha) -> (String, String) {
    (f.to_string(), f.codigo().to_string())
}

/// O detalhe da recusa da (f1) com as formas curtas dos `criterios`, como o
/// kernel o escreve (`boot_medido::detalhe_de`), quando cabem no teto.
fn detalhe_da_f1(criterios: &[(String, String)]) -> String {
    let curtos: Vec<&str> = criterios.iter().map(|(_, c)| c.as_str()).collect();
    format!("boot medido invalido: {}", curtos.join("; "))
}

/// A recusa da chave em arquivo na compilação de produção (A2 (a)) —
/// `kernel/src/identidade.rs`.
const CHAVE_EM_ARQUIVO_NA_PRODUCAO: &str =
    "a chave em arquivo nao vale nesta compilacao: a identidade e a do selo";

/// A recusa das candidatas sem S1 que abra — `ancora::area`.
const NENHUM_S1: &str = "a versao ou a configuracao nao sao as aprovadas para este selo";

/// A bancada: o disco de produção recém-provisionado, que cada cenário
/// copia, e a chave do agente do operador.
struct Bancada {
    arch: Arquitetura,
    /// O disco como o `provisionar` o deixa: cada cenário começa de uma
    /// cópia dele — a imagem gravada numa máquina nova.
    molde: PathBuf,
    /// O mesmo disco com o kernel de produção no slot A.
    molde_de_producao: PathBuf,
    /// O molde com a chave do Duke em arquivo, e o de produção com ela.
    molde_com_a_chave: PathBuf,
    molde_de_producao_com_a_chave: PathBuf,
    /// A chave pública da chave em arquivo.
    publica_do_arquivo: [u8; 32],
    /// O disco da máquina do cenário.
    disco: PathBuf,
    /// A chave do agente `sistema` do operador.
    sistema: [u8; 32],
    /// Onde o TPM da máquina fica guardado quando outro chip entra no
    /// lugar dele.
    tpm_guardado: PathBuf,
}

impl Bancada {
    /// A imagem de produção de molde: o material de um operador — a
    /// política de `docs/exemplos/producao`, um agente `sistema`, três
    /// administradores, uma pessoa e a chave de atualização —, o kernel
    /// desta bancada no slot A, assinado por ela, e nenhuma chave do Duke.
    fn preparar(arch: Arquitetura, kernel_de_producao: &[u8]) -> Result<Bancada, String> {
        let raiz = super::raiz_do_estado();
        let dir = raiz.join(format!("operador-identidade-{}", arch.nome()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let escrever = |nome: &str, conteudo: &str| {
            std::fs::write(dir.join(nome), conteudo).map_err(|e| format!("{nome}: {e}"))
        };
        let exemplo = super::raiz_do_projeto().join("docs/exemplos/producao/politica");
        let do_exemplo =
            std::fs::read_to_string(&exemplo).map_err(|e| format!("{}: {e}", exemplo.display()))?;
        // A serial `sistema`, e não `observador`: numa máquina sem
        // identidade nenhum agente entra, e é pela serial que a bancada lê a
        // recusa na auditoria.
        let politica = do_exemplo.replace("\nserial observador\n", "\nserial sistema\n");
        if politica == do_exemplo {
            return Err(format!(
                "{}: o exemplo nao tem a linha `serial observador`",
                exemplo.display()
            ));
        }
        // As chaves de assinatura do `sistema`, só nesta bancada: a morte de
        // uma é o que avança a geração com a identidade (a I4.4). O exemplo
        // de produção não tem nenhuma.
        let papel = "\npapel sistema ";
        if !politica.contains(papel) {
            return Err(format!(
                "{}: o exemplo nao tem o papel sistema",
                exemplo.display()
            ));
        }
        let mut politica =
            politica.replacen(papel, "\npapel sistema key.create key.read key.destroy ", 1);
        politica.push_str("dominios sistema ic-request\n");
        for op in ["key.create", "key.read", "key.destroy"] {
            politica.push_str(&format!(
                "recurso sistema {op} chave:bancada chave:bancada-2\n"
            ));
        }
        escrever("politica", &politica)?;
        escrever("nome", "bancada-identidade\n")?;
        let (sistema, linha, _) = producao::chave_nova("agente", "sistema-1", Some("sistema"))?;
        escrever("agentes", &linha)?;
        let mut administradores = String::new();
        for nome in ["adm-a", "adm-b", "adm-c"] {
            administradores
                .push_str(&producao::chave_nova("administrador", nome, Some("administrador"))?.1);
        }
        escrever("administradores", &administradores)?;
        escrever("senha-ana", "uma senha comprida de teste\n")?;
        escrever("pessoas", "ana operador senha-ana\n")?;
        let (publicador, linha, _) = producao::chave_nova("atualizacao", "publicador-1", None)?;
        escrever("atualizacao", &linha)?;
        let op = producao::ler_o_operador(&dir)?;
        let politica = producao::conferir(&op)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&super::aleatorios()?[..16]);
        let arquivos = producao::arquivos_da_raiz(&op, &politica, id)?;
        if arquivos
            .iter()
            .any(|(nome, _)| nome.starts_with("etc/duke/privado/chave"))
        {
            return Err("a raiz de producao leva uma chave do Duke".into());
        }
        let kernel = super::slots::kernel_da_imagem(&super::slots::imagem_do_slot(
            &super::disco_de_testes()?,
            atualizacao::Slot::A,
        )?)?;
        let pacote = producao::pacote_do_produto(arch)?;
        let assinar = |kernel: &[u8]| -> Result<Vec<u8>, String> {
            let slot = super::slots::imagem(
                &super::slots::Pedido {
                    arch,
                    kernel,
                    pacote: &pacote,
                    versao: "bancada-identidade",
                    geracao: 1,
                    estado: (
                        super::slots::FORMATO_DO_ESTADO,
                        super::slots::FORMATO_DO_ESTADO,
                    ),
                },
                &producao::chave_de_atualizacao_de_texto(&publicador)?,
            )?;
            super::slots::conferir_imagem(&slot.bytes, &op.atualizacao, arch)?;
            Ok(slot.bytes)
        };
        let de_bancada = assinar(&kernel)?;
        let de_producao = assinar(kernel_de_producao)?;
        // O iniciador declarado, como o `provisionar` o grava: o Authenticode
        // do `.efi` que `montar_o_disco` instala (o de depuração).
        let efi = super::build_do_iniciador(arch, false)?;
        let (plataforma, _) = super::plataforma::arquivo_do_iniciador(&efi)?;
        let mut arquivos = arquivos;
        arquivos.push((super::plataforma::CAMINHO_NA_RAIZ.to_string(), plataforma));
        // A chave do Duke em arquivo, como a do disco de testes.
        let mut privada = [0u8; 32];
        privada.copy_from_slice(&super::aleatorios()?[..32]);
        let mut com_a_chave = arquivos.clone();
        com_a_chave.push((
            "etc/duke/privado/chave".to_string(),
            format!("{}\n", sigilo::hex(&privada)).into_bytes(),
        ));
        let montar = |nome: &str, arquivos: &[(String, Vec<u8>)], slot: &[u8]| {
            let molde = raiz.join(format!("identidade-{nome}-{}.img", arch.nome()));
            let _ = std::fs::remove_file(&molde);
            producao::montar_o_disco(arch, false, &molde, arquivos, slot).map(|_| molde)
        };
        let molde = montar("molde", &arquivos, &de_bancada)?;
        let molde_de_producao = montar("molde-producao", &arquivos, &de_producao)?;
        let molde_com_a_chave = montar("molde-chave", &com_a_chave, &de_bancada)?;
        let molde_de_producao_com_a_chave =
            montar("molde-producao-chave", &com_a_chave, &de_producao)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(Bancada {
            arch,
            molde,
            molde_de_producao,
            molde_com_a_chave,
            molde_de_producao_com_a_chave,
            publica_do_arquivo: sigilo::publica_de(&privada),
            disco: raiz.join(format!("identidade-{}.img", arch.nome())),
            sistema: producao::chave_de_agente_de_texto(&sistema)?,
            tpm_guardado: raiz.join(format!("identidade-tpm-guardado-{}", arch.nome())),
        })
    }

    /// Um disco novo: a imagem de molde gravada de novo.
    fn disco_novo(&self) -> Result<(), String> {
        self.disco_novo_de(&self.molde)
    }

    /// Um disco novo, de outro molde.
    fn disco_novo_de(&self, molde: &std::path::Path) -> Result<(), String> {
        std::fs::copy(molde, &self.disco)
            .map(|_| ())
            .map_err(|e| format!("não foi possível copiar o molde: {e}"))
    }

    /// Os moldes, para apagar no fim.
    fn moldes(&self) -> [&PathBuf; 4] {
        [
            &self.molde,
            &self.molde_de_producao,
            &self.molde_com_a_chave,
            &self.molde_de_producao_com_a_chave,
        ]
    }

    fn artefato(&self) -> Artefato {
        Artefato::Disco(self.disco.clone())
    }

    /// Liga a máquina pelo firmware, com o TPM dela.
    fn ligar(&self) -> Result<Ligada, String> {
        Ligada::subir_com(
            self.arch,
            &self.artefato(),
            Ambiente::ligar(self.arch, None)?.com_disco(self.disco.clone()),
        )
    }

    /// Liga a máquina pelo firmware de `codigo`, com o modelo das variáveis
    /// `variaveis`, e o TPM dela.
    fn ligar_com_o_firmware(&self, codigo: &str, variaveis: &str) -> Result<Ligada, String> {
        Ligada::subir_com(
            self.arch,
            &self.artefato(),
            Ambiente::ligar(self.arch, None)?
                .com_disco(self.disco.clone())
                .com_firmware(PathBuf::from(codigo), PathBuf::from(variaveis)),
        )
    }

    /// Liga a máquina sem TPM nenhum.
    fn ligar_sem_tpm(&self) -> Result<Ligada, String> {
        Ligada::subir_com(
            self.arch,
            &self.artefato(),
            Ambiente::sem_tpm(None).com_disco(self.disco.clone()),
        )
    }

    /// Liga a máquina com o plano de queda no `ponto` e espera ela cair.
    fn ate_cair_em(&self, ponto: u8) -> Result<(), String> {
        p::plano(
            &self.disco,
            p::Plano {
                ponto,
                ..p::Plano::default()
            },
        )?;
        let caiu = p::subir_ate_cair_com(
            self.arch,
            &self.artefato(),
            Ambiente::ligar(self.arch, None)?.com_disco(self.disco.clone()),
            ESPERA_PELA_QUEDA,
        );
        p::sem_plano(&self.disco)?;
        match caiu? {
            c if c == ponto => Ok(()),
            outro => Err(format!("a maquina caiu no ponto {outro}, e nao no {ponto}")),
        }
    }

    /// O agente `sistema` do operador na porta `porta`, fixando `publica`.
    fn agente(&self, publica: &[u8; 32], porta: u8) -> Result<AgenteNaPorta, String> {
        AgenteNaPorta::conectar_com_publica(self.arch, porta, &self.sistema, publica)
    }

    /// O byte da cópia `copia` da área v2 do selo no estado do disco.
    fn inicio_da_copia(copia: usize) -> usize {
        (disco::ESTADO_SETORES - diario::RESERVA_NO_FIM) as usize * 512
            + copia * SETORES_DA_COPIA * 512
    }

    /// As duas cópias da área do selo, como estão no disco.
    fn area(&self) -> Result<[Vec<u8>; 2], String> {
        let estado = super::ler_o_estado(&self.disco)?;
        let copia = |i: usize| {
            let a = Self::inicio_da_copia(i);
            estado[a..a + TAM_COPIA].to_vec()
        };
        Ok([copia(0), copia(1)])
    }

    /// As duas cópias lidas.
    fn lidas(&self) -> Result<[Leitura; 2], String> {
        let [a, b] = self.area()?;
        let ler = |x: &[u8]| ancora::area::ler(x.try_into().expect("o tamanho da copia"));
        Ok([ler(&a), ler(&b)])
    }

    /// A área inteira — as duas cópias iguais e válidas —, ou o que ela é.
    fn area_inteira(&self) -> Result<Area, String> {
        let [a, b] = self.area()?;
        match (
            ancora::area::ler(a.as_slice().try_into().expect("o tamanho da copia")),
            a == b,
        ) {
            (Leitura::Valida(area), true) => Ok(area),
            (l, iguais) => Err(format!(
                "a area do selo nao esta inteira: a primeira copia {}, as duas {}",
                descrever(&l),
                if iguais { "iguais" } else { "diferentes" }
            )),
        }
    }

    /// Grava a cópia `copia` da área do selo no disco.
    fn gravar_copia(&self, copia: usize, bytes: &[u8]) -> Result<(), String> {
        let mut estado = super::ler_o_estado(&self.disco)?;
        let a = Self::inicio_da_copia(copia);
        estado[a..a + TAM_COPIA].copy_from_slice(bytes);
        super::escrever_no_estado(&self.disco, &estado)
    }
}

/// O que uma leitura de uma cópia é, para uma mensagem.
fn descrever(l: &Leitura) -> &'static str {
    match l {
        Leitura::Valida(_) => "inteira",
        Leitura::Vazia => "vazia",
        Leitura::Estragada => "estragada",
        Leitura::Ilegivel => "ilegivel",
        Leitura::SemMedicao => "do formato sem medicao",
    }
}

/// Os registros `system.identity` da auditoria, lidos pelo agente.
fn da_identidade_na_auditoria(agente: &mut AgenteNaPorta) -> Result<Vec<p::Rastro>, String> {
    let r = agente.pedir("audit.tail", r#"{"count":128}"#)?;
    Ok(p::rastros(&r)?
        .into_iter()
        .filter(|r| r.metodo == "system.identity")
        .collect())
}

/// A recusa da identidade na auditoria — pelo kernel, sem recurso, com
/// `motivo` —, e nenhum outro registro dela, lidos pela serial: numa
/// máquina sem identidade nenhum agente entra.
fn recusa_na_auditoria(m: &mut Ligada, motivo: &str) -> Result<(), String> {
    let r = m.pedir("audit.tail", r#"{"count":128}"#)?;
    let da_identidade: Vec<_> = p::rastros(&r)?
        .into_iter()
        .filter(|r| r.metodo == "system.identity")
        .collect();
    match da_identidade.as_slice() {
        [r] if r.titular == "kernel" && r.codigo == "ERROR" && r.recurso.is_empty() => {}
        outro => {
            return Err(format!(
                "a recusa da identidade nao foi para a auditoria, e so ela: {outro:?}"
            ));
        }
    }
    // O detalhe começa pelo motivo; a recusa das candidatas leva as contas
    // depois dele.
    if !r.contains(&format!(r#""detail":"{motivo}"#)) {
        return Err(format!(
            "a auditoria nao diz por que a identidade foi recusada (`{motivo}`)\n  {r}"
        ));
    }
    Ok(())
}

/// A máquina sem identidade: o `system.info` diz `none` com `motivo`, a
/// recusa na auditoria, a persistência — com journal no disco — recusada,
/// e o agente que fixa `publica` não entra.
fn sem_identidade(
    b: &Bancada,
    m: &mut Ligada,
    motivo: &str,
    publica: &[u8; 32],
) -> Result<(), String> {
    let vista = p::identidade_vista(m)?;
    if vista.origem != "none" || vista.erro.as_deref() != Some(motivo) {
        return Err(format!(
            "a identidade nao foi recusada por `{motivo}`: {} ({:?})",
            vista.origem, vista.erro
        ));
    }
    recusa_na_auditoria(m, motivo)?;
    let estado = p::persistencia_de(m)?;
    if estado.estado != "refused" {
        return Err(format!(
            "sem identidade e com journal, a persistencia nao foi recusada: {} ({})",
            estado.estado, estado.motivo
        ));
    }
    if b.agente(publica, 2).is_ok() {
        return Err("o agente entrou numa maquina sem identidade".into());
    }
    // O fecho do PCR 8 vem também no boot recusado (R13-BOOT, I3): a
    // abertura falhou, e nenhuma política medida se satisfaz mais. Sem o
    // TPM, não há o que fechar, e o boot diz isso.
    let esperado = if motivo == Recusa::SemTpm.motivo() {
        "no_tpm"
    } else {
        "done"
    };
    let (fecho, via) = p::fecho_visto(m)?;
    if (fecho.as_str(), via.as_str()) != (esperado, "boot") {
        return Err(format!(
            "no boot recusado, o fecho do PCR 8 e {fecho} ({via}), e nao {esperado} pelo boot"
        ));
    }
    Ok(())
}

/// O primeiro boot de uma máquina nova, e o que ele deixa: a pública que
/// ela mostra, e a área do selo no disco.
fn nascer(b: &Bancada) -> Result<([u8; 32], Area), String> {
    let mut m = b.ligar()?;
    let r = (|| {
        let publica = p::identidade_com_origem(&mut m, "born")?;
        let vista = p::identidade_vista(&mut m)?;
        if vista.aviso.as_deref() != Some(NASCIDA) || vista.estado_anterior.is_some() {
            return Err(format!(
                "o nascimento nao disse \"{NASCIDA}\": {:?} {:?}",
                vista.aviso, vista.estado_anterior
            ));
        }
        let estado = p::persistencia_de(&mut m)?;
        if estado.estado != "available" {
            return Err(format!(
                "a persistencia nao abriu no boot do nascimento: {} ({})",
                estado.estado, estado.motivo
            ));
        }
        Ok((publica, estado.ek))
    })();
    m.cortar_a_energia()?;
    let (publica, ek) = r?;
    let area = b.area_inteira()?;
    if area.publica != publica {
        return Err("a area do selo guarda outra publica que a que a maquina mostrou".into());
    }
    // O `system.info` diz a impressão da EK do journal: os oito primeiros
    // bytes do ponto.
    if sigilo::hex_de(&area.ek[..8]) != ek {
        return Err(format!(
            "a area do selo fixou outra EK que a do TPM da maquina ({ek})"
        ));
    }
    Ok((publica, area))
}

/// Um cenário: um nome que se lê como afirmação, e a função que a confere.
struct Cenario {
    nome: &'static str,
    rodar: fn(&Bancada) -> Result<String, String>,
}

const CENARIOS: &[Cenario] = &[
    Cenario {
        nome: "o primeiro boot: a identidade nasce, selada no TPM, a maquina mostra a publica, a auditoria registra, e o agente que a fixa entra",
        rodar: o_primeiro_boot,
    },
    Cenario {
        nome: "os boots seguintes: a mesma identidade, aberta do selo, sem nascer de novo",
        rodar: os_boots_seguintes,
    },
    Cenario {
        nome: "a energia caindo em cada passo do nascimento medido: antes das copias recusa (reinstale), com uma abre sem estado anterior e pede o reparo, e a criacao da ancora interrompida retoma com a mesma",
        rodar: as_quedas_no_nascimento,
    },
    Cenario {
        nome: "a energia caindo com o cache do disco por descarregar, na descarga de cada copia e na primeira do journal: sem copia duravel o boot seguinte recusa (reinstale), e com uma abre a copia descarregada",
        rodar: o_cache_do_disco_no_nascimento,
    },
    Cenario {
        nome: "uma copia do selo estragada: a outra abre, o pedido de reparo e o passo R vao para a auditoria e a area volta inteira; as duas estragadas recusam sem mexer na area, e com elas de volta a identidade volta",
        rodar: as_copias_estragadas,
    },
    Cenario {
        nome: "sem o TPM: a identidade nao abre nem nasce, a persistencia recusa, e com o TPM de volta a identidade volta",
        rodar: sem_o_tpm,
    },
    Cenario {
        nome: "o disco clonado noutra maquina: a EK nao confere, nada nasce por cima, e a maquina de verdade continua",
        rodar: o_disco_clonado,
    },
    Cenario {
        nome: "reinstalar: o disco novo com o TPM de antes recusa; com o TPM limpo nasce outra; o disco velho no TPM limpo nao abre",
        rodar: reinstalar,
    },
    Cenario {
        nome: "concorrencia: quatro agentes entram ao mesmo tempo, fixando a identidade nascida, e ela nao muda",
        rodar: os_agentes_ao_mesmo_tempo,
    },
    Cenario {
        nome: "a compilacao de producao so nasce com a (g), pelo firmware com o TCG2: recusa so pela localidade 0, o detalhe exato, nada na area nem no TPM, e o fecho vem; a de bancada nasce no mesmo TPM e relata a mesma (g)",
        rodar: a_producao_nao_nasce,
    },
    Cenario {
        nome: "a compilacao de producao pelo AAVMF no-secboot: recusa pelo registro que falta, ou pela imagem que ele nao mede, com o detalhe exato",
        rodar: a_producao_pelo_aavmf_sem_secboot,
    },
    Cenario {
        nome: "o iniciador encadeado por outro programa EFI: o PCR 4 com duas imagens, e a compilacao de producao recusa nascer pela (g), com o detalhe exato",
        rodar: a_producao_encadeada,
    },
    Cenario {
        nome: "a chave em arquivo: a compilacao de producao a recusa antes do selo; a de bancada a usa",
        rodar: a_chave_em_arquivo,
    },
    Cenario {
        nome: "a energia caindo em cada passo da morte de uma chave com a identidade (A1 a A6): a identidade abre, a morte vale, e a area fica so com a geracao nova",
        rodar: as_quedas_na_geracao,
    },
];

/// As gerações dos S2 de uma área.
fn geracoes_da_area(a: &Area) -> Vec<u64> {
    let mut g: Vec<u64> = a
        .entradas()
        .filter(|e| e.tipo() == ancora::area::Tipo::S2)
        .map(|e| e.geracao())
        .collect();
    g.sort_unstable();
    g
}

/// A morte de uma chave com a energia caindo em cada passo da geração com
/// a identidade (R13-I4, I4.4; o desenho, §2.4): entre o A1 e o A2, no meio
/// do A2 (a cópia 0 com `k+1`, a 1 não), entre o A2 e o A4, entre o A4 e o
/// A5, entre o A5 e o A6, e no meio do A6. Em cada um, nos dois boots
/// seguintes: a mesma identidade aberta do selo, a persistência disponível,
/// a morta destruída e a viva selada no TPM; e a área inteira, só com o S1
/// e o S2 de `k+1` — o passo R completou o que a queda deixou.
fn as_quedas_na_geracao(b: &Bancada) -> Result<String, String> {
    use diario::estado::tipo;
    const VIVA: &str = r#"{"key":"chave:bancada","domain":"ic-request"}"#;
    const MORTA: &str = r#"{"key":"chave:bancada-2","domain":"ic-request"}"#;
    const A_VIVA: &str = r#"{"key":"chave:bancada"}"#;
    const A_MORTA: &str = r#"{"key":"chave:bancada-2"}"#;
    let casos: [(u8, u16, &str); 6] = [
        (
            ponto::AREA_DA_PROXIMA_SELADA,
            tipo::OPERACAO,
            "entre A1 e A2",
        ),
        (
            ponto::AREA_DA_PROXIMA_NA_COPIA_0,
            tipo::OPERACAO,
            "no meio do A2",
        ),
        (ponto::GERACAO_PENDENTE, tipo::OPERACAO, "entre A2 e A4"),
        (ponto::GERACAO_AVANCADA, tipo::OPERACAO, "entre A4 e A5"),
        (ponto::AREA_ANTES_DA_LIMPEZA, tipo::SELAGEM, "entre A5 e A6"),
        (ponto::AREA_LIMPA_NA_COPIA_0, tipo::SELAGEM, "no meio do A6"),
    ];
    for (ponto, tipo_do_plano, caso) in casos {
        // Uma máquina nova a cada queda: o TPM zerado e o disco do molde.
        super::zerar_o_tpm(b.arch)?;
        b.disco_novo()?;
        let (publica, _) = nascer(b)?;
        let m = b.ligar()?;
        let criadas = b
            .agente(&publica, 1)
            .and_then(|mut a| Ok((a.pedir("key.create", VIVA)?, a.pedir("key.create", MORTA)?)));
        m.cortar_a_energia()?;
        let (viva, morta) = criadas?;
        if !viva.contains(r#""created":true"#) || !morta.contains(r#""created":true"#) {
            return Err(format!(
                "{caso}: as chaves nao nasceram\n  {viva}\n  {morta}"
            ));
        }
        let k = match geracoes_da_area(&b.area_inteira()?)[..] {
            [k] => k,
            ref outras => return Err(format!("{caso}: a area antes da morte tem {outras:?}")),
        };
        p::plano(
            &b.disco,
            p::Plano {
                ponto,
                tipo: tipo_do_plano,
                gravacao: 1,
                ..p::Plano::default()
            },
        )?;
        let m = b.ligar()?;
        let (arch, sistema) = (b.arch, b.sistema);
        let fio = std::thread::spawn(move || {
            AgenteNaPorta::conectar_com_publica(arch, 1, &sistema, &publica)
                .and_then(|mut a| a.pedir("key.destroy", A_MORTA))
        });
        let caiu = m.esperar_a_queda();
        let _ = fio.join();
        p::sem_plano(&b.disco)?;
        match caiu? {
            c if c == ponto => {}
            outro => return Err(format!("{caso}: caiu no ponto {outro}, e nao no {ponto}")),
        }
        for volta in ["no boot seguinte", "em mais um boot"] {
            let mut m = b.ligar()?;
            let r = (|| {
                if p::identidade_com_origem(&mut m, "sealed")? != publica {
                    return Err("abriu outra identidade".to_string());
                }
                let estado = p::persistencia_de(&mut m)?;
                if estado.estado != "available" {
                    return Err(format!(
                        "a persistencia {} ({})",
                        estado.estado, estado.motivo
                    ));
                }
                let mut a = b.agente(&publica, 1)?;
                let (morta, viva) = (a.pedir("key.read", A_MORTA)?, a.pedir("key.read", A_VIVA)?);
                if !morta.contains(r#""state":"destroyed""#) || !viva.contains(r#""seal":"tpm""#) {
                    return Err(format!(
                        "a morte nao valeu, ou a viva nao voltou\n  {morta}\n  {viva}"
                    ));
                }
                Ok(())
            })();
            m.cortar_a_energia()?;
            r.map_err(|e| format!("{caso}, {volta}: {e}"))?;
            let area = b
                .area_inteira()
                .map_err(|e| format!("{caso}, {volta}: {e}"))?;
            let tipos: Vec<_> = area.entradas().map(|e| e.tipo()).collect();
            if geracoes_da_area(&area) != [k + 1] || tipos.len() != 2 {
                return Err(format!(
                    "{caso}, {volta}: a area nao ficou so com o S1 e o S2 de {}: {:?}",
                    k + 1,
                    geracoes_da_area(&area)
                ));
            }
        }
    }
    Ok(format!(
        "{} quedas da morte de uma chave: a identidade abre em todas, a morte vale, e a area fica so com k+1",
        casos.len()
    ))
}

/// A cadeia do nascimento como o `system.info` a mostra
/// (`measured_boot.chain_at_birth`), e a palavra do iniciador.
struct CadeiaVista {
    veredito: String,
    quando: String,
    falhas: Vec<String>,
    /// O `measured_boot.loader_said`: `no_tcg2` num firmware sem o TCG2.
    palavra: String,
}

/// A [`CadeiaVista`] do nascimento deste boot de `m`.
fn cadeia_do_nascimento(m: &mut Ligada) -> Result<CadeiaVista, String> {
    use protocolo::json::Json;
    let r = m.pedir("system.info", "{}")?;
    let boot = Json(r.as_bytes())
        .member("result")
        .and_then(|j| j.member("measured_boot"))
        .ok_or_else(|| format!("o system.info nao diz o boot medido\n  {r}"))?;
    let c = boot
        .member("chain_at_birth")
        .ok_or_else(|| format!("o boot medido nao diz a cadeia do nascimento\n  {r}"))?;
    let texto = |j: Json, campo: &str| {
        j.member(campo)
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| format!("o system.info nao diz `{campo}`\n  {r}"))
    };
    let lista = c
        .member("failures")
        .ok_or_else(|| format!("a cadeia do nascimento sem `failures`\n  {r}"))?;
    let mut falhas = Vec::new();
    while let Some(f) = lista.item(falhas.len()) {
        falhas.push(
            f.as_str()
                .ok_or_else(|| format!("uma falha da cadeia nao e texto\n  {r}"))?
                .to_string(),
        );
    }
    Ok(CadeiaVista {
        veredito: texto(c, "verdict")?,
        quando: texto(c, "when")?,
        falhas,
        palavra: texto(boot, "loader_said")?,
    })
}

/// A recusa da produção (a (f1)) num disco novo do molde de produção, pelo
/// `firmware` — o de sempre, sem ele —: a identidade `none` com
/// [`INVALIDO`], a cadeia do nascimento antes do fecho, com os critérios
/// que `esperados` dá para a palavra do iniciador, **e só eles**, e o
/// veredito deles: `not_evaluated` quando o critério é o registro que o
/// firmware não entregou — não há o que avaliar —, `invalid` nos outros,
/// o detalhe da auditoria exato — a forma curta de cada critério, em ordem —, o
/// fecho do PCR 8 feito, e nada na área. Devolve o detalhe.
fn recusa_da_producao(
    b: &Bancada,
    firmware: Option<(&str, &str)>,
    esperados: impl FnOnce(&str) -> Vec<(String, String)>,
) -> Result<String, String> {
    recusa_da_producao_com(b, firmware, |_| Ok(()), esperados)
}

/// [`recusa_da_producao`], com o disco de produção mudado por `preparar`
/// antes do boot.
fn recusa_da_producao_com(
    b: &Bancada,
    firmware: Option<(&str, &str)>,
    preparar: impl FnOnce(&std::path::Path) -> Result<(), String>,
    esperados: impl FnOnce(&str) -> Vec<(String, String)>,
) -> Result<String, String> {
    b.disco_novo_de(&b.molde_de_producao)?;
    preparar(&b.disco)?;
    let mut m = match firmware {
        Some((codigo, variaveis)) => b.ligar_com_o_firmware(codigo, variaveis)?,
        None => b.ligar()?,
    };
    let r = (|| {
        let vista = p::identidade_vista(&mut m)?;
        if vista.origem != "none" || vista.erro.as_deref() != Some(INVALIDO) {
            return Err(format!(
                "a compilacao de producao nao recusou nascer pela (g): {} ({:?})",
                vista.origem, vista.erro
            ));
        }
        let c = cadeia_do_nascimento(&mut m)?;
        let esperados = esperados(&c.palavra);
        let textos: Vec<String> = esperados.iter().map(|(t, _)| t.clone()).collect();
        // O registro que falta não se avalia: a recusa é a mesma, e o
        // veredito, o do kernel (`registro_tcg::relato_da`).
        let veredito = if textos == [SEM_REGISTRO.0] {
            "not_evaluated"
        } else {
            "invalid"
        };
        if c.veredito != veredito || c.quando != "before_closure" || c.falhas != textos {
            return Err(format!(
                "a cadeia do nascimento da producao nao e a esperada: {} {} {:?}, e nao {veredito} {:?} (o iniciador diz {})",
                c.veredito, c.quando, c.falhas, esperados, c.palavra
            ));
        }
        let detalhe = detalhe_da_f1(&esperados);
        // O detalhe exato: as aspas de fecho depois dele.
        recusa_na_auditoria(&mut m, &format!("{detalhe}\""))?;
        let (fecho, via) = p::fecho_visto(&mut m)?;
        if (fecho.as_str(), via.as_str()) != ("done", "boot") {
            return Err(format!(
                "na producao que nao nasce, o fecho do PCR 8 e {fecho} ({via})"
            ));
        }
        Ok(detalhe)
    })();
    m.cortar_a_energia()?;
    let detalhe = r?;
    if b.area()? != [vec![0; TAM_COPIA], vec![0; TAM_COPIA]] {
        return Err("a recusa da producao gravou alguma coisa na area".into());
    }
    Ok(detalhe)
}

/// O nascimento da bancada no TPM em que a produção recusou, sem limpá-lo:
/// a recusa não definiu índice nenhum. E ele relata a (g) — os mesmos
/// `esperados` —, sem decidir por ela: a bancada nasce pelo mínimo.
fn a_bancada_nasce_no_mesmo_tpm(b: &Bancada, esperados: &[String]) -> Result<[u8; 32], String> {
    b.disco_novo()?;
    let mut m = b.ligar()?;
    let r = (|| {
        let publica = p::identidade_com_origem(&mut m, "born")?;
        let c = cadeia_do_nascimento(&mut m)?;
        if c.veredito != "invalid" || c.quando != "before_closure" || c.falhas != esperados {
            return Err(format!(
                "a bancada nao relatou a (g) do nascimento: {} {} {:?}",
                c.veredito, c.quando, c.falhas
            ));
        }
        Ok(publica)
    })();
    m.cortar_a_energia()?;
    let publica = r?;
    if b.area_inteira()?.publica != publica {
        return Err("a area do selo da bancada guarda outra publica".into());
    }
    Ok(publica)
}

/// A (f1) da C-4 (R13-I6, I6.1): a compilação de produção só nasce com a
/// (g) — a cadeia de medições com a partida medida em hardware —, e o
/// mínimo das compilações de bancada não é a (g). Pelo firmware com o TCG2
/// — o OVMF, o AAVMF `secboot` —, que mede de verdade e passaria o mínimo,
/// a produção recusa antes de qualquer escrita, com o motivo exato: **só**
/// a localidade 0, a partida do QEMU; o iniciador declarado é o da imagem.
/// No mesmo TPM, sem limpar, a de bancada nasce, e relata a mesma (g).
fn a_producao_nao_nasce(b: &Bancada) -> Result<String, String> {
    let esperados = vec![criterio(Falha::Localidade(0))];
    let detalhe = recusa_da_producao(b, None, |_| esperados.clone())?;
    let textos: Vec<String> = esperados.iter().map(|(t, _)| t.clone()).collect();
    let publica = a_bancada_nasce_no_mesmo_tpm(b, &textos)?;
    Ok(format!(
        "a producao recusou ({detalhe}); a de bancada, no mesmo TPM, nasceu {} e relatou a mesma (g)",
        &sigilo::hex(&publica)[..8]
    ))
}

/// O AAVMF `no-secboot` (só no ARM): pelo de 2025.11, que não publica o
/// TCG2, a produção recusa porque o firmware não entregou o registro; pelo
/// de 2024.02, que o publica e não mede a imagem, pela localidade 0, pela
/// imagem que falta no PCR 4 e pelo iniciador declarado que não se acha
/// nele. A palavra do iniciador só escolhe qual dos dois motivos exatos se
/// espera: a recusa vem do kernel, nos dois.
fn a_producao_pelo_aavmf_sem_secboot(b: &Bancada) -> Result<String, String> {
    if b.arch != Arquitetura::Aarch64 {
        return Ok("so no ARM: o x86 nao tem a variante".into());
    }
    let codigo = [
        "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
    ]
    .into_iter()
    .find(|c| std::path::Path::new(c).is_file())
    .ok_or("o AAVMF no-secboot nao esta na maquina")?;
    let variaveis = "/usr/share/AAVMF/AAVMF_VARS.fd";
    let mut palavra = String::new();
    let detalhe = recusa_da_producao(b, Some((codigo, variaveis)), |p| {
        palavra = p.to_string();
        if p == "no_tcg2" {
            vec![(SEM_REGISTRO.0.to_string(), SEM_REGISTRO.1.to_string())]
        } else {
            vec![
                criterio(Falha::Localidade(0)),
                criterio(Falha::SemImagemNoPcr4),
                criterio(Falha::IniciadorNaoDeclarado),
            ]
        }
    })?;
    // Nada no TPM: sem limpá-lo, a bancada nasce nele, pelo firmware de
    // sempre.
    b.disco_novo()?;
    let (publica, _) = nascer(b)?;
    Ok(format!(
        "pelo {codigo} (o iniciador diz {palavra}): a producao recusou ({detalhe}); a de bancada nasceu {}",
        &sigilo::hex(&publica)[..8]
    ))
}

/// O iniciador encadeado por outro programa EFI (o `encadear` do programa
/// de bancada, a I6.4): o firmware mede as duas imagens no PCR 4, e a
/// produção recusa nascer pela (g) — a localidade 0, as imagens demais no
/// PCR 4 e o iniciador declarado que não se acha nele, porque não há a
/// imagem única —, com o detalhe exato, sem nada na área nem no TPM. Um
/// carregador intermediário não passa pela (g), e a (p) do PCR 4 não o
/// prevê (`boot_medido::IMAGENS_NO_PCR4`).
fn a_producao_encadeada(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let detalhe = recusa_da_producao_com(
        b,
        None,
        |disco| super::bancada_efi::encadear_no_disco(arch, disco),
        |_| {
            vec![
                criterio(Falha::Localidade(0)),
                criterio(Falha::ImagensDemaisNoPcr4),
                criterio(Falha::IniciadorNaoDeclarado),
            ]
        },
    )?;
    Ok(format!(
        "o iniciador encadeado: a producao recusou ({detalhe})"
    ))
}

/// A chave em arquivo (A2 (a)): na compilação de produção, o arquivo
/// presente é recusa, antes do selo e do nascimento — a variante barata da
/// injeção, uma chave conhecida no arquivo, não passa; na de bancada, ela é
/// a identidade.
fn a_chave_em_arquivo(b: &Bancada) -> Result<String, String> {
    b.disco_novo_de(&b.molde_de_producao_com_a_chave)?;
    let mut m = b.ligar()?;
    let r = (|| {
        let vista = p::identidade_vista(&mut m)?;
        if vista.origem != "none" || vista.erro.as_deref() != Some(CHAVE_EM_ARQUIVO_NA_PRODUCAO) {
            return Err(format!(
                "a producao nao recusou a chave em arquivo: {} ({:?})",
                vista.origem, vista.erro
            ));
        }
        recusa_na_auditoria(&mut m, CHAVE_EM_ARQUIVO_NA_PRODUCAO)
    })();
    m.cortar_a_energia()?;
    r?;
    if b.area()? != [vec![0; TAM_COPIA], vec![0; TAM_COPIA]] {
        return Err("a recusa da chave em arquivo gravou alguma coisa na area".into());
    }
    super::zerar_o_tpm(b.arch)?;
    b.disco_novo_de(&b.molde_com_a_chave)?;
    let mut m = b.ligar()?;
    let r = p::identidade_com_origem(&mut m, "image");
    m.cortar_a_energia()?;
    if r? != b.publica_do_arquivo {
        return Err("a de bancada nao usou a chave do arquivo".into());
    }
    Ok("a producao recusou a chave em arquivo; a de bancada a usou".into())
}

fn o_primeiro_boot(b: &Bancada) -> Result<String, String> {
    let mut m = b.ligar()?;
    let r = (|| {
        let publica = p::identidade_com_origem(&mut m, "born")?;
        let mut agente = b.agente(&publica, 1)?;
        let s = agente.pedir("agent.session", "{}")?;
        if !s.contains(r#""agent":"sistema-1""#) {
            return Err(format!("o agente do operador entrou com outro nome\n  {s}"));
        }
        let registro = agente.pedir("agent.registry", "{}")?;
        if !registro.contains(&format!(r#""duke_key":"{}""#, sigilo::hex(&publica))) {
            return Err(format!(
                "o agent.registry diz outra chave do Duke\n  {registro}"
            ));
        }
        // O nascimento na auditoria: pelo kernel, com a pública como
        // recurso, permitido — e um só.
        let nascimentos = da_identidade_na_auditoria(&mut agente)?;
        match nascimentos.as_slice() {
            [n] if n.titular == "kernel"
                && n.codigo == "ALLOW"
                && n.recurso == sigilo::hex(&publica) => {}
            outro => {
                return Err(format!(
                    "a auditoria nao tem o nascimento, e so ele: {outro:?}"
                ));
            }
        }
        Ok(publica)
    })();
    m.cortar_a_energia()?;
    let publica = r?;
    let area = b.area_inteira()?;
    if area.publica != publica {
        return Err("a area do selo guarda outra publica que a que a maquina mostrou".into());
    }
    Ok(format!(
        "{} nascida e selada; as duas copias da area iguais, com a EK do TPM",
        &sigilo::hex(&publica)[..8]
    ))
}

fn os_boots_seguintes(b: &Bancada) -> Result<String, String> {
    let (publica, area) = nascer(b)?;
    for volta in 1..=2 {
        let mut m = b.ligar()?;
        let r = (|| {
            if p::identidade_com_origem(&mut m, "sealed")? != publica {
                return Err(format!("o boot {volta} depois abriu outra identidade"));
            }
            let mut agente = b.agente(&publica, 1)?;
            let nascimentos = da_identidade_na_auditoria(&mut agente)?;
            if nascimentos.len() != 1 {
                return Err(format!(
                    "o boot {volta} depois registrou outra coisa da identidade: {nascimentos:?}"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
    }
    if b.area_inteira()? != area {
        return Err("os boots seguintes mexeram na area do selo".into());
    }
    Ok(format!(
        "{} aberta do selo em dois boots, com o nascimento registrado uma vez",
        &sigilo::hex(&publica)[..8]
    ))
}

/// A recusa de um índice do Duke sem área e sem journal — o nascimento
/// cortado depois de o índice de geração ser definido (o desenho da R13-I4,
/// §8.3): reinstale, com o TPM limpo. Nada nasce por cima, e a área fica
/// vazia.
fn recusa_reinstale(b: &Bancada, nome: &str) -> Result<(), String> {
    let mut m = b.ligar()?;
    let motivo = Recusa::TpmDeOutraInstalacao.motivo();
    let vista =
        p::identidade_vista(&mut m).and_then(|v| recusa_na_auditoria(&mut m, motivo).map(|()| v));
    m.cortar_a_energia()?;
    let vista = vista?;
    if vista.origem != "none" || vista.erro.as_deref() != Some(motivo) {
        return Err(format!(
            "{nome}: o indice sem area e sem journal nao recusou com reinstale: {} ({:?})",
            vista.origem, vista.erro
        ));
    }
    if b.area()? != [vec![0; TAM_COPIA], vec![0; TAM_COPIA]] {
        return Err(format!("{nome}: a recusa gravou alguma coisa na area"));
    }
    Ok(())
}

fn as_quedas_no_nascimento(b: &Bancada) -> Result<String, String> {
    let mut feitos = Vec::new();
    // O ponto, as cópias inteiras depois da queda, e o nome. Antes da
    // primeira cópia, o índice de geração já está no TPM: o boot seguinte
    // recusa, "reinstale". Com uma cópia, abre a mesma identidade pela
    // união, sem estado anterior (o journal ainda não existia), e pede o
    // reparo — que vem do journal, depois, e não aqui.
    let pontos: [(u8, [bool; 2], &str); 5] = [
        (ponto::INDICE_DEFINIDO, [false, false], "o indice definido"),
        (
            ponto::SELOS_FEITOS,
            [false, false],
            "os dois selos feitos, sem copia",
        ),
        (
            ponto::PRIMEIRA_COPIA_V2,
            [true, false],
            "a primeira copia gravada",
        ),
        (
            ponto::SEGUNDA_COPIA_V2,
            [true, true],
            "as duas copias gravadas",
        ),
        (
            ponto::ANCORA_DEFINIDA,
            [true, true],
            "a ancora definida no TPM",
        ),
    ];
    for (i, (onde, inteiras, nome)) in pontos.into_iter().enumerate() {
        if i > 0 {
            super::zerar_o_tpm(b.arch)?;
            b.disco_novo()?;
        }
        b.ate_cair_em(onde)?;
        let lidas = b.lidas()?;
        for (copia, (lida, inteira)) in lidas.iter().zip(inteiras).enumerate() {
            let esperada = if inteira { "inteira" } else { "vazia" };
            if descrever(lida) != esperada {
                return Err(format!(
                    "{nome}: a copia {copia} esta {}, e nao {esperada}",
                    descrever(lida)
                ));
            }
        }
        let Leitura::Valida(antes) = &lidas[0] else {
            recusa_reinstale(b, nome)?;
            feitos.push(format!("{nome}: recusa, reinstale"));
            continue;
        };
        let antes = antes.publica;
        let mut m = b.ligar()?;
        let r = (|| {
            let vista = p::identidade_vista(&mut m)?;
            let publica = vista.publica.ok_or_else(|| {
                format!("{nome}: sem identidade depois da queda: {:?}", vista.erro)
            })?;
            if vista.origem != "sealed" || publica != antes {
                return Err(format!(
                    "{nome}: depois da queda, a identidade e {} ({}), e a area tinha {}",
                    vista.origem,
                    sigilo::hex(&publica),
                    sigilo::hex(&antes)
                ));
            }
            // A queda foi antes do primeiro registro do journal: a
            // abertura não acha estado anterior, e diz (A2 (b)).
            if vista.estado_anterior != Some(false) || vista.aviso.as_deref() != Some(SEM_ESTADO) {
                return Err(format!(
                    "{nome}: a abertura sem journal nao disse sem estado anterior: {:?} {:?}",
                    vista.estado_anterior, vista.aviso
                ));
            }
            let estado = p::persistencia_de(&mut m)?;
            if estado.estado != "available" {
                return Err(format!(
                    "{nome}: a persistencia nao abriu depois da queda: {} ({})",
                    estado.estado, estado.motivo
                ));
            }
            let mut agente = b.agente(&publica, 1)?;
            let registros = da_identidade_na_auditoria(&mut agente)?;
            let da_publica = registros
                .iter()
                .filter(|r| r.codigo == "ALLOW" && r.recurso == sigilo::hex(&publica))
                .count();
            // O aviso de sem estado anterior; com uma cópia só, também o
            // pedido de reparo e o passo R, que reconstrói a área do journal
            // (a I4.4). O nascimento foi do boot que caiu, e não chegou a
            // nenhum journal.
            let esperados = if inteiras[1] { 1 } else { 3 };
            if !inteiras[1]
                && !registros.iter().any(|r| {
                    r.detalhe
                        .starts_with("o passo R: a area do selo reconstruida")
                })
            {
                return Err(format!(
                    "{nome}: o passo R nao foi para a auditoria: {registros:?}"
                ));
            }
            if da_publica != esperados {
                return Err(format!(
                    "{nome}: a auditoria tem {da_publica} registros da identidade, e nao {esperados}: {registros:?}"
                ));
            }
            Ok(publica)
        })();
        m.cortar_a_energia()?;
        r?;
        // O passo R reparou a área: as duas cópias inteiras e iguais, com a
        // mesma pública (a I4.4).
        let depois = b
            .area_inteira()
            .map_err(|e| format!("{nome}: depois do boot, {e}"))?;
        if depois.publica != antes {
            return Err(format!("{nome}: o reparo gravou outra publica"));
        }
        feitos.push(format!("{nome}: abre sem estado anterior"));
    }
    Ok(feitos.join("; "))
}

/// A energia caindo com o cache do disco por descarregar, pelo disco
/// hostil — ver `xtask/src/disco_hostil.rs`: cada escrita fica num cache
/// volátil até a descarga, e o corte o perde todo. O corte vem na descarga
/// de cada cópia, antes de ela gravar, e na primeira descarga depois das
/// duas, que é a do journal.
///
/// O que o nascimento promete é a ordem: a chave só entra em uso — a
/// âncora e o nascimento definidos no TPM, o journal — depois de uma cópia
/// descarregada. O arquivo do disco sozinho não pega uma descarga que
/// falta: o que o emulador escreveu está no cache do hospedeiro e
/// sobrevive à morte dele. O nascimento medido define o índice de geração
/// antes das cópias (o `PolicyNV` do S2 precisa dele escrito): o corte na
/// descarga da primeira cópia deixa o índice sem área e sem journal, e o
/// boot seguinte recusa, "reinstale" — a janela de duas selagens e duas
/// gravações do desenho da R13-I4, §8.3. Depois dela, a cópia descarregada
/// abre.
fn o_cache_do_disco_no_nascimento(b: &Bancada) -> Result<String, String> {
    let mut feitos = Vec::new();
    // A descarga em que a energia acaba, as cópias que o arquivo guarda
    // depois do corte, e o nome.
    let cortes: [(u64, [bool; 2], &str); 3] = [
        (1, [false, false], "na descarga da primeira copia"),
        (2, [true, false], "na descarga da segunda copia"),
        (3, [true, true], "na primeira descarga do journal"),
    ];
    for (i, (n, inteiras, nome)) in cortes.into_iter().enumerate() {
        if i > 0 {
            super::zerar_o_tpm(b.arch)?;
            b.disco_novo()?;
        }
        let disco = DiscoHostil::servir(
            &b.disco,
            &p::socket_do_disco_hostil(b.arch),
            Corte::PerdeTudo,
        )?;
        disco.cortar_em(Gatilho::Descarga(n));
        // O boot segue depois do corte, sem disco: a máquina sobe, ou não,
        // e a bancada a desliga quando o servidor diz que cortou. Não subir
        // não é falha, e não deixa incidente.
        let ambiente = Ambiente::ligar(b.arch, None)?.com_disco_hostil(disco.socket());
        let ligada =
            super::incidente::sem_incidente(|| Ligada::subir_com(b.arch, &b.artefato(), ambiente));
        let limite = Instant::now() + ESPERA_PELA_QUEDA;
        while disco.contas().cortes == 0 && Instant::now() < limite {
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Ok(m) = ligada {
            m.cortar_a_energia()?;
        }
        let contas = disco.esperar_o_fim_da_conexao(1)?;
        drop(disco);
        if contas.cortes != 1 || contas.no_corte == 0 {
            return Err(format!(
                "{nome}: o corte nao pegou nada no cache: {contas:?}"
            ));
        }
        if contas.conexoes != 1 {
            return Err(format!(
                "{nome}: a maquina cortada teve o disco de volta: {contas:?}"
            ));
        }
        let lidas = b.lidas()?;
        for (copia, (lida, inteira)) in lidas.iter().zip(inteiras).enumerate() {
            let esperada = if inteira { "inteira" } else { "vazia" };
            if descrever(lida) != esperada {
                return Err(format!(
                    "{nome}: a copia {copia} esta {}, e nao {esperada}",
                    descrever(lida)
                ));
            }
        }
        // Sem a primeira cópia, o índice de geração já estava no TPM: o
        // boot seguinte recusa, "reinstale" (o desenho, §8.3).
        let Leitura::Valida(antes) = &lidas[0] else {
            recusa_reinstale(b, nome)?;
            feitos.push(format!(
                "{nome}: {} setores no cache no corte, recusa e reinstale",
                contas.no_corte
            ));
            continue;
        };
        let antes = Some(antes.publica);
        let mut m = b.ligar()?;
        let r = (|| {
            let vista = p::identidade_vista(&mut m)?;
            let publica = vista.publica.ok_or_else(|| {
                format!("{nome}: sem identidade depois do corte: {:?}", vista.erro)
            })?;
            match antes {
                Some(p) if vista.origem == "sealed" && p == publica => {}
                _ => {
                    return Err(format!(
                        "{nome}: depois do corte, a identidade e {} ({}), e a area tinha {:?}",
                        vista.origem,
                        sigilo::hex(&publica),
                        antes.map(|p| sigilo::hex(&p))
                    ));
                }
            }
            let estado = p::persistencia_de(&mut m)?;
            if estado.estado != "available" {
                return Err(format!(
                    "{nome}: a persistencia nao abriu depois do corte: {} ({})",
                    estado.estado, estado.motivo
                ));
            }
            Ok(publica)
        })();
        m.cortar_a_energia()?;
        let publica = r?;
        if !matches!(&b.lidas()?[0], Leitura::Valida(a) if a.publica == publica) {
            return Err(format!("{nome}: a area nao ficou com a identidade aberta"));
        }
        feitos.push(format!(
            "{nome}: {} setores no cache no corte, {} reconexoes recusadas",
            contas.no_corte, contas.recusadas
        ));
    }
    Ok(feitos.join("; "))
}

fn as_copias_estragadas(b: &Bancada) -> Result<String, String> {
    let (publica, area) = nascer(b)?;
    let mut inteira = area.em_bytes();
    for copia in 0..2 {
        let mut estragada = inteira;
        estragada[200] ^= 0x04;
        b.gravar_copia(copia, &estragada)?;
        let mut m = b.ligar()?;
        let r = (|| {
            if p::identidade_com_origem(&mut m, "sealed")? != publica {
                return Err(format!("com a copia {copia} estragada, outra identidade"));
            }
            // O nascimento, e, de cada boot com uma cópia estragada, o
            // pedido de reparo e o passo R, que reconstrói a área do
            // journal (a I4.4).
            let mut agente = b.agente(&publica, 1)?;
            let da_identidade: Vec<_> = da_identidade_na_auditoria(&mut agente)?
                .into_iter()
                .filter(|r| r.codigo == "ALLOW")
                .collect();
            let registros = da_identidade.len();
            let refeita = da_identidade.last().is_some_and(|r| {
                r.detalhe
                    .starts_with("o passo R: a area do selo reconstruida")
            });
            if registros != 2 * copia + 3 || !refeita {
                return Err(format!(
                    "o pedido de reparo da copia {copia} nao foi para a auditoria ({registros} registros)"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        // O passo R a reparou: as duas cópias inteiras e iguais, com a
        // mesma pública e a mesma EK, seladas de novo.
        let refeita = b
            .area_inteira()
            .map_err(|e| format!("a copia {copia} nao foi reparada no boot: {e}"))?;
        if refeita.publica != publica || refeita.ek != area.ek {
            return Err(format!("o reparo da copia {copia} mudou a publica ou a EK"));
        }
        inteira = refeita.em_bytes();
    }
    let mut estragada = inteira;
    estragada[300] ^= 0x01;
    b.gravar_copia(0, &estragada)?;
    b.gravar_copia(1, &[0x5A; TAM_COPIA])?;
    let mut m = b.ligar()?;
    let r = sem_identidade(b, &mut m, Recusa::SemSelo.motivo(), &publica);
    m.cortar_a_energia()?;
    r?;
    // Nada nasceu por cima: as cópias estão como ficaram.
    if b.area()? != [estragada.to_vec(), vec![0x5A; TAM_COPIA]] {
        return Err("a recusa mexeu na area do selo".into());
    }
    b.gravar_copia(0, &inteira)?;
    b.gravar_copia(1, &inteira)?;
    let mut m = b.ligar()?;
    let r = p::identidade_com_origem(&mut m, "sealed").and_then(|aberta| {
        let estado = p::persistencia_de(&mut m)?;
        if aberta != publica || estado.estado != "available" {
            return Err(format!(
                "com a area de volta, a identidade ou a persistencia nao voltaram: {} ({})",
                estado.estado, estado.motivo
            ));
        }
        Ok(())
    });
    m.cortar_a_energia()?;
    r?;
    Ok(format!(
        "{}: com cada copia estragada, a outra abre, o pedido de reparo e o passo R vao para a auditoria e a area volta inteira; as duas estragadas recusam sem nascer; de volta, abre",
        &sigilo::hex(&publica)[..8]
    ))
}

fn sem_o_tpm(b: &Bancada) -> Result<String, String> {
    let (publica, area) = nascer(b)?;
    let mut m = b.ligar_sem_tpm()?;
    let r = sem_identidade(b, &mut m, Recusa::SemTpm.motivo(), &publica);
    m.cortar_a_energia()?;
    r?;
    if b.area_inteira()? != area {
        return Err("o boot sem TPM mexeu na area do selo".into());
    }
    let mut m = b.ligar()?;
    let r = p::identidade_com_origem(&mut m, "sealed");
    m.cortar_a_energia()?;
    if r? != publica {
        return Err("com o TPM de volta, outra identidade".into());
    }
    Ok(format!(
        "{}: sem TPM recusada, a persistencia recusada; com ele de volta, aberta",
        &sigilo::hex(&publica)[..8]
    ))
}

fn o_disco_clonado(b: &Bancada) -> Result<String, String> {
    let (publica, area) = nascer(b)?;
    // O clone: o disco inteiro copiado para outra máquina — outro TPM.
    let original =
        super::raiz_do_estado().join(format!("identidade-original-{}.img", b.arch.nome()));
    std::fs::copy(&b.disco, &original).map_err(|e| format!("o clone: {e}"))?;
    super::guardar_o_tpm(b.arch, &b.tpm_guardado)?;
    let r = (|| -> Result<(), String> {
        let mut m = b.ligar()?;
        let r = sem_identidade(
            b,
            &mut m,
            "o TPM nao e o do nascimento da identidade: outra chave de endosso",
            &publica,
        );
        m.cortar_a_energia()?;
        r?;
        // Nada nasceu por cima no clone.
        if b.area_inteira()? != area {
            return Err("o boot do clone mexeu na area do selo".into());
        }
        Ok(())
    })();
    super::repor_o_tpm(b.arch, &b.tpm_guardado)?;
    std::fs::rename(&original, &b.disco).map_err(|e| format!("o original: {e}"))?;
    r?;
    let mut m = b.ligar()?;
    let r = p::identidade_com_origem(&mut m, "sealed").and_then(|aberta| {
        let estado = p::persistencia_de(&mut m)?;
        if aberta != publica || estado.estado != "available" {
            return Err(format!(
                "a maquina de verdade nao continuou: {} ({})",
                estado.estado, estado.motivo
            ));
        }
        Ok(())
    });
    m.cortar_a_energia()?;
    r?;
    Ok(format!(
        "o clone de {} recusado noutro TPM, sem nascer; o original continua",
        &sigilo::hex(&publica)[..8]
    ))
}

fn reinstalar(b: &Bancada) -> Result<String, String> {
    let (publica, area) = nascer(b)?;
    let velho = super::raiz_do_estado().join(format!("identidade-velho-{}.img", b.arch.nome()));
    std::fs::copy(&b.disco, &velho).map_err(|e| format!("o disco velho: {e}"))?;
    let r = (|| {
        // O disco novo com o TPM de antes: os índices da instalação velha
        // estão lá, e nada nasce por cima deles.
        b.disco_novo()?;
        let mut m = b.ligar()?;
        let motivo = Recusa::TpmDeOutraInstalacao.motivo();
        let vista = p::identidade_vista(&mut m)
            .and_then(|v| recusa_na_auditoria(&mut m, motivo).map(|()| v));
        m.cortar_a_energia()?;
        let vista = vista?;
        if vista.origem != "none" || vista.erro.as_deref() != Some(motivo) {
            return Err(format!(
                "o disco novo no TPM de antes nao recusou: {} ({:?})",
                vista.origem, vista.erro
            ));
        }
        if b.area()? != [vec![0; TAM_COPIA], vec![0; TAM_COPIA]] {
            return Err("a recusa gravou alguma coisa na area do disco novo".into());
        }
        // O TPM limpo, como no firmware: nasce outra identidade.
        limpar_o_tpm(b.arch)?;
        let (nova, _) = nascer(b)?;
        if nova == publica {
            return Err("a reinstalacao nasceu com a identidade de antes".into());
        }
        // O disco velho no TPM limpo: a mesma EK, outro primário, e o S1
        // de antes não carrega (`TPM_RC_INTEGRITY`, a recusa da candidata):
        // nenhum S1 abre.
        std::fs::copy(&velho, &b.disco).map_err(|e| format!("o disco velho: {e}"))?;
        let mut m = b.ligar()?;
        let r = sem_identidade(b, &mut m, NENHUM_S1, &publica);
        m.cortar_a_energia()?;
        r?;
        if b.area_inteira()? != area {
            return Err("o boot do disco velho mexeu na area do selo".into());
        }
        Ok(nova)
    })();
    let _ = std::fs::remove_file(&velho);
    let nova = r?;
    Ok(format!(
        "{} recusada no disco novo sem limpar; {} nascida com o TPM limpo; o disco velho nao abre nele",
        &sigilo::hex(&publica)[..8],
        &sigilo::hex(&nova)[..8]
    ))
}

fn os_agentes_ao_mesmo_tempo(b: &Bancada) -> Result<String, String> {
    let mut m = b.ligar()?;
    let r = (|| -> Result<[u8; 32], String> {
        let publica = p::identidade_com_origem(&mut m, "born")?;
        let fios: Vec<_> = (1..=4u8)
            .map(|porta| {
                let chave = b.sistema;
                let arch = b.arch;
                std::thread::spawn(move || -> Result<(), String> {
                    let mut agente =
                        AgenteNaPorta::conectar_com_publica(arch, porta, &chave, &publica)?;
                    for _ in 0..5 {
                        let r = agente.pedir("agent.registry", "{}")?;
                        if !r.contains(&format!(r#""duke_key":"{}""#, sigilo::hex(&publica))) {
                            return Err(format!("porta {porta}: outra chave do Duke\n  {r}"));
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        for fio in fios {
            fio.join()
                .map_err(|_| "um agente entrou em panico".to_string())??;
        }
        if p::identidade_com_origem(&mut m, "born")? != publica {
            return Err("a identidade mudou com os agentes".into());
        }
        Ok(publica)
    })();
    m.cortar_a_energia()?;
    let publica = r?;
    Ok(format!(
        "quatro agentes, vinte pedidos, todos com {}",
        &sigilo::hex(&publica)[..8]
    ))
}

/// O TPM da máquina limpo, como o operador o limpa no firmware antes de
/// reinstalar: o `TPM2_Clear` pela hierarquia do bloqueio, com a senha
/// dela, vazia. A semente do dono muda — o primário do cofre também, e
/// nada selado antes abre —, os índices do dono somem, e a EK fica.
fn limpar_o_tpm(arch: Arquitetura) -> Result<(), String> {
    let dir = super::diretorio_do_tpm(arch);
    let socket = dir.join("limpar.sock");
    let _ = std::fs::remove_file(&socket);
    let mut swtpm = Command::new("swtpm")
        .args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={}", dir.join("estado").display()),
            "--server",
            &format!("type=unixio,path={}", socket.display()),
            "--flags",
            "not-need-init",
        ])
        .spawn()
        .map_err(|e| format!("não foi possível iniciar o swtpm para limpar: {e}"))?;
    let r = (|| -> Result<(), String> {
        let limite = Instant::now() + Duration::from_secs(10);
        let mut fluxo = loop {
            if let Ok(f) = UnixStream::connect(&socket) {
                break f;
            }
            if Instant::now() >= limite {
                return Err("o swtpm de limpar nao abriu o socket".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        fluxo
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        let mut trocar = |comando: &[u8]| -> Result<u32, String> {
            fluxo.write_all(comando).map_err(|e| e.to_string())?;
            let mut cabecalho = [0u8; 10];
            fluxo
                .read_exact(&mut cabecalho)
                .map_err(|e| e.to_string())?;
            let n = u32::from_be_bytes(cabecalho[2..6].try_into().expect("4 bytes")) as usize;
            let mut resto = vec![0u8; n.saturating_sub(10)];
            fluxo.read_exact(&mut resto).map_err(|e| e.to_string())?;
            Ok(u32::from_be_bytes(
                cabecalho[6..10].try_into().expect("4 bytes"),
            ))
        };
        // TPM2_Startup(CLEAR) — já iniciado também serve.
        match trocar(&[0x80, 0x01, 0, 0, 0, 0x0C, 0, 0, 0x01, 0x44, 0, 0])? {
            0 | 0x100 => {}
            rc => return Err(format!("o TPM2_Startup de limpar devolveu {rc:#x}")),
        }
        // TPM2_Clear(TPM_RH_LOCKOUT), pela sessão de senha vazia.
        let limpar = [
            0x80, 0x02, 0, 0, 0, 0x1B, 0, 0, 0x01, 0x26, 0x40, 0, 0, 0x0A, 0, 0, 0, 0x09, 0x40, 0,
            0, 0x09, 0, 0, 0x01, 0, 0,
        ];
        match trocar(&limpar)? {
            0 => {}
            rc => return Err(format!("o TPM2_Clear devolveu {rc:#x}")),
        }
        // TPM2_Shutdown(CLEAR): o estado vai para o disco do swtpm.
        trocar(&[0x80, 0x01, 0, 0, 0, 0x0C, 0, 0, 0x01, 0x45, 0, 0])?;
        Ok(())
    })();
    let _ = swtpm.kill();
    let _ = swtpm.wait();
    let _ = std::fs::remove_file(&socket);
    r
}

/// `cargo xtask identidade`: roda os cenários e diz quais passaram. O
/// kernel é o das imagens de bancada com os pontos de queda — os de todos
/// os cenários, para a imagem ser uma só —, e o de produção, sem feature
/// nenhuma, nos cenários dela. `DUKE_CENARIOS` filtra pelo nome,
/// como nas outras bancadas.
pub(crate) fn identidade(arch: Arquitetura, release: bool) -> Result<ExitCode, String> {
    let _ = p::SERIAL_DA_BANCADA
        .set(super::raiz_do_estado().join(format!("identidade-{}.serial", arch.nome())));
    let filtro = std::env::var("DUKE_CENARIOS").ok();
    let escolhido = |c: &&Cenario| {
        filtro
            .as_deref()
            .is_none_or(|f| f.split('|').any(|p| c.nome.contains(p)))
    };
    let escolhidos: Vec<&Cenario> = CENARIOS.iter().filter(escolhido).collect();
    super::build_com(arch, release, &[p::FEATURE_DE_QUEDAS])?;
    // E o kernel de produção, sem feature nenhuma, num diretório só dele,
    // como o slot o leva.
    let saida = super::raiz_do_projeto()
        .join("kernel")
        .join("target")
        .join("identidade-producao");
    let elf = super::compilar_o_kernel(arch, release, &[], Some(&saida))?;
    let do_slot = match arch {
        Arquitetura::X86_64 => super::para_a_esp(arch, release, &elf)?.1,
        Arquitetura::Aarch64 => super::kernel_para_a_esp(&elf)?,
    };
    let kernel_de_producao = std::fs::read(&do_slot)
        .map_err(|e| format!("não foi possível ler {}: {e}", do_slot.display()))?;
    let b = Bancada::preparar(arch, &kernel_de_producao)?;
    println!(
        "[xtask] identidade: {} cenarios, cada um numa maquina de producao nova - o disco do provisionar e um TPM novo - pelo firmware ({})",
        escolhidos.len(),
        arch.nome()
    );
    let mut falhas = 0;
    for cenario in escolhidos {
        super::zerar_o_tpm(arch)?;
        b.disco_novo()?;
        if let (None, Some(serial)) = (std::env::var_os("DUKE_BANCADA_LOG"), p::serial_do_cenario())
        {
            let _ = std::fs::write(serial, b"");
        }
        super::incidente::no_cenario("identidade", cenario.nome);
        let inicio = Instant::now();
        match (cenario.rodar)(&b) {
            Ok(detalhe) => println!(
                "  [identidade] ok  {} ({}s): {detalhe}",
                cenario.nome,
                inicio.elapsed().as_secs()
            ),
            Err(motivo) => {
                falhas += 1;
                println!("  [identidade] FALHOU  {}: {motivo}", cenario.nome);
                p::mostrar_o_fim_da_serial();
            }
        }
    }
    let _ = std::fs::remove_file(&b.disco);
    for molde in b.moldes() {
        let _ = std::fs::remove_file(molde);
    }
    let _ = std::fs::remove_dir_all(&b.tpm_guardado);
    super::zerar_o_tpm(arch)?;
    if falhas > 0 {
        println!("\n[xtask] identidade: {falhas} cenario(s) falharam");
        return Ok(ExitCode::FAILURE);
    }
    println!("\n[xtask] identidade: todos os cenarios passaram");
    Ok(ExitCode::SUCCESS)
}
