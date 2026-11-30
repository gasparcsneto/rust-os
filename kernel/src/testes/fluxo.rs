//! Os casos dos fluxos da malha — o DN-2, na modalidade local.
//!
//! Um fluxo é um canal ordenado de bytes, nos dois sentidos, entre dois
//! processos do mesmo titular: aberto contra um endpoint da malha, aceito
//! pelo dono dele, e cada escrita e cada leitura decididas pelo gate. A
//! suíte lança o programa `fluxos` — uma ponta que oferece a intenção e
//! atende passos — e pede, também, **como** cada processo, pela mesma
//! função do gate: o que ela confere é o que um programa ouviria.

use super::{
    ContasDoPlano, NaMalha, Resultado, TETO_DA_MALHA, com_a_malha, de_base64, decisao_do_envelope,
    desfecho_na_malha, diretorios_acima, dito_na_malha, encerrar_na_malha, encerrar_o_correio,
    energia_entregue, esperar_ate, esperar_cedendo, fs_numero, fs_ok, fs_pedir, fs_texto,
    gravado_na_malha, linhas_do_programa, linhas_que_comecam, nada_gravado_com, passo_na_malha,
    pedido_rpc, pessoa_da_sessao, politica_sem, politica_trocada, registros_depois,
    simulado_na_malha, sistema_aqui, sistema_no_armazem, versao_no_armazem,
};
use crate::agent::json::Json;
use crate::autorizacao::{Autoridade, Chamador};
use crate::pessoas::Console;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering::SeqCst};
use politica::Codigo;

pub(in crate::testes) mod imagem;
pub(in crate::testes) mod par;
pub(in crate::testes) mod troca;

/// A intenção que o `fluxos` oferece.
pub(in crate::testes) const INTENCAO: &str = "imagem.compartilhar";

/// O código com que o `fluxos` sai no fim pedido.
pub(in crate::testes) const SAIDA: i64 = 61;

/// Os passos do `fluxos`.
const MANDAR: i64 = 1;
const RECEBER: i64 = 2;
const TROCAR: i64 = 3;
pub(in crate::testes) const BIFURCAR: i64 = 4;
pub(in crate::testes) const COLHER: i64 = 5;

/// O byte `i` do padrão determinístico — o mesmo do programa.
fn padrao(i: usize) -> u8 {
    ((i * 7 + 3) % 251) as u8
}

/// O FNV-1a de 64 bits — o mesmo do programa.
pub(in crate::testes) fn resumo(bytes: impl Iterator<Item = u8>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Uma ponta de fluxo em execução: o programa `fluxos`, o endpoint que ele
/// abriu e o canal por onde a suíte dita os passos.
pub(in crate::testes) struct Ponta {
    p: NaMalha,
    pub(in crate::testes) endpoint: String,
    pub(in crate::testes) canal: String,
}

impl Ponta {
    /// Lança o `fluxos` com `autoridade` e espera ele dizer o endpoint.
    pub(in crate::testes) fn lancar(autoridade: Autoridade) -> Result<Ponta, &'static str> {
        let (p, endpoint) = NaMalha::lancar("fluxos", autoridade, "fluxos: pronto ")?;
        let canal = format!("teste-fluxos-{}", p.fio);
        Ok(Ponta { p, endpoint, canal })
    }

    /// O chamador que pede como este processo.
    pub(in crate::testes) fn quem(&self) -> Chamador {
        self.p.chamador()
    }

    pub(in crate::testes) fn fio(&self) -> u64 {
        self.p.fio
    }

    /// Dita o passo `a`, com `b`, sem esperar o que ele diz: devolve de
    /// quando o passo começou.
    fn ditar(&self, a: i64, b: i64) -> Result<u64, &'static str> {
        use protocolo::usuario::evento::{Evento, tipo};
        let desde = crate::log::total_emitidos();
        crate::eventos::publicar(
            &self.canal,
            Evento {
                tipo: tipo::ACAO,
                a,
                b,
                ..Default::default()
            },
        )
        .map_err(|_| "o canal da ponta nao recebeu o passo")?;
        Ok(desde)
    }

    /// Pede o fim do programa e espera ele sair.
    pub(in crate::testes) fn encerrar(&self) -> Resultado {
        encerrar_na_malha(&self.canal, SAIDA)
    }
}

/// Encerra as pontas, todas — também quando uma falha —, e devolve a
/// primeira falha, depois da do caso.
fn encerrar_todas(r: Resultado, pontas: &[&Ponta]) -> Resultado {
    let fins: Vec<Resultado> = pontas.iter().map(|p| p.encerrar()).collect();
    r?;
    fins.into_iter().collect()
}

/// Uma pessoa operadora numa sessão de teste: a sessão e a autoridade.
fn pessoa(nome: &str, terminal: u16) -> (crate::pessoas::IdSessao, Autoridade) {
    let sessao = crate::pessoas::sessao_de_teste(Console::Terminal(terminal), nome, "operador");
    (sessao, Autoridade::Pessoa { sessao })
}

/// O chamador de um processo vivo, como o kernel o tem agora.
pub(in crate::testes) fn chamador_de(fio: u64) -> Option<Chamador> {
    let (autoridade, programa) = crate::fios::processo(fio)?;
    Some(Chamador::Processo {
        fio,
        autoridade,
        programa,
    })
}

/// `stream.open` de `quem` ao `endpoint`, com a intenção dos casos.
pub(in crate::testes) fn abrir(quem: Chamador, endpoint: &str) -> String {
    fs_pedir(
        quem,
        "stream.open",
        &format!(r#"{{"endpoint":"{endpoint}","intent":"{INTENCAO}"}}"#),
    )
}

/// `stream.accept` de `quem` no `endpoint`, sem esperar.
pub(in crate::testes) fn aceitar(quem: Chamador, endpoint: &str) -> String {
    fs_pedir(
        quem,
        "stream.accept",
        &format!(r#"{{"endpoint":"{endpoint}"}}"#),
    )
}

/// `stream.write` de `quem`, com `dados` no anexo — como um processo
/// manda.
pub(in crate::testes) fn escrever(quem: Chamador, id: &str, dados: &[u8]) -> String {
    crate::nativo::responder_com_anexo_de_teste(
        quem,
        &pedido_rpc("stream.write", &format!(r#"{{"stream":"{id}"}}"#)),
        dados,
    )
}

/// `stream.read` de `quem`, até `max` bytes, sem esperar.
pub(in crate::testes) fn ler(quem: Chamador, id: &str, max: usize) -> String {
    fs_pedir(
        quem,
        "stream.read",
        &format!(r#"{{"stream":"{id}","max":{max}}}"#),
    )
}

/// Um comando que só nomeia o fluxo: `stream.finish`, `stream.close`,
/// `stream.status`.
pub(in crate::testes) fn sobre(quem: Chamador, metodo: &str, id: &str) -> String {
    fs_pedir(quem, metodo, &format!(r#"{{"stream":"{id}"}}"#))
}

/// Os bytes e o fim de uma leitura que passou.
pub(in crate::testes) fn lidos(r: &str) -> Option<(Vec<u8>, bool)> {
    if !fs_ok(r) {
        return None;
    }
    let bytes = de_base64(&fs_texto(r, "content")?)?;
    let fim = Json(r.as_bytes())
        .member("result")?
        .member("end")?
        .as_bool()?;
    Some((bytes, fim))
}

/// A leitura de `quem` devolve `dados` e `fim`.
pub(in crate::testes) fn ler_e_conferir(
    quem: Chamador,
    id: &str,
    max: usize,
    dados: &[u8],
    fim: bool,
    erro: &'static str,
) -> Resultado {
    let r = ler(quem, id, max);
    match lidos(&r) {
        Some((d, f)) if d == dados && f == fim => Ok(()),
        _ => {
            crate::log_error!(
                "teste",
                "esperava {} bytes e fim {}: {}",
                dados.len(),
                fim,
                r
            );
            Err(erro)
        }
    }
}

/// A escrita passou e pôs `n` bytes.
pub(in crate::testes) fn escrito(r: &str, n: u64, erro: &'static str) -> Resultado {
    if fs_ok(r) && fs_numero(r, "written") == Some(n) {
        return Ok(());
    }
    crate::log_error!("teste", "esperava {} escritos: {}", n, r);
    Err(erro)
}

/// O comando passou.
pub(in crate::testes) fn feito(r: &str, erro: &'static str) -> Resultado {
    if fs_ok(r) {
        return Ok(());
    }
    crate::log_error!("teste", "{}", r);
    Err(erro)
}

/// O desfecho é `codigo` — o do gate, ou o do comando.
pub(in crate::testes) fn recusado(r: &str, codigo: &str, erro: &'static str) -> Resultado {
    if desfecho_na_malha(r) == codigo {
        return Ok(());
    }
    crate::log_error!("teste", "esperava {}: {}", codigo, r);
    Err(erro)
}

/// O comando foi autorizado pelo gate e recusado pelo fluxo, com `codigo`
/// e o motivo `motivo`.
pub(in crate::testes) fn recusado_com(
    r: &str,
    codigo: &str,
    motivo: &str,
    erro: &'static str,
) -> Resultado {
    if decisao_do_envelope(r) == "ALLOW"
        && !fs_ok(r)
        && fs_texto(r, "code").as_deref() == Some(codigo)
        && fs_texto(r, "error").as_deref() == Some(motivo)
    {
        return Ok(());
    }
    crate::log_error!("teste", "esperava {} `{}`: {}", codigo, motivo, r);
    Err(erro)
}

/// Um fluxo de `a` ao endpoint de `b`, aceito por `b`: o id.
fn aberto(a: &Ponta, b: &Ponta) -> Result<String, &'static str> {
    let id = pedido(a.quem(), b)?;
    let r = aceitar(b.quem(), &b.endpoint);
    if !fs_ok(&r) || fs_texto(&r, "stream").as_deref() != Some(id.as_str()) {
        crate::log_error!("teste", "{}", r);
        return Err("o dono do endpoint nao aceitou o fluxo pedido");
    }
    Ok(id)
}

/// Um pedido de `quem` ao endpoint de `b`, que fica esperando o aceite: o
/// id.
fn pedido(quem: Chamador, b: &Ponta) -> Result<String, &'static str> {
    let r = abrir(quem, &b.endpoint);
    if !fs_ok(&r) || fs_texto(&r, "state").as_deref() != Some("pending") {
        crate::log_error!("teste", "{}", r);
        return Err("o pedido de fluxo nao foi aceito pelo gate");
    }
    fs_texto(&r, "stream").ok_or("o pedido de fluxo nao trouxe o id")
}

/// O estado do fluxo `id` para `quem`: o `state` e o `reason`.
pub(in crate::testes) fn estado(quem: Chamador, id: &str) -> (Option<String>, Option<String>) {
    let r = sobre(quem, "stream.status", id);
    (fs_texto(&r, "state"), fs_texto(&r, "reason"))
}

/// O fluxo `id` acabou, com o detalhe `detalhe` gravado em nome do kernel
/// depois de `antes` — espera o registro: o encerramento grava fora da
/// trava da tabela.
pub(in crate::testes) fn fim_gravado(antes: u64, id: &str, detalhe: &str) -> Resultado {
    let recurso = format!("fluxo:{id}");
    esperar_ate(
        || {
            !registros_depois(antes, |e| {
                e.metodo == "stream.end"
                    && e.recurso == recurso
                    && e.codigo == Codigo::Allow
                    && e.agente == "kernel"
                    && e.detalhe == detalhe
            })
            .is_empty()
        },
        TETO_DA_MALHA,
    )
    .map_err(|_| {
        crate::log_error!("teste", "esperava o fim de {}: `{}`", id, detalhe);
        "o fim do fluxo nao foi gravado com o motivo e as contas"
    })
}

/// O fluxo `id` acabou com um motivo que começa com `motivo`.
pub(in crate::testes) fn fim_gravado_com(antes: u64, id: &str, motivo: &str) -> Resultado {
    let recurso = format!("fluxo:{id}");
    esperar_ate(
        || {
            !registros_depois(antes, |e| {
                e.metodo == "stream.end" && e.recurso == recurso && e.detalhe.starts_with(motivo)
            })
            .is_empty()
        },
        TETO_DA_MALHA,
    )
    .map_err(|_| {
        crate::log_error!("teste", "esperava o fim de {} com `{}`", id, motivo);
        "o fim do fluxo nao foi gravado com o motivo"
    })
}

/// Nada vivo na tabela — espera o que um gancho encerra fora da trava.
pub(in crate::testes) fn nada_vivo(erro: &'static str) -> Resultado {
    esperar_ate(|| crate::fluxo::contagem() == (0, 0), TETO_DA_MALHA).map_err(|_| {
        crate::log_error!("teste", "vivos: {:?}", crate::fluxo::contagem());
        erro
    })
}

/// Roda `f` com as tabelas da malha e dos fluxos vazias, e as deixa vazias
/// e coerentes; as pessoas e os agentes da suíte voltam ao que a imagem
/// diz.
fn com_os_fluxos(f: impl FnOnce() -> Resultado) -> Resultado {
    crate::fluxo::esvaziar_de_teste();
    com_a_malha(|| {
        let r = f();
        crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
        let coerente = crate::fluxo::coerente();
        crate::fluxo::esvaziar_de_teste();
        r?;
        if !coerente {
            return Err("a tabela de fluxos ficou incoerente");
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// FS01 — o caminho inteiro, entre programas
// ---------------------------------------------------------------------------

/// O caminho inteiro, entre dois programas: o `fluxos` B aceita no
/// endpoint dele; o A procura quem oferece a intenção, abre, manda 1 MiB,
/// termina o sentido dele e lê tudo o que volta; o B lê tudo, diz de quem
/// veio — o programa e o resumo da imagem que o kernel conferiu —, devolve
/// os mesmos bytes e termina. Os resumos conferem nos dois sentidos, o
/// fluxo acaba `concluido` com as contas na auditoria, e nada fica vivo.
pub(super) fn fluxo_entre_programas() -> Resultado {
    const N: usize = 1024 * 1024;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 301);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            // Quem recebe grava fora do papel: nada fica no armazém.
            let desde = b.ditar(RECEBER, 1)?;
            a.ditar(MANDAR, (N / 1024) as i64)?;
            let recebi = dito_na_malha(desde, "fluxos: recebi ")?;
            let devolvi = dito_na_malha(desde, "fluxos: devolvi ")?;
            let mandei = dito_na_malha(desde, "fluxos: mandei ")?;
            let h = resumo((0..N).map(padrao));
            if recebi != format!("{N} {h:016x} de fluxos {}", a.p.resumo8()) {
                crate::log_error!("teste", "{}", recebi);
                return Err("quem recebeu nao leu os bytes, ou nao viu o programa que abriu");
            }
            if devolvi != format!("{N}") || mandei != format!("{N} voltou {N} {h:016x}") {
                crate::log_error!("teste", "{} {}", devolvi, mandei);
                return Err("o sentido de volta nao trouxe os mesmos bytes");
            }
            fim_gravado(
                antes,
                &primeiro_id_aberto(antes)?,
                &format!("concluido; ida {N}; volta {N}; desc 0"),
            )?;
            nada_vivo("o fluxo concluido ficou vivo")
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

/// O id do primeiro fluxo aberto depois de `antes`, pelo registro da
/// execução do aceite.
fn primeiro_id_aberto(antes: u64) -> Result<String, &'static str> {
    registros_depois(antes, |e| {
        e.metodo == "stream.accept"
            && e.recurso.starts_with("fluxo:")
            && e.detalhe.contains("aberto; versao")
    })
    .first()
    .and_then(|(_, e)| {
        e.recurso
            .strip_prefix("fluxo:")
            .and_then(|r| r.split(" ; ").next())
            .map(String::from)
    })
    .ok_or("o aceite nao foi gravado com o fluxo")
}

// ---------------------------------------------------------------------------
// FS02 — terminar um sentido
// ---------------------------------------------------------------------------

/// Cada sentido termina sozinho: quem terminou não escreve mais, quem lê
/// recebe o resto e depois o fim; o outro sentido continua, e o estado diz
/// cada um. Os dois terminados e lidos até o fim: o fluxo acaba
/// `concluido`, e a lápide diz isso às duas pontas.
pub(super) fn fluxo_terminar_um_sentido() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 302);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            escrito(&escrever(a.quem(), &id, b"ida-1"), 5, "a ida nao entrou")?;
            escrito(
                &escrever(b.quem(), &id, b"volta-1"),
                7,
                "a volta nao entrou",
            )?;
            feito(
                &sobre(a.quem(), "stream.finish", &id),
                "quem abriu nao terminou o sentido dele",
            )?;
            recusado_com(
                &escrever(a.quem(), &id, b"ida-2"),
                "CONFLICT",
                "o sentido ja acabou",
                "o sentido terminado aceitou mais bytes",
            )?;
            ler_e_conferir(
                b.quem(),
                &id,
                100,
                b"ida-1",
                true,
                "quem le nao recebeu o resto e o fim",
            )?;
            ler_e_conferir(b.quem(), &id, 100, b"", true, "o fim nao continuou dito")?;
            // O outro sentido continua.
            escrito(
                &escrever(b.quem(), &id, b"volta-2"),
                7,
                "o outro sentido parou",
            )?;
            ler_e_conferir(
                a.quem(),
                &id,
                100,
                b"volta-1volta-2",
                false,
                "a volta nao chegou na ordem",
            )?;
            let r = sobre(a.quem(), "stream.status", &id);
            if fs_texto(&r, "state").as_deref() != Some("open")
                || fs_texto(&r, "sending").as_deref() != Some("finished")
                || fs_texto(&r, "receiving").as_deref() != Some("open")
                || fs_numero(&r, "written") != Some(5)
                || fs_numero(&r, "read") != Some(14)
                || !r.contains(&format!(
                    r#""program":"fluxos","digest":"{}"#,
                    sigilo::hex(&b.p.resumo())
                ))
            {
                crate::log_error!("teste", "{}", r);
                return Err("o estado nao disse cada sentido e a outra ponta");
            }
            feito(
                &sobre(b.quem(), "stream.finish", &id),
                "quem aceitou nao terminou",
            )?;
            ler_e_conferir(a.quem(), &id, 100, b"", true, "o fim da volta nao chegou")?;
            fim_gravado(antes, &id, "concluido; ida 5; volta 14; desc 0")?;
            nada_vivo("o fluxo concluido ficou vivo")?;
            // A lápide diz o fim a cada ponta — numa operação, ou no
            // estado —, e sai quando as duas souberam: depois disso, o id
            // não é mais de ninguém.
            recusado_com(
                &ler(a.quem(), &id, 10),
                "CONFLICT",
                "concluido",
                "o fluxo concluido ainda foi lido",
            )?;
            if estado(a.quem(), &id) != (Some("closed".into()), Some("concluido".into()))
                || estado(b.quem(), &id) != (Some("closed".into()), Some("concluido".into()))
            {
                return Err("a lapide nao disse o fim as duas pontas");
            }
            recusado(
                &sobre(a.quem(), "stream.status", &id),
                "DENY_RESOURCE",
                "a lapide ficou depois de as duas pontas saberem",
            )
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS03 — fechar com dados pendentes
// ---------------------------------------------------------------------------

/// `close` com dados nos dois buffers: o que quem fechou já escreveu
/// continua legível pela outra ponta, até o fim; o que estava para ele ler
/// sai zerado e entra na conta dos descartados. Quem fechou não lê nem
/// escreve mais, e a outra ponta não escreve num sentido que ninguém lê. A
/// auditoria grava as contas — e o motivo.
pub(super) fn fluxo_fechar_com_dados_pendentes() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 303);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            let ida: Vec<u8> = (0..3000).map(padrao).collect();
            let volta: Vec<u8> = (0..2000).map(|i| padrao(i + 11)).collect();
            escrito(&escrever(a.quem(), &id, &ida), 3000, "a ida nao entrou")?;
            escrito(&escrever(b.quem(), &id, &volta), 2000, "a volta nao entrou")?;
            ler_e_conferir(
                b.quem(),
                &id,
                1000,
                &ida[..1000],
                false,
                "o comeco da ida nao chegou",
            )?;
            feito(
                &sobre(a.quem(), "stream.close", &id),
                "quem abriu nao fechou",
            )?;
            if estado(a.quem(), &id) != (Some("closed".into()), Some("fechado pela ponta".into())) {
                return Err("quem fechou nao viu o fluxo fechado para ele");
            }
            for r in [
                ler(a.quem(), &id, 10),
                escrever(a.quem(), &id, b"x"),
                sobre(a.quem(), "stream.close", &id),
            ] {
                recusado_com(
                    &r,
                    "CONFLICT",
                    "fechado pela ponta",
                    "quem fechou ainda usou o fluxo",
                )?;
            }
            recusado_com(
                &escrever(b.quem(), &id, b"x"),
                "CONFLICT",
                "fechado pela ponta",
                "a outra ponta escreveu num sentido que ninguem le",
            )?;
            ler_e_conferir(
                b.quem(),
                &id,
                4096,
                &ida[1000..],
                true,
                "o que quem fechou escreveu nao continuou legivel ate o fim",
            )?;
            fim_gravado(
                antes,
                &id,
                "fechado pela ponta; ida 3000; volta 2000; desc 2000",
            )?;
            nada_vivo("o fluxo fechado ficou vivo")
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS04 — sem a permissão
// ---------------------------------------------------------------------------

/// O gate decide cada lado: o manifesto que não declara `fabric.stream`, o
/// papel que não a tem, a intenção fora da política e a de forma inválida,
/// a sessão que não é processo, a política que tira a permissão — cada um
/// com o código dele. O endpoint que não oferece a intenção, e o dono que
/// não receberia fluxo — o `correio`, que só declara `fabric.offer` —,
/// são a mesma recusa de um endpoint que não existe. E quem aceita no
/// endpoint de outro processo não alcança nada.
pub(super) fn fluxo_sem_a_permissao() -> Resultado {
    com_os_fluxos(|| {
        let (sessao, bia) = pessoa("bia", 304);
        let dora = crate::pessoas::sessao_de_teste(Console::Terminal(305), "dora", "observador");
        let b = Ponta::lancar(bia)?;
        let (correio, do_correio) = NaMalha::lancar("correio", bia, "correio: endpoint ")?;
        let antes_da_politica = crate::autorizacao::com_politica(|p| p.clone());
        let r = (|| -> Resultado {
            let quem_abre = simulado_na_malha(7_910_401, bia, "fabric.stream");
            let abrir_com = |quem: Chamador, endpoint: &str, intencao: &str| {
                fs_pedir(
                    quem,
                    "stream.open",
                    &format!(r#"{{"endpoint":"{endpoint}","intent":"{intencao}"}}"#),
                )
            };
            let casos = [
                // O manifesto que não declara, e o papel que não tem.
                (
                    abrir(
                        simulado_na_malha(7_910_402, bia, "fabric.offer fabric.send"),
                        &b.endpoint,
                    ),
                    "DENY_PERMISSION",
                ),
                (
                    abrir(
                        simulado_na_malha(
                            7_910_403,
                            Autoridade::Pessoa { sessao: dora },
                            "fabric.stream",
                        ),
                        &b.endpoint,
                    ),
                    "DENY_PERMISSION",
                ),
                // A intenção fora da política, e as de forma inválida.
                (
                    abrir_com(quem_abre, &b.endpoint, "imagem.apagar"),
                    "DENY_RESOURCE",
                ),
                (abrir_com(quem_abre, &b.endpoint, "imagem.*"), "intent"),
                (abrir_com(quem_abre, &b.endpoint, "Imagem.ver"), "intent"),
                // Só um processo abre e aceita: a sessão da pessoa, não.
                (
                    abrir(Chamador::Pessoa(sessao), &b.endpoint),
                    "DENY_PERMISSION",
                ),
                (
                    aceitar(Chamador::Pessoa(sessao), &b.endpoint),
                    "DENY_PERMISSION",
                ),
                // A intenção que o endpoint não oferece: um endpoint que não
                // existe.
                (
                    abrir_com(quem_abre, &b.endpoint, "pdf.anotar"),
                    "DENY_RESOURCE",
                ),
                // O dono que não receberia fluxo: o mesmo.
                (abrir(quem_abre, &do_correio), "DENY_RESOURCE"),
                // Aceitar no endpoint de outro processo do titular: o gate
                // não o resolve para quem pede. E o programa que não
                // declara `fabric.stream` nem chega ao recurso.
                (aceitar(quem_abre, &b.endpoint), "DENY_RESOURCE"),
                (aceitar(correio.chamador(), &b.endpoint), "DENY_PERMISSION"),
            ];
            for (i, (r, esperado)) in casos.iter().enumerate() {
                if desfecho_na_malha(r) != *esperado {
                    crate::log_error!("teste", "caso {}: {} e nao {}", i, r, esperado);
                    return Err("um lado do fluxo nao foi decidido com o codigo dele");
                }
            }
            if crate::fluxo::contagem() != (0, 0) {
                return Err("uma abertura recusada deixou um pedido");
            }
            // A política sem `fabric.stream`: nem abre, nem aceita.
            let id = pedido(quem_abre, &b)?;
            politica_sem("fabric.stream");
            let abrir_sem = abrir(quem_abre, &b.endpoint);
            let aceitar_sem = aceitar(b.quem(), &b.endpoint);
            crate::autorizacao::restaurar_politica(antes_da_politica.clone());
            recusado(
                &abrir_sem,
                "DENY_PERMISSION",
                "a politica sem a permissao abriu",
            )?;
            recusado(
                &aceitar_sem,
                "DENY_PERMISSION",
                "a politica sem a permissao aceitou",
            )?;
            if crate::fluxo::contagem() != (1, 1) {
                return Err("a recusa do aceite mexeu no pedido");
            }
            // Com a política de volta, o pedido continua lá — o abridor
            // simulado não existe, e o aceite o recusa pela reconfirmação.
            let r = aceitar(b.quem(), &b.endpoint);
            if !fs_ok(&r) || !r.contains(r#""stream":null"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o pedido de quem nao existe foi aceito");
            }
            if estado(quem_abre, &id).1.as_deref() != Some("quem abriu nao pode mais") {
                return Err("o pedido de quem nao existe nao acabou pela reconfirmacao");
            }
            Ok(())
        })();
        crate::autorizacao::restaurar_politica(antes_da_politica);
        let fim_do_correio = encerrar_o_correio(bia, &do_correio);
        let r = encerrar_todas(r, &[&b]);
        r.and(fim_do_correio)
    })
}

// ---------------------------------------------------------------------------
// FS05 — o de outro, o forjado, o de outra época
// ---------------------------------------------------------------------------

/// O id de um fluxo não é capacidade: o processo de outro titular, outro
/// processo do mesmo titular, um id forjado, um de outra época e um
/// malformado ouvem o mesmo `DENY_RESOURCE` do gate, em cada comando, com o
/// mesmo motivo gravado — e o fluxo de verdade segue intacto.
pub(super) fn fluxo_o_id_nao_e_capacidade() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 306);
        let (_, caio) = pessoa("caio", 307);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let c = Ponta::lancar(caio)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            escrito(
                &escrever(a.quem(), &id, b"de verdade"),
                10,
                "a escrita do dono nao entrou",
            )?;
            let (epoca, n) = id.split_once(':').ok_or("o id nao tem epoca")?;
            let n: u64 = n.parse().map_err(|_| "o id nao tem numero")?;
            let forjado = format!("{epoca}:{}", n + 1000);
            let de_outra_epoca = format!("0011223344556677:{n}");
            let outro = simulado_na_malha(7_910_501, bia, "fabric.stream");
            let tentativas: [(Chamador, &str); 5] = [
                (c.quem(), &id),
                (outro, &id),
                (a.quem(), &forjado),
                (a.quem(), &de_outra_epoca),
                (a.quem(), "nada"),
            ];
            for (quem, alvo) in tentativas {
                let pedidos = [
                    escrever(quem, alvo, b"x"),
                    ler(quem, alvo, 10),
                    sobre(quem, "stream.finish", alvo),
                    sobre(quem, "stream.close", alvo),
                    sobre(quem, "stream.status", alvo),
                ];
                for r in &pedidos {
                    if decisao_do_envelope(r) != "DENY_RESOURCE" {
                        crate::log_error!("teste", "{}: {}", alvo, r);
                        return Err("um id que nao e de quem pede resolveu no gate");
                    }
                }
            }
            // Abrir no endpoint de outro titular, ou aceitar nele: o mesmo.
            recusado(
                &abrir(c.quem(), &b.endpoint),
                "DENY_RESOURCE",
                "outro titular abriu no endpoint",
            )?;
            recusado(
                &aceitar(c.quem(), &b.endpoint),
                "DENY_RESOURCE",
                "outro titular aceitou no endpoint",
            )?;
            // Cada recusa do gate grava o mesmo motivo exato.
            let recusas = registros_depois(antes, |e| {
                e.metodo.starts_with("stream.") && e.codigo == Codigo::DenyResource
            });
            let fora = recusas
                .iter()
                .filter(|(_, e)| {
                    e.metodo != "stream.open"
                        && e.metodo != "stream.accept"
                        && !e.detalhe.contains("o fluxo nao existe para quem pede")
                })
                .count();
            if recusas.len() < 25 || fora != 0 {
                crate::log_error!(
                    "teste",
                    "{} recusas, {} com outro motivo",
                    recusas.len(),
                    fora
                );
                return Err("as recusas de um id alheio nao gravaram o mesmo motivo");
            }
            // O fluxo de verdade segue: nada do que os outros pediram o
            // tocou.
            if crate::fluxo::contagem() != (1, 0) {
                return Err("um pedido alheio mexeu no fluxo");
            }
            ler_e_conferir(
                b.quem(),
                &id,
                100,
                b"de verdade",
                false,
                "o fluxo de verdade perdeu os bytes",
            )
        })();
        encerrar_todas(r, &[&a, &b, &c])
    })
}

// ---------------------------------------------------------------------------
// FS06 — o prazo do aceite e o endpoint que fecha
// ---------------------------------------------------------------------------

/// O pedido que ninguém aceita vence no prazo do aceite — e só nele —,
/// gravado com o motivo; quem abriu vê `prazo do aceite`. O endpoint que
/// fecha com pedidos na fila os encerra, e a espera de quem aceitava por
/// ele acaba com ele.
pub(super) fn fluxo_o_prazo_do_aceite_e_o_endpoint() -> Resultado {
    use crate::rede::espera::Desfecho;
    use politica::fluxo::PRAZO_DO_ACEITE_MS;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 308);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = pedido(a.quem(), &b)?;
            let agora = crate::tempo::uptime_ms();
            crate::fluxo::vencer_de_teste(agora + PRAZO_DO_ACEITE_MS - 2_000);
            if crate::fluxo::contagem() != (1, 1) {
                return Err("o pedido venceu antes do prazo do aceite");
            }
            crate::fluxo::vencer_de_teste(agora + PRAZO_DO_ACEITE_MS + 1);
            nada_vivo("o pedido nao venceu no prazo do aceite")?;
            fim_gravado(antes, &id, "prazo do aceite; ida 0; volta 0; desc 0")?;
            if estado(a.quem(), &id) != (Some("closed".into()), Some("prazo do aceite".into())) {
                return Err("quem abriu nao viu o prazo do aceite");
            }
            let r = aceitar(b.quem(), &b.endpoint);
            if !fs_ok(&r) || !r.contains(r#""stream":null"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o pedido vencido foi aceito");
            }
            // A espera do aceite: armada sem pedido, e acaba com um.
            let linha = pedido_rpc(
                "stream.accept",
                &format!(r#"{{"endpoint":"{}","wait":5000}}"#, b.endpoint),
            );
            let Err(espera) = crate::nativo::responder_suspensivel_de_teste(b.quem(), &linha)
            else {
                return Err("o aceite sem pedido nao esperou");
            };
            if espera.conferir(None).is_some() {
                return Err("a espera do aceite acabou sem pedido");
            }
            let id = pedido(a.quem(), &b)?;
            if espera.conferir(None) != Some(Desfecho::Chegou) {
                return Err("o pedido nao acabou a espera do aceite");
            }
            drop(espera);
            // O endpoint fecha com o pedido na fila: o pedido acaba.
            feito(
                &fs_pedir(
                    b.quem(),
                    "fabric.withdraw",
                    &format!(r#"{{"endpoint":"{}"}}"#, b.endpoint),
                ),
                "o dono nao retirou o endpoint",
            )?;
            nada_vivo("o pedido sobreviveu ao endpoint")?;
            fim_gravado(antes, &id, "o endpoint fechou; ida 0; volta 0; desc 0")?;
            if estado(a.quem(), &id).1.as_deref() != Some("o endpoint fechou") {
                return Err("quem abriu nao viu o endpoint fechado");
            }
            // A espera de quem aceita num endpoint que fecha: acaba.
            let r = fs_pedir(
                b.quem(),
                "fabric.offer",
                &format!(r#"{{"intent":"{INTENCAO}"}}"#),
            );
            let outro = fs_texto(&r, "endpoint").ok_or("o dono nao abriu outro endpoint")?;
            let linha = pedido_rpc(
                "stream.accept",
                &format!(r#"{{"endpoint":"{outro}","wait":5000}}"#),
            );
            let Err(espera) = crate::nativo::responder_suspensivel_de_teste(b.quem(), &linha)
            else {
                return Err("o aceite no endpoint novo nao esperou");
            };
            feito(
                &fs_pedir(
                    b.quem(),
                    "fabric.withdraw",
                    &format!(r#"{{"endpoint":"{outro}"}}"#),
                ),
                "o dono nao retirou o endpoint novo",
            )?;
            if espera.conferir(None) != Some(Desfecho::Sumiu) {
                return Err("a espera do aceite nao acabou com o endpoint");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS07 — a reconfirmação na abertura efetiva
// ---------------------------------------------------------------------------

/// O processo que o gancho de teste isola.
static ISOLAR: AtomicU64 = AtomicU64::new(0);

/// O gancho: isola [`ISOLAR`] dentro da ordem, uma vez.
fn isolar_no_meio() {
    let _ = crate::contencao::conter(&crate::contencao::Alvo::Processo(ISOLAR.load(SeqCst)));
    crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
}

/// O gancho: a política sem `fabric.stream`, uma vez.
fn sem_fluxo_no_meio() {
    politica_sem("fabric.stream");
    crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
}

/// A abertura efetiva é o aceite, e ele reconfirma as duas decisões: quem
/// abriu e foi isolado entre o pedido e o aceite — antes, ou no meio do
/// aceite, dentro da ordem — não abre nada, e o pedido acaba com `quem
/// abriu nao pode mais`; a política que muda no meio recusa o aceitante, e
/// o pedido continua na fila até um aceite que a política deixe.
pub(super) fn fluxo_a_reconfirmacao_no_aceite() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 309);
        let antes = crate::autorizacao::ultimo_registro();
        let antes_da_politica = crate::autorizacao::com_politica(|p| p.clone());
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let alvo = crate::contencao::Alvo::Processo(a.fio());
        let r = (|| -> Resultado {
            for no_meio in [false, true] {
                let id = pedido(a.quem(), &b)?;
                if no_meio {
                    ISOLAR.store(a.fio(), SeqCst);
                    crate::autorizacao::antes_da_reconfirmacao_de_teste(Some(isolar_no_meio));
                } else {
                    crate::contencao::conter(&alvo)?;
                }
                let r = aceitar(b.quem(), &b.endpoint);
                crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
                let _ = crate::contencao::soltar(&alvo);
                if !fs_ok(&r) || !r.contains(r#""stream":null"#) {
                    crate::log_error!("teste", "{}", r);
                    return Err("o pedido de quem foi isolado abriu");
                }
                fim_gravado(
                    antes,
                    &id,
                    "quem abriu nao pode mais; ida 0; volta 0; desc 0",
                )?;
                if estado(a.quem(), &id).1.as_deref() != Some("quem abriu nao pode mais") {
                    return Err("quem abriu nao viu a reconfirmacao recusar");
                }
            }
            nada_vivo("um pedido recusado no aceite ficou vivo")?;
            // A política muda no meio do aceite: o aceitante é recusado, e
            // o pedido fica.
            let id = pedido(a.quem(), &b)?;
            crate::autorizacao::antes_da_reconfirmacao_de_teste(Some(sem_fluxo_no_meio));
            let r = aceitar(b.quem(), &b.endpoint);
            crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
            crate::autorizacao::restaurar_politica(antes_da_politica.clone());
            if decisao_do_envelope(&r) != "ALLOW" || desfecho_na_malha(&r) != "DENY_PERMISSION" {
                crate::log_error!("teste", "{}", r);
                return Err("a politica mudada no meio nao recusou o aceite");
            }
            if crate::fluxo::contagem() != (1, 1) {
                return Err("o aceite recusado mexeu no pedido");
            }
            let r = aceitar(b.quem(), &b.endpoint);
            if fs_texto(&r, "stream").as_deref() != Some(id.as_str()) {
                crate::log_error!("teste", "{}", r);
                return Err("o pedido nao abriu com a politica de volta");
            }
            Ok(())
        })();
        crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
        crate::autorizacao::restaurar_politica(antes_da_politica);
        let _ = crate::contencao::soltar(&alvo);
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS08 — o plano de dados
// ---------------------------------------------------------------------------

/// Ler e escrever por um fluxo aberto, vivo e de quem pede são o plano de
/// dados: decididos e gravados, sem gastar a ficha da taxa. O pedido sobre
/// o fluxo de outro, o pedido sobre um fluxo que ainda não abriu e o fecho
/// seguem o caminho deles. Com o caminho da auditoria cheio, a escrita com
/// `wait` é adiada — nem decidida, nem executada — e passa quando ele anda;
/// sem `wait`, gasta a ficha.
pub(super) fn fluxo_o_plano_de_dados() -> Resultado {
    use crate::oleoduto::TETO;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 310);
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            let antes = ContasDoPlano::agora();
            escrito(
                &escrever(a.quem(), &id, b"plano"),
                5,
                "a escrita nao entrou",
            )?;
            ler_e_conferir(
                b.quem(),
                &id,
                16,
                b"plano",
                false,
                "a leitura nao trouxe a escrita",
            )?;
            let d = ContasDoPlano::desde(antes);
            if d.dados != 2 || d.controle != 0 || d.pela_taxa != 0 {
                crate::log_error!("teste", "{:?}", d);
                return Err("ler e escrever por um fluxo aberto nao foram o plano de dados");
            }
            // O fluxo de outro processo: a ficha.
            let antes = ContasDoPlano::agora();
            let r = escrever(
                simulado_na_malha(7_910_801, bia, "fabric.stream"),
                &id,
                b"x",
            );
            recusado(&r, "DENY_RESOURCE", "o fluxo de outro processo foi escrito")?;
            let d = ContasDoPlano::desde(antes);
            if d.controle != 1 || d.dados != 0 {
                crate::log_error!("teste", "{:?}", d);
                return Err("o pedido sobre o fluxo de outro nao gastou a ficha");
            }
            // O fluxo que ainda não abriu: a ficha, e o conflito.
            let pendente = pedido(a.quem(), &b)?;
            let antes = ContasDoPlano::agora();
            recusado_com(
                &escrever(a.quem(), &pendente, b"x"),
                "CONFLICT",
                "o fluxo ainda nao abriu",
                "o pedido pendente foi escrito",
            )?;
            let d = ContasDoPlano::desde(antes);
            if d.controle != 1 || d.dados != 0 {
                crate::log_error!("teste", "{:?}", d);
                return Err("o pedido sobre um fluxo pendente nao gastou a ficha");
            }
            // O fecho: o plano dele.
            let antes = ContasDoPlano::agora();
            feito(&sobre(a.quem(), "stream.finish", &id), "o fecho nao passou")?;
            if ContasDoPlano::desde(antes).fecho != 1 {
                return Err("terminar o sentido nao foi o plano do fecho");
            }
            // O caminho da auditoria cheio: a escrita com `wait` é adiada. O
            // atraso simulado é a cabeça menos o consumidor: com poucos
            // registros desde o boot — a suíte filtrada —, a cabeça fica
            // abaixo do teto, e o caminho nunca enche.
            while crate::autorizacao::ultimo_registro() < TETO + 16 {
                crate::autorizacao::auditar_do_kernel("teste.caminho", "", Codigo::Allow, "");
            }
            let cabeca = crate::autorizacao::ultimo_registro();
            crate::oleoduto::consumidor_de_teste(Some(cabeca.saturating_sub(TETO)));
            let r = (|| -> Resultado {
                let antes = ContasDoPlano::agora();
                let linha = pedido_rpc(
                    "stream.write",
                    &format!(r#"{{"stream":"{id}","wait":2000}}"#),
                );
                let espera = match crate::nativo::responder_suspensivel_com_anexo_de_teste(
                    b.quem(),
                    &linha,
                    b"adiada",
                ) {
                    Err(espera) => espera,
                    Ok(r) => {
                        crate::log_error!("teste", "{}", r);
                        return Err("a escrita com o caminho cheio nao foi adiada");
                    }
                };
                let d = ContasDoPlano::desde(antes);
                if d.adiados != 1 || d.dados != 0 {
                    crate::log_error!("teste", "{:?}", d);
                    return Err("a escrita adiada foi decidida");
                }
                ler_e_conferir(
                    a.quem(),
                    &id,
                    100,
                    b"",
                    false,
                    "a escrita adiada foi executada",
                )?;
                // O caminho anda: a espera acaba, e a reexecução passa.
                crate::oleoduto::consumidor_de_teste(Some(crate::autorizacao::ultimo_registro()));
                if espera.conferir(None).is_none() {
                    return Err("o caminho andou e a espera nao acabou");
                }
                drop(espera);
                let r = crate::nativo::responder_com_anexo_de_teste(b.quem(), &linha, b"adiada");
                escrito(&r, 6, "a reexecucao da escrita adiada nao passou")?;
                // Sem `wait`, com o caminho cheio: a ficha.
                let cabeca = crate::autorizacao::ultimo_registro();
                crate::oleoduto::consumidor_de_teste(Some(cabeca.saturating_sub(TETO)));
                let antes = ContasDoPlano::agora();
                escrito(
                    &escrever(b.quem(), &id, b"sem"),
                    3,
                    "a escrita sem wait nao passou",
                )?;
                let d = ContasDoPlano::desde(antes);
                if d.pela_taxa != 1 || d.controle != 1 {
                    crate::log_error!("teste", "{:?}", d);
                    return Err("a escrita sem wait com o caminho cheio nao gastou a ficha");
                }
                Ok(())
            })();
            crate::oleoduto::consumidor_de_teste(None);
            r?;
            ler_e_conferir(
                a.quem(),
                &id,
                100,
                b"adiadasem",
                false,
                "a volta nao trouxe as escritas",
            )
        })();
        crate::oleoduto::consumidor_de_teste(None);
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS09 — a contrapressão e as esperas
// ---------------------------------------------------------------------------

/// O buffer cheio não aceita mais: sem `wait`, zero bytes; com `wait`, o
/// escritor espera — uma espera por sentido — até o leitor abrir espaço. O
/// leitor sem nada espera um dado, o fim, ou o aborto; e quem aceita
/// espera um pedido.
pub(super) fn fluxo_a_contrapressao() -> Resultado {
    use crate::fluxo::Aguardo;
    use crate::rede::espera::Desfecho;
    use politica::fluxo::BUFFER_DO_SENTIDO;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 311);
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            let n = crate::fluxo::numero_de_teste(&id).ok_or("o id nao e deste boot")?;
            let cheio: Vec<u8> = (0..BUFFER_DO_SENTIDO).map(padrao).collect();
            escrito(
                &escrever(a.quem(), &id, &cheio),
                BUFFER_DO_SENTIDO as u64,
                "o buffer nao coube inteiro",
            )?;
            escrito(
                &escrever(a.quem(), &id, b"mais"),
                0,
                "o buffer cheio aceitou mais",
            )?;
            let linha = pedido_rpc(
                "stream.write",
                &format!(r#"{{"stream":"{id}","wait":5000}}"#),
            );
            let Err(espera) =
                crate::nativo::responder_suspensivel_com_anexo_de_teste(a.quem(), &linha, b"mais")
            else {
                return Err("o escritor com o buffer cheio nao esperou");
            };
            let aguardo = Aguardo::Escrever {
                id: n,
                fio: a.fio(),
            };
            if !crate::fluxo::tem_espera_de_teste(aguardo) || espera.conferir(None).is_some() {
                return Err("a espera de escrita nao ficou armada");
            }
            let segunda =
                crate::nativo::responder_suspensivel_com_anexo_de_teste(a.quem(), &linha, b"mais")
                    .map_err(|_| "a segunda espera no mesmo sentido suspendeu")?;
            recusado(
                &segunda,
                "CONFLICT",
                "a segunda espera no mesmo sentido nao foi recusada",
            )?;
            ler_e_conferir(
                b.quem(),
                &id,
                1000,
                &cheio[..1000],
                false,
                "o leitor nao leu",
            )?;
            if espera.conferir(None) != Some(Desfecho::Coube) {
                return Err("o espaco aberto nao acabou a espera do escritor");
            }
            drop(espera);
            if crate::fluxo::tem_espera_de_teste(aguardo) {
                return Err("a espera largada nao desarmou");
            }
            escrito(
                &crate::nativo::responder_com_anexo_de_teste(a.quem(), &linha, b"mais"),
                4,
                "a reexecucao nao escreveu o que coube",
            )?;
            let mut resto = cheio[1000..].to_vec();
            resto.extend_from_slice(b"mais");
            ler_e_conferir(
                b.quem(),
                &id,
                BUFFER_DO_SENTIDO,
                &resto,
                false,
                "o resto nao veio na ordem",
            )?;
            // O leitor sem nada espera um dado.
            let linha = pedido_rpc(
                "stream.read",
                &format!(r#"{{"stream":"{id}","wait":5000}}"#),
            );
            let leitura = Aguardo::Ler {
                id: n,
                fio: b.fio(),
            };
            let Err(espera) = crate::nativo::responder_suspensivel_de_teste(b.quem(), &linha)
            else {
                return Err("o leitor sem nada nao esperou");
            };
            if !crate::fluxo::tem_espera_de_teste(leitura) {
                return Err("a espera de leitura nao ficou armada");
            }
            escrito(
                &escrever(a.quem(), &id, b"acorda"),
                6,
                "a escrita que acorda nao entrou",
            )?;
            if espera.conferir(None) != Some(Desfecho::Chegou) {
                return Err("o dado nao acabou a espera do leitor");
            }
            drop(espera);
            ler_e_conferir(
                b.quem(),
                &id,
                100,
                b"acorda",
                false,
                "o dado que acordou nao veio",
            )?;
            // O fim também acorda.
            let Err(espera) = crate::nativo::responder_suspensivel_de_teste(b.quem(), &linha)
            else {
                return Err("o leitor sem nada nao esperou de novo");
            };
            feito(
                &sobre(a.quem(), "stream.finish", &id),
                "o escritor nao terminou",
            )?;
            if espera.conferir(None) != Some(Desfecho::Chegou) {
                return Err("o fim nao acabou a espera do leitor");
            }
            drop(espera);
            ler_e_conferir(
                b.quem(),
                &id,
                100,
                b"",
                true,
                "o fim nao veio depois da espera",
            )?;
            // O aborto: a espera sai com o fluxo.
            let Err(espera) = crate::nativo::responder_suspensivel_de_teste(
                a.quem(),
                &pedido_rpc(
                    "stream.read",
                    &format!(r#"{{"stream":"{id}","wait":5000}}"#),
                ),
            ) else {
                return Err("quem abriu nao esperou a volta");
            };
            crate::fluxo::canal_acabou(politica::mensagens::Canal::Processo(b.fio()));
            if espera.conferir(None) != Some(Desfecho::Sumiu) {
                return Err("o aborto nao acabou a espera");
            }
            drop(espera);
            nada_vivo("o fluxo abortado ficou vivo")
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS10 — as cotas
// ---------------------------------------------------------------------------

/// As cotas, cada uma com o código e o motivo dela, sem nada criado: o
/// quinto fluxo de um processo, o quinto pedido num endpoint, o nono de um
/// titular, o décimo sétimo da máquina — e o quinto fluxo aberto de quem
/// aceita, cujo pedido fica na fila. Quem abre aqui é simulado: o pedido
/// não precisa de processo vivo, e o aceite não chega a ele.
pub(super) fn fluxo_as_cotas() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 312);
        let (_, caio) = pessoa("caio", 313);
        let (_, edu) = pessoa("edu", 314);
        let b = Ponta::lancar(bia)?;
        let c = Ponta::lancar(bia)?;
        let d = Ponta::lancar(caio)?;
        let e = Ponta::lancar(caio)?;
        let f = Ponta::lancar(edu)?;
        let r = (|| -> Resultado {
            let simulado =
                |n: u64, quem: Autoridade| simulado_na_malha(7_911_000 + n, quem, "fabric.stream");
            let cota = |r: &str, motivo: &str| -> Resultado {
                if decisao_do_envelope(r) == "ALLOW"
                    && fs_texto(r, "code").as_deref() == Some("DENY_POLICY")
                    && fs_texto(r, "error").as_deref() == Some(motivo)
                {
                    return Ok(());
                }
                crate::log_error!("teste", "esperava `{}`: {}", motivo, r);
                Err("uma cota nao recusou com o motivo dela")
            };
            // Quatro de um processo; o quinto, não.
            for _ in 0..4 {
                pedido(simulado(1, bia), &b)?;
            }
            cota(
                &abrir(simulado(1, bia), &c.endpoint),
                "o processo ja tem 4 fluxos",
            )?;
            // O endpoint com quatro na fila; o quinto pedido, não.
            cota(
                &abrir(simulado(2, bia), &b.endpoint),
                "o endpoint ja tem 4 pedidos na fila",
            )?;
            // Oito do titular; o nono, não.
            for _ in 0..4 {
                pedido(simulado(2, bia), &c)?;
            }
            cota(
                &abrir(simulado(3, bia), &c.endpoint),
                "o titular ja tem 8 fluxos",
            )?;
            // Dezesseis na máquina; o décimo sétimo, não.
            for _ in 0..4 {
                pedido(simulado(4, caio), &d)?;
                pedido(simulado(5, caio), &e)?;
            }
            cota(
                &abrir(simulado(6, edu), &f.endpoint),
                "ja ha 16 fluxos na maquina",
            )?;
            if crate::fluxo::contagem() != (16, 16) {
                crate::log_error!("teste", "{:?}", crate::fluxo::contagem());
                return Err("uma recusa de cota criou, ou tirou, um pedido");
            }
            // Um sai, e cabe outro.
            crate::fluxo::esvaziar_de_teste();
            let a = Ponta::lancar(bia)?;
            let r = (|| -> Resultado {
                // Quem aceita também conta: com quatro abertos, o quinto
                // aceite é recusado, e o pedido fica na fila.
                for _ in 0..4 {
                    aberto(&a, &b)?;
                }
                let id = pedido(c.quem(), &b)?;
                cota(
                    &aceitar(b.quem(), &b.endpoint),
                    "o processo ja tem 4 fluxos",
                )?;
                if crate::fluxo::contagem() != (5, 1)
                    || estado(c.quem(), &id).0.as_deref() != Some("pending")
                {
                    return Err("o aceite recusado pela cota mexeu no pedido");
                }
                Ok(())
            })();
            encerrar_todas(r, &[&a])
        })();
        encerrar_todas(r, &[&b, &c, &d, &e, &f])
    })
}

// ---------------------------------------------------------------------------
// FS11 — a morte, a troca de imagem e a bifurcação
// ---------------------------------------------------------------------------

/// O processo é a ponta: o que acaba leva os fluxos dele — `o processo
/// acabou`, com o que estava no buffer descartado e contado —, menos o de
/// que ele já saiu: fechado, o que ele escreveu segue legível pela outra
/// ponta até o fim, como no fecho, mesmo depois da morte; o que troca
/// de imagem também — `o programa mudou`: a outra ponta viu outro
/// programa —; e o filho de uma bifurcação não herda nada — o id do pai
/// não resolve para ele, e o fluxo do pai segue.
pub(super) fn fluxo_a_morte_a_troca_e_a_bifurcacao() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 315);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            // A morte de quem aceitou, com bytes no caminho.
            let b = Ponta::lancar(bia)?;
            let id = match aberto(&a, &b) {
                Ok(id) => id,
                Err(e) => return encerrar_todas(Err(e), &[&b]),
            };
            let r = escrito(
                &escrever(a.quem(), &id, b"em transito"),
                11,
                "a escrita nao entrou",
            );
            encerrar_todas(r, &[&b])?;
            fim_gravado(antes, &id, "o processo acabou; ida 11; volta 0; desc 11")?;
            recusado_com(
                &ler(a.quem(), &id, 10),
                "CONFLICT",
                "o processo acabou",
                "quem ficou nao viu o fim pela morte da outra ponta",
            )?;
            // A morte de quem já fechou: a ponta não era mais dele — o que
            // escreveu segue legível pela outra, até o fim, como no fecho.
            let g = Ponta::lancar(bia)?;
            let id = match aberto(&a, &g) {
                Ok(id) => id,
                Err(e) => return encerrar_todas(Err(e), &[&g]),
            };
            let r = escrito(
                &escrever(g.quem(), &id, b"antes do fim"),
                12,
                "a escrita de quem ia fechar nao entrou",
            )
            .and_then(|()| {
                feito(
                    &sobre(g.quem(), "stream.close", &id),
                    "quem ia morrer nao fechou",
                )
            });
            let retirado = format!("endpoint:{}", g.endpoint);
            encerrar_todas(r, &[&g])?;
            // O gancho do fim do processo já passou pelos fluxos quando o
            // endpoint dele sai.
            esperar_ate(
                || {
                    !registros_depois(antes, |e| {
                        e.metodo == "fabric.withdraw" && e.recurso == retirado
                    })
                    .is_empty()
                },
                TETO_DA_MALHA,
            )
            .map_err(|_| "o endpoint de quem morreu nao saiu")?;
            ler_e_conferir(
                a.quem(),
                &id,
                100,
                b"antes do fim",
                true,
                "a morte de quem ja tinha fechado levou o que ele escreveu",
            )?;
            fim_gravado(antes, &id, "fechado pela ponta; ida 0; volta 12; desc 0")?;
            // A troca de imagem de quem aceitou.
            let c = Ponta::lancar(bia)?;
            let id = match aberto(&a, &c) {
                Ok(id) => id,
                Err(e) => return encerrar_todas(Err(e), &[&c]),
            };
            let desde = c.ditar(TROCAR, 0)?;
            dito_na_malha(desde, "fluxos: trocando")?;
            fim_gravado(antes, &id, "o programa mudou; ida 0; volta 0; desc 0")?;
            esperar_ate(
                || linhas_do_programa(desde, &format!("processo encerrou com codigo {SAIDA}")) == 1,
                TETO_DA_MALHA,
            )
            .map_err(|_| "o programa trocado nao terminou")?;
            if estado(a.quem(), &id).1.as_deref() != Some("o programa mudou") {
                return Err("quem ficou nao viu a troca de imagem");
            }
            // A bifurcação de quem abriu: o filho não herda.
            let d = Ponta::lancar(bia)?;
            let r = (|| -> Resultado {
                let id = aberto(&a, &d)?;
                let (desde, filho) = passo_na_malha(&a.canal, BIFURCAR, 0, "fluxos: filho ")?;
                let filho: u64 = filho.parse().map_err(|_| "o pai nao disse o filho")?;
                dito_na_malha(desde, &format!("fluxos: sou o filho {filho}"))?;
                // O filho escuta o canal dele só depois de dizer quem é: até
                // o `pronto` dele, o fim que se publicasse ali não teria
                // ouvinte, e se perderia.
                dito_na_malha(desde, &format!("fluxos: pronto {}", a.endpoint))?;
                let r = (|| -> Resultado {
                    let do_filho = chamador_de(filho).ok_or("o filho nao esta vivo")?;
                    for r in [
                        escrever(do_filho, &id, b"herdado"),
                        ler(do_filho, &id, 10),
                        sobre(do_filho, "stream.status", &id),
                        sobre(do_filho, "stream.close", &id),
                    ] {
                        if decisao_do_envelope(&r) != "DENY_RESOURCE" {
                            crate::log_error!("teste", "{}", r);
                            return Err("o filho alcancou o fluxo do pai");
                        }
                    }
                    escrito(
                        &escrever(a.quem(), &id, b"do pai"),
                        6,
                        "o fluxo do pai parou com o filho",
                    )?;
                    ler_e_conferir(
                        d.quem(),
                        &id,
                        10,
                        b"do pai",
                        false,
                        "o fluxo do pai perdeu bytes",
                    )
                })();
                let fim = encerrar_na_malha(&format!("teste-fluxos-{filho}"), SAIDA);
                r.and(fim)
            })();
            encerrar_todas(r, &[&d])
        })();
        encerrar_todas(r, &[&a])
    })
}

// ---------------------------------------------------------------------------
// FS11c — o zumbi: a morte, e não a colheita (AE-5)
// ---------------------------------------------------------------------------

/// O filho de uma bifurcação que sai sem ser colhido é um zumbi: guarda o
/// código de saída até o pai perguntar. Mas a morte dele já é a morte — a
/// DF-1 —: o fluxo de que ele é ponta acaba com `o processo acabou`, com o
/// que estava no buffer descartado e contado; a outra ponta ouve o `FIM`
/// no canal dela, uma vez, e a leitura dela ouve o motivo; e o endpoint
/// que ele ofereceu fecha — tudo com o filho ainda zumbi. Depois o pai
/// colhe o código certo, e a morte não é solta de novo: nem pela colheita,
/// nem pelo recolhimento da vaga.
pub(super) fn fluxo_o_zumbi_solta_a_morte_antes_da_colheita() -> Resultado {
    use super::aviso::{Avisado, abrir_avisando, com_os_avisos, numero_do_fluxo};
    use protocolo::usuario::evento::malha;
    com_os_avisos(|| {
        let (_, bia) = pessoa("bia", 317);
        let antes = crate::autorizacao::ultimo_registro();
        let pai = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let d = Avisado::lancar(bia)?;
            let r = (|| -> Resultado {
                let (desde, filho) = passo_na_malha(&pai.canal, BIFURCAR, 0, "fluxos: filho ")?;
                let filho: u64 = filho.parse().map_err(|_| "o pai nao disse o filho")?;
                dito_na_malha(desde, &format!("fluxos: sou o filho {filho}"))?;
                dito_na_malha(desde, &format!("fluxos: pronto {}", pai.endpoint))?;
                let do_filho = chamador_de(filho).ok_or("o filho nao esta vivo")?;
                // O endpoint do filho, e um fluxo da outra ponta até ele: a
                // outra ponta com o aviso, o filho sem.
                let r = fs_pedir(
                    do_filho,
                    "fabric.offer",
                    &format!(r#"{{"intent":"{INTENCAO}"}}"#),
                );
                let endpoint = fs_texto(&r, "endpoint").ok_or_else(|| {
                    crate::log_error!("teste", "{}", r);
                    "o filho nao ofereceu o endpoint dele"
                })?;
                let desde_d = crate::log::total_emitidos();
                let r = abrir_avisando(&d, &endpoint);
                let id = fs_texto(&r, "stream").ok_or_else(|| {
                    crate::log_error!("teste", "{}", r);
                    "o pedido de fluxo ao filho nao passou"
                })?;
                let r = aceitar(do_filho, &endpoint);
                if fs_texto(&r, "stream").as_deref() != Some(id.as_str()) {
                    crate::log_error!("teste", "{}", r);
                    return Err("o filho nao aceitou o fluxo");
                }
                let n = numero_do_fluxo(&id)?;
                d.esperar_aviso(desde_d, "fluxo", n, malha::GRAVAVEL)?;
                escrito(
                    &escrever(d.quem(), &id, b"em transito"),
                    11,
                    "a escrita ao filho nao entrou",
                )?;
                // O filho sai, e o pai não pergunta por ele.
                crate::fios::vigiar_a_limpeza(filho);
                let desde_d = crate::log::total_emitidos();
                encerrar_na_malha(&format!("teste-fluxos-{filho}"), SAIDA)?;
                fim_gravado(antes, &id, "o processo acabou; ida 11; volta 0; desc 11")?;
                d.esperar_aviso(desde_d, "fluxo", n, malha::FIM)?;
                let retirado = format!("endpoint:{endpoint}");
                esperar_ate(
                    || {
                        !registros_depois(antes, |e| {
                            e.metodo == "fabric.withdraw"
                                && e.recurso == retirado
                                && e.detalhe == "fechado: o processo que o abriu acabou"
                        })
                        .is_empty()
                    },
                    TETO_DA_MALHA,
                )
                .map_err(|_| "o endpoint do filho nao fechou na morte dele")?;
                recusado_com(
                    &ler(d.quem(), &id, 10),
                    "CONFLICT",
                    "o processo acabou",
                    "a outra ponta nao ouviu a morte do filho",
                )?;
                if d.avisos_depois_do_sossego(desde_d, "fluxo", n) != [malha::FIM] {
                    crate::log_error!("teste", "{:?}", d.avisos(desde_d));
                    return Err("a morte do filho avisou o fim mais de uma vez");
                }
                // Tudo isso com o filho zumbi: o pai ainda não perguntou.
                if !crate::fios::zumbi_de_teste(filho) {
                    return Err(
                        "o filho nao ficou zumbi: o caso nao viu a morte antes da colheita",
                    );
                }
                if crate::fios::limpezas_vigiadas() != 1 {
                    crate::log_error!("teste", "{}", crate::fios::limpezas_vigiadas());
                    return Err("a morte do zumbi nao foi solta uma vez");
                }
                // O pai colhe o código certo; a vaga sai, e a morte não é
                // solta de novo.
                let (_, colhido) =
                    passo_na_malha(&pai.canal, COLHER, filho as i64, "fluxos: colhi ")?;
                if colhido != format!("{filho} {SAIDA}") {
                    crate::log_error!("teste", "colhido: {}", colhido);
                    return Err("o pai nao colheu o codigo de saida do filho");
                }
                esperar_ate(|| !crate::fios::na_tabela_de_teste(filho), TETO_DA_MALHA)
                    .map_err(|_| "o filho colhido nao saiu da tabela")?;
                if crate::fios::limpezas_vigiadas() != 1 {
                    crate::log_error!("teste", "{}", crate::fios::limpezas_vigiadas());
                    return Err("o recolhimento do zumbi soltou a morte dele de novo");
                }
                Ok(())
            })();
            let fim = d.encerrar();
            r.and(fim)
        })();
        crate::fios::vigiar_a_limpeza(u64::MAX);
        encerrar_todas(r, &[&pai])
    })
}

// ---------------------------------------------------------------------------
// FS11b — a troca de imagem com a ordem das gravações nas mãos de outro fio
// ---------------------------------------------------------------------------

/// Onde está a ordem das gravações de [`OrdemPresa`].
static ORDEM_PRESA: AtomicU8 = AtomicU8::new(ORDEM_LIVRE);
const ORDEM_LIVRE: u8 = 0;
const ORDEM_NA_MAO: u8 = 1;
const ORDEM_A_SOLTAR: u8 = 2;

/// Quantas voltas o fio de [`OrdemPresa`] deu com a ordem na mão — uma por
/// vez que cedeu a CPU.
static VOLTAS_DA_ORDEM_PRESA: AtomicU64 = AtomicU64::new(0);

/// A ordem das gravações nas mãos de um fio do kernel, até a suíte soltá-la
/// — como a teriam o executor no meio de um comando, o coletor ou uma
/// gravação do journal. Largar solta: o caso que falha no meio não deixa a
/// ordem presa para os seguintes.
///
/// Enquanto ela está presa, quem espera um processo espera com
/// [`esperar_cedendo`], e não com [`esperar_ate`]: este atende os pedidos
/// dos processos, e um pedido que tomasse a ordem esperaria por ela no fio
/// da suíte — que é quem a solta.
struct OrdemPresa;

impl OrdemPresa {
    /// Um fio do kernel toma a ordem, de fora, e a segura cedendo a CPU — só
    /// no núcleo `nucleo`, ou em qualquer um.
    fn prender(nucleo: Option<usize>) -> Result<OrdemPresa, &'static str> {
        extern "C" fn segurar(_: u64) -> ! {
            crate::persistencia::em_ordem(|| {
                ORDEM_PRESA.store(ORDEM_NA_MAO, SeqCst);
                while ORDEM_PRESA.load(SeqCst) == ORDEM_NA_MAO {
                    VOLTAS_DA_ORDEM_PRESA.fetch_add(1, SeqCst);
                    crate::fios::ceder();
                }
            });
            ORDEM_PRESA.store(ORDEM_LIVRE, SeqCst);
            crate::fios::terminar()
        }
        ORDEM_PRESA.store(ORDEM_LIVRE, SeqCst);
        let criado = match nucleo {
            Some(n) => crate::fios::criar_no_nucleo("teste-ordem-presa", segurar, 0, n),
            None => crate::fios::criar("teste-ordem-presa", segurar, 0),
        };
        criado?;
        esperar_cedendo(|| ORDEM_PRESA.load(SeqCst) == ORDEM_NA_MAO, TETO_DA_MALHA)
            .map_err(|_| "o fio do kernel nao tomou a ordem das gravacoes")?;
        Ok(OrdemPresa)
    }

    /// A ordem segue presa.
    fn presa(&self) -> bool {
        ORDEM_PRESA.load(SeqCst) == ORDEM_NA_MAO
    }
}

impl Drop for OrdemPresa {
    fn drop(&mut self) {
        if ORDEM_PRESA
            .compare_exchange(ORDEM_NA_MAO, ORDEM_A_SOLTAR, SeqCst, SeqCst)
            .is_ok()
        {
            let _ = esperar_cedendo(|| ORDEM_PRESA.load(SeqCst) == ORDEM_LIVRE, TETO_DA_MALHA);
        }
    }
}

/// As trocas de imagem já feitas — ver `usuario::estatisticas_de_processo`.
fn trocas_feitas() -> u64 {
    crate::usuario::estatisticas_de_processo().1
}

/// Um registro da auditoria, com o número dele.
type Registro = (u64, politica::auditoria::Evento);

/// Os registros do `process.exec` do `ola` — a imagem da troca do `fluxos` —
/// gravados depois de `antes`: as decisões do gate, e as execuções delas —
/// as que citam a decisão no fim do detalhe.
fn registros_de_troca(antes: u64) -> (Vec<Registro>, Vec<Registro>) {
    registros_de_troca_para(
        antes,
        &format!("{}/ola", crate::usuario::DIRETORIO_DOS_COMPILADOS),
    )
}

/// [`registros_de_troca`] para outra imagem, de `caminho`.
fn registros_de_troca_para(antes: u64, caminho: &str) -> (Vec<Registro>, Vec<Registro>) {
    registros_depois(antes, |e| {
        e.metodo == "process.exec" && e.recurso == caminho
    })
    .into_iter()
    .partition(|(_, e)| !e.detalhe.contains("; decisao "))
}

/// As decisões do gate sobre o `process.exec` do `ola` gravadas depois de
/// `antes` — ver [`registros_de_troca`].
fn decisoes_de_troca(antes: u64) -> usize {
    registros_de_troca(antes).0.len()
}

/// A execução de uma decisão de troca é a de `codigo`, gravada em nome do
/// processo `fio`, com `motivo` e a citação da decisão `decisao` no fim — o
/// detalhe inteiro como a auditoria o compõe
/// (`politica::auditoria::detalhe_composto`): passando do teto do detalhe,
/// a descrição do programa encolhe primeiro — o nome sai —, depois o
/// motivo perde o fim, numa palavra inteira e com a marca do corte, e a
/// citação fica. O motivo só é cortado com a descrição toda encolhida,
/// conferido aqui sem a conta da auditoria.
fn execucao_da_troca(r: &Registro, codigo: Codigo, fio: u64, motivo: &str, decisao: u64) -> bool {
    let pelo = format!("pelo processo {fio} (");
    let citacao = format!("; decisao {decisao}");
    // O programa com que o processo foi gravado — o de antes da troca, ou o
    // que ele já adotou: quem chama confere qual.
    let Some((programa, texto)) =
        r.1.detalhe
            .strip_prefix(&pelo)
            .and_then(|resto| resto.split_once("): "))
    else {
        return false;
    };
    let esperado = politica::auditoria::detalhe_composto(
        Some(&format!("{pelo}{programa})")),
        motivo,
        &citacao,
    );
    let texto_certo = match texto.strip_suffix(&citacao) {
        Some(t) if t == motivo => true,
        Some(t) => {
            let cortado = t
                .strip_suffix(politica::auditoria::MARCA_DO_CORTE)
                .is_some_and(|t| motivo.starts_with(&format!("{t} ")));
            (cortado || t == politica::auditoria::OMITIDO) && toda_encolhida(programa)
        }
        None => false,
    };
    r.1.codigo == codigo
        && r.0 > decisao
        && r.1.detalhe == esperado
        && r.1.detalhe.len() <= politica::auditoria::MAIOR_DETALHE
        && texto_certo
}

/// Se a execução `e` foi gravada em nome de quem a decisão `d` diz: o mesmo
/// titular, a mesma sessão, o mesmo principal e o mesmo papel, e o detalhe
/// composto do `pelo` da decisão — o processo com o programa que pediu —,
/// com `motivo` e a citação de `decisao`.
fn em_nome_da_decisao(
    d: &politica::auditoria::Evento,
    e: &politica::auditoria::Evento,
    motivo: &str,
    decisao: u64,
) -> bool {
    let esperado = politica::auditoria::detalhe_composto(
        Some(&d.detalhe),
        motivo,
        &format!("; decisao {decisao}"),
    );
    d.titular == e.titular
        && d.sessao == e.sessao
        && d.sessao_de_pessoa == e.sessao_de_pessoa
        && d.agente == e.agente
        && d.chave == e.chave
        && d.papel == e.papel
        && e.detalhe == esperado
}

/// O motivo da execução de uma volta adiada da troca de quem é ponta de
/// fluxo.
const ADIADA_PELA_ORDEM: &str = "adiada: a ordem das gravacoes com outro fio";

/// Tira do começo de uma troca de imagem de quem é ponta de fluxo as voltas
/// adiadas: cada decisão, menos a última, tem exatamente uma execução, entre
/// ela e a seguinte — `CONFLICT`, adiada pela ordem com outro fio, gravada
/// em nome do processo `fio` como a decisão a diz, e citando-a
/// ([`execucao_da_troca`], [`em_nome_da_decisao`]). As decisões e as
/// execuções vêm na ordem da auditoria. Devolve quantas voltas foram
/// adiadas, a última decisão e as execuções que vêm depois dela; `None`, se
/// não é isso.
///
/// A ordem das gravações pode ir a outro fio entre a conferência do começo
/// da chamada e a tomada sem esperar, mesmo solta pela suíte: o coletor
/// roda a cada tique e a toma — as mensagens vencidas, uma vez por segundo,
/// a coordenação, a auditoria, a compactação —, e a volta que decidiu fica
/// adiada, dita pela execução dela, e a seguinte decide de novo, como o
/// cabeçalho de `usuario::executar` diz. A conta dos casos supunha que
/// ninguém a tomava depois da soltura (a CI 437).
fn tirar_as_adiadas<'r>(
    decisoes: &'r [Registro],
    execucoes: &'r [Registro],
    fio: u64,
) -> Option<(usize, &'r Registro, &'r [Registro])> {
    let (ultima, adiadas) = decisoes.split_last()?;
    let mut resto = execucoes;
    for (i, (numero, d)) in adiadas.iter().enumerate() {
        let seguinte = decisoes[i + 1].0;
        let (e, depois) = resto.split_first()?;
        let dita = e.0 < seguinte
            && execucao_da_troca(e, Codigo::Conflict, fio, ADIADA_PELA_ORDEM, *numero)
            && em_nome_da_decisao(d, &e.1, ADIADA_PELA_ORDEM, *numero);
        if !dita {
            return None;
        }
        resto = depois;
    }
    if resto.first().is_some_and(|e| e.0 < ultima.0) {
        return None;
    }
    Some((adiadas.len(), ultima, resto))
}

/// Se a descrição de programa de um registro é a que encolheu toda: o
/// nome fora e, de um código de fora da imagem, o editor também — `?
/// <resumo>` ou `? <resumo> de ?`.
fn toda_encolhida(programa: &str) -> bool {
    match programa.strip_prefix("? ") {
        Some(resto) => !resto.contains(' ') || resto.ends_with(" de ?"),
        None => false,
    }
}

/// A troca de imagem de quem não é ponta de fluxo nenhum nem dono de
/// endpoint não toma a ordem das gravações: com ela nas mãos de outro fio,
/// a troca acontece sem esperar e sem adiar — não há fim a gravar. Esperar
/// a ordem ali seria esperar dentro do handler da chamada de sistema: no
/// x86, com as interrupções mascaradas pelo `SFMask`; no ARM, na pilha de
/// exceção do núcleo, de onde não se cede a CPU. O `fluxos` oferece um
/// endpoint ao começar, e o retira antes (pela suíte, como ele): o dono de
/// endpoint troca com a ordem, desde a M-EXEC — ver o caso `exec: o dono de
/// endpoint troca com a ordem das gravacoes`.
///
/// Com um fluxo vivo entre dois outros processos, do começo ao fim: a
/// pergunta é se **este** processo é ponta de algum, e não se há fluxo na
/// máquina — e o dos outros dois segue vivo depois da troca.
pub(super) fn fluxo_a_troca_sem_fluxo_nao_espera_a_ordem() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 326);
        let a = Ponta::lancar(bia)?;
        let b = match Ponta::lancar(bia) {
            Ok(b) => b,
            Err(e) => return encerrar_todas(Err(e), &[&a]),
        };
        let r = (|| -> Resultado {
            aberto(&a, &b)?;
            let c = Ponta::lancar(bia)?;
            let retirado = fs_pedir(
                c.quem(),
                "fabric.withdraw",
                &format!(r#"{{"endpoint":"{}"}}"#, c.endpoint),
            );
            if !fs_ok(&retirado) || crate::malha::processo_tem_endpoint(c.fio()) {
                crate::log_error!("teste", "{}", retirado);
                return encerrar_todas(Err("o processo do caso nao retirou o endpoint"), &[&c]);
            }
            let trocas = trocas_feitas();
            let adiadas = crate::usuario::trocas_adiadas_de_teste();
            let presa = match OrdemPresa::prender(None) {
                Ok(p) => p,
                Err(e) => return encerrar_todas(Err(e), &[&c]),
            };
            let desde = match c.ditar(TROCAR, 0) {
                Ok(d) => d,
                Err(e) => {
                    drop(presa);
                    return encerrar_todas(Err(e), &[&c]);
                }
            };
            // A troca acontece — ou é adiada, que é o defeito — com a ordem
            // presa do começo ao fim.
            let andou = esperar_cedendo(
                || {
                    trocas_feitas() != trocas
                        || crate::usuario::trocas_adiadas_de_teste() != adiadas
                },
                TETO_DA_MALHA,
            );
            let trocou = trocas_feitas() == trocas + 1;
            let adiou = crate::usuario::trocas_adiadas_de_teste() != adiadas;
            let presa_o_tempo_todo = presa.presa();
            drop(presa);
            andou.map_err(|_| "a troca de imagem sem fluxo nao aconteceu com a ordem presa")?;
            if adiou || !trocou {
                return Err("a troca de imagem sem fluxo esperou a ordem das gravacoes");
            }
            if !presa_o_tempo_todo {
                return Err("a ordem das gravacoes nao ficou presa durante a troca");
            }
            // A imagem nova — o `ola` — roda e sai com o código dela.
            esperar_ate(
                || linhas_do_programa(desde, &format!("processo encerrou com codigo {SAIDA}")) == 1,
                TETO_DA_MALHA,
            )
            .map_err(|_| "o programa trocado nao terminou")?;
            if crate::fluxo::contagem().0 != 1 {
                return Err("a troca de quem nao e ponta mexeu no fluxo dos outros");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

/// A troca de imagem de quem é ponta de um fluxo, com a ordem das gravações
/// nas mãos de outro fio desde antes da chamada. O fim do fluxo é gravado
/// dentro da ordem, antes de a imagem nova rodar — e a chamada não espera a
/// ordem dentro do handler: confere que ela está com outro, e dá a vez e
/// roda de novo antes de decidir — nada se grava a cada volta —, com o
/// processo intacto. Solta a ordem, a primeira volta que decide ouve, uma
/// vez, que ela está com outro fio (`persistencia::com_outro_uma_vez_de_teste`)
/// — o que o coletor faz quando a toma entre a conferência do começo da
/// chamada e a tomada sem esperar —, e fica adiada, dita pela execução dela;
/// a seguinte troca: o fim `o programa mudou` gravado com a ordem na mão,
/// antes de acordar quem espera, e a outra ponta o vê (a CI 437).
pub(super) fn fluxo_a_troca_com_fluxo_e_a_ordem_com_outro() -> Resultado {
    troca_de_ponta_com_a_ordem_presa(327, Presa::Antes)
}

/// A ordem das gravações tomada por outro fio **depois** de a troca de quem
/// é ponta de fluxo conferir que ela estava livre — no meio da chamada,
/// decidida e com a imagem preparada, antes do ponto sem volta; a janela,
/// aberta por uma pausa da suíte. A ordem tomada sem esperar ouve que ela
/// está com outro: a chamada larga a imagem preparada — o processo segue o
/// que era, ponta do fluxo —, grava a execução da decisão que tinha tomado
/// — adiada —, dá a vez e roda de novo, e até a ordem ser solta não decide
/// mais nada. Solta, a troca acontece, decidida de novo, com o fim do fluxo
/// gravado na ordem.
pub(super) fn fluxo_a_troca_com_a_ordem_tomada_no_meio() -> Resultado {
    if super::outro_nucleo().is_none() {
        crate::log_info!(
            "teste",
            "um nucleo so: a pausa no handler precisa de outro nucleo"
        );
        return Ok(());
    }
    troca_de_ponta_com_a_ordem_presa(328, Presa::NoMeio)
}

/// A troca adiada não segura o núcleo de interrupções mascaradas: o processo
/// sozinho num núcleo, dando a vez e rodando de novo sem ninguém a quem dar
/// — o fio que segura a ordem está no da suíte —, e o pulso daquele núcleo
/// anda com o relógio. No x86 a chamada repete dentro do despacho, que roda
/// mascarado; é a janela de cada volta que deixa o timer entrar.
pub(super) fn fluxo_a_troca_adiada_abre_a_janela_das_interrupcoes() -> Resultado {
    if super::outro_nucleo().is_none() {
        crate::log_info!(
            "teste",
            "um nucleo so: nao ha nucleo para o processo ficar sozinho"
        );
        return Ok(());
    }
    troca_de_ponta_com_a_ordem_presa(329, Presa::NucleoSozinho)
}

/// A troca adiada dá a vez: o processo e o fio que segura a ordem presos ao
/// mesmo núcleo, e a troca não adia muito mais vezes do que o outro fio
/// anda — cada volta dela cede a ele. No ARM, a vez é a cessão que a
/// chamada pede ao voltar; sem ela, o `svc` se repetiria até o relógio
/// tirar o processo.
pub(super) fn fluxo_a_troca_adiada_da_a_vez_a_quem_tem_a_ordem() -> Resultado {
    if super::outro_nucleo().is_none() {
        crate::log_info!(
            "teste",
            "um nucleo so: o mesmo nucleo do processo e o da suite"
        );
        return Ok(());
    }
    troca_de_ponta_com_a_ordem_presa(330, Presa::MesmoNucleo)
}

/// Como a ordem das gravações fica presa na troca de quem é ponta de fluxo.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Presa {
    /// Por um fio do kernel em qualquer núcleo, antes da chamada.
    Antes,
    /// Por outro fio, no meio da chamada — ver
    /// [`crate::usuario::pausa_da_troca_de_teste`].
    NoMeio,
    /// Antes da chamada, por um fio no núcleo da suíte, com o processo
    /// sozinho noutro: o pulso desse outro, enquanto a troca adia.
    NucleoSozinho,
    /// Antes da chamada, por um fio no mesmo núcleo do processo: a vez que a
    /// troca dá.
    MesmoNucleo,
}

/// Quantos tiques do relógio a suíte mede o pulso do núcleo do processo que
/// adia — ver [`pulso_com_a_troca_adiada`].
const JANELA_DO_PULSO: u64 = 30;

/// Quantas voltas do fio que segura a ordem a suíte conta — ver
/// [`vez_com_a_troca_adiada`].
const VOLTAS_CONTADAS: u64 = 20;

/// O pulso do núcleo `nucleo`, onde o processo que adia a troca está
/// sozinho, anda com o relógio enquanto ele adia: pelo menos metade dos
/// tiques do relógio, como os núcleos secundários em
/// "smp: o relogio anda uma vez por tique".
fn pulso_com_a_troca_adiada(nucleo: usize, trocas: u64) -> Resultado {
    let adiadas = crate::usuario::trocas_adiadas_de_teste();
    let pulso = super::tiques_do_nucleo(nucleo);
    let relogio = crate::tempo::ticks();
    let _ = esperar_cedendo(
        || crate::tempo::ticks() >= relogio + JANELA_DO_PULSO,
        JANELA_DO_PULSO * 4,
    );
    let andou = super::tiques_do_nucleo(nucleo) - pulso;
    let relogio = crate::tempo::ticks() - relogio;
    let adiou = crate::usuario::trocas_adiadas_de_teste() - adiadas;
    if trocas_feitas() != trocas || adiou == 0 {
        return Err("a troca nao ficou adiando enquanto o pulso era medido");
    }
    crate::log_info!(
        "teste",
        "o nucleo {} contou {} tiques em {} do relogio, com {} trocas adiadas",
        nucleo,
        andou,
        relogio,
        adiou
    );
    if andou * 2 < relogio {
        return Err("o nucleo da troca adiada parou de atender interrupcoes");
    }
    Ok(())
}

/// Com o processo e o fio que segura a ordem no mesmo núcleo, a troca adia
/// no máximo duas vezes por volta do outro fio — e mais quatro, as das
/// pontas da medida.
fn vez_com_a_troca_adiada(trocas: u64) -> Resultado {
    let voltas = VOLTAS_DA_ORDEM_PRESA.load(SeqCst);
    let adiadas = crate::usuario::trocas_adiadas_de_teste();
    let andou = esperar_cedendo(
        || VOLTAS_DA_ORDEM_PRESA.load(SeqCst) >= voltas + VOLTAS_CONTADAS,
        TETO_DA_MALHA,
    );
    let voltas = VOLTAS_DA_ORDEM_PRESA.load(SeqCst) - voltas;
    let adiou = crate::usuario::trocas_adiadas_de_teste() - adiadas;
    andou.map_err(|_| "o fio que segura a ordem nao andou no nucleo do processo")?;
    if trocas_feitas() != trocas || adiou == 0 {
        return Err("a troca nao ficou adiando enquanto a vez era contada");
    }
    crate::log_info!(
        "teste",
        "{} trocas adiadas em {} voltas do fio da ordem",
        adiou,
        voltas
    );
    if adiou > 2 * voltas + 4 {
        return Err("a troca adiada nao deu a vez a quem tem a ordem");
    }
    Ok(())
}

/// Os casos da troca de quem é ponta de fluxo com a ordem das gravações
/// presa por outro fio — ver [`Presa`].
fn troca_de_ponta_com_a_ordem_presa(terminal: u16, modo: Presa) -> Resultado {
    use crate::persistencia::vez_de_compactar_de_teste as compactar;
    use crate::usuario::pausa_da_troca_de_teste as pausa;
    use crate::usuario::programa::carga_de_teste as carga;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", terminal);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let c = Ponta::lancar(bia)?;
            let id = match aberto(&a, &c) {
                Ok(id) => id,
                Err(e) => return encerrar_todas(Err(e), &[&c]),
            };
            let Some(n) = crate::fluxo::numero_de_teste(&id) else {
                return encerrar_todas(Err("o id do fluxo nao e deste boot"), &[&c]);
            };
            crate::fluxo::conferir_o_fim_na_cadeia_de_teste(n);
            // Com que mão a troca carrega a imagem nova, e se chega à vez de
            // compactar — a de quem toma a ordem de fora, que ela não é.
            carga::vigiar(c.fio());
            compactar::vigiar(c.fio());
            let trocas = trocas_feitas();
            let desde_o_pedido = crate::autorizacao::ultimo_registro();
            // O núcleo do processo, e o do fio que segura a ordem.
            let (do_processo, da_ordem) = match modo {
                Presa::Antes => (None, None),
                Presa::NoMeio => (super::outro_nucleo(), None),
                Presa::NucleoSozinho => (super::outro_nucleo(), Some(crate::nucleos::atual())),
                Presa::MesmoNucleo => (super::outro_nucleo(), super::outro_nucleo()),
            };
            if let Some(nucleo) = do_processo
                && !crate::fios::fixar(c.fio(), Some(nucleo))
            {
                return encerrar_todas(Err("o processo nao foi preso a outro nucleo"), &[&c]);
            }
            let (desde, presa) = if modo == Presa::NoMeio {
                // A pausa gira dentro do handler, com as interrupções
                // mascaradas: o processo para num núcleo que não é o da
                // suíte. Este fio é o do boot, preso ao núcleo dos
                // dispositivos; o processo escalonado ali e parado não
                // deixaria a suíte voltar para soltá-lo — nem o relógio
                // andar.
                pausa::armar(c.fio());
                let desde = match c.ditar(TROCAR, 0) {
                    Ok(d) => d,
                    Err(e) => {
                        pausa::soltar();
                        return encerrar_todas(Err(e), &[&c]);
                    }
                };
                // A chamada confere — a ordem livre —, decide, prepara a
                // imagem e para antes de tomá-la; e a ordem vai para outro.
                let presa = match esperar_cedendo(pausa::parada, TETO_DA_MALHA) {
                    Ok(()) => OrdemPresa::prender(None),
                    Err(_) => Err("a troca de quem e ponta nao parou antes do ponto sem volta"),
                };
                pausa::soltar();
                (desde, presa?)
            } else {
                let presa = match OrdemPresa::prender(da_ordem) {
                    Ok(p) => p,
                    Err(e) => return encerrar_todas(Err(e), &[&c]),
                };
                match c.ditar(TROCAR, 0) {
                    Ok(desde) => (desde, presa),
                    Err(e) => {
                        drop(presa);
                        return encerrar_todas(Err(e), &[&c]);
                    }
                }
            };
            // A chamada dá a vez e roda de novo — mais de uma vez, com a
            // ordem ainda presa —, ou troca, que é o defeito.
            let adiadas = crate::usuario::trocas_adiadas_de_teste();
            let andou = esperar_cedendo(
                || {
                    trocas_feitas() != trocas
                        || crate::usuario::trocas_adiadas_de_teste() >= adiadas + 2
                },
                TETO_DA_MALHA,
            );
            // E, enquanto adia, o que cada modo mede.
            let medido = match (modo, do_processo) {
                (Presa::NucleoSozinho, Some(nucleo)) if andou.is_ok() => {
                    pulso_com_a_troca_adiada(nucleo, trocas)
                }
                (Presa::MesmoNucleo, _) if andou.is_ok() => vez_com_a_troca_adiada(trocas),
                _ => Ok(()),
            };
            let trocou_com_a_ordem_presa = trocas_feitas() != trocas;
            let vivo_com_a_ordem_presa = crate::fluxo::contagem().0 == 1;
            let o_mesmo_programa =
                crate::fios::processo(c.fio()).map(|(_, p)| p) == Some(c.p.programa);
            let decidiu_com_a_ordem_presa = decisoes_de_troca(desde_o_pedido);
            let presa_o_tempo_todo = presa.presa();
            // No modo `Antes`, a primeira volta depois da soltura ouve, uma
            // vez, que a ordem está com outro fio — o que o coletor faz quando
            // a toma entre a conferência do começo da chamada e a tomada sem
            // esperar (a CI 437). Com a ordem presa, as voltas param na
            // conferência de antes do gate e não pedem a ordem: o sinal fica
            // para a volta que decide depois da soltura.
            if modo == Presa::Antes {
                crate::persistencia::com_outro_uma_vez_de_teste(c.fio());
            }
            drop(presa);
            if trocou_com_a_ordem_presa && vivo_com_a_ordem_presa {
                return Err("a imagem nova rodou com o fluxo da anterior vivo");
            }
            if trocou_com_a_ordem_presa {
                return Err("a troca de quem e ponta de fluxo nao esperou a ordem");
            }
            andou.map_err(|_| "a troca com a ordem presa nao deu a vez nem trocou")?;
            medido?;
            if !vivo_com_a_ordem_presa || !o_mesmo_programa {
                return Err("a troca que esperava a ordem nao deixou o processo intacto");
            }
            // A volta que parou no meio já tinha decidido; nenhuma outra
            // decide enquanto a ordem está com o outro.
            let decididas = usize::from(modo == Presa::NoMeio);
            if decidiu_com_a_ordem_presa != decididas {
                crate::log_error!(
                    "teste",
                    "{} decisoes de troca com a ordem presa; esperava {}",
                    decidiu_com_a_ordem_presa,
                    decididas
                );
                return Err("a troca que esperava a ordem decidiu e gravou a cada volta");
            }
            if !presa_o_tempo_todo {
                return Err("a ordem das gravacoes nao ficou presa durante a espera");
            }
            // Solta a ordem: a troca acontece, e o fim vem com ela.
            esperar_ate(|| trocas_feitas() == trocas + 1, TETO_DA_MALHA)
                .map_err(|_| "solta a ordem, a troca nao aconteceu")?;
            if modo == Presa::Antes && crate::persistencia::desarmar_com_outro_de_teste() {
                return Err("a troca depois da soltura nao pediu a ordem sem esperar");
            }
            if crate::fluxo::contagem().0 != 0 {
                return Err("a imagem nova rodou com o fluxo da anterior vivo");
            }
            fim_gravado(antes, &id, "o programa mudou; ida 0; volta 0; desc 0")?;
            if crate::fluxo::fim_gravado_na_ordem_de_teste() != Some(true) {
                return Err("o fim da troca nao foi gravado com a ordem na mao");
            }
            if crate::fluxo::troca_com_a_ordem_trazida_de_teste() != Some(true) {
                return Err("o fim da troca nao veio com a ordem trazida de fora");
            }
            if crate::fluxo::fim_na_cadeia_ao_acordar_de_teste() != Some(true) {
                return Err("quem esperava o fluxo acordou antes do fim na cadeia");
            }
            // Só o ponto sem volta e o fim dos fluxos com a ordem na mão: o
            // resto da carga vem com ela solta, e a troca não chega à vez de
            // compactar.
            if carga::com_a_ordem() != Some(false) {
                return Err("a troca carregou a imagem nova com a ordem das gravacoes na mao");
            }
            if compactar::chegou() {
                return Err("a troca de imagem chegou a vez de compactar dentro do handler");
            }
            // A troca que aconteceu passou pelo gate — de novo, a que parou
            // no meio. E toda decisão termina dita: a da troca, sem
            // execução; cada uma de antes, pela execução dela, adiada — a que
            // parou no meio (`NoMeio`), a que ouviu o sinal da suíte depois
            // da soltura (`Antes`), e qualquer outra que achou a ordem, já
            // solta, com o coletor (a CI 437; ver [`tirar_as_adiadas`]).
            let (decisoes, execucoes) = registros_de_troca(desde_o_pedido);
            if decisoes.len() <= decididas {
                return Err("a troca de imagem nao passou pelo gate");
            }
            let minimo = if modo == Presa::Antes { 1 } else { decididas };
            let adiadas = match tirar_as_adiadas(&decisoes, &execucoes, c.fio()) {
                Some((adiadas, _, [])) if adiadas >= minimo => Some(adiadas),
                _ => None,
            };
            let Some(adiadas) = adiadas else {
                crate::log_error!(
                    "teste",
                    "decisoes: {:?}; execucoes: {:?}",
                    decisoes,
                    execucoes
                );
                return Err("a decisao adiada no meio nao tem a execucao que a cita");
            };
            crate::log_info!("teste", "{} voltas adiadas antes da troca", adiadas);
            esperar_ate(
                || linhas_do_programa(desde, &format!("processo encerrou com codigo {SAIDA}")) == 1,
                TETO_DA_MALHA,
            )
            .map_err(|_| "o programa trocado nao terminou")?;
            if estado(a.quem(), &id).1.as_deref() != Some("o programa mudou") {
                return Err("quem ficou nao viu a troca de imagem");
            }
            Ok(())
        })();
        pausa::soltar();
        carga::esquecer();
        compactar::esquecer();
        crate::persistencia::desarmar_com_outro_de_teste();
        crate::fluxo::desarmar_de_teste();
        encerrar_todas(r, &[&a])
    })
}

/// A volta "no meio" da troca de quem é ponta de fluxo, também com um
/// núcleo só — o F5 do adversário do AE-1. A ordem tomada sem esperar ouve,
/// uma vez, que está com outro fio (`persistencia::com_outro_uma_vez_de_teste`)
/// — depois de a chamada conferir que ela estava livre, decidir e preparar a
/// imagem —: a chamada larga a imagem preparada, e o processo segue o que
/// era, ponta do fluxo; grava a execução da decisão que tinha tomado —
/// adiada, `CONFLICT`, em nome de quem o gate decidiu —, dá a vez e roda de
/// novo: decide outra vez, e troca, com o fim do fluxo gravado na ordem. Se
/// o coletor tomar a ordem no meio da volta seguinte, ela fica adiada
/// também, dita do mesmo jeito (a CI 437). O caso da ordem tomada no meio
/// por outro fio precisa de outro núcleo; este não.
pub(super) fn fluxo_a_troca_ouve_a_ordem_com_outro_no_meio() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 338);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let c = Ponta::lancar(bia)?;
            let r = (|| -> Resultado {
                let id = aberto(&a, &c)?;
                let n =
                    crate::fluxo::numero_de_teste(&id).ok_or("o id do fluxo nao e deste boot")?;
                crate::fluxo::conferir_o_fim_na_cadeia_de_teste(n);
                let trocas = trocas_feitas();
                let adiadas = crate::usuario::trocas_adiadas_de_teste();
                let desde_o_pedido = crate::autorizacao::ultimo_registro();
                crate::persistencia::com_outro_uma_vez_de_teste(c.fio());
                let desde = c.ditar(TROCAR, 0)?;
                let trocou = esperar_ate(|| trocas_feitas() == trocas + 1, TETO_DA_MALHA);
                let ainda_armado = crate::persistencia::desarmar_com_outro_de_teste();
                trocou.map_err(|_| "a troca que ouviu a ordem com outro nao aconteceu depois")?;
                if ainda_armado {
                    return Err("a troca de quem e ponta nao pediu a ordem sem esperar");
                }
                if crate::usuario::trocas_adiadas_de_teste() == adiadas {
                    return Err("a troca que ouviu a ordem com outro nao deu a vez");
                }
                if crate::fluxo::contagem().0 != 0 {
                    return Err("a imagem nova rodou com o fluxo da anterior vivo");
                }
                fim_gravado(antes, &id, "o programa mudou; ida 0; volta 0; desc 0")?;
                if crate::fluxo::fim_gravado_na_ordem_de_teste() != Some(true) {
                    return Err("o fim da troca nao foi gravado com a ordem na mao");
                }
                if crate::fluxo::troca_com_a_ordem_trazida_de_teste() != Some(true) {
                    return Err("o fim da troca nao veio com a ordem trazida de fora");
                }
                // A volta do meio decidiu e gravou a execução adiada que cita
                // a decisão, em nome dela; a seguinte decidiu de novo e
                // trocou, sem execução — ou foi adiada também, se o coletor
                // tomou a ordem no meio dela, e disse isso (a CI 437).
                let (decisoes, execucoes) = registros_de_troca(desde_o_pedido);
                let dita = matches!(
                    tirar_as_adiadas(&decisoes, &execucoes, c.fio()),
                    Some((adiadas, _, [])) if adiadas >= 1
                );
                if !dita {
                    crate::log_error!(
                        "teste",
                        "decisoes {:?}; execucoes {:?}",
                        decisoes,
                        execucoes
                    );
                    return Err("a volta do meio nao tem a execucao adiada que cita a decisao");
                }
                esperar_ate(
                    || {
                        linhas_do_programa(desde, &format!("processo encerrou com codigo {SAIDA}"))
                            == 1
                    },
                    TETO_DA_MALHA,
                )
                .map_err(|_| "o programa trocado nao terminou")?;
                if estado(a.quem(), &id).1.as_deref() != Some("o programa mudou") {
                    return Err("quem ficou nao viu a troca de imagem");
                }
                Ok(())
            })();
            crate::persistencia::desarmar_com_outro_de_teste();
            // O processo só segue o `fluxos` se o caso falhou antes da troca.
            let vivo = crate::fios::processo(c.fio()).map(|(_, p)| p) == Some(c.p.programa);
            if vivo { encerrar_todas(r, &[&c]) } else { r }
        })();
        crate::fluxo::desarmar_de_teste();
        encerrar_todas(r, &[&a])
    })
}

/// Os fios do caso que mede a troca sob escritas sem parar: o processo que
/// escreve, o que lê e o fluxo de cada um.
static ESCRITORES: crate::trava::Mutex<Vec<(u64, u64, String)>> =
    crate::trava::Mutex::new(Vec::new());
/// Os escritores param.
static PARAR_DE_ESCREVER: AtomicBool = AtomicBool::new(false);
/// Quantas escritas e leituras passaram.
static OPERACOES: AtomicU64 = AtomicU64::new(0);
/// Quantos escritores acabaram.
static ESCRITORES_FORA: AtomicUsize = AtomicUsize::new(0);

/// Um fio que escreve e lê sem parar nos fluxos de [`ESCRITORES`], um de
/// cada vez, como as duas pontas de cada um — cada operação uma decisão do
/// gate, que toma a ordem das gravações —, até a suíte mandar parar ou uma
/// ponta acabar. Um fio só, como o executor, que atende os pedidos dos
/// programas um de cada vez.
extern "C" fn escritor_sem_parar(_: u64) -> ! {
    let pares = crate::arch::sem_interrupcoes(|| ESCRITORES.lock().clone());
    'escrevendo: while !PARAR_DE_ESCREVER.load(SeqCst) {
        for (escreve, le, id) in &pares {
            let (Some(escreve), Some(le)) = (chamador_de(*escreve), chamador_de(*le)) else {
                break 'escrevendo;
            };
            if fs_ok(&escrever(escreve, id, &[0x5a; 2048])) {
                OPERACOES.fetch_add(1, SeqCst);
            }
            if fs_ok(&ler(le, id, 2048)) {
                OPERACOES.fetch_add(1, SeqCst);
            }
        }
    }
    ESCRITORES_FORA.fetch_add(1, SeqCst);
    crate::fios::terminar()
}

/// A troca do `fluxos` para o programa grande — o `b` do passo [`TROCAR`].
const PARA_O_GRANDE: i64 = 1;

/// O que uma troca medida deu: quanto tempo levou, quantas voltas deu, e
/// as decisões e as execuções dela na auditoria.
struct TrocaMedida {
    ms: u64,
    voltas: u64,
    decisoes: Vec<Registro>,
    execucoes: Vec<Registro>,
}

/// A troca do `fluxos` de `p` para o programa grande, medida. `Err` se ela
/// não aconteceu.
fn trocar_para_o_grande(p: &Ponta, caminho: &str) -> Result<TrocaMedida, &'static str> {
    let trocas = trocas_feitas();
    let adiadas = crate::usuario::trocas_adiadas_de_teste();
    let desde = crate::autorizacao::ultimo_registro();
    let comeco = crate::tempo::uptime_ms();
    p.ditar(TROCAR, PARA_O_GRANDE)?;
    let trocou = esperar_cedendo(|| trocas_feitas() != trocas, TETO_DA_MALHA);
    let ms = crate::tempo::uptime_ms() - comeco;
    let voltas = crate::usuario::trocas_adiadas_de_teste() - adiadas;
    trocou.map_err(|_| "a troca para o programa grande nao aconteceu")?;
    let (decisoes, execucoes) = registros_depois(desde, |e| {
        e.metodo == "process.exec" && e.recurso == caminho
    })
    .into_iter()
    .partition(|(_, e)| !e.detalhe.contains("; decisao "));
    Ok(TrocaMedida {
        ms,
        voltas,
        decisoes,
        execucoes,
    })
}

/// A medida do F3 do adversário do AE-1: a troca de imagem de quem é ponta
/// de fluxo para um programa grande — o `livro`, uns 850 KiB no x86, lidos
/// do disco —, primeiro sozinha, a referência, e depois com três outros
/// processos escrevendo e lendo sem parar nos fluxos deles — cada operação
/// uma decisão do gate, com a ordem das gravações, pedidas por um fio do
/// kernel como os processos, uma de cada vez, como o executor as atenderia.
/// A espera da ordem não tem fila: a troca que a acha com outro dá a vez e
/// roda de novo, antes do gate (nada decide nem grava) ou no meio (a
/// decisão e a execução dela, adiada). O caso diz no log, para as duas: o
/// tempo até a troca, as voltas antes do gate e no meio, os registros da
/// troca, as operações dos escritores e a auditoria perdida — as lacunas
/// do journal —; e confere o que a ordem garante: a troca acontece, cada
/// volta no meio grava dois registros — a decisão e a execução adiada que a
/// cita —, e nada da auditoria se perde. Com o journal drenando, como fora
/// da suíte (ver `com_o_journal_drenando`): com a gravação periódica
/// pausada, que é o padrão da suíte, o anel transbordava entre duas
/// gravações pedidas, e a lacuna contava como perdido o que o coletor teria
/// gravado.
pub(super) fn fluxo_a_troca_grande_com_escritas_sem_parar() -> Resultado {
    const PONTAS: usize = 3;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 339);
        let mut pontas = Vec::new();
        for _ in 0..PONTAS + 3 {
            match Ponta::lancar(bia) {
                Ok(p) => pontas.push(p),
                Err(e) => {
                    let todas: Vec<&Ponta> = pontas.iter().collect();
                    return encerrar_todas(Err(e), &todas);
                }
            }
        }
        PARAR_DE_ESCREVER.store(false, SeqCst);
        OPERACOES.store(0, SeqCst);
        ESCRITORES_FORA.store(0, SeqCst);
        let mut lancados = 0;
        let r = (|| -> Resultado {
            let (sozinha, p, q, escritores) = (&pontas[0], &pontas[1], &pontas[2], &pontas[3..]);
            // As duas que trocam são pontas: a da referência com a outra,
            // e a outra com quem lê.
            aberto(sozinha, p)?;
            aberto(p, q)?;
            let mut pares = Vec::new();
            for w in escritores {
                pares.push((w.fio(), q.fio(), aberto(w, q)?));
            }
            let caminho = format!("{}/livro", crate::usuario::DIRETORIO_DOS_COMPILADOS);
            // Com o journal drenando a auditoria, como fora da suíte: a
            // suíte pausa a gravação periódica (ver
            // `persistencia::pausar_a_auditoria_de_teste`), e sem ela o anel
            // transborda entre duas gravações pedidas — o que a conta da
            // lacuna diria perdido, e não é a troca nem a ordem. Drenando, o
            // coletor grava a auditoria com a ordem, como sempre, e disputa
            // a vez com a troca e com os escritores.
            super::com_o_journal_drenando(|_| -> Resultado {
                let perdida = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst);
                // A referência: sozinha.
                let TrocaMedida {
                    ms,
                    voltas,
                    decisoes,
                    execucoes,
                } = trocar_para_o_grande(sozinha, &caminho)?;
                crate::log_info!(
                    "teste",
                    "a troca grande sozinha: {} ms; {} voltas, {} no meio; {} decisoes e {} execucoes da troca",
                    ms,
                    voltas,
                    execucoes.len(),
                    decisoes.len(),
                    execucoes.len()
                );
                crate::arch::sem_interrupcoes(|| *ESCRITORES.lock() = pares);
                crate::fios::criar("teste-escritor", escritor_sem_parar, 0)?;
                lancados += 1;
                esperar_cedendo(|| OPERACOES.load(SeqCst) >= 64, TETO_DA_MALHA)
                    .map_err(|_| "os escritores nao escreveram")?;
                // Só os escritores, por um tempo — a auditoria que eles perdem
                // sozinhos, sem a troca.
                let so_escritores = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst);
                let operacoes = OPERACOES.load(SeqCst);
                let comeco = crate::tempo::uptime_ms();
                let _ = esperar_cedendo(|| false, 300);
                let _ = crate::persistencia::gravar_auditoria();
                crate::log_info!(
                    "teste",
                    "so os escritores: {} ms; {} operacoes; {} registros perdidos",
                    crate::tempo::uptime_ms() - comeco,
                    OPERACOES.load(SeqCst) - operacoes,
                    crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) - so_escritores
                );
                let na_troca = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst);
                let operacoes = OPERACOES.load(SeqCst);
                let trocou = trocar_para_o_grande(p, &caminho);
                let operacoes = OPERACOES.load(SeqCst) - operacoes;
                let perdidas_na_troca = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) - na_troca;
                PARAR_DE_ESCREVER.store(true, SeqCst);
                esperar_cedendo(|| ESCRITORES_FORA.load(SeqCst) == lancados, TETO_DA_MALHA)
                    .map_err(|_| "os escritores nao pararam")?;
                // A auditoria da janela vai ao journal, e a que não chegou a ele
                // é a lacuna.
                let _ = crate::persistencia::gravar_auditoria();
                let perdidas = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) - perdida;
                let TrocaMedida {
                    ms,
                    voltas,
                    decisoes,
                    execucoes,
                } = trocou?;
                let no_meio = execucoes.len() as u64;
                crate::log_info!(
                    "teste",
                    "a troca grande com {} pontas escrevendo: {} ms; {} voltas, {} antes do gate e {} no meio; {} decisoes e {} execucoes da troca; {} operacoes dos escritores; {} registros perdidos durante ela, {} no caso todo",
                    PONTAS,
                    ms,
                    voltas,
                    voltas.saturating_sub(no_meio),
                    no_meio,
                    decisoes.len(),
                    execucoes.len(),
                    operacoes,
                    perdidas_na_troca,
                    perdidas
                );
                if decisoes.len() as u64 != no_meio + 1 {
                    return Err(
                        "a troca grande nao teve uma decisao por volta no meio, e a da troca",
                    );
                }
                let citadas = matches!(
                    tirar_as_adiadas(&decisoes, &execucoes, p.fio()),
                    Some((_, _, []))
                );
                if !citadas {
                    crate::log_error!("teste", "execucoes {:?}", execucoes);
                    return Err(
                        "uma volta no meio nao gravou a execucao adiada que cita a decisao",
                    );
                }
                if perdidas != 0 {
                    return Err("a troca grande sob escritas sem parar perdeu auditoria");
                }
                Ok(())
            })
        })();
        PARAR_DE_ESCREVER.store(true, SeqCst);
        let _ = esperar_cedendo(|| ESCRITORES_FORA.load(SeqCst) == lancados, TETO_DA_MALHA);
        // Os processos que trocaram rodam o programa grande: a suíte os
        // encerra.
        for p in &pontas[..2] {
            if crate::fios::processo(p.fio()).is_some_and(|(_, pr)| pr != p.p.programa) {
                let _ = crate::fios::pedir_termino(p.fio());
                let _ = esperar_cedendo(|| crate::fios::processo(p.fio()).is_none(), TETO_DA_MALHA);
            }
        }
        let vivas: Vec<&Ponta> = pontas
            .iter()
            .filter(|x| crate::fios::processo(x.fio()).map(|(_, pr)| pr) == Some(x.p.programa))
            .collect();
        encerrar_todas(r, &vivas)
    })
}

/// A troca de imagem de quem é ponta de fluxo que falha antes do ponto sem
/// volta — a preparação da imagem nova falha depois da conferência dela,
/// como falharia o espaço novo sem memória — não encerra nada: o processo
/// recebe o erro, `SEM_MEMORIA`, e segue o que era, ponta do fluxo, que
/// continua passando bytes; nenhum fim é gravado. E a decisão do gate, já
/// gravada, termina dita: a execução dela, `ERROR`, com o motivo e a
/// citação. A imagem que o validador recusa é recusada antes, na
/// conferência, com `PROGRAMA_DESCONHECIDO` (o #471, no lote A4): ver
/// [`fluxo_a_troca_para_a_imagem_que_nao_se_confere_ouve_programa_desconhecido`].
pub(super) fn fluxo_a_troca_que_falha_antes_do_ponto_sem_volta() -> Resultado {
    use crate::usuario::falha_da_troca_de_teste::{self as falha, Etapa};
    troca_de_ponta_que_falha_intacta(
        331,
        |fio| falha::armar(fio, Etapa::Preparacao),
        protocolo::usuario::erro::SEM_MEMORIA,
        falha::PREPARACAO,
    )
}

/// A troca de imagem de quem é ponta de fluxo cujo arquivo não se lê — o
/// gate deixou o caminho, e a leitura falha, como falharia o dispositivo que
/// recusa — é como a que falha antes do ponto sem volta: o processo recebe
/// o erro (`PROGRAMA_DESCONHECIDO`) e segue o que era, o fluxo continua, e
/// nenhum fim é gravado. A decisão do gate termina dita: a execução dela,
/// `ERROR`, com o motivo da leitura e a citação — o motivo do dispositivo é
/// longo: acima do teto, o nome do programa sai da descrição antes, o
/// motivo perde só o que ainda não cabe, e a citação fica inteira no fim.
pub(super) fn fluxo_a_troca_cujo_arquivo_nao_se_le() -> Resultado {
    use crate::usuario::falha_da_troca_de_teste as falha;
    troca_de_ponta_que_falha_intacta(
        332,
        |fio| falha::armar_leitura(fio, falha::LEITURA),
        protocolo::usuario::erro::PROGRAMA_DESCONHECIDO,
        falha::LEITURA.motivo(),
    )
}

/// A troca de imagem de quem é ponta de fluxo cujo arquivo não cabe agora
/// no heap — o gate deixou o caminho, e a leitura falha sem um pedaço livre
/// do tamanho do arquivo — é como a cujo arquivo não se lê, e o processo
/// ouve o erro da falta de heap, `SEM_MEMORIA`: ler de novo depois pode dar
/// certo, e `PROGRAMA_DESCONHECIDO` diria que o programa não existe. A
/// execução da decisão leva o motivo da leitura.
pub(super) fn fluxo_a_troca_cujo_arquivo_nao_cabe_no_heap() -> Resultado {
    use crate::usuario::falha_da_troca_de_teste as falha;
    troca_de_ponta_que_falha_intacta(
        334,
        |fio| falha::armar_leitura(fio, crate::vfs::Erro::SemMemoria),
        protocolo::usuario::erro::SEM_MEMORIA,
        crate::vfs::Erro::SemMemoria.motivo(),
    )
}

/// O #471, no lote A4: a troca de imagem de quem é ponta de fluxo para uma
/// imagem que não se confere — o que não é ELF, o `ola` com o manifesto
/// que não se lê, os dois selados pelo editor do caso no armazém, onde o
/// `fluxos` procura o código selado — é recusada antes do ponto sem volta,
/// e o processo ouve `PROGRAMA_DESCONHECIDO`: a imagem não é um programa
/// que este processador carregue, e tentar de novo não adianta. Antes, toda
/// falha do primeiro passo da carga devolvia `SEM_MEMORIA`. O resto é o de
/// sempre: o processo segue o que era, o fluxo continua, nenhum fim, e a
/// decisão do gate termina dita — a execução dela, `ERROR`, com o motivo do
/// carregador. E a memória que falta no espaço novo — a falha armada da
/// preparação, depois da conferência — continua `SEM_MEMORIA`.
///
/// Cada troca com o seu registro de editores: o fim dos casos da malha lê a
/// política do disco de novo, e a do caso sairia com ele.
pub(super) fn fluxo_a_troca_para_a_imagem_que_nao_se_confere_ouve_programa_desconhecido()
-> Resultado {
    use crate::usuario::falha_da_troca_de_teste::{self as falha, Etapa};
    use protocolo::usuario::erro;
    let nao_elf = [b'x'; 80];
    let manifesto_estragado = {
        let ola = crate::testes::ola_da_imagem()?;
        let inicio = {
            let elf = crate::usuario::elf::validar(&ola)?;
            let texto = elf.manifesto().ok_or("o ola nao tem manifesto")?;
            texto.as_ptr() as usize - ola.as_ptr() as usize
        };
        let mut estragado = ola.clone();
        estragado[inicio] ^= 0x20;
        estragado
    };
    let imagens: [(&[u8], &str, u16); 2] = [
        (&nao_elf, "nao e um ELF64 little-endian", 337),
        (
            &manifesto_estragado,
            politica::manifesto::Erro::Cabecalho.motivo(),
            345,
        ),
    ];
    for (bytes, motivo, terminal) in imagens {
        crate::testes::com_editores_do_caso(|| {
            crate::testes::gravar_codigo(
                troca::SELADO,
                &sigilo::codigo::selar(bytes, &crate::testes::EDITOR_DO_CASO.0),
            )?;
            troca_de_ponta_que_falha_intacta_para(
                terminal,
                (troca::PARA_O_SELADO, troca::SELADO),
                |_| {},
                erro::PROGRAMA_DESCONHECIDO,
                motivo,
            )
        })?;
    }
    // A memória que falta, depois da conferência: `SEM_MEMORIA`, como
    // sempre.
    troca_de_ponta_que_falha_intacta(
        346,
        |fio| falha::armar(fio, Etapa::Preparacao),
        erro::SEM_MEMORIA,
        falha::PREPARACAO,
    )
}

/// A troca de imagem de quem é ponta de fluxo que falha onde `armar` a
/// armou, sem chegar ao ponto sem volta: o processo recebe `devolvido` e
/// segue o que era, ponta do fluxo, que continua passando bytes; nenhum fim
/// é gravado; e a decisão do gate tem uma execução, `ERROR`, que a cita com
/// `motivo`. Para o `ola` da imagem; para outra, ver
/// [`troca_de_ponta_que_falha_intacta_para`].
fn troca_de_ponta_que_falha_intacta(
    terminal: u16,
    armar: impl Fn(u64),
    devolvido: i64,
    motivo: &str,
) -> Resultado {
    let ola = format!("{}/ola", crate::usuario::DIRETORIO_DOS_COMPILADOS);
    troca_de_ponta_que_falha_intacta_para(terminal, (0, &ola), armar, devolvido, motivo)
}

/// [`troca_de_ponta_que_falha_intacta`] para outra imagem: o `b` do passo
/// [`TROCAR`] que o `fluxos` troca por ela, e o caminho dela, como o gate o
/// decide.
fn troca_de_ponta_que_falha_intacta_para(
    terminal: u16,
    (passo, caminho): (i64, &str),
    armar: impl Fn(u64),
    devolvido: i64,
    motivo: &str,
) -> Resultado {
    use crate::usuario::falha_da_troca_de_teste as falha;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", terminal);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let c = Ponta::lancar(bia)?;
            let r = (|| -> Resultado {
                let id = aberto(&a, &c)?;
                let trocas = trocas_feitas();
                let desde_o_pedido = crate::autorizacao::ultimo_registro();
                armar(c.fio());
                let desde = c.ditar(TROCAR, passo)?;
                let devolveu = dito_na_malha(desde, "fluxos: trocar devolveu ")?;
                if devolveu != format!("{devolvido}") {
                    crate::log_error!("teste", "trocar devolveu {}", devolveu);
                    return Err("a troca que falhou antes do ponto sem volta nao devolveu o erro");
                }
                if trocas_feitas() != trocas
                    || crate::fios::processo(c.fio()).map(|(_, p)| p) != Some(c.p.programa)
                {
                    return Err("a troca que falhou antes do ponto sem volta trocou a imagem");
                }
                if crate::fluxo::contagem().0 != 1 || !crate::fluxo::processo_e_ponta(c.fio()) {
                    return Err("a troca que falhou antes do ponto sem volta encerrou o fluxo");
                }
                let recurso = format!("fluxo:{id}");
                if !registros_depois(antes, |e| e.metodo == "stream.end" && e.recurso == recurso)
                    .is_empty()
                {
                    return Err("a troca que falhou antes do ponto sem volta gravou um fim");
                }
                // A decisão, e a execução dela que a cita.
                let (decisoes, execucoes) = registros_de_troca_para(desde_o_pedido, caminho);
                let dita = match (decisoes.as_slice(), execucoes.as_slice()) {
                    ([(decisao, d)], [execucao]) => {
                        d.codigo == Codigo::Allow
                            && execucao_da_troca(execucao, Codigo::Error, c.fio(), motivo, *decisao)
                    }
                    _ => false,
                };
                if !dita {
                    crate::log_error!(
                        "teste",
                        "decisoes {:?}; execucoes {:?}",
                        decisoes,
                        execucoes
                    );
                    return Err("a decisao da troca que falhou nao tem a execucao que a cita");
                }
                // O fluxo segue passando bytes, nos dois sentidos.
                escrito(
                    &escrever(c.quem(), &id, b"depois"),
                    6,
                    "o fluxo parou com a troca que falhou",
                )?;
                ler_e_conferir(
                    a.quem(),
                    &id,
                    10,
                    b"depois",
                    false,
                    "o fluxo perdeu bytes com a troca que falhou",
                )
            })();
            falha::desarmar();
            encerrar_todas(r, &[&c])
        })();
        encerrar_todas(r, &[&a])
    })
}

/// A execução de uma decisão de troca vai em nome de quem o gate decidiu,
/// como a de um comando — o F2 do adversário do AE-1: a pessoa que sai
/// entre a decisão e a gravação não faz a execução sair anônima. A leitura
/// armada falha depois da decisão, e a sessão da pessoa acaba ali, antes de
/// a execução ser gravada: o `person.logout` fica entre as duas, e a
/// execução tem o titular, a sessão, a pessoa e o papel da decisão, e o
/// processo com o programa que pediu. O processo ouve o erro da leitura.
pub(super) fn fluxo_a_execucao_da_troca_vai_em_nome_da_decisao() -> Resultado {
    use crate::usuario::falha_da_troca_de_teste as falha;
    com_os_fluxos(|| {
        let (sessao, bia) = pessoa("bia", 336);
        let c = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let desde_o_pedido = crate::autorizacao::ultimo_registro();
            falha::armar_leitura(c.fio(), falha::LEITURA);
            falha::acabar_a_sessao_no_meio(sessao);
            let desde = c.ditar(TROCAR, 0)?;
            let devolveu = dito_na_malha(desde, "fluxos: trocar devolveu ")?;
            if devolveu != format!("{}", protocolo::usuario::erro::PROGRAMA_DESCONHECIDO) {
                crate::log_error!("teste", "trocar devolveu {}", devolveu);
                return Err("a troca com a leitura armada nao devolveu o erro da leitura");
            }
            let (decisoes, execucoes) = registros_de_troca(desde_o_pedido);
            let saidas = registros_depois(desde_o_pedido, |e| e.metodo == "person.logout");
            let ([(decisao, d)], [execucao], [(saiu, _)]) =
                (decisoes.as_slice(), execucoes.as_slice(), saidas.as_slice())
            else {
                crate::log_error!(
                    "teste",
                    "decisoes {:?}; execucoes {:?}; saidas {:?}",
                    decisoes,
                    execucoes,
                    saidas
                );
                return Err("a troca nao teve uma decisao, uma saida da pessoa e uma execucao");
            };
            if !(decisao < saiu && *saiu < execucao.0) {
                return Err("a sessao nao acabou entre a decisao e a execucao");
            }
            if d.codigo != Codigo::Allow || d.titular != politica::auditoria::Titular::Pessoa {
                crate::log_error!("teste", "{:?}", d);
                return Err("a decisao da troca nao foi a da pessoa");
            }
            let motivo = falha::LEITURA.motivo();
            if !execucao_da_troca(execucao, Codigo::Error, c.fio(), motivo, *decisao)
                || !em_nome_da_decisao(d, &execucao.1, motivo, *decisao)
            {
                crate::log_error!("teste", "decisao {:?}; execucao {:?}", d, execucao);
                return Err("a execucao da troca nao foi gravada em nome de quem o gate decidiu");
            }
            Ok(())
        })();
        falha::desarmar();
        encerrar_todas(r, &[&c])
    })
}

/// A troca de imagem de quem é ponta de fluxo que falha **depois** do ponto
/// sem volta — a imagem nova não se mapeia, como na falta de memória ao
/// mapear os segmentos, com o que era da anterior já fora — não tem para
/// onde voltar: o processo acaba, com `SEM_MEMORIA`, sem ouvir o retorno da
/// chamada. O fluxo já tinha acabado na troca, com `o programa mudou` —
/// gravado dentro da ordem das gravações, trazida de fora pela troca, antes
/// de acordar quem espera, como na troca que dá certo —, e a morte não o
/// acaba de novo. A decisão do gate termina dita: a execução dela, `ERROR`,
/// com o motivo e a citação, gravada em nome de quem o gate decidiu — o
/// titular e o principal da decisão, e o processo com o programa que pediu,
/// o `fluxos`: o `ola`, adotado na troca, não rodou uma instrução (o F2 do
/// adversário do AE-1). Antes dela pode haver voltas adiadas — o coletor
/// com a ordem entre a conferência e a tomada —, cada uma dita pela execução
/// dela (a CI 437).
pub(super) fn fluxo_a_troca_que_falha_depois_do_ponto_sem_volta() -> Resultado {
    use crate::usuario::falha_da_troca_de_teste::{self as falha, Etapa};
    use protocolo::usuario::erro;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 333);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let c = Ponta::lancar(bia)?;
            let r = (|| -> Resultado {
                let id = aberto(&a, &c)?;
                let n =
                    crate::fluxo::numero_de_teste(&id).ok_or("o id do fluxo nao e deste boot")?;
                crate::fluxo::conferir_o_fim_na_cadeia_de_teste(n);
                let desde_o_pedido = crate::autorizacao::ultimo_registro();
                falha::armar(c.fio(), Etapa::Mapeamento);
                let desde = c.ditar(TROCAR, 0)?;
                // O processo acaba pelo `sair` da troca, com o erro — e não
                // volta ao programa que chamou, nem morre de uma falha.
                esperar_ate(
                    || {
                        linhas_do_programa(
                            desde,
                            &format!("processo encerrou com codigo {}", erro::SEM_MEMORIA),
                        ) == 1
                    },
                    TETO_DA_MALHA,
                )
                .map_err(
                    |_| "a troca que falhou depois do ponto sem volta nao encerrou o processo",
                )?;
                esperar_ate(|| crate::fios::processo(c.fio()).is_none(), TETO_DA_MALHA)
                    .map_err(|_| "o processo da troca que falhou depois do ponto sem volta vive")?;
                if linhas_que_comecam(desde, "fluxos: trocar devolveu ") != 0 {
                    return Err("a troca que falhou depois do ponto sem volta voltou ao programa");
                }
                // O fluxo acabou na troca — uma vez, com `o programa mudou` —,
                // dentro da ordem, e quem ficou vê o motivo.
                fim_gravado(antes, &id, "o programa mudou; ida 0; volta 0; desc 0")?;
                let recurso = format!("fluxo:{id}");
                let fins =
                    registros_depois(antes, |e| e.metodo == "stream.end" && e.recurso == recurso);
                if fins.len() != 1 || crate::fluxo::contagem().0 != 0 {
                    crate::log_error!("teste", "fins: {:?}", fins);
                    return Err(
                        "o fluxo da troca que falhou depois do ponto sem volta acabou de novo",
                    );
                }
                if crate::fluxo::fim_gravado_na_ordem_de_teste() != Some(true) {
                    return Err("o fim da troca que falhou nao foi gravado com a ordem na mao");
                }
                if crate::fluxo::troca_com_a_ordem_trazida_de_teste() != Some(true) {
                    return Err("o fim da troca que falhou nao veio com a ordem trazida de fora");
                }
                if crate::fluxo::fim_na_cadeia_ao_acordar_de_teste() != Some(true) {
                    return Err("quem esperava o fluxo acordou antes do fim na cadeia");
                }
                if estado(a.quem(), &id).1.as_deref() != Some("o programa mudou") {
                    return Err("quem ficou nao viu a troca de imagem que falhou");
                }
                // A decisão e a execução dela que a cita, as duas em nome do
                // programa que pediu e do mesmo principal — depois das voltas
                // adiadas, se o coletor tomou a ordem antes da tomada sem
                // esperar, cada uma dita (a CI 437).
                let (decisoes, execucoes) = registros_de_troca(desde_o_pedido);
                let dita = match tirar_as_adiadas(&decisoes, &execucoes, c.fio()) {
                    Some((_, (decisao, d), [execucao])) => {
                        crate::log_info!(
                            "teste",
                            "decisao {}: {}; execucao {}: {}",
                            decisao,
                            d.detalhe,
                            execucao.0,
                            execucao.1.detalhe
                        );
                        d.codigo == Codigo::Allow
                            && d.detalhe.starts_with(&format!(
                                "pelo processo {} ({})",
                                c.fio(),
                                c.p.programa.descricao()
                            ))
                            && execucao_da_troca(
                                execucao,
                                Codigo::Error,
                                c.fio(),
                                falha::MAPEAMENTO,
                                *decisao,
                            )
                            && em_nome_da_decisao(d, &execucao.1, falha::MAPEAMENTO, *decisao)
                    }
                    _ => false,
                };
                if !dita {
                    crate::log_error!(
                        "teste",
                        "decisoes {:?}; execucoes {:?}",
                        decisoes,
                        execucoes
                    );
                    return Err("a decisao da troca que falhou nao tem a execucao que a cita");
                }
                Ok(())
            })();
            falha::desarmar();
            // O processo só segue vivo — o mesmo programa — se o caso falhou
            // antes de ele acabar.
            let vivo = crate::fios::processo(c.fio()).map(|(_, p)| p) == Some(c.p.programa);
            if vivo { encerrar_todas(r, &[&c]) } else { r }
        })();
        crate::fluxo::desarmar_de_teste();
        encerrar_todas(r, &[&a])
    })
}

// ---------------------------------------------------------------------------
// FS12 — a revogação e a política nova
// ---------------------------------------------------------------------------

/// O fluxo nunca é autorização permanente: a pessoa revogada e a chave
/// revogada levam os fluxos — abertos e pedidos — na hora, gravados com o
/// motivo; e a política nova vale na decisão seguinte: a escrita que ela
/// recusa encerra o fluxo, e a leitura recusada pela intenção que saiu
/// também.
pub(super) fn fluxo_a_revogacao_e_a_politica_nova() -> Resultado {
    const SEMENTE: [u8; 32] = [0x7f; 32];
    com_os_fluxos(|| {
        let antes = crate::autorizacao::ultimo_registro();
        // A pessoa revogada.
        let (sessao, edu) = pessoa("edu", 316);
        let id_edu = pessoa_da_sessao(sessao)?;
        let a = Ponta::lancar(edu)?;
        let b = Ponta::lancar(edu)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            let pendente = pedido(a.quem(), &b)?;
            crate::pessoas::revogar_pessoa(id_edu).map_err(|_| "a pessoa nao foi revogada")?;
            nada_vivo("a pessoa revogada deixou um fluxo")?;
            fim_gravado(antes, &id, "revogado; ida 0; volta 0; desc 0")?;
            fim_gravado(antes, &pendente, "revogado; ida 0; volta 0; desc 0")
        })();
        encerrar_todas(r, &[&a, &b])?;
        // A chave do agente revogada.
        let chave = sigilo::publica_de(&SEMENTE);
        crate::identidade::registrar_agente_de_teste(chave, "fluxo-k", "operador");
        let agente = Autoridade::Sessao {
            sessao: 3,
            chave: Some(chave),
        };
        let a = Ponta::lancar(agente)?;
        let b = Ponta::lancar(agente)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            escrito(
                &escrever(a.quem(), &id, b"ate aqui"),
                8,
                "a escrita do agente nao entrou",
            )?;
            crate::identidade::revogar(&chave).map_err(|_| "a chave nao foi revogada")?;
            nada_vivo("a chave revogada deixou um fluxo")?;
            fim_gravado(antes, &id, "revogado; ida 8; volta 0; desc 8")?;
            if decisao_do_envelope(&ler(b.quem(), &id, 10)) == "ALLOW" {
                return Err("o processo da chave revogada ainda leu");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&a, &b])?;
        // A política nova, no meio de um fluxo aberto.
        let (_, bia) = pessoa("bia", 317);
        let antes_da_politica = crate::autorizacao::com_politica(|p| p.clone());
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            escrito(
                &escrever(a.quem(), &id, b"antes"),
                5,
                "a escrita de antes nao entrou",
            )?;
            politica_sem("fabric.stream");
            let r = escrever(a.quem(), &id, b"depois");
            crate::autorizacao::restaurar_politica(antes_da_politica.clone());
            recusado(
                &r,
                "DENY_PERMISSION",
                "a politica nova nao recusou a escrita",
            )?;
            nada_vivo("a escrita recusada pela politica deixou o fluxo vivo")?;
            fim_gravado_com(antes, &id, "DENY_PERMISSION: ")?;
            let r = ler(b.quem(), &id, 10);
            if desfecho_na_malha(&r) != "CONFLICT"
                || !fs_texto(&r, "error").is_some_and(|m| m.starts_with("DENY_PERMISSION"))
            {
                crate::log_error!("teste", "{}", r);
                return Err("a outra ponta nao viu o fim pela politica");
            }
            // A intenção que sai da política: a leitura recusada encerra.
            let id = aberto(&a, &b)?;
            let sem_a_intencao = politica_trocada(&[(
                "recurso operador fabric.stream intencao:imagem.compartilhar intencao:pdf.anotar",
                "recurso operador fabric.stream intencao:pdf.anotar",
            )])?;
            crate::autorizacao::restaurar_politica(sem_a_intencao);
            let r = ler(b.quem(), &id, 10);
            crate::autorizacao::restaurar_politica(antes_da_politica.clone());
            recusado(&r, "DENY_RESOURCE", "a intencao fora da politica foi lida")?;
            nada_vivo("a leitura recusada pela intencao deixou o fluxo vivo")?;
            fim_gravado_com(antes, &id, "DENY_RESOURCE: ")
        })();
        crate::autorizacao::restaurar_politica(antes_da_politica);
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS13 — o desligamento
// ---------------------------------------------------------------------------

/// Com o reinício a caminho, nada abre nem é aceito — `CONFLICT`, com o
/// motivo —, os vivos e os pedidos acabam com `desligando`, gravados, e a
/// espera de quem lia acaba com eles. O reinício chega ao fim.
pub(super) fn fluxo_o_desligamento() -> Resultado {
    use crate::rede::espera::Desfecho;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 318);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let c = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            let pendente = pedido(c.quem(), &b)?;
            let Err(espera) = crate::nativo::responder_suspensivel_de_teste(
                b.quem(),
                &pedido_rpc(
                    "stream.read",
                    &format!(r#"{{"stream":"{id}","wait":5000}}"#),
                ),
            ) else {
                return Err("o leitor sem nada nao esperou");
            };
            let _ = crate::energia::executada_de_teste();
            // O fio da energia fica parado antes de parar as gravações até
            // a suíte soltar: o que se pede não depende do meio segundo.
            let segura = crate::energia::Segura::de_teste();
            let r = fs_pedir(sistema_aqui(), "system.reboot", "{}");
            if fs_texto(&r, "state").as_deref() != Some("rebooting") {
                crate::log_error!("teste", "{}", r);
                return Err("o reinicio nao foi pedido");
            }
            let motivo = "a maquina esta reiniciando ou desligando";
            let abrir_agora = abrir(a.quem(), &b.endpoint);
            let aceitar_agora = aceitar(b.quem(), &b.endpoint);
            let feitos = esperar_ate(|| crate::fluxo::contagem() == (0, 0), 600);
            let acabou = espera.conferir(None);
            drop(espera);
            drop(segura);
            let entregue = energia_entregue();
            recusado_com(
                &abrir_agora,
                "CONFLICT",
                motivo,
                "com a maquina indo, um fluxo abriu",
            )?;
            recusado_com(
                &aceitar_agora,
                "CONFLICT",
                motivo,
                "com a maquina indo, um fluxo foi aceito",
            )?;
            feitos.map_err(|_| "com a maquina indo, um fluxo ficou vivo")?;
            if acabou != Some(Desfecho::Sumiu) {
                return Err("a espera do leitor nao acabou com o desligamento");
            }
            fim_gravado(antes, &id, "desligando; ida 0; volta 0; desc 0")?;
            fim_gravado(antes, &pendente, "desligando; ida 0; volta 0; desc 0")?;
            if entregue != Some(crate::energia::Acao::Reiniciar) {
                return Err("o reinicio nao chegou ao fim");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&a, &b, &c])
    })
}

// ---------------------------------------------------------------------------
// FS14 — a inatividade
// ---------------------------------------------------------------------------

/// O fluxo aberto em que nada anda acaba `ocioso` no prazo da
/// inatividade — e não antes —, com o que estava no buffer descartado e
/// contado; um dado que anda adia o prazo.
pub(super) fn fluxo_a_inatividade() -> Resultado {
    use politica::fluxo::OCIOSO_MS;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 319);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            escrito(&escrever(a.quem(), &id, b"x"), 1, "a escrita nao entrou")?;
            let agora = crate::tempo::uptime_ms();
            crate::fluxo::vencer_de_teste(agora + OCIOSO_MS - 2_000);
            if crate::fluxo::contagem() != (1, 0) {
                return Err("o fluxo acabou ocioso antes do prazo");
            }
            crate::fluxo::vencer_de_teste(agora + OCIOSO_MS + 2_000);
            nada_vivo("o fluxo parado nao acabou ocioso")?;
            fim_gravado(antes, &id, "ocioso; ida 1; volta 0; desc 1")?;
            if estado(b.quem(), &id) != (Some("closed".into()), Some("ocioso".into())) {
                return Err("a ponta nao viu o fim pela inatividade");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS15 — a auditoria e a proveniência
// ---------------------------------------------------------------------------

/// Cada passo de um fluxo é uma decisão gravada, com o processo e o
/// programa que pediu; a execução do pedido e do aceite grava o id, o
/// endpoint e a intenção; o fim é gravado em nome do kernel, com o motivo
/// e as contas. Nenhum registro carrega o conteúdo, e tudo cabe no teto do
/// recurso e do detalhe.
pub(super) fn fluxo_a_auditoria_sem_o_conteudo() -> Resultado {
    use politica::auditoria::MAIOR_DETALHE;
    const SEGREDO: &[u8] = b"conteudo-do-fluxo-que-nao-vai-para-a-auditoria";
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 320);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let id = aberto(&a, &b)?;
            let n = SEGREDO.len() as u64;
            escrito(&escrever(a.quem(), &id, SEGREDO), n, "a escrita nao entrou")?;
            ler_e_conferir(
                b.quem(),
                &id,
                100,
                SEGREDO,
                false,
                "a leitura nao trouxe a escrita",
            )?;
            feito(
                &sobre(a.quem(), "stream.finish", &id),
                "quem abriu nao terminou",
            )?;
            feito(
                &sobre(b.quem(), "stream.finish", &id),
                "quem aceitou nao terminou",
            )?;
            ler_e_conferir(b.quem(), &id, 100, b"", true, "o fim da ida nao veio")?;
            ler_e_conferir(a.quem(), &id, 100, b"", true, "o fim da volta nao veio")?;
            fim_gravado(antes, &id, &format!("concluido; ida {n}; volta 0; desc 0"))?;
            let fluxo = format!("fluxo:{id}");
            let intencao = format!("intencao:{INTENCAO}");
            let execucao = format!("{fluxo} ; endpoint:{} ; {intencao}", b.endpoint);
            let pelo = |p: &Ponta| {
                format!(
                    "pelo processo {} (fluxos {}",
                    p.fio(),
                    p.p.comeco_do_resumo()
                )
            };
            let decisao = |metodo: &str, p: &Ponta| {
                gravado_na_malha(antes, metodo, &intencao, Codigo::Allow, &pelo(p))
            };
            let gravados = [
                decisao("stream.open", &a),
                gravado_na_malha(
                    antes,
                    "stream.open",
                    &execucao,
                    Codigo::Allow,
                    "pedido; politica ",
                ),
                decisao("stream.accept", &b),
                gravado_na_malha(
                    antes,
                    "stream.accept",
                    &execucao,
                    Codigo::Allow,
                    "aberto; versao 2",
                ),
                decisao("stream.write", &a),
                decisao("stream.read", &b),
                decisao("stream.finish", &a),
                decisao("stream.finish", &b),
            ];
            if let Some(i) = gravados.iter().position(|g| !g) {
                crate::log_error!("teste", "registro {} nao achado", i);
                return Err("um passo do fluxo nao foi gravado com o processo e o programa");
            }
            if !nada_gravado_com(antes, "conteudo-do-fluxo") {
                return Err("o conteudo do fluxo foi para a auditoria");
            }
            let fora_do_teto = registros_depois(antes, |e| {
                e.metodo.starts_with("stream.")
                    && (e.detalhe.len() > MAIOR_DETALHE
                        || e.recurso.len() > crate::autorizacao::MAIOR_RECURSO)
            });
            if !fora_do_teto.is_empty() {
                crate::log_error!("teste", "{:?}", fora_do_teto);
                return Err("um registro do fluxo passou do teto");
            }
            // A execução do pedido traz a versão da política com que foi
            // decidido, e a da decisão.
            let pedido = registros_depois(antes, |e| {
                e.metodo == "stream.open" && e.recurso == execucao
            });
            match pedido.as_slice() {
                [(_, e)] if e.detalhe.contains("; decisao ") => Ok(()),
                _ => {
                    crate::log_error!("teste", "{:?}", pedido);
                    Err("a execucao do pedido nao foi gravada uma vez, com a decisao")
                }
            }
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS16 — os bytes não autorizam
// ---------------------------------------------------------------------------

/// Apaga `caminho` do armazém, se ele está lá — o que um caso antes deixou.
fn apagar_do_armazem(caminho: &str) -> Resultado {
    let v = versao_no_armazem(caminho);
    if v == 0 {
        return Ok(());
    }
    let r = fs_pedir(
        sistema_no_armazem(7_911_999),
        "fs.delete",
        &format!(r#"{{"path":"{caminho}","expect_version":{v}}}"#),
    );
    if !fs_ok(&r) {
        crate::log_error!("teste", "{}", r);
        return Err("o caso nao apagou o arquivo de antes");
    }
    Ok(())
}

/// O que se lê de um fluxo é entrada, e não autoridade: quem aceitou grava
/// o que leu pelo papel dele — no armazém compartilhado, sim; fora dele,
/// `DENY_RESOURCE`; sem `fs.write` na política, `DENY_PERMISSION` —, e a
/// gravação é decisão dele, gravada em nome dele.
pub(super) fn fluxo_os_bytes_nao_autorizam() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 321);
        let antes = crate::autorizacao::ultimo_registro();
        let antes_da_politica = crate::autorizacao::com_politica(|p| p.clone());
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let caminho = format!("/armazem/compartilhado/fluxo-{}", b.fio());
        let r = (|| -> Resultado {
            // O armazém não cria pai de passagem: numa suíte filtrada, o
            // compartilhado ainda pode não existir.
            diretorios_acima(&caminho)?;
            apagar_do_armazem(&caminho)?;
            let h = resumo((0..4096).map(padrao));
            let rodada = |fora: i64| -> Result<String, &'static str> {
                let desde = b.ditar(RECEBER, fora)?;
                a.ditar(MANDAR, 4)?;
                let gravar = dito_na_malha(desde, "fluxos: gravar ")?;
                let mandei = dito_na_malha(desde, "fluxos: mandei ")?;
                if mandei != format!("4096 voltou 4096 {h:016x}") {
                    crate::log_error!("teste", "{}", mandei);
                    return Err("o fluxo da rodada nao ida e volta inteiro");
                }
                Ok(gravar)
            };
            if rodada(1)? != "DENY_RESOURCE" {
                return Err("o que se leu de um fluxo gravou fora do papel de quem leu");
            }
            if rodada(0)? != "ALLOW" {
                return Err("quem leu nao gravou pelo papel dele");
            }
            let gravado = registros_depois(antes, |e| {
                e.metodo == "fs.write" && e.recurso == caminho && e.codigo == Codigo::Allow
            });
            // A decisão do gate e a execução que a cita — as duas em nome de
            // quem leu, e de mais ninguém. A execução passa do teto do
            // detalhe com a decisão de cinco dígitos: a descrição do programa
            // encolhe — o nome sai, o resumo fica — e o texto vai inteiro.
            let dele = format!(
                "pelo processo {} (fluxos {})",
                b.fio(),
                b.p.comeco_do_resumo()
            );
            let abreviado = format!("pelo processo {} (? {})", b.fio(), b.p.comeco_do_resumo());
            let certo = match gravado.as_slice() {
                [(decisao, d), (_, x)] => {
                    d.detalhe.starts_with(&dele)
                        && !d.detalhe.contains("decisao ")
                        && (x.detalhe.starts_with(&dele) || x.detalhe.starts_with(&abreviado))
                        && x.detalhe.ends_with(&format!("; decisao {decisao}"))
                }
                _ => false,
            };
            if !certo {
                crate::log_error!("teste", "{:?}", gravado);
                return Err("a gravacao nao foi decisao de quem leu, gravada em nome dele");
            }
            politica_sem("fs.write");
            let sem = rodada(0);
            crate::autorizacao::restaurar_politica(antes_da_politica.clone());
            if sem? != "DENY_PERMISSION" {
                return Err("sem fs.write, o que se leu de um fluxo foi gravado");
            }
            Ok(())
        })();
        crate::autorizacao::restaurar_politica(antes_da_politica);
        let apagado = apagar_do_armazem(&caminho);
        encerrar_todas(r, &[&a, &b]).and(apagado)
    })
}

// ---------------------------------------------------------------------------
// FS17 — as corridas
// ---------------------------------------------------------------------------

/// O processo cujo fim o gancho de teste simula.
static ACABAR: AtomicU64 = AtomicU64::new(0);

/// O gancho: o canal do processo [`ACABAR`] acaba — como no fim dele —,
/// dentro da ordem, uma vez.
fn acabar_no_meio() {
    crate::malha::canal_acabou(politica::mensagens::Canal::Processo(ACABAR.load(SeqCst)));
    crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
}

/// A chave que o gancho de teste revoga.
const SEMENTE_DA_CORRIDA: [u8; 32] = [0x7e; 32];

/// O gancho: a chave [`SEMENTE_DA_CORRIDA`] revogada, uma vez.
fn revogar_no_meio() {
    let _ = crate::identidade::revogar(&sigilo::publica_de(&SEMENTE_DA_CORRIDA));
    crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
}

/// As corridas com a ordem na mão — o gancho roda entre a decisão do gate
/// e a mudança na tabela:
///
/// - abrir × retirar: o endpoint some no meio da abertura, e ela é a
///   recusa de um endpoint que não existe, sem pedido nenhum;
/// - aceitar × morte: quem abriu acaba no meio do aceite, e o pedido acaba
///   com ele — o aceite não abre nada;
/// - aceitar × revogação: a chave dos dois revogada no meio do aceite — ele
///   é recusado, e o pedido acaba `revogado`;
/// - escrever × política, e ler × política: a política nova no meio; a
///   reconfirmação recusa, e o fluxo acaba como na recusa do gate.
pub(super) fn fluxo_corridas_no_meio() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 322);
        let antes = crate::autorizacao::ultimo_registro();
        let antes_da_politica = crate::autorizacao::com_politica(|p| p.clone());
        // abrir × retirar.
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            ACABAR.store(b.fio(), SeqCst);
            crate::autorizacao::antes_da_reconfirmacao_de_teste(Some(acabar_no_meio));
            let r = abrir(a.quem(), &b.endpoint);
            crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
            if decisao_do_envelope(&r) != "ALLOW" || desfecho_na_malha(&r) != "DENY_RESOURCE" {
                crate::log_error!("teste", "{}", r);
                return Err("a abertura contra o endpoint que sumiu no meio nao foi recusada");
            }
            if crate::fluxo::contagem() != (0, 0) {
                return Err("a abertura contra o endpoint que sumiu deixou um pedido");
            }
            // aceitar × morte de quem abriu.
            let c = Ponta::lancar(bia)?;
            let r = (|| -> Resultado {
                let id = pedido(a.quem(), &c)?;
                ACABAR.store(a.fio(), SeqCst);
                crate::autorizacao::antes_da_reconfirmacao_de_teste(Some(acabar_no_meio));
                let r = aceitar(c.quem(), &c.endpoint);
                crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
                if !fs_ok(&r) || !r.contains(r#""stream":null"#) {
                    crate::log_error!("teste", "{}", r);
                    return Err("o aceite abriu o pedido de quem acabou no meio");
                }
                fim_gravado(antes, &id, "o processo acabou; ida 0; volta 0; desc 0")
            })();
            encerrar_todas(r, &[&c])
        })();
        encerrar_todas(r, &[&a, &b])?;
        // aceitar × revogação.
        let chave = sigilo::publica_de(&SEMENTE_DA_CORRIDA);
        crate::identidade::registrar_agente_de_teste(chave, "fluxo-corrida", "operador");
        let agente = Autoridade::Sessao {
            sessao: 3,
            chave: Some(chave),
        };
        let a = Ponta::lancar(agente)?;
        let b = Ponta::lancar(agente)?;
        let r = (|| -> Resultado {
            let id = pedido(a.quem(), &b)?;
            crate::autorizacao::antes_da_reconfirmacao_de_teste(Some(revogar_no_meio));
            let r = aceitar(b.quem(), &b.endpoint);
            crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
            if decisao_do_envelope(&r) != "ALLOW" || fs_ok(&r) {
                crate::log_error!("teste", "{}", r);
                return Err("o aceite passou com a chave revogada no meio");
            }
            nada_vivo("o pedido da chave revogada no meio ficou vivo")?;
            fim_gravado(antes, &id, "revogado; ida 0; volta 0; desc 0")
        })();
        encerrar_todas(r, &[&a, &b])?;
        // escrever × política, ler × política.
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            for ler_no_meio in [false, true] {
                let id = aberto(&a, &b)?;
                escrito(
                    &escrever(a.quem(), &id, b"antes"),
                    5,
                    "a escrita de antes nao entrou",
                )?;
                crate::autorizacao::antes_da_reconfirmacao_de_teste(Some(sem_fluxo_no_meio));
                let r = if ler_no_meio {
                    ler(b.quem(), &id, 10)
                } else {
                    escrever(a.quem(), &id, b"no meio")
                };
                crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
                crate::autorizacao::restaurar_politica(antes_da_politica.clone());
                if decisao_do_envelope(&r) != "ALLOW" || desfecho_na_malha(&r) != "DENY_PERMISSION"
                {
                    crate::log_error!("teste", "{}", r);
                    return Err("a politica mudada no meio nao recusou o plano de dados");
                }
                nada_vivo("a recusa da reconfirmacao deixou o fluxo vivo")?;
                fim_gravado_com(antes, &id, "DENY_PERMISSION: ")?;
                let gravado = format!("fluxo:{id}");
                let contas =
                    registros_depois(antes, |e| e.metodo == "stream.end" && e.recurso == gravado);
                if !contas
                    .iter()
                    .any(|(_, e)| e.detalhe.ends_with("; ida 5; volta 0; desc 5"))
                {
                    crate::log_error!("teste", "{:?}", contas);
                    return Err("a recusa no meio executou a operacao");
                }
            }
            Ok(())
        })();
        crate::autorizacao::antes_da_reconfirmacao_de_teste(None);
        crate::autorizacao::restaurar_politica(antes_da_politica);
        encerrar_todas(r, &[&a, &b])
    })
}

/// O id do fluxo das corridas com fios, e os fios das duas pontas.
static ID_DA_CORRIDA: crate::trava::Mutex<String> = crate::trava::Mutex::new(String::new());
static FIO_A: AtomicU64 = AtomicU64::new(0);
static FIO_B: AtomicU64 = AtomicU64::new(0);
/// O que o fio da corrida viu no fim: 1 a recusa esperada, 2 outra coisa.
static VISTO: AtomicU64 = AtomicU64::new(0);
/// Quantos bytes passaram, e quantos fios acabaram.
static PASSOU: AtomicU64 = AtomicU64::new(0);
static PRONTOS: AtomicUsize = AtomicUsize::new(0);
/// A largada dos fios que correm juntos.
static LARGADA: AtomicBool = AtomicBool::new(false);

fn id_da_corrida() -> String {
    crate::arch::sem_interrupcoes(|| ID_DA_CORRIDA.lock().clone())
}

/// Um fio que escreve no fluxo da corrida até a escrita ser recusada.
extern "C" fn escritor_da_corrida(_: u64) -> ! {
    let id = id_da_corrida();
    if let Some(quem) = chamador_de(FIO_A.load(SeqCst)) {
        for _ in 0..4096 {
            let r = escrever(quem, &id, &[0x33; 512]);
            if fs_ok(&r) {
                PASSOU.fetch_add(fs_numero(&r, "written").unwrap_or(0), SeqCst);
            } else if desfecho_na_malha(&r) == "RATE_LIMIT" {
                // A ficha é passageira: tenta de novo.
            } else {
                let esperado = fs_texto(&r, "error").as_deref() == Some("fechado pela ponta");
                VISTO.store(if esperado { 1 } else { 2 }, SeqCst);
                if !esperado {
                    crate::log_error!("teste", "{}", r);
                }
                break;
            }
            crate::fios::ceder();
        }
    }
    PRONTOS.fetch_add(1, SeqCst);
    crate::fios::terminar()
}

/// Um fio que lê o fluxo da corrida até a leitura ser recusada.
extern "C" fn leitor_da_corrida(_: u64) -> ! {
    let id = id_da_corrida();
    if let Some(quem) = chamador_de(FIO_B.load(SeqCst)) {
        for _ in 0..4096 {
            let r = ler(quem, &id, 512);
            if let Some((d, _)) = lidos(&r) {
                PASSOU.fetch_add(d.len() as u64, SeqCst);
            } else if desfecho_na_malha(&r) == "RATE_LIMIT" {
                // A ficha é passageira: tenta de novo.
            } else {
                let esperado = fs_texto(&r, "error").as_deref() == Some("o processo acabou");
                VISTO.store(if esperado { 1 } else { 2 }, SeqCst);
                if !esperado {
                    crate::log_error!("teste", "{}", r);
                }
                break;
            }
            crate::fios::ceder();
        }
    }
    PRONTOS.fetch_add(1, SeqCst);
    crate::fios::terminar()
}

/// Um fio que fecha o fluxo da corrida, pela ponta `qual`, na largada.
extern "C" fn fechador_da_corrida(qual: u64) -> ! {
    let id = id_da_corrida();
    let fio = if qual == 0 {
        FIO_A.load(SeqCst)
    } else {
        FIO_B.load(SeqCst)
    };
    while !LARGADA.load(SeqCst) {
        core::hint::spin_loop();
    }
    if let Some(quem) = chamador_de(fio) {
        let r = sobre(quem, "stream.close", &id);
        if fs_ok(&r) {
            PASSOU.fetch_add(1, SeqCst);
        } else {
            crate::log_error!("teste", "{}", r);
        }
    }
    PRONTOS.fetch_add(1, SeqCst);
    crate::fios::terminar()
}

/// Prepara uma corrida no fluxo `id` entre `a` e `b`.
fn largar(id: &str, a: &Ponta, b: &Ponta) {
    crate::arch::sem_interrupcoes(|| *ID_DA_CORRIDA.lock() = String::from(id));
    FIO_A.store(a.fio(), SeqCst);
    FIO_B.store(b.fio(), SeqCst);
    VISTO.store(0, SeqCst);
    PASSOU.store(0, SeqCst);
    PRONTOS.store(0, SeqCst);
    LARGADA.store(false, SeqCst);
}

/// As corridas de fios de verdade, cada operação pelo gate:
///
/// - escrever × fechar: um fio escreve sem parar enquanto a outra ponta
///   fecha; a escrita seguinte ouve `fechado pela ponta`, e o fluxo acaba
///   com o que ficou no buffer contado;
/// - ler × abortar: um fio lê sem parar enquanto quem escreve acaba; a
///   leitura seguinte ouve `o processo acabou`;
/// - fechar × fechar: as duas pontas fecham ao mesmo tempo; os dois fechos
///   passam, e o fim é gravado uma vez.
pub(super) fn fluxo_corridas_ao_mesmo_tempo() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 323);
        let antes = crate::autorizacao::ultimo_registro();
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            // escrever × fechar.
            let id = aberto(&a, &b)?;
            largar(&id, &a, &b);
            crate::fios::criar("teste-fluxo", escritor_da_corrida, 0)?;
            esperar_cedendo(|| PASSOU.load(SeqCst) >= 4096, TETO_DA_MALHA)
                .map_err(|_| "o fio escritor nao escreveu")?;
            feito(
                &sobre(b.quem(), "stream.close", &id),
                "a outra ponta nao fechou",
            )?;
            esperar_cedendo(|| PRONTOS.load(SeqCst) == 1, TETO_DA_MALHA)
                .map_err(|_| "o fio escritor nao acabou")?;
            if VISTO.load(SeqCst) != 1 {
                return Err("o escritor nao ouviu o fecho da outra ponta");
            }
            ler_e_conferir(
                a.quem(),
                &id,
                10,
                b"",
                true,
                "quem escrevia nao viu o fim da volta",
            )?;
            fim_gravado_com(antes, &id, "fechado pela ponta; ida ")?;
            nada_vivo("o fluxo fechado durante a escrita ficou vivo")?;
            if !crate::fluxo::coerente() {
                return Err("escrever e fechar juntos deixaram a tabela incoerente");
            }
            // ler × abortar.
            let id = aberto(&a, &b)?;
            largar(&id, &a, &b);
            crate::fios::criar("teste-fluxo", leitor_da_corrida, 0)?;
            for _ in 0..8 {
                escrito(
                    &escrever(a.quem(), &id, &[0x44; 256]),
                    256,
                    "a escrita no meio da leitura nao entrou",
                )?;
                crate::fios::ceder();
            }
            crate::fluxo::canal_acabou(politica::mensagens::Canal::Processo(a.fio()));
            esperar_cedendo(|| PRONTOS.load(SeqCst) == 1, TETO_DA_MALHA)
                .map_err(|_| "o fio leitor nao acabou")?;
            if VISTO.load(SeqCst) != 1 {
                return Err("o leitor nao ouviu o aborto");
            }
            fim_gravado_com(antes, &id, "o processo acabou; ida 2048; volta 0; desc ")?;
            nada_vivo("o fluxo abortado durante a leitura ficou vivo")?;
            // fechar × fechar.
            let id = aberto(&a, &b)?;
            largar(&id, &a, &b);
            crate::fios::criar("teste-fluxo", fechador_da_corrida, 0)?;
            crate::fios::criar("teste-fluxo", fechador_da_corrida, 1)?;
            LARGADA.store(true, SeqCst);
            esperar_cedendo(|| PRONTOS.load(SeqCst) == 2, TETO_DA_MALHA)
                .map_err(|_| "os fios que fecham nao acabaram")?;
            if PASSOU.load(SeqCst) != 2 {
                return Err("um dos fechos ao mesmo tempo foi recusado");
            }
            nada_vivo("o fluxo fechado pelas duas pontas ficou vivo")?;
            fim_gravado(antes, &id, "fechado pela ponta; ida 0; volta 0; desc 0")?;
            let fins = registros_depois(antes, |e| {
                e.metodo == "stream.end" && e.recurso == format!("fluxo:{id}")
            });
            if fins.len() != 1 {
                return Err("o fim dos fechos ao mesmo tempo foi gravado mais de uma vez");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

/// Quantos pedidos o fio da corrida com o desligamento abriu, e se ele viu
/// a recusa.
static ABRIU: AtomicU64 = AtomicU64::new(0);

/// Um fio que abre e fecha pedidos até a abertura ser recusada.
extern "C" fn abridor_da_corrida(_: u64) -> ! {
    let endpoint = id_da_corrida();
    if let Some(quem) = chamador_de(FIO_A.load(SeqCst)) {
        for _ in 0..400 {
            let r = abrir(quem, &endpoint);
            if fs_ok(&r) {
                ABRIU.fetch_add(1, SeqCst);
                if let Some(id) = fs_texto(&r, "stream") {
                    let _ = sobre(quem, "stream.close", &id);
                }
            } else if desfecho_na_malha(&r) != "RATE_LIMIT" {
                let esperado = fs_texto(&r, "error").as_deref()
                    == Some("a maquina esta reiniciando ou desligando");
                VISTO.store(if esperado { 1 } else { 2 }, SeqCst);
                if !esperado {
                    crate::log_error!("teste", "{}", r);
                }
                break;
            }
            crate::fios::ceder();
        }
    }
    PRONTOS.fetch_add(1, SeqCst);
    crate::fios::terminar()
}

/// abrir × desligar: um fio abre e fecha pedidos sem parar, e o reinício é
/// pedido no meio. Depois da resposta do reinício, nenhuma abertura passa;
/// os pedidos que abriram antes acabaram — fechados, ou pelo desligamento
/// —, e nada fica vivo.
pub(super) fn fluxo_abrir_e_desligar_ao_mesmo_tempo() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 324);
        let a = Ponta::lancar(bia)?;
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            largar(&b.endpoint, &a, &b);
            ABRIU.store(0, SeqCst);
            crate::fios::criar("teste-fluxo", abridor_da_corrida, 0)?;
            esperar_cedendo(|| ABRIU.load(SeqCst) >= 3, TETO_DA_MALHA)
                .map_err(|_| "o fio nao abriu pedidos")?;
            let _ = crate::energia::executada_de_teste();
            // O fio da energia fica parado antes de parar as gravações até
            // o fio que abre acabar: a abertura depois da resposta não
            // depende do meio segundo.
            let segura = crate::energia::Segura::de_teste();
            let r = fs_pedir(sistema_aqui(), "system.reboot", "{}");
            let abertos = ABRIU.load(SeqCst);
            let pronto = esperar_cedendo(|| PRONTOS.load(SeqCst) == 1, TETO_DA_MALHA);
            let feitos = esperar_ate(|| crate::fluxo::contagem() == (0, 0), 600);
            drop(segura);
            let entregue = energia_entregue();
            if fs_texto(&r, "state").as_deref() != Some("rebooting") {
                crate::log_error!("teste", "{}", r);
                return Err("o reinicio nao foi pedido");
            }
            pronto.map_err(|_| "o fio que abre nao acabou")?;
            if VISTO.load(SeqCst) != 1 || ABRIU.load(SeqCst) > abertos + 1 {
                crate::log_error!("teste", "{} {}", abertos, ABRIU.load(SeqCst));
                return Err("com o reinicio a caminho, um pedido abriu");
            }
            feitos.map_err(|_| "com a maquina indo, um pedido ficou vivo")?;
            if entregue != Some(crate::energia::Acao::Reiniciar) {
                return Err("o reinicio nao chegou ao fim");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// FS18 — muitos fluxos ao mesmo tempo
// ---------------------------------------------------------------------------

/// Quantos bytes cada fluxo leva.
const POR_FLUXO: usize = 48 * 1024;

/// Os fluxos do caso: o id, quem escreve e quem lê.
static FLUXOS: crate::trava::Mutex<Vec<(String, u64, u64)>> = crate::trava::Mutex::new(Vec::new());
/// Quantas falhas os fios viram.
static FALHAS: AtomicU64 = AtomicU64::new(0);

/// O byte `i` do fluxo `k`.
fn padrao_de(k: usize, i: usize) -> u8 {
    padrao(i + 13 * k)
}

/// Uma falha de um fio, com o que ele viu.
fn falhou(o_que: &str, r: &str) {
    crate::log_error!("teste", "{}: {}", o_que, r);
    FALHAS.fetch_add(1, SeqCst);
}

/// O fio `2k` escreve o fluxo `k` inteiro, termina e lê a volta até o
/// fim; o `2k + 1` lê a ida até o fim, conferindo o resumo, e termina a
/// volta.
extern "C" fn ponta_de_muitos(qual: u64) -> ! {
    let k = (qual / 2) as usize;
    let escreve = qual % 2 == 0;
    let alvo = crate::arch::sem_interrupcoes(|| FLUXOS.lock().get(k).cloned());
    let feito = (|| -> Option<()> {
        let (id, abridor, aceitante) = alvo?;
        let quem = chamador_de(if escreve { abridor } else { aceitante })?;
        if escreve {
            let dados: Vec<u8> = (0..POR_FLUXO).map(|i| padrao_de(k, i)).collect();
            let mut feito = 0;
            while feito < POR_FLUXO {
                let fim = (feito + 4096).min(POR_FLUXO);
                let r = escrever(quem, &id, &dados[feito..fim]);
                match fs_numero(&r, "written") {
                    Some(n) if fs_ok(&r) => feito += n as usize,
                    _ if desfecho_na_malha(&r) == "RATE_LIMIT" => {}
                    _ => {
                        falhou("escrever", &r);
                        return None;
                    }
                }
                crate::fios::ceder();
            }
            let r = sobre(quem, "stream.finish", &id);
            if !fs_ok(&r) {
                falhou("terminar a ida", &r);
                return None;
            }
        }
        // Lê o sentido dele até o fim.
        let mut lido = Vec::new();
        loop {
            let r = ler(quem, &id, 16 * 1024);
            match lidos(&r) {
                Some((d, fim)) => {
                    lido.extend_from_slice(&d);
                    if fim {
                        break;
                    }
                }
                None if desfecho_na_malha(&r) == "RATE_LIMIT" => {}
                None => {
                    falhou("ler", &r);
                    return None;
                }
            }
            crate::fios::ceder();
        }
        if escreve {
            if !lido.is_empty() {
                falhou("a volta", "trouxe bytes");
            }
        } else {
            let esperado = resumo((0..POR_FLUXO).map(|i| padrao_de(k, i)));
            if lido.len() != POR_FLUXO || resumo(lido.iter().copied()) != esperado {
                falhou("a ida", "nao veio inteira, na ordem");
            }
            let r = sobre(quem, "stream.finish", &id);
            if !fs_ok(&r) {
                falhou("terminar a volta", &r);
            }
        }
        Some(())
    })();
    if feito.is_none() {
        FALHAS.fetch_add(1, SeqCst);
    }
    PRONTOS.fetch_add(1, SeqCst);
    crate::fios::terminar()
}

/// Muitos fluxos e muitas escritas ao mesmo tempo: quatro processos em
/// anel, um fluxo de cada um ao seguinte, e um fio por ponta — oito fios
/// lendo e escrevendo pelo gate, cada byte conferido. A tabela fica
/// coerente o tempo todo, cada fluxo acaba `concluido`, com as contas, e
/// nada fica vivo.
pub(super) fn fluxo_muitos_ao_mesmo_tempo() -> Resultado {
    const PONTAS: usize = 4;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 325);
        let antes = crate::autorizacao::ultimo_registro();
        let mut pontas = Vec::new();
        for _ in 0..PONTAS {
            match Ponta::lancar(bia) {
                Ok(p) => pontas.push(p),
                Err(e) => {
                    let todas: Vec<&Ponta> = pontas.iter().collect();
                    return encerrar_todas(Err(e), &todas);
                }
            }
        }
        let r = (|| -> Resultado {
            let mut fluxos = Vec::new();
            for k in 0..PONTAS {
                let (a, b) = (&pontas[k], &pontas[(k + 1) % PONTAS]);
                fluxos.push((aberto(a, b)?, a.fio(), b.fio()));
            }
            let ids: Vec<String> = fluxos.iter().map(|(id, _, _)| id.clone()).collect();
            crate::arch::sem_interrupcoes(|| *FLUXOS.lock() = fluxos);
            FALHAS.store(0, SeqCst);
            PRONTOS.store(0, SeqCst);
            for qual in 0..(2 * PONTAS) as u64 {
                crate::fios::criar("teste-fluxo", ponta_de_muitos, qual)?;
            }
            let mut incoerente = false;
            let fim = esperar_cedendo(
                || {
                    incoerente |= !crate::fluxo::coerente();
                    PRONTOS.load(SeqCst) == 2 * PONTAS
                },
                6 * TETO_DA_MALHA,
            );
            fim.map_err(|_| "os fios dos fluxos nao acabaram")?;
            if FALHAS.load(SeqCst) != 0 {
                return Err("um fio viu um fluxo falhar");
            }
            if incoerente {
                return Err("a tabela de fluxos ficou incoerente no meio");
            }
            for id in &ids {
                fim_gravado(
                    antes,
                    id,
                    &format!("concluido; ida {POR_FLUXO}; volta 0; desc 0"),
                )?;
            }
            nada_vivo("um dos muitos fluxos ficou vivo")
        })();
        crate::arch::sem_interrupcoes(|| FLUXOS.lock().clear());
        let todas: Vec<&Ponta> = pontas.iter().collect();
        encerrar_todas(r, &todas)
    })
}
