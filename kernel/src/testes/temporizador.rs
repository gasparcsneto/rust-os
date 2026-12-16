//! Os casos do temporizador do processo (HO-D1, `time.wake`) — a alternativa
//! (t1) e a HO-RELOGIO (r2), aprovadas pelo dono em 7/12/2026.
//!
//! Um processo pede ao kernel, no canal de eventos dele, um evento `RELOGIO`
//! daqui a tantos milissegundos: o kernel o publica no primeiro tique depois
//! do prazo, e só isso — não leva dado, não concede nada. A suíte usa o
//! programa `avisado` — um processo que espera só no canal dele e diz, no log,
//! cada evento que chega (`relogio <geracao>`) — e pede **como** ele, pela
//! mesma função do gate, o `time.wake`: o que ela confere é o que o kernel
//! publicou, quando e quantas vezes, o que a permissão `time.read` decide, os
//! tetos, e que o fim do processo e a troca de imagem levam o temporizador.
//!
//! O tempo: o mínimo se confere com rigor — o evento nunca chega antes do
//! prazo —, e o máximo com folga, pelo tempo do hospedeiro (a CI 637).

use super::aviso::{Avisado, com_os_avisos, encerrar_todos, pessoa};
use super::{
    Resultado, TETO_DA_MALHA, decisao_do_envelope, desfecho_na_malha, ditas_na_malha, esperar_ate,
    fs_numero, fs_ok, fs_pedir, fs_texto, gravado_na_malha, linhas_do_programa, manifesto_de_teste,
    politica_sem, registros_depois,
};
use crate::autorizacao::{Chamador, Programa};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use politica::Codigo;
use protocolo::usuario::evento::{Evento, tipo};

/// Os passos do `avisado` que os casos ditam.
const TROCAR: i64 = 9;
const BIFURCAR: i64 = 10;
const PAUSAR: i64 = 13;

/// O código com que o `avisado` — e o filho dele — sai.
const SAIDA: i64 = 61;

/// O máximo, em ms, que um evento pode demorar depois do prazo: folgado, o
/// hospedeiro é lento.
const FOLGA_MS: u64 = 30_000;

/// Os fios que não existem — os casos dos tetos armam por eles.
const FIO_FALSO: u64 = 9_100_000;

/// Quantos tiques cabem em `ms` milissegundos, e mais um.
fn tiques(ms: u64) -> u64 {
    ms * u64::from(crate::tempo::frequencia_hz()) / 1000 + 1
}

/// Espera `ms` milissegundos, atendendo os pedidos dos processos.
fn sossego(ms: u64) {
    let _ = esperar_ate(|| false, tiques(ms));
}

/// O chamador que pede como `a`, com um programa que declara `permite`.
fn como(a: &Avisado, permite: &str) -> Chamador {
    match a.quem() {
        Chamador::Processo {
            fio, autoridade, ..
        } => Chamador::Processo {
            fio,
            autoridade,
            programa: Programa::Imagem {
                manifesto: Some(manifesto_de_teste("avisado", permite)),
                resumo: [0x7a; 32],
                editor: None,
            },
        },
        outro => outro,
    }
}

/// O `time.wake` de `a`, com o manifesto `permite` e os `params` dados.
fn querer(a: &Avisado, permite: &str, params: &str) -> String {
    fs_pedir(como(a, permite), "time.wake", params)
}

/// Arma o temporizador de `a` para daqui a `ms`, no canal dele.
fn armar(a: &Avisado, ms: u64) -> String {
    querer(
        a,
        "time.read",
        &format!(r#"{{"ms":{ms},"notify":{}}}"#, a.descritor),
    )
}

/// Desarma o temporizador de `a`.
fn cancelar(a: &Avisado) -> String {
    querer(a, "time.read", r#"{"cancel":true}"#)
}

/// A geração que um `time.wake` aceito devolveu.
fn geracao(resposta: &str) -> Result<u64, &'static str> {
    if !fs_ok(resposta) {
        crate::log_error!("teste", "{}", resposta);
        return Err("o time.wake nao foi aceito");
    }
    fs_numero(resposta, "generation").ok_or("o time.wake nao devolveu a geracao")
}

/// Os eventos de relógio que `a` disse desde `desde`: a geração de cada um.
fn relogios(a: &Avisado, desde: u64) -> Vec<String> {
    ditas_na_malha(desde, &format!("avisado {}: relogio ", a.fio()))
}

/// Espera o evento de relógio de `a`, dito desde `desde`: a geração dele.
fn esperar_o_relogio(a: &Avisado, desde: u64) -> Result<u64, &'static str> {
    a.dito(desde, "relogio ")?
        .trim()
        .parse()
        .map_err(|_| "o avisado nao disse a geracao do relogio")
}

/// Roda `f` com a tabela dos temporizadores vazia, e a deixa vazia: o caso
/// que armou um fio que não existe não o deixa para o seguinte.
fn com_o_temporizador(f: impl FnOnce() -> Resultado) -> Resultado {
    crate::temporizador::esvaziar_de_teste();
    let r = com_os_avisos(f);
    crate::temporizador::esvaziar_de_teste();
    r
}

// ---------------------------------------------------------------------------
// TM01 — o prazo e o evento
// ---------------------------------------------------------------------------

/// Arma 50 ms: o evento chega — nunca antes do prazo, e com folga depois —,
/// uma vez, com a geração do armamento; o temporizador fica desarmado, e a
/// geração é a do processo — a primeira é 1, por mais que outros tenham
/// armado.
pub(super) fn temporizador_o_prazo_e_o_evento() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7001);
        let a = Avisado::lancar(bia)?;
        let b = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            // Outro processo arma antes: a geração de `a` não o sabe.
            geracao(&armar(&b, 600_000))?;
            let antes = crate::temporizador::medidas();
            let desde = crate::log::total_emitidos();
            let t0 = crate::tempo::uptime_ms();
            let resposta = armar(&a, 50);
            if geracao(&resposta)? != 1 {
                return Err("a primeira geracao de um processo nao e 1");
            }
            let vence = fs_numero(&resposta, "due_ms").ok_or("o time.wake nao disse due_ms")?;
            if vence < t0 + 50 {
                return Err("o due_ms devolvido e antes do prazo pedido");
            }
            // Armado, ou já vencido: a resposta do `time.wake` volta pelo
            // caminho do comando, e num hospedeiro lento chega depois dos
            // 50 ms — o disparo então já desarmou. Nem armado nem disparado
            // é o que reprova.
            match crate::temporizador::armado_de_teste(a.fio()).map(|(g, _)| g) {
                Some(1) => {}
                None if crate::temporizador::medidas().disparados > antes.disparados => {}
                _ => return Err("o temporizador nao ficou armado"),
            }
            let g = esperar_o_relogio(&a, desde)?;
            let chegou = crate::tempo::uptime_ms();
            if g != 1 {
                return Err("o evento nao leva a geracao do armamento");
            }
            if chegou < t0 + 50 {
                crate::log_error!("teste", "pediu em {} e chegou em {}", t0, chegou);
                return Err("o evento chegou antes do prazo");
            }
            if chegou > t0 + 50 + FOLGA_MS {
                crate::log_error!("teste", "pediu em {} e chegou em {}", t0, chegou);
                return Err("o evento demorou demais depois do prazo");
            }
            // De um tiro: desarmado, e nada se repete.
            if crate::temporizador::armado_de_teste(a.fio()).is_some() {
                return Err("o temporizador vencido continuou armado");
            }
            sossego(500);
            if relogios(&a, desde).len() != 1 {
                return Err("o evento se repetiu");
            }
            let depois = crate::temporizador::medidas();
            if depois.disparados != antes.disparados + 1 || depois.armados != antes.armados + 1 {
                return Err("as medidas nao contaram o armamento e o disparo");
            }
            // O de `b` não disparou, nem com o de `a`: está armado, longe.
            if crate::temporizador::armado_de_teste(b.fio()).is_none() {
                return Err("o temporizador de outro processo sumiu");
            }
            Ok(())
        })();
        encerrar_todos(r, &[&a, &b])
    })
}

// ---------------------------------------------------------------------------
// TM02 — o rearme troca o prazo
// ---------------------------------------------------------------------------

/// Armar de novo troca o prazo: o de antes não dispara — passa o prazo dele e
/// nada chega —, a geração cresce, só o novo chega, e o evento leva a geração
/// dele. Os limites do prazo — 1 e 600000 ms — se aceitam.
pub(super) fn temporizador_o_rearme_troca_o_prazo() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7002);
        let a = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            let desde = crate::log::total_emitidos();
            if geracao(&armar(&a, 500))? != 1 {
                return Err("a primeira geracao nao e 1");
            }
            // O rearme, antes do prazo do primeiro: longe.
            if geracao(&armar(&a, 600_000))? != 2 {
                return Err("o rearme nao fez a geracao crescer");
            }
            let (g, _) = crate::temporizador::armado_de_teste(a.fio())
                .ok_or("o rearme desarmou o temporizador")?;
            if g != 2 {
                return Err("a tabela nao tem a geracao do rearme");
            }
            // Passa o prazo do primeiro, com folga: nada chega.
            sossego(1_500);
            if !relogios(&a, desde).is_empty() {
                crate::log_error!("teste", "{:?}", relogios(&a, desde));
                return Err("o prazo trocado disparou");
            }
            if crate::temporizador::medidas().rearmados == 0 {
                return Err("o rearme nao foi contado");
            }
            // O novo prazo, curto: chega ele, com a geração dele.
            if geracao(&armar(&a, 50))? != 3 {
                return Err("a terceira geracao nao e 3");
            }
            if esperar_o_relogio(&a, desde)? != 3 {
                return Err("o evento nao leva a geracao do ultimo armamento");
            }
            sossego(500);
            if relogios(&a, desde).len() != 1 {
                return Err("chegou mais de um evento");
            }
            // Os limites: 1 ms e dez minutos se aceitam.
            let desde = crate::log::total_emitidos();
            if geracao(&armar(&a, 1))? != 4 {
                return Err("o prazo de 1 ms nao foi aceito");
            }
            if esperar_o_relogio(&a, desde)? != 4 {
                return Err("o evento de 1 ms nao leva a geracao dele");
            }
            if geracao(&armar(&a, 600_000))? != 5 {
                return Err("o prazo de dez minutos nao foi aceito");
            }
            Ok(())
        })();
        encerrar_todos(r, &[&a])
    })
}

/// O detalhe composto gravou `inteiro` sem o fim, e só porque ele inteiro
/// não cabia no teto (`politica::auditoria::MAIOR_DETALHE`)? O texto entre
/// quem pediu e a citação é um começo de `inteiro`, cortado numa fronteira de
/// palavra e com a marca do corte, que guarda ao menos `essencial` — o que o
/// registro põe primeiro para não perder —, e o detalhe com `inteiro` no
/// lugar dele passaria do teto. Os números da suíte inteira (o processo, a
/// decisão) são mais longos que os de uma rodada filtrada: o mesmo registro
/// cabe numa e não na outra.
fn cortado_so_pelo_teto(detalhe: &str, inteiro: &str, essencial: &str) -> bool {
    use politica::auditoria::{MAIOR_DETALHE, MARCA_DO_CORTE};
    let Some((antes, citacao)) = detalhe.rsplit_once("; decisao ") else {
        return false;
    };
    let Some((quem, texto)) = antes.rsplit_once("): ") else {
        return false;
    };
    let Some(guardado) = texto.strip_suffix(MARCA_DO_CORTE) else {
        return false;
    };
    let sem_o_teto = quem.len() + "): ".len() + inteiro.len() + "; decisao ".len() + citacao.len();
    guardado.starts_with(essencial)
        && inteiro.starts_with(guardado)
        && inteiro[guardado.len()..].starts_with(' ')
        && sem_o_teto > MAIOR_DETALHE
}

// ---------------------------------------------------------------------------
// TM03 — o cancelamento
// ---------------------------------------------------------------------------

/// `cancel` desarma: nada chega depois do prazo, o resultado diz
/// `armed: false`, e cancelar o que não está armado não é erro. E a geração
/// segue: o armamento depois do cancelamento não repete a anterior.
pub(super) fn temporizador_o_cancelamento_desarma() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7003);
        let a = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            let desde = crate::log::total_emitidos();
            let registro = crate::autorizacao::ultimo_registro();
            if geracao(&armar(&a, 300))? != 1 {
                return Err("a primeira geracao nao e 1");
            }
            // O armamento e o cancelamento vão ao registro da execução da
            // decisão — o canal e o prazo; o desarmado —, e não
            // só o ALLOW do gate, que não diz qual dos dois foi.
            let armado = format!("armado: 300 ms, canal {}", a.canal);
            let resposta = cancelar(&a);
            if !fs_ok(&resposta) {
                crate::log_error!("teste", "{}", resposta);
                return Err("o cancelamento nao foi aceito");
            }
            if !resposta.contains(r#""armed":false"#) {
                crate::log_error!("teste", "{}", resposta);
                return Err("o cancelamento nao disse armed: false");
            }
            if crate::temporizador::armado_de_teste(a.fio()).is_some() {
                return Err("o cancelamento nao desarmou");
            }
            sossego(1_000);
            if !relogios(&a, desde).is_empty() {
                return Err("o temporizador cancelado disparou");
            }
            if crate::temporizador::medidas().desarmados == 0 {
                return Err("o cancelamento nao foi contado");
            }
            for (trecho, erro) in [
                (
                    armado.as_str(),
                    "o armamento nao foi gravado com o canal e o prazo",
                ),
                ("desarmado", "o cancelamento nao foi gravado"),
            ] {
                esperar_ate(
                    || {
                        !registros_depois(registro, |e| {
                            e.metodo == "time.wake"
                                && e.recurso == "temporizador"
                                && e.codigo == Codigo::Allow
                                && (e.detalhe.contains(trecho)
                                    || (trecho == armado
                                        && cortado_so_pelo_teto(
                                            &e.detalhe,
                                            trecho,
                                            "armado: 300 ms",
                                        )))
                        })
                        .is_empty()
                    },
                    TETO_DA_MALHA,
                )
                .map_err(|_| {
                    for (_, e) in registros_depois(registro, |e| e.metodo == "time.wake") {
                        crate::log_error!(
                            "teste",
                            "{} {} {:?} {}",
                            e.metodo,
                            e.recurso,
                            e.codigo,
                            e.detalhe
                        );
                    }
                    erro
                })?;
            }
            // Sem nada armado, cancelar de novo não é erro, e o registro diz
            // que não havia o que desarmar.
            let registro = crate::autorizacao::ultimo_registro();
            if !fs_ok(&cancelar(&a)) {
                return Err("cancelar o que nao esta armado foi recusado");
            }
            esperar_ate(
                || {
                    gravado_na_malha(
                        registro,
                        "time.wake",
                        "temporizador",
                        Codigo::Allow,
                        "nada armado",
                    )
                },
                TETO_DA_MALHA,
            )
            .map_err(|_| "o cancelamento sem nada armado nao foi gravado")?;
            // O cancelamento não leva ms nem notify: forma errada, recusada.
            let r = querer(&a, "time.read", r#"{"cancel":true,"ms":100}"#);
            if desfecho_na_malha(&r) != "INVALID_ARGUMENT" {
                return Err("cancel com ms nao foi recusado");
            }
            // A geração não volta.
            if geracao(&armar(&a, 600_000))? != 2 {
                return Err("a geracao depois do cancelamento nao cresceu");
            }
            Ok(())
        })();
        encerrar_todos(r, &[&a])
    })
}

// ---------------------------------------------------------------------------
// TM04 — os pedidos inválidos
// ---------------------------------------------------------------------------

/// O prazo fora de 1 a 600000, sem `ms`, sem `notify`: `INVALID_ARGUMENT`, e
/// o temporizador de antes continua como estava — um pedido inválido não
/// desarma nem troca nada.
pub(super) fn temporizador_os_pedidos_invalidos() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7004);
        let a = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            let d = a.descritor;
            geracao(&armar(&a, 600_000))?;
            let antes = crate::temporizador::armado_de_teste(a.fio());
            let invalidos = [
                format!(r#"{{"ms":0,"notify":{d}}}"#),
                format!(r#"{{"ms":600001,"notify":{d}}}"#),
                format!(r#"{{"ms":18446744073709551615,"notify":{d}}}"#),
                String::from(r#"{"ms":100}"#),
                format!(r#"{{"notify":{d}}}"#),
                String::from("{}"),
            ];
            for params in &invalidos {
                let resposta = querer(&a, "time.read", params);
                if desfecho_na_malha(&resposta) != "INVALID_ARGUMENT" {
                    crate::log_error!("teste", "{} -> {}", params, resposta);
                    return Err("um pedido invalido nao foi recusado");
                }
            }
            if crate::temporizador::armado_de_teste(a.fio()) != antes {
                return Err("um pedido invalido mudou o temporizador de antes");
            }
            Ok(())
        })();
        encerrar_todos(r, &[&a])
    })
}

// ---------------------------------------------------------------------------
// TM05 — a permissão do relógio
// ---------------------------------------------------------------------------

/// O `time.wake` exige `time.read`, e só ela: o programa que não a declara —
/// ou que declara só `system.read`, de onde o relógio saiu — ouve
/// `DENY_PERMISSION`, e nada é armado; o papel sem `time.read`, mesmo com o
/// manifesto, também; e quem não é processo — a Pessoa no interpretador — é
/// recusado: o canal de eventos é de um processo.
pub(super) fn temporizador_a_permissao_e_a_do_relogio() -> Resultado {
    com_o_temporizador(|| {
        let (sessao, bia) = pessoa("bia", 7005);
        let a = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            let params = format!(r#"{{"ms":600000,"notify":{}}}"#, a.descritor);
            for permite in ["fabric.offer", "system.read"] {
                let resposta = querer(&a, permite, &params);
                if decisao_do_envelope(&resposta) != "DENY_PERMISSION" {
                    crate::log_error!("teste", "{} -> {}", permite, resposta);
                    return Err("o time.wake sem time.read nao foi negado");
                }
                if crate::temporizador::armado_de_teste(a.fio()).is_some() {
                    return Err("o time.wake negado armou o temporizador");
                }
            }
            // O papel sem `time.read`: o manifesto sozinho não basta.
            let antes = crate::autorizacao::com_politica(|p| p.clone());
            politica_sem("time.read");
            let sem_o_papel = querer(&a, "time.read", &params);
            crate::autorizacao::restaurar_politica(antes);
            if decisao_do_envelope(&sem_o_papel) != "DENY_PERMISSION" {
                crate::log_error!("teste", "{}", sem_o_papel);
                return Err("o papel sem time.read armou o temporizador");
            }
            if crate::temporizador::armado_de_teste(a.fio()).is_some() {
                return Err("o papel sem time.read deixou o temporizador armado");
            }
            // Com `time.read` — manifesto e papel —, passa.
            geracao(&querer(&a, "time.read", &params))?;
            // Quem não é processo: o gate o deixa passar — a Pessoa tem
            // `time.read` —, e o comando o recusa.
            let da_pessoa = fs_pedir(Chamador::Pessoa(sessao), "time.wake", &params);
            let texto = fs_texto(&da_pessoa, "error").unwrap_or_default();
            let negado = desfecho_na_malha(&da_pessoa) == "DENY_PERMISSION";
            if !negado || !texto.contains("so um processo") {
                crate::log_error!("teste", "{}", da_pessoa);
                return Err("quem nao e processo armou um temporizador");
            }
            Ok(())
        })();
        encerrar_todos(r, &[&a])
    })
}

// ---------------------------------------------------------------------------
// TM06 — o canal que não é do processo
// ---------------------------------------------------------------------------

/// O `notify` que não é um canal de eventos do processo — um descritor que
/// não existe, um grande demais — é recusado como o do aviso da malha
/// (`INVALID_ARGUMENT`), nada é armado, o canal cheio de outro não importa, e
/// a recusa vai à auditoria como a execução da decisão.
pub(super) fn temporizador_o_canal_que_nao_e_do_processo() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7006);
        let a = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            let recusados = crate::aviso::medidas().recusados;
            for descritor in [999, a.descritor + 1000, u64::MAX >> 1] {
                let registro = crate::autorizacao::ultimo_registro();
                let params = format!(r#"{{"ms":600000,"notify":{descritor}}}"#);
                let resposta = querer(&a, "time.read", &params);
                if desfecho_na_malha(&resposta) != "INVALID_ARGUMENT" {
                    crate::log_error!("teste", "{} -> {}", descritor, resposta);
                    return Err("o notify que nao e canal nao foi recusado");
                }
                if crate::temporizador::armado_de_teste(a.fio()).is_some() {
                    return Err("o notify recusado armou o temporizador");
                }
                esperar_ate(
                    || {
                        gravado_na_malha(
                            registro,
                            "time.wake",
                            "temporizador",
                            Codigo::InvalidArgument,
                            crate::aviso::RECUSA,
                        )
                    },
                    TETO_DA_MALHA,
                )
                .map_err(|_| "a recusa do notify nao foi gravada")?;
            }
            if crate::aviso::medidas().recusados < recusados + 3 {
                return Err("as recusas do notify nao foram contadas");
            }
            // O canal de outro processo: um temporizador que vence num canal
            // que o processo dele não escuta — aqui, um fio que não existe,
            // com o canal de `a` — é descartado, e `a` não acorda por ele.
            let chave = crate::eventos::chave_de_teste(&a.canal)
                .ok_or("o canal do avisado nao esta aberto")?;
            let cota = crate::fios::identidade_do_processo(a.fio())
                .ok_or("o avisado nao tem identidade da cota")?;
            let descartados = crate::temporizador::medidas().descartados;
            let desde = crate::log::total_emitidos();
            crate::temporizador::armar_como_de_teste(FIO_FALSO, chave, cota, 10)
                .map_err(|_| "o temporizador do fio falso foi recusado")?;
            esperar_ate(
                || crate::temporizador::medidas().descartados > descartados,
                tiques(2_000),
            )
            .map_err(|_| "o temporizador no canal de outro processo nao foi descartado")?;
            sossego(300);
            if !relogios(&a, desde).is_empty() {
                return Err("o temporizador de outro processo acordou o avisado");
            }
            Ok(())
        })();
        encerrar_todos(r, &[&a])
    })
}

// ---------------------------------------------------------------------------
// TM07 — o fim, a troca de imagem e o fork
// ---------------------------------------------------------------------------

/// O temporizador morre com o processo: o fim o tira; a troca de imagem o
/// tira; o filho de um `fork` — que tem o descritor do pai, e não o canal —
/// não o herda, e o do pai continua. Os dois caminhos do kernel — o fim e a
/// troca —, isolados, num fio que não existe.
pub(super) fn temporizador_o_fim_e_a_troca_levam_o_temporizador() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7007);
        let a = Avisado::lancar(bia)?;
        let b = Avisado::lancar(bia)?;
        let c = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            // Os dois caminhos, isolados: o mesmo que `process.exec` e o fim
            // do processo chamam.
            let cota = crate::fios::identidade_do_processo(a.fio())
                .ok_or("o avisado nao tem identidade da cota")?;
            let chave = crate::eventos::Chave {
                vaga: 0,
                geracao: 0,
            };
            for (fio, trocou) in [(FIO_FALSO, true), (FIO_FALSO + 1, false)] {
                crate::temporizador::armar_como_de_teste(fio, chave, cota, 600_000)
                    .map_err(|_| "o armamento do fio falso foi recusado")?;
                if crate::temporizador::armado_de_teste(fio).is_none() {
                    return Err("o fio falso nao ficou armado");
                }
                if trocou {
                    crate::malha::imagem_trocada(fio, false);
                } else {
                    crate::malha::canal_acabou(politica::mensagens::Canal::Processo(fio));
                }
                if crate::temporizador::armado_de_teste(fio).is_some() {
                    return Err("o fim ou a troca nao tirou o temporizador");
                }
            }
            // A troca com o evento já na fila: `b` parado, o temporizador
            // dispara e o RELOGIO fica no canal; a troca — o caminho que o
            // `process.exec` chama, isolado — o tira de lá, e a imagem nova
            // não acorda pelo prazo da anterior.
            let desde = b.ditar(PAUSAR, 2_000, 0)?;
            b.dito(desde, "pausando")?;
            let disparados_antes = crate::temporizador::medidas().disparados;
            let descartados = crate::eventos::descartados_de_teste();
            geracao(&armar(&b, 10))?;
            esperar_ate(
                || crate::temporizador::medidas().disparados > disparados_antes,
                TETO_DA_MALHA,
            )
            .map_err(|_| "o temporizador de b nao disparou")?;
            let canal_de_b =
                crate::eventos::chave_de_teste(&b.canal).ok_or("o canal de b nao esta aberto")?;
            let relogio_na_fila =
                || crate::eventos::guarda_de_teste(canal_de_b, |e| e.tipo == tipo::RELOGIO);
            if !relogio_na_fila() {
                return Err("o RELOGIO de b nao ficou na fila do canal");
            }
            crate::temporizador::trocou_de_imagem(b.fio());
            if relogio_na_fila() || crate::eventos::descartados_de_teste() <= descartados {
                return Err("a troca de imagem nao tirou o RELOGIO da fila");
            }
            sossego(2_500);
            if !relogios(&b, desde).is_empty() {
                return Err("o RELOGIO da imagem anterior chegou depois da troca");
            }
            // A troca de imagem de `a`: o temporizador sai, e nada dispara.
            let disparados = crate::temporizador::medidas().disparados;
            geracao(&armar(&a, 3_000))?;
            let desde = crate::log::total_emitidos();
            a.ditar(TROCAR, 0, 0)?;
            a.dito(desde, "trocando")?;
            esperar_ate(
                || crate::temporizador::armado_de_teste(a.fio()).is_none(),
                TETO_DA_MALHA,
            )
            .map_err(|_| "a troca de imagem nao tirou o temporizador")?;
            esperar_ate(
                || linhas_do_programa(desde, &format!("processo encerrou com codigo {SAIDA}")) == 1,
                TETO_DA_MALHA,
            )
            .map_err(|_| "a imagem nova nao terminou")?;
            // O fim de `b`.
            geracao(&armar(&b, 600_000))?;
            b.encerrar()?;
            esperar_ate(
                || crate::temporizador::armado_de_teste(b.fio()).is_none(),
                TETO_DA_MALHA,
            )
            .map_err(|_| "o fim do processo nao tirou o temporizador")?;
            // O fork de `c`: o filho não herda, o pai continua.
            let g = geracao(&armar(&c, 600_000))?;
            let desde = crate::log::total_emitidos();
            c.ditar(BIFURCAR, 0, 0)?;
            let filho: u64 = c
                .dito(desde, "filho ")?
                .parse()
                .map_err(|_| "o pai nao disse o filho")?;
            esperar_ate(
                || linhas_do_programa(desde, &format!("processo encerrou com codigo {SAIDA}")) == 1,
                TETO_DA_MALHA,
            )
            .map_err(|_| "o filho nao terminou")?;
            if crate::temporizador::armado_de_teste(filho).is_some() {
                return Err("o filho herdou o temporizador");
            }
            if crate::temporizador::armado_de_teste(c.fio()).map(|(g, _)| g) != Some(g) {
                return Err("o fork mexeu no temporizador do pai");
            }
            // Depois do prazo de `a`, nada: nem o de `a` nem o de `b`.
            sossego(3_500);
            if crate::temporizador::medidas().disparados != disparados {
                return Err("um temporizador de um processo que acabou disparou");
            }
            Ok(())
        })();
        // `a` e `b` já saíram.
        encerrar_todos(r, &[&c])
    })
}

// ---------------------------------------------------------------------------
// TM08 — o teto por titular
// ---------------------------------------------------------------------------

/// O titular tem no máximo 16 temporizadores armados — a identidade da cota,
/// a régua da COTA-SOMA: o 17º, de outro processo dele, é recusado
/// (`DENY_QUOTA`), e nada é armado; o rearme do mesmo processo não conta de
/// novo; outro titular não é afetado — e a geração dele é a dele, a primeira
/// é 1, por mais que se tenha armado; o cancelamento devolve a vaga.
///
/// Os 15 primeiros são de fios que não existem — a cota de processos do papel
/// não deixa criar 16 de verdade —, de mesma identidade.
pub(super) fn temporizador_o_teto_por_titular() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7008);
        let (_, ana) = pessoa("ana", 7009);
        let a = Avisado::lancar(bia)?;
        let b = Avisado::lancar(bia)?;
        let c = Avisado::lancar(ana)?;
        let r = (|| -> Resultado {
            let cota_da_bia = crate::fios::identidade_do_processo(a.fio())
                .ok_or("o avisado nao tem identidade da cota")?;
            let cota_da_ana = crate::fios::identidade_do_processo(c.fio())
                .ok_or("o avisado nao tem identidade da cota")?;
            if cota_da_bia == cota_da_ana {
                return Err("duas pessoas com a mesma identidade da cota");
            }
            if crate::fios::identidade_do_processo(b.fio()) != Some(cota_da_bia) {
                return Err("dois processos do mesmo titular com identidades da cota diferentes");
            }
            let chave = crate::eventos::Chave {
                vaga: 0,
                geracao: 0,
            };
            let teto = crate::temporizador::TETO_POR_TITULAR as u64;
            for k in 0..teto - 1 {
                crate::temporizador::armar_como_de_teste(
                    FIO_FALSO + k,
                    chave,
                    cota_da_bia,
                    600_000,
                )
                .map_err(|_| "um dos 15 primeiros foi recusado")?;
            }
            // O 16º, de `a`; o rearme dele não conta de novo.
            geracao(&armar(&a, 600_000))?;
            if geracao(&armar(&a, 600_000))? != 2 {
                return Err("o rearme nao foi aceito no teto");
            }
            if crate::temporizador::armados_da_cota_de_teste(cota_da_bia) != teto as usize {
                return Err("o rearme contou de novo");
            }
            // O 17º, de `b`: recusado, nada armado.
            let recusados = crate::temporizador::medidas().recusados_pelo_teto;
            let registro = crate::autorizacao::ultimo_registro();
            let resposta = armar(&b, 600_000);
            if desfecho_na_malha(&resposta) != "DENY_QUOTA" {
                crate::log_error!("teste", "{}", resposta);
                return Err("o 17o temporizador do titular nao foi recusado");
            }
            if crate::temporizador::armado_de_teste(b.fio()).is_some() {
                return Err("o 17o temporizador recusado ficou armado");
            }
            if crate::temporizador::medidas().recusados_pelo_teto != recusados + 1 {
                return Err("a recusa pelo teto nao foi contada");
            }
            esperar_ate(
                || {
                    gravado_na_malha(
                        registro,
                        "time.wake",
                        "temporizador",
                        Codigo::DenyQuota,
                        "titular",
                    )
                },
                TETO_DA_MALHA,
            )
            .map_err(|_| "a recusa pelo teto nao foi gravada")?;
            // Outro titular não é afetado, e a geração dele é a dele.
            if geracao(&armar(&c, 600_000))? != 1 {
                return Err("a geracao de um processo depende dos outros");
            }
            // A vaga que `a` devolve é de quem pedir.
            if !fs_ok(&cancelar(&a)) {
                return Err("o cancelamento de a foi recusado");
            }
            if geracao(&armar(&b, 600_000))? != 1 {
                return Err("a vaga devolvida nao serviu ao outro processo do titular");
            }
            // O temporizador cancelado de `a` não é um rearme: a geração dele
            // ficou na tabela, mas desarmado ele não ocupa vaga, e com o teto
            // cheio de novo o armamento dele é recusado como o de outro.
            if desfecho_na_malha(&armar(&a, 600_000)) != "DENY_QUOTA" {
                return Err("o temporizador cancelado contou como rearme no teto");
            }
            if crate::temporizador::armado_de_teste(a.fio()).is_some() {
                return Err("o armamento do cancelado recusado ficou armado");
            }
            Ok(())
        })();
        crate::temporizador::esvaziar_de_teste();
        encerrar_todos(r, &[&a, &b, &c])
    })
}

// ---------------------------------------------------------------------------
// TM09 — o canal cheio
// ---------------------------------------------------------------------------

/// O canal cheio — a suíte o enche de `TESTE` enquanto o processo está parado
/// — deixa o evento devido: o temporizador continua armado, o coletor tenta
/// de novo, e o evento chega **uma vez**, depois de o processo esvaziar o
/// canal. Nunca se perde.
pub(super) fn temporizador_o_canal_cheio_deixa_devido() -> Resultado {
    com_o_temporizador(|| {
        let (_, bia) = pessoa("bia", 7010);
        let a = Avisado::lancar(bia)?;
        let r = (|| -> Resultado {
            let antes = crate::temporizador::medidas();
            let desde = a.ditar(PAUSAR, 3000, 0)?;
            a.dito(desde, "pausando")?;
            let mut postos = 0;
            while crate::eventos::publicar(
                &a.canal,
                Evento {
                    tipo: tipo::TESTE,
                    ..Default::default()
                },
            )
            .is_ok()
            {
                postos += 1;
                if postos > crate::eventos::CAPACIDADE {
                    return Err("o canal nao encheu");
                }
            }
            geracao(&armar(&a, 50))?;
            esperar_ate(
                || crate::temporizador::medidas().devidos > antes.devidos,
                TETO_DA_MALHA,
            )
            .map_err(|_| "o evento no canal cheio nao ficou devido")?;
            if crate::temporizador::armado_de_teste(a.fio()).is_none() {
                return Err("o evento devido desarmou o temporizador");
            }
            if !relogios(&a, desde).is_empty() {
                return Err("o evento chegou com o canal cheio");
            }
            // O processo volta, esvazia o canal, e o devido chega.
            if esperar_o_relogio(&a, desde)? != 1 {
                return Err("o evento devido nao leva a geracao dele");
            }
            sossego(500);
            if relogios(&a, desde).len() != 1 {
                return Err("o evento devido chegou mais de uma vez");
            }
            if crate::temporizador::armado_de_teste(a.fio()).is_some() {
                return Err("o evento devido entregue deixou o temporizador armado");
            }
            let depois = crate::temporizador::medidas();
            if depois.devidos != antes.devidos + 1 || depois.disparados != antes.disparados + 1 {
                return Err("as medidas nao contaram o devido e o disparo");
            }
            Ok(())
        })();
        encerrar_todos(r, &[&a])
    })
}
