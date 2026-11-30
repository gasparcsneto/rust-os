//! Os casos da M-EXEC: a troca de imagem e a malha do processo (a DE-1,
//! com a F6).
//!
//! Para a malha, o `exec` é o fim do processo, pelo mesmo caminho
//! (`malha::imagem_trocada`): os endpoints da imagem anterior fecham, o que
//! esperava neles é anulado — o fecho e a anulação vão à auditoria com o
//! motivo —, os fluxos de que ela era ponta acabam (`o programa mudou`), a
//! janela de nonces sai; e o que ela mandou segue para o destino, mas a
//! imagem nova não o alcança: o `fabric.status`, o `fabric.cancel` e o
//! `stream.status` dela respondem como para o que não existe. A identidade
//! do processo — o fio, a autoridade — não muda, e o que foi mandado
//! continua dizendo de que programa veio.
//!
//! O `fluxos` troca para ele mesmo (o passo [`TROCAR`] com [`PARA_SI`]: o
//! mesmo nome, resumo e editor — só a marca da troca separa as duas
//! imagens) ou para o `impostor` ([`PARA_O_IMPOSTOR`], outro programa da
//! malha), e as duas imagens novas ficam vivas: a suíte pede **como** elas,
//! pelo fio e pelo programa que o kernel deu ao processo depois da troca.

use super::*;
use crate::testes::{CANAL_DO_IMPOSTOR, SAIDA_DO_IMPOSTOR, mandar_na_malha};
use crate::usuario::pausa_da_troca_de_teste as pausa;

/// O `b` do passo [`TROCAR`] para o próprio `fluxos`.
const PARA_SI: i64 = 3;

/// O `b` do passo [`TROCAR`] para o `impostor`.
const PARA_O_IMPOSTOR: i64 = 4;

/// O `b` do passo [`TROCAR`] para o `ola`, que sai logo.
const PARA_O_OLA: i64 = 0;

/// O motivo do fecho de um endpoint pela troca, na auditoria.
const FECHADO_NA_TROCA: &str = "fechado: o processo que o abriu trocou de imagem";

/// O motivo da anulação do que esperava nele.
const ANULADA_NA_TROCA: &str = "anulada: o processo do endpoint trocou de imagem";

/// A imagem nova de uma troca.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Imagem {
    /// O próprio `fluxos`.
    Mesma,
    /// O `impostor`, que se diz `correio`.
    Outra,
}

/// `fabric.<metodo>` de `quem` sobre a entrega `id`: `fabric.status`,
/// `fabric.cancel`.
fn sobre_a_entrega(quem: Chamador, metodo: &str, id: &str) -> String {
    fs_pedir(quem, metodo, &format!(r#"{{"id":"{id}"}}"#))
}

/// O estado de uma entrega para quem a mandou, ou o desfecho da recusa.
fn estado_da_entrega(quem: Chamador, id: &str) -> String {
    let r = sobre_a_entrega(quem, "fabric.status", id);
    if fs_ok(&r) {
        return fs_texto(&r, "state").unwrap_or_default();
    }
    desfecho_na_malha(&r)
}

/// `fabric.recv` de `quem` no `endpoint`, sem esperar: a resposta inteira.
fn receber(quem: Chamador, endpoint: &str) -> String {
    fs_pedir(
        quem,
        "fabric.recv",
        &format!(r#"{{"endpoint":"{endpoint}","max":16}}"#),
    )
}

/// As entregas que uma leitura trouxe: o id, o programa de quem mandou e o
/// resumo dele.
fn lidas(r: &str) -> Vec<(String, String, String)> {
    let raiz = Json(r.as_bytes());
    let entregas = raiz.member("result").and_then(|r| r.member("deliveries"));
    (0..)
        .map_while(|i| entregas.and_then(|l| l.item(i)))
        .filter_map(|e| {
            let texto = |j: Option<Json>, campo: &str| {
                j.and_then(|j| j.member(campo))
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_default()
            };
            let id = e.member("id").and_then(|v| v.as_str())?;
            let de = e.member("from");
            Some((String::from(id), texto(de, "program"), texto(de, "digest")))
        })
        .collect()
}

/// `fabric.discover` de `quem`, com a intenção dos casos: a resposta.
fn descobertos(quem: Chamador) -> String {
    fs_pedir(
        quem,
        "fabric.discover",
        &format!(r#"{{"intent":"{INTENCAO}"}}"#),
    )
}

/// Manda `corpo` de `quem` ao `endpoint`, com `nonce`: o id e se foi o
/// reenvio de uma anterior.
fn mandado(
    quem: Chamador,
    endpoint: &str,
    corpo: &str,
    nonce: u64,
    erro: &'static str,
) -> Result<(String, bool), &'static str> {
    let r = mandar_na_malha(quem, endpoint, corpo, nonce);
    match fs_texto(&r, "id") {
        Some(id) if fs_ok(&r) => Ok((id, r.contains(r#""duplicate":true"#))),
        _ => {
            crate::log_error!("teste", "{}", r);
            Err(erro)
        }
    }
}

/// Um id de entrega desta época que nunca existiu: o de `id` com outro
/// número.
fn que_nunca_existiu(id: &str) -> String {
    format!("{}:999999999", id.split(':').next().unwrap_or(""))
}

/// Quantos registros depois de `antes` têm `metodo` sobre `recurso`.
fn gravados(antes: u64, metodo: &str, recurso: &str) -> usize {
    registros_depois(antes, |e| e.metodo == metodo && e.recurso == recurso).len()
}

/// O endpoint de `quem` — a imagem nova — para a intenção dos casos, pelo
/// `fabric.offer` dela.
fn oferecido(quem: Chamador) -> Result<String, &'static str> {
    let r = fs_pedir(
        quem,
        "fabric.offer",
        &format!(r#"{{"intent":"{INTENCAO}"}}"#),
    );
    fs_texto(&r, "endpoint").ok_or_else(|| {
        crate::log_error!("teste", "{}", r);
        "a imagem nova nao ofereceu de novo"
    })
}

/// O que a imagem anterior deixou antes de uma troca: a entrega que
/// esperava no endpoint dela, a que ela mandou ao `b`, e os dois fluxos com
/// o `b` — o vivo, de que ela é ponta, e o que ela fechou com bytes que o
/// `b` ainda lê.
struct Deixado {
    endpoint: String,
    para_ela: String,
    dela: String,
    resumo_dela: String,
    vivo: String,
    fechado: String,
}

/// Monta o [`Deixado`] da imagem que roda agora no processo `fio`, com o
/// endpoint `endpoint`: `s` manda a ela com `nonce_de_s`.
fn deixar(
    b: &Ponta,
    fio: u64,
    endpoint: &str,
    s: Chamador,
    nonce_de_s: u64,
) -> Result<Deixado, &'static str> {
    let anterior = chamador_de(fio).ok_or("o processo do caso nao esta vivo")?;
    let resumo_dela = match anterior {
        Chamador::Processo {
            programa: crate::autorizacao::Programa::Imagem { resumo, .. },
            ..
        } => sigilo::hex(&resumo),
        _ => return Err("o processo do caso nao tem imagem"),
    };
    let (para_ela, _) = mandado(
        s,
        endpoint,
        "para-a-anterior",
        nonce_de_s,
        "a entrega para a imagem anterior nao entrou",
    )?;
    let (dela, _) = mandado(
        anterior,
        &b.endpoint,
        "da-anterior",
        1,
        "a imagem anterior nao mandou",
    )?;
    // Antes da troca, a janela existe: o mesmo nonce, com o mesmo
    // conteúdo, é o reenvio.
    let (de_novo, duplicata) = mandado(
        anterior,
        &b.endpoint,
        "da-anterior",
        1,
        "o reenvio da imagem anterior foi recusado",
    )?;
    if de_novo != dela || !duplicata {
        return Err("antes da troca, o mesmo nonce nao foi o reenvio");
    }
    // O fluxo vivo: o `b` abre, a imagem anterior aceita.
    let vivo =
        fs_texto(&abrir(b.quem(), endpoint), "stream").ok_or("o b nao abriu o fluxo vivo")?;
    feito(
        &aceitar(anterior, endpoint),
        "a imagem anterior nao aceitou",
    )?;
    // O fechado: a imagem anterior escreve e sai; o `b` ainda lê.
    let fechado = fs_texto(&abrir(b.quem(), endpoint), "stream")
        .ok_or("o b nao abriu o fluxo que vai fechar")?;
    feito(
        &aceitar(anterior, endpoint),
        "a imagem anterior nao aceitou o segundo",
    )?;
    escrito(
        &escrever(anterior, &fechado, b"resto"),
        5,
        "a imagem anterior nao escreveu",
    )?;
    feito(
        &sobre(anterior, "stream.close", &fechado),
        "a imagem anterior nao fechou",
    )?;
    Ok(Deixado {
        endpoint: String::from(endpoint),
        para_ela,
        dela,
        resumo_dela,
        vivo,
        fechado,
    })
}

/// Confere, depois da troca do processo `fio` para `imagem` — registrada
/// depois de `antes` —, o que a imagem anterior deixou em `d`; a imagem nova
/// oferece `novo`, e `s` manda a ela com `nonce_de_s`.
#[allow(clippy::too_many_arguments)]
fn conferir_a_troca(
    b: &Ponta,
    fio: u64,
    imagem: Imagem,
    antes: u64,
    d: &Deixado,
    novo: &str,
    s: Chamador,
    nonce_de_s: u64,
) -> Resultado {
    let nova = chamador_de(fio).ok_or("a imagem nova nao esta viva")?;
    let velho = format!("endpoint:{}", d.endpoint);
    // O endpoint da anterior fechou, gravado uma vez, com o motivo; e o que
    // esperava nele foi anulado, gravado uma vez, com o motivo.
    let fechos = registros_depois(antes, |e| {
        e.metodo == "fabric.withdraw" && e.recurso == velho
    });
    if fechos.len() != 1 || !fechos[0].1.detalhe.contains(FECHADO_NA_TROCA) {
        crate::log_error!("teste", "{:?}", fechos);
        return Err("o endpoint da imagem anterior nao fechou uma vez, com o motivo da troca");
    }
    let para_ela = format!("entrega:{}", d.para_ela);
    let anuladas = registros_depois(antes, |e| {
        e.metodo == "fabric.void" && e.recurso == para_ela
    });
    if anuladas.len() != 1 || !anuladas[0].1.detalhe.contains(ANULADA_NA_TROCA) {
        crate::log_error!("teste", "{:?}", anuladas);
        return Err("a entrega pendente da imagem anterior nao foi anulada, com o motivo da troca");
    }
    if estado_da_entrega(s, &d.para_ela) != "voided" {
        return Err("quem mandou a imagem anterior nao viu a entrega anulada");
    }
    // A descoberta não mostra o endpoint da anterior, e mostra o da nova.
    let vistos = descobertos(s);
    if vistos.contains(&format!(r#""{}""#, d.endpoint)) || !vistos.contains(&format!(r#""{novo}""#))
    {
        crate::log_error!("teste", "{}", vistos);
        return Err("a descoberta nao mostra o programa que roda");
    }
    // O id do endpoint novo não é o da anterior, e o da anterior não
    // resolve para a nova.
    if novo == d.endpoint {
        return Err("a imagem nova recebeu o endpoint da anterior");
    }
    recusado(
        &receber(nova, &d.endpoint),
        "DENY_RESOURCE",
        "a imagem nova leu o endpoint da anterior",
    )?;
    // A nova recebe pelo dela, e só o que foi mandado a ela.
    let (para_a_nova, _) = mandado(
        s,
        novo,
        "para-a-nova",
        nonce_de_s,
        "a entrega para a imagem nova nao entrou",
    )?;
    let r = receber(nova, novo);
    let ids: Vec<String> = lidas(&r).into_iter().map(|(id, ..)| id).collect();
    if ids != [para_a_nova.clone()] {
        crate::log_error!("teste", "{}", r);
        return Err("a imagem nova nao recebeu so o que foi mandado a ela");
    }
    // O que a anterior mandou: a nova não o acha — a mesma resposta de uma
    // entrega que nunca existiu —, e ele segue para o destino, que vê de
    // que programa veio.
    let nunca = que_nunca_existiu(&d.dela);
    for metodo in ["fabric.status", "fabric.cancel"] {
        let da_anterior = desfecho_na_malha(&sobre_a_entrega(nova, metodo, &d.dela));
        let inexistente = desfecho_na_malha(&sobre_a_entrega(nova, metodo, &nunca));
        if da_anterior != "DENY_RESOURCE" || inexistente != da_anterior {
            crate::log_error!("teste", "{}: {} e {}", metodo, da_anterior, inexistente);
            return Err("a imagem nova alcancou uma entrega da anterior");
        }
    }
    let r = receber(b.quem(), &b.endpoint);
    let nome = "fluxos";
    if !lidas(&r)
        .iter()
        .any(|(id, p, resumo)| *id == d.dela && p == nome && *resumo == d.resumo_dela)
    {
        crate::log_error!("teste", "{}", r);
        return Err("a entrega da imagem anterior nao chegou ao destino com o programa dela");
    }
    // A janela zerada: o mesmo nonce e o mesmo conteúdo da anterior criam
    // outra entrega, em nome da nova.
    let (dela_nova, duplicata) = mandado(
        nova,
        &b.endpoint,
        "da-anterior",
        1,
        "a imagem nova nao mandou com o nonce da anterior",
    )?;
    if duplicata || dela_nova == d.dela {
        return Err("o nonce da imagem anterior devolveu a entrega dela a nova");
    }
    // A F6: o fluxo que a troca acabou e o que a anterior fechou. O `b`
    // segue: o motivo do fim de um, e o resto do outro, até o fim.
    if estado(b.quem(), &d.vivo).1.as_deref() != Some("o programa mudou") {
        return Err("o b nao viu o fluxo vivo acabar com a troca");
    }
    ler_e_conferir(
        b.quem(),
        &d.fechado,
        100,
        b"resto",
        true,
        "o b nao leu o que a imagem anterior deixou no fluxo fechado",
    )?;
    // A nova, que pode pedir `stream.status`, não vê nenhum dos dois: a
    // mesma resposta de um fluxo que nunca existiu. O `impostor` não tem
    // `fabric.stream`, e o gate já o recusa pelo manifesto.
    if imagem == Imagem::Mesma {
        for id in [&d.vivo, &d.fechado] {
            recusado(
                &sobre(nova, "stream.status", id),
                "DENY_RESOURCE",
                "a imagem nova viu um fluxo da anterior",
            )?;
        }
    }
    if !crate::malha::coerente() || !crate::fluxo::coerente() {
        return Err("a malha ou os fluxos ficaram incoerentes depois da troca");
    }
    Ok(())
}

/// A troca do `c` para `imagem`, com o que a imagem anterior deixou, e o
/// que se confere depois: devolve o endpoint da imagem nova.
fn uma_troca(
    b: &Ponta,
    c: &Ponta,
    imagem: Imagem,
    endpoint: &str,
    s: Chamador,
    nonce_de_s: &mut u64,
) -> Result<String, &'static str> {
    *nonce_de_s += 1;
    let d = deixar(b, c.fio(), endpoint, s, *nonce_de_s)?;
    let trocas = trocas_feitas();
    let antes = crate::autorizacao::ultimo_registro();
    let novo = match imagem {
        Imagem::Mesma => {
            let desde = c.ditar(TROCAR, PARA_SI)?;
            dito_na_malha(desde, "fluxos: pronto ")?
        }
        Imagem::Outra => {
            let desde = c.ditar(TROCAR, PARA_O_IMPOSTOR)?;
            dito_na_malha(desde, "impostor: pronto")?;
            oferecido(chamador_de(c.fio()).ok_or("o impostor nao esta vivo")?)?
        }
    };
    if trocas_feitas() != trocas + 1 {
        return Err("a troca nao foi contada uma vez");
    }
    *nonce_de_s += 1;
    conferir_a_troca(b, c.fio(), imagem, antes, &d, &novo, s, *nonce_de_s)?;
    Ok(novo)
}

/// A troca para o mesmo programa — o mesmo nome, resumo e editor —, duas
/// vezes seguidas: a cada uma, o endpoint da imagem anterior some da
/// descoberta e fecha, gravado com o motivo; a entrega que esperava nele
/// fica `voided`, gravada com o motivo; a imagem nova oferece de novo, com
/// outro id, e recebe só o que foi mandado a ela; o `fabric.status` e o
/// `fabric.cancel` dela respondem a uma entrega da anterior como a uma que
/// nunca existiu, e a entrega segue para o destino, com o programa que a
/// mandou; o nonce que a anterior usou cria outra entrega; e o
/// `stream.status` dela não vê o fluxo que a troca acabou nem o que a
/// anterior fechou, que a outra ponta ainda lê até o fim.
pub(in crate::testes) fn exec_a_troca_para_o_mesmo_programa_duas_vezes() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 341);
        let b = Ponta::lancar(bia)?;
        let c = match Ponta::lancar(bia) {
            Ok(c) => c,
            Err(e) => return encerrar_todas(Err(e), &[&b]),
        };
        let r = (|| -> Resultado {
            let s = simulado_na_malha(7_897_100, bia, "fabric.send");
            let mut nonce_de_s = 0;
            let segundo = uma_troca(&b, &c, Imagem::Mesma, &c.endpoint, s, &mut nonce_de_s)?;
            uma_troca(&b, &c, Imagem::Mesma, &segundo, s, &mut nonce_de_s)?;
            Ok(())
        })();
        // O `c` roda o `fluxos` de novo, no mesmo canal.
        encerrar_todas(r, &[&c, &b])
    })
}

/// A troca para outro programa da malha: o `impostor`, que se diz
/// `correio`. O mesmo que na troca para o mesmo programa — o endpoint, a
/// entrega pendente, a janela, o que a anterior mandou, os fluxos —, e a
/// entrega da anterior chega ao destino com o programa que a mandou, o
/// `fluxos`, e não com o que roda agora.
pub(in crate::testes) fn exec_a_troca_para_outro_programa() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 342);
        let b = Ponta::lancar(bia)?;
        let c = match Ponta::lancar(bia) {
            Ok(c) => c,
            Err(e) => return encerrar_todas(Err(e), &[&b]),
        };
        let s = simulado_na_malha(7_897_200, bia, "fabric.send");
        let mut nonce_de_s = 0;
        let r = uma_troca(&b, &c, Imagem::Outra, &c.endpoint, s, &mut nonce_de_s).map(|_| ());
        let trocou = crate::fios::processo(c.fio()).is_some_and(|(_, p)| p != c.p.programa);
        let fim_do_impostor = if trocou {
            encerrar_na_malha(CANAL_DO_IMPOSTOR, SAIDA_DO_IMPOSTOR)
        } else {
            c.encerrar()
        };
        encerrar_todas(r.and(fim_do_impostor), &[&b])
    })
}

/// O fim do processo, como controle: o mesmo caminho da troca, com o motivo
/// do fim — o endpoint fecha, o que esperava nele é anulado, e o que ele
/// mandou segue para o destino. Os motivos dizem qual dos dois foi.
pub(in crate::testes) fn exec_o_fim_do_processo_como_controle() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 343);
        let b = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            let c = Ponta::lancar(bia)?;
            let s = simulado_na_malha(7_897_300, bia, "fabric.send");
            let d = match deixar(&b, c.fio(), &c.endpoint, s, 1) {
                Ok(d) => d,
                Err(e) => return encerrar_todas(Err(e), &[&c]),
            };
            let antes = crate::autorizacao::ultimo_registro();
            c.encerrar()?;
            let velho = format!("endpoint:{}", d.endpoint);
            let para_ela = format!("entrega:{}", d.para_ela);
            esperar_ate(
                || {
                    gravado_na_malha(
                        antes,
                        "fabric.withdraw",
                        &velho,
                        Codigo::Allow,
                        "fechado: o processo que o abriu acabou",
                    ) && gravado_na_malha(
                        antes,
                        "fabric.void",
                        &para_ela,
                        Codigo::Allow,
                        "anulada: o processo do endpoint acabou",
                    )
                },
                TETO_DA_MALHA,
            )
            .map_err(|_| "o fim do processo nao fechou o endpoint nem anulou a entrega")?;
            if gravados(antes, "fabric.withdraw", &velho) != 1
                || gravados(antes, "fabric.void", &para_ela) != 1
            {
                return Err("o fim do processo gravou o fecho ou a anulacao mais de uma vez");
            }
            if estado_da_entrega(s, &d.para_ela) != "voided" {
                return Err("quem mandou ao processo que acabou nao viu a entrega anulada");
            }
            let r = receber(b.quem(), &b.endpoint);
            if !lidas(&r).iter().any(|(id, ..)| *id == d.dela) {
                crate::log_error!("teste", "{}", r);
                return Err("o que o processo mandou nao chegou depois do fim dele");
            }
            if estado(b.quem(), &d.vivo).1.as_deref() != Some("o processo acabou") {
                return Err("o b nao viu o fluxo acabar com o processo");
            }
            ler_e_conferir(
                b.quem(),
                &d.fechado,
                100,
                b"resto",
                true,
                "o b nao leu o que o processo deixou no fluxo fechado",
            )
        })();
        encerrar_todas(r, &[&b])
    })
}

/// As entregas chegando de outros núcleos durante a troca: fios do kernel
/// mandam sem parar ao endpoint da imagem anterior, como processos
/// simulados, antes, durante e depois do `exec`. Cada uma aceita tem um fim
/// só — anulada, com o motivo da troca —; as que chegam depois do fecho
/// ouvem que o endpoint não existe; nenhuma fica viva, e a imagem nova não
/// recebe nenhuma pelo endpoint dela.
pub(in crate::testes) fn exec_as_entregas_de_outros_nucleos_durante_a_troca() -> Resultado {
    const FIOS: u64 = 3;
    // Os três fios juntos mandam uns 20 por segundo, menos da metade dos 50
    // da taxa do operador: o balde nunca esvazia, e a imagem nova tem ficha.
    const INTERVALO_MS: u64 = 150;
    static PARAR: AtomicBool = AtomicBool::new(false);
    static PRONTOS: AtomicUsize = AtomicUsize::new(0);
    static ACEITAS: AtomicUsize = AtomicUsize::new(0);
    static INEXISTENTE: AtomicUsize = AtomicUsize::new(0);
    static OUTRAS: AtomicUsize = AtomicUsize::new(0);
    static ENDPOINT: crate::trava::Mutex<String> = crate::trava::Mutex::new(String::new());
    static AUTORIDADE: crate::trava::Mutex<Option<Autoridade>> = crate::trava::Mutex::new(None);
    extern "C" fn mandar(qual: u64) -> ! {
        let endpoint = crate::arch::sem_interrupcoes(|| ENDPOINT.lock().clone());
        let autoridade = crate::arch::sem_interrupcoes(|| *AUTORIDADE.lock());
        if let Some(autoridade) = autoridade {
            let quem = simulado_na_malha(7_897_400 + qual, autoridade, "fabric.send");
            let mut nonce = 0;
            while !PARAR.load(SeqCst) {
                nonce += 1;
                let r = mandar_na_malha(quem, &endpoint, "no meio da troca", nonce);
                match desfecho_na_malha(&r).as_str() {
                    "ALLOW" => ACEITAS.fetch_add(1, SeqCst),
                    "DENY_RESOURCE" => INEXISTENTE.fetch_add(1, SeqCst),
                    // A cota do endpoint cheia, antes da troca; e a taxa
                    // de pedidos do papel, que o gate recusa sob a carga.
                    "DENY_POLICY" | "RATE_LIMIT" => 0,
                    _ => {
                        crate::log_error!("teste", "{}", r);
                        OUTRAS.fetch_add(1, SeqCst)
                    }
                };
                // Um envio a cada `INTERVALO_MS`, de cada fio: carga
                // contínua durante a troca, abaixo da taxa do papel. Os fios
                // mandam como processos da bia, e o balde da taxa é o da
                // pessoa: o mesmo do `oferecer` da imagem nova. Um envio por
                // tique de cada fio esvaziava o balde, e a imagem nova
                // ouvia `RATE_LIMIT` (a CI 581, no aarch64).
                let desde = crate::tempo::uptime_ms();
                while crate::tempo::uptime_ms().saturating_sub(desde) < INTERVALO_MS
                    && !PARAR.load(SeqCst)
                {
                    crate::fios::ceder();
                }
            }
        }
        PRONTOS.fetch_add(1, SeqCst);
        crate::fios::terminar()
    }
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 344);
        let c = Ponta::lancar(bia)?;
        let mut novo = None;
        let r = (|| -> Resultado {
            crate::arch::sem_interrupcoes(|| {
                *ENDPOINT.lock() = c.endpoint.clone();
                *AUTORIDADE.lock() = Some(bia);
            });
            for x in [&PRONTOS, &ACEITAS, &INEXISTENTE, &OUTRAS] {
                x.store(0, SeqCst);
            }
            PARAR.store(false, SeqCst);
            let antes = crate::autorizacao::ultimo_registro();
            for qual in 0..FIOS {
                crate::fios::criar("teste-exec", mandar, qual)?;
            }
            let r = (|| -> Resultado {
                esperar_ate(|| ACEITAS.load(SeqCst) >= 3, TETO_DA_MALHA)
                    .map_err(|_| "os fios nao mandaram antes da troca")?;
                let trocas = trocas_feitas();
                let desde = c.ditar(TROCAR, PARA_SI)?;
                novo = Some(dito_na_malha(desde, "fluxos: pronto ")?);
                if trocas_feitas() != trocas + 1 {
                    return Err("a troca com as entregas chegando nao aconteceu");
                }
                // Os fios seguem mandando depois do fecho: ouvem que ele não
                // existe.
                let inexistentes = INEXISTENTE.load(SeqCst);
                esperar_ate(|| INEXISTENTE.load(SeqCst) > inexistentes, TETO_DA_MALHA)
                    .map_err(|_| "os fios nao mandaram depois da troca")
            })();
            PARAR.store(true, SeqCst);
            esperar_cedendo(|| PRONTOS.load(SeqCst) == FIOS as usize, TETO_DA_MALHA)
                .map_err(|_| "os fios das entregas nao terminaram")?;
            r?;
            if OUTRAS.load(SeqCst) != 0 {
                return Err("um envio durante a troca teve um desfecho inesperado");
            }
            let velho = format!("endpoint:{}", c.endpoint);
            let aceitas = registros_depois(antes, |e| {
                e.metodo == "fabric.send"
                    && e.codigo == Codigo::Allow
                    && e.detalhe.contains("aceita, pendente")
                    && e.recurso.ends_with(&velho)
            });
            if aceitas.len() != ACEITAS.load(SeqCst) || aceitas.is_empty() {
                crate::log_error!(
                    "teste",
                    "{} gravadas, {} aceitas",
                    aceitas.len(),
                    ACEITAS.load(SeqCst)
                );
                return Err("as entregas aceitas antes da troca nao foram todas gravadas");
            }
            for (_, e) in &aceitas {
                let entrega = e.recurso.split(" ; ").next().unwrap_or("");
                let fins = registros_depois(antes, |f| {
                    f.recurso == entrega
                        && matches!(
                            f.metodo.as_str(),
                            "fabric.void" | "fabric.ack" | "fabric.recv" | "fabric.expire"
                        )
                });
                if fins.len() != 1
                    || fins[0].1.metodo != "fabric.void"
                    || !fins[0].1.detalhe.contains(ANULADA_NA_TROCA)
                {
                    crate::log_error!("teste", "{}: {:?}", entrega, fins);
                    return Err("uma entrega aceita antes da troca nao foi anulada uma vez");
                }
            }
            if gravados(antes, "fabric.withdraw", &velho) != 1 {
                return Err("o endpoint da imagem anterior nao fechou uma vez");
            }
            // Nada vivo: só o endpoint da imagem nova, sem nada esperando.
            if crate::malha::contagem() != (1, 0) || !crate::malha::coerente() {
                crate::log_error!("teste", "{:?}", crate::malha::contagem());
                return Err("depois da troca, a malha ficou com algo vivo ou incoerente");
            }
            let novo = novo.as_deref().ok_or("sem o endpoint da imagem nova")?;
            let nova = chamador_de(c.fio()).ok_or("a imagem nova nao esta viva")?;
            // A taxa do papel, que os fios gastaram, volta em pouco.
            let mut r = receber(nova, novo);
            let _ = esperar_ate(
                || {
                    if desfecho_na_malha(&r) == "RATE_LIMIT" {
                        r = receber(nova, novo);
                    }
                    desfecho_na_malha(&r) != "RATE_LIMIT"
                },
                TETO_DA_MALHA,
            );
            if !lidas(&r).is_empty() || !fs_ok(&r) {
                crate::log_error!("teste", "{}", r);
                return Err("a imagem nova recebeu algo mandado a anterior");
            }
            Ok(())
        })();
        crate::arch::sem_interrupcoes(|| *AUTORIDADE.lock() = None);
        encerrar_todas(r, &[&c])
    })
}

/// A entrega e o pedido de fluxo que chegam no meio da troca: o processo
/// para dentro do `exec`, decidido e com a imagem preparada, antes do ponto
/// sem volta; outro processo manda uma entrega ao endpoint dele e pede um
/// fluxo por ele — os dois aceitos: o endpoint ainda é da imagem anterior.
/// Solto, a troca os acaba: a entrega anulada, o pedido de fluxo encerrado
/// (`o endpoint fechou`, gravado dentro da ordem que o `exec` trouxe), cada
/// um uma vez; e o par que manda de novo, depois, ouve que o endpoint não
/// existe.
pub(in crate::testes) fn exec_a_entrega_e_o_pedido_no_meio_da_troca() -> Resultado {
    let Some(nucleo) = crate::testes::outro_nucleo() else {
        crate::log_info!(
            "teste",
            "um nucleo so: a pausa no handler precisa de outro nucleo"
        );
        return Ok(());
    };
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 345);
        let b = Ponta::lancar(bia)?;
        let c = match Ponta::lancar(bia) {
            Ok(c) => c,
            Err(e) => return encerrar_todas(Err(e), &[&b]),
        };
        let r = (|| -> Resultado {
            let s = simulado_na_malha(7_897_500, bia, "fabric.send");
            if !crate::fios::fixar(c.fio(), Some(nucleo)) {
                return Err("o processo nao foi preso a outro nucleo");
            }
            let antes = crate::autorizacao::ultimo_registro();
            pausa::armar(c.fio());
            let desde = match c.ditar(TROCAR, PARA_SI) {
                Ok(d) => d,
                Err(e) => {
                    pausa::soltar();
                    return Err(e);
                }
            };
            if esperar_cedendo(pausa::parada, TETO_DA_MALHA).is_err() {
                pausa::soltar();
                return Err("a troca nao parou antes do ponto sem volta");
            }
            // No meio: a entrega e o pedido de fluxo, de outros processos.
            let no_meio = mandado(s, &c.endpoint, "no-meio", 1, "a entrega do meio nao entrou");
            let pedido = fs_texto(&abrir(b.quem(), &c.endpoint), "stream");
            pausa::soltar();
            let (no_meio, _) = no_meio?;
            let pedido = pedido.ok_or("o pedido de fluxo do meio nao entrou")?;
            let novo = dito_na_malha(desde, "fluxos: pronto ")?;
            let entrega = format!("entrega:{no_meio}");
            let anuladas =
                registros_depois(antes, |e| e.metodo == "fabric.void" && e.recurso == entrega);
            if anuladas.len() != 1 || !anuladas[0].1.detalhe.contains(ANULADA_NA_TROCA) {
                crate::log_error!("teste", "{:?}", anuladas);
                return Err("a entrega do meio nao foi anulada uma vez pela troca");
            }
            if estado_da_entrega(s, &no_meio) != "voided" {
                return Err("quem mandou no meio nao viu a entrega anulada");
            }
            fim_gravado_com(antes, &pedido, politica::fluxo::motivo::ENDPOINT)?;
            if gravados(antes, "stream.end", &format!("fluxo:{pedido}")) != 1 {
                return Err("o pedido de fluxo do meio nao acabou uma vez");
            }
            if estado(b.quem(), &pedido).1.as_deref() != Some(politica::fluxo::motivo::ENDPOINT) {
                return Err("quem pediu o fluxo no meio nao viu o endpoint fechar");
            }
            // Depois: o endpoint da anterior não existe, o da nova recebe.
            recusado(
                &mandar_na_malha(s, &c.endpoint, "depois", 2),
                "DENY_RESOURCE",
                "o par mandou ao endpoint da imagem anterior depois da troca",
            )?;
            mandado(s, &novo, "depois", 3, "o par nao mandou a imagem nova")?;
            Ok(())
        })();
        pausa::soltar();
        let _ = crate::fios::fixar(c.fio(), None);
        encerrar_todas(r, &[&c, &b])
    })
}

/// A revogação e a troca, no meio e depois. No meio — o processo parado
/// dentro do `exec`, antes do ponto sem volta —, a revogação fecha o
/// endpoint dele e anula o que esperava nele, e a troca, decidida de novo,
/// não acontece: o fecho e a anulação são gravados uma vez só, com o motivo
/// da revogação. Depois — a troca já feita —, a revogação fecha o endpoint
/// da imagem nova, e o da anterior continua gravado uma vez só, com o
/// motivo da troca.
pub(in crate::testes) fn exec_a_revogacao_no_meio_e_depois_da_troca() -> Resultado {
    const NO_MEIO: [u8; 32] = [0x6f; 32];
    const DEPOIS: [u8; 32] = [0x70; 32];
    fn agente(semente: &[u8; 32], nome: &str) -> Autoridade {
        let chave = sigilo::publica_de(semente);
        crate::identidade::registrar_agente_de_teste(chave, nome, "operador");
        Autoridade::Sessao {
            sessao: 3,
            chave: Some(chave),
        }
    }
    let r = com_os_fluxos(|| {
        // No meio, com outro núcleo para o processo parar.
        if let Some(nucleo) = crate::testes::outro_nucleo() {
            let k = agente(&NO_MEIO, "exec-meio");
            let c = Ponta::lancar(k)?;
            let r = (|| -> Resultado {
                let s = simulado_na_malha(7_897_600, k, "fabric.send");
                let (pendente, _) = mandado(
                    s,
                    &c.endpoint,
                    "pendente",
                    1,
                    "a entrega pendente nao entrou",
                )?;
                if !crate::fios::fixar(c.fio(), Some(nucleo)) {
                    return Err("o processo nao foi preso a outro nucleo");
                }
                let trocas = trocas_feitas();
                let antes = crate::autorizacao::ultimo_registro();
                pausa::armar(c.fio());
                let desde = c.ditar(TROCAR, PARA_O_OLA)?;
                esperar_cedendo(pausa::parada, TETO_DA_MALHA)
                    .map_err(|_| "a troca nao parou antes do ponto sem volta")?;
                let revogada = crate::identidade::revogar(&sigilo::publica_de(&NO_MEIO));
                pausa::soltar();
                revogada.map_err(|_| "a chave do agente nao foi revogada")?;
                dito_na_malha(desde, "fluxos: trocar devolveu ")?;
                if trocas_feitas() != trocas {
                    return Err("a troca aconteceu com a chave revogada no meio");
                }
                let velho = format!("endpoint:{}", c.endpoint);
                let fechos = registros_depois(antes, |e| {
                    e.metodo == "fabric.withdraw" && e.recurso == velho
                });
                let entrega = format!("entrega:{pendente}");
                let anuladas =
                    registros_depois(antes, |e| e.metodo == "fabric.void" && e.recurso == entrega);
                if fechos.len() != 1
                    || fechos[0].1.detalhe.contains(FECHADO_NA_TROCA)
                    || anuladas.len() != 1
                    || anuladas[0].1.detalhe.contains(ANULADA_NA_TROCA)
                {
                    crate::log_error!("teste", "{:?} {:?}", fechos, anuladas);
                    return Err("a revogacao no meio nao fechou e anulou uma vez, so ela");
                }
                Ok(())
            })();
            pausa::soltar();
            let _ = crate::fios::fixar(c.fio(), None);
            encerrar_todas(r, &[&c])?;
        } else {
            crate::log_info!("teste", "um nucleo so: a revogacao no meio fica de fora");
        }
        // Depois da troca.
        let k = agente(&DEPOIS, "exec-depois");
        let c = Ponta::lancar(k)?;
        let r = (|| -> Resultado {
            let s = simulado_na_malha(7_897_700, k, "fabric.send");
            let (pendente, _) = mandado(
                s,
                &c.endpoint,
                "pendente",
                1,
                "a entrega pendente nao entrou",
            )?;
            let antes = crate::autorizacao::ultimo_registro();
            let desde = c.ditar(TROCAR, PARA_SI)?;
            let novo = dito_na_malha(desde, "fluxos: pronto ")?;
            crate::identidade::revogar(&sigilo::publica_de(&DEPOIS))
                .map_err(|_| "a chave do agente nao foi revogada")?;
            let velho = format!("endpoint:{}", c.endpoint);
            let do_novo = format!("endpoint:{novo}");
            esperar_ate(
                || gravados(antes, "fabric.withdraw", &do_novo) == 1,
                TETO_DA_MALHA,
            )
            .map_err(|_| "a revogacao nao fechou o endpoint da imagem nova")?;
            let fechos = registros_depois(antes, |e| {
                e.metodo == "fabric.withdraw" && e.recurso == velho
            });
            let entrega = format!("entrega:{pendente}");
            let anuladas =
                registros_depois(antes, |e| e.metodo == "fabric.void" && e.recurso == entrega);
            if fechos.len() != 1
                || !fechos[0].1.detalhe.contains(FECHADO_NA_TROCA)
                || anuladas.len() != 1
                || !anuladas[0].1.detalhe.contains(ANULADA_NA_TROCA)
            {
                crate::log_error!("teste", "{:?} {:?}", fechos, anuladas);
                return Err("a revogacao depois da troca mexeu no que a troca fechou");
            }
            if crate::malha::contagem() != (0, 0) || !crate::malha::coerente() {
                crate::log_error!("teste", "{:?}", crate::malha::contagem());
                return Err("depois da revogacao, a malha ficou com algo vivo");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&c])
    });
    crate::identidade::esquecer_registrados();
    r
}

/// O dono de um endpoint troca de imagem com a ordem das gravações nas mãos
/// de outro fio: o fecho do endpoint acaba os pedidos de fluxo que
/// esperavam nele, e grava; então o `exec` toma a ordem como quem é ponta
/// de fluxo — sem esperá-la no handler: dá a vez e roda de novo, adiado,
/// enquanto ela está com o outro —, e troca quando ela é solta, com o
/// endpoint fechado e a entrega que esperava nele anulada.
pub(in crate::testes) fn exec_o_dono_de_endpoint_troca_com_a_ordem() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 346);
        let c = Ponta::lancar(bia)?;
        let r = (|| -> Resultado {
            if crate::fluxo::processo_e_ponta(c.fio()) {
                return Err("o processo do caso e ponta de um fluxo");
            }
            let s = simulado_na_malha(7_897_800, bia, "fabric.send");
            let (pendente, _) = mandado(
                s,
                &c.endpoint,
                "pendente",
                1,
                "a entrega pendente nao entrou",
            )?;
            let trocas = trocas_feitas();
            let adiadas = crate::usuario::trocas_adiadas_de_teste();
            let antes = crate::autorizacao::ultimo_registro();
            let presa = OrdemPresa::prender(None)?;
            let desde = match c.ditar(TROCAR, PARA_SI) {
                Ok(d) => d,
                Err(e) => {
                    drop(presa);
                    return Err(e);
                }
            };
            // Adiada, e de novo: com a ordem presa, não troca.
            let adiou = esperar_cedendo(
                || crate::usuario::trocas_adiadas_de_teste() >= adiadas + 2,
                TETO_DA_MALHA,
            );
            let trocou_com_a_ordem_presa = trocas_feitas() != trocas;
            let presa_o_tempo_todo = presa.presa();
            drop(presa);
            adiou.map_err(|_| "a troca do dono de endpoint nao foi adiada com a ordem presa")?;
            if trocou_com_a_ordem_presa {
                return Err("o dono de endpoint trocou de imagem sem a ordem das gravacoes");
            }
            if !presa_o_tempo_todo {
                return Err("a ordem das gravacoes nao ficou presa durante a troca");
            }
            dito_na_malha(desde, "fluxos: pronto ")?;
            if trocas_feitas() != trocas + 1 {
                return Err("solta a ordem, a troca do dono de endpoint nao aconteceu");
            }
            let entrega = format!("entrega:{pendente}");
            if !gravado_na_malha(
                antes,
                "fabric.withdraw",
                &format!("endpoint:{}", c.endpoint),
                Codigo::Allow,
                FECHADO_NA_TROCA,
            ) || !gravado_na_malha(
                antes,
                "fabric.void",
                &entrega,
                Codigo::Allow,
                ANULADA_NA_TROCA,
            ) {
                return Err("a troca adiada nao fechou o endpoint nem anulou a entrega");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&c])
    })
}

/// O pedido de fluxo que esperava no endpoint da imagem anterior quando ela
/// trocou: a troca fecha o endpoint e o pedido acaba — depois de o processo
/// largar o que alcançava. A imagem nova, no mesmo fio, não vê o pedido: o
/// `stream.status` e o `stream.close` dela respondem como para um fluxo que
/// nunca existiu. Quem pediu vê o endpoint fechar.
pub(in crate::testes) fn exec_o_pedido_que_esperava_no_endpoint_da_anterior() -> Resultado {
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 347);
        let b = Ponta::lancar(bia)?;
        let c = match Ponta::lancar(bia) {
            Ok(c) => c,
            Err(e) => return encerrar_todas(Err(e), &[&b]),
        };
        let r = (|| -> Resultado {
            let pendente = pedido(b.quem(), &c)?;
            let antes = crate::autorizacao::ultimo_registro();
            let desde = c.ditar(TROCAR, PARA_SI)?;
            dito_na_malha(desde, "fluxos: pronto ")?;
            fim_gravado_com(antes, &pendente, politica::fluxo::motivo::ENDPOINT)?;
            let nova = chamador_de(c.fio()).ok_or("a imagem nova nao esta viva")?;
            let nunca = que_nunca_existiu(&pendente);
            // Antes de quem pediu saber do fim: depois, a lápide sai.
            for metodo in ["stream.status", "stream.close"] {
                let da_anterior = desfecho_na_malha(&sobre(nova, metodo, &pendente));
                let inexistente = desfecho_na_malha(&sobre(nova, metodo, &nunca));
                if da_anterior != "DENY_RESOURCE" || inexistente != da_anterior {
                    crate::log_error!("teste", "{}: {} e {}", metodo, da_anterior, inexistente);
                    return Err("a imagem nova viu o pedido que esperava na anterior");
                }
            }
            if estado(b.quem(), &pendente).1.as_deref() != Some(politica::fluxo::motivo::ENDPOINT) {
                return Err("quem pediu nao viu o endpoint da imagem anterior fechar");
            }
            if !crate::fluxo::coerente() {
                return Err("os fluxos ficaram incoerentes depois da troca");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&c, &b])
    })
}

/// Manda 1 corpo de `quem` a `endpoint`, com `nonce`: se a recusa é a da
/// cota do canal (`DENY_POLICY`, "quem manda ja tem 32 entregas vivas") —
/// `Some(true)` —, se entrou — `Some(false)` —, e `None` com outro desfecho.
fn cota_na_malha(quem: Chamador, endpoint: &str, nonce: u64) -> Option<bool> {
    let r = mandar_na_malha(quem, endpoint, "a", nonce);
    if fs_ok(&r) {
        return Some(false);
    }
    if fs_texto(&r, "code").as_deref() == Some("DENY_POLICY")
        && fs_texto(&r, "error").is_some_and(|e| e.contains("32 entregas vivas"))
    {
        return Some(true);
    }
    crate::log_error!("teste", "{}", r);
    None
}

/// O B1 do adversário da M-EXEC (o lote M-EXEC-2): o `exec` não zera a cota
/// de entregas do processo. A imagem anterior manda as 32 do canal a dois
/// endpoints que não leem; a troca as larga — o `fabric.status` da nova
/// responde como a uma que não existe —, mas elas contam em `VIVAS_POR_CANAL`
/// até saírem: a imagem nova ouve `DENY_POLICY` (a cota), repetidas trocas não passam
/// das 32 vivas do canal, e o outro processo do titular ainda manda. Quem
/// recebe lê e confirma uma, e a vaga volta.
pub(in crate::testes) fn exec_as_largadas_contam_na_cota_do_canal() -> Resultado {
    const COTA: u64 = politica::malha::VIVAS_POR_CANAL as u64;
    com_os_fluxos(|| {
        let (_, bia) = pessoa("bia", 348);
        let b = Ponta::lancar(bia)?;
        let d = match Ponta::lancar(bia) {
            Ok(d) => d,
            Err(e) => return encerrar_todas(Err(e), &[&b]),
        };
        let c = match Ponta::lancar(bia) {
            Ok(c) => c,
            Err(e) => return encerrar_todas(Err(e), &[&b, &d]),
        };
        let r = (|| -> Resultado {
            let anterior = chamador_de(c.fio()).ok_or("o processo do caso nao esta vivo")?;
            let alvos = [b.endpoint.as_str(), d.endpoint.as_str()];
            let mut primeira = String::new();
            for n in 1..=COTA {
                let (id, _) = mandado(
                    anterior,
                    alvos[((n + 1) % 2) as usize],
                    "a",
                    n,
                    "a imagem anterior nao mandou ate a cota",
                )?;
                if n == 1 {
                    primeira = id;
                }
            }
            if cota_na_malha(anterior, alvos[0], COTA + 1) != Some(true) {
                return Err("a imagem anterior passou da cota do canal");
            }
            let s = simulado_na_malha(7_897_900, bia, "fabric.send");
            // Três trocas seguidas: a cota não volta a cada uma.
            let mut nova = anterior;
            for troca in 1..=3u64 {
                let desde = c.ditar(TROCAR, PARA_SI)?;
                dito_na_malha(desde, "fluxos: pronto ")?;
                nova = chamador_de(c.fio()).ok_or("a imagem nova nao esta viva")?;
                // Largada: a nova não a alcança...
                if estado_da_entrega(nova, &primeira) != "DENY_RESOURCE" {
                    return Err("a imagem nova alcanca o que a anterior mandou");
                }
                // ... mas ela conta: a nova ouve a cota, e a malha não cresce.
                if cota_na_malha(nova, alvos[0], 1) != Some(true) {
                    return Err("a troca de imagem devolveu a cota do canal");
                }
                if crate::malha::contagem().1 != COTA as usize {
                    crate::log_error!("teste", "{:?} na troca {}", crate::malha::contagem(), troca);
                    return Err("a malha passou das 32 vivas do canal depois da troca");
                }
            }
            // O outro processo do titular ainda manda: a cota é por canal.
            if cota_na_malha(s, alvos[0], 1) != Some(false) {
                return Err("o outro processo do titular nao conseguiu mandar");
            }
            // Quem recebe lê e confirma uma das largadas: a vaga volta.
            let lidas = lidas(&receber(b.quem(), &b.endpoint));
            let (id, _, _) = lidas
                .iter()
                .find(|(i, _, _)| *i == primeira)
                .ok_or("quem recebe nao leu a primeira entrega largada")?;
            feito(
                &fs_pedir(b.quem(), "fabric.ack", &format!(r#"{{"id":"{id}"}}"#)),
                "quem recebe nao confirmou a largada",
            )?;
            if cota_na_malha(nova, alvos[0], 1) != Some(false) {
                return Err("a vaga da largada que saiu nao voltou ao canal");
            }
            if !crate::malha::coerente() {
                return Err("a malha ficou incoerente");
            }
            Ok(())
        })();
        encerrar_todas(r, &[&c, &d, &b])
    })
}

/// A linha de um `fabric.send` ao dispositivo `par`, com `nonce` e `corpo`.
fn envio_ao_par(nonce: u64, corpo: &str) -> String {
    pedido_rpc(
        "fabric.send",
        &format!(
            r#"{{"device":"dispositivo:par","endpoint":"e:1","intent":"{INTENCAO}","body":"{corpo}","nonce":{nonce}}}"#
        ),
    )
}

/// A resposta do par a um `fabric.send`, que deu o id `id` à entrega.
fn resposta_do_par(id: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true,"id":"{id}","version":1,"duplicate":false}}}}"#
    )
}

/// O desfecho do `fabric.status` de `quem` sobre a entrega remota `id` do
/// `par`: `SUSPENSO` se o pedido saiu para o par, ou o código da recusa.
fn estado_remoto(quem: Chamador, id: &str) -> String {
    let linha = pedido_rpc(
        "fabric.status",
        &format!(r#"{{"device":"dispositivo:par","id":"{id}"}}"#),
    );
    match crate::nativo::responder_suspensivel_de_teste(quem, &linha) {
        Ok(r) => crate::testes::enlace::codigo_do_envelope(&r),
        Err(_) => String::from("SUSPENSO"),
    }
}

/// A lacuna do enlace que o adversário da M-EXEC deixou (o lote M-EXEC-2):
/// a troca de imagem leva os pedidos do processo a outros dispositivos pelo
/// mesmo caminho do fim (`enlace::canal_acabou`). O `fluxos` — com
/// `fabric.remote` no manifesto — manda um `fabric.send` ao par, que
/// responde, e a entrega fica lembrada; deixa um segundo a caminho e um
/// terceiro na fila; e troca de imagem. Depois da troca, a tabela do
/// enlace não tem pedido nenhum dele; o `fabric.status` da nova sobre a
/// entrega remota da anterior é `DENY_RESOURCE`, como sobre um id que
/// nunca existiu; a resposta tardia do par ao pedido que ia a caminho não
/// chega a ninguém; e o reenvio do segundo, com o mesmo nonce, é um pedido
/// novo — com o nonce seguinte do enlace, e o corpo dele — e não o pedido
/// da anterior nem o terceiro.
pub(in crate::testes) fn exec_o_enlace_da_imagem_anterior() -> Resultado {
    use crate::rede::espera::Desfecho;
    use crate::testes::enlace::{
        PAR_DA_ORIGEM, ParQueResponde, RELACAO, admin, com_o_enlace, pessoa_com_sessao,
        registro_de_dispositivo,
    };
    com_o_enlace(|| {
        crate::fluxo::esvaziar_de_teste();
        let r = (|| -> Resultado {
            let (sessao, bia) = pessoa_com_sessao("bia", "operador")?;
            admin(
                "device.register",
                &registro_de_dispositivo(
                    &sigilo::publica_de(&PAR_DA_ORIGEM),
                    "par",
                    bia,
                    "dispositivo",
                    Some("tcp:10.0.2.100:7071"),
                    Some(RELACAO),
                ),
                None,
            )?;
            let c = Ponta::lancar(Autoridade::Pessoa { sessao })?;
            let r = (|| -> Resultado {
                let suspende = crate::nativo::responder_suspensivel_de_teste;
                let anterior = chamador_de(c.fio()).ok_or("o processo do caso nao esta vivo")?;
                // O primeiro: o par responde, e a entrega fica lembrada.
                let a = envio_ao_par(7, "primeiro");
                let espera = match suspende(anterior, &a) {
                    Err(e) => e,
                    Ok(r) => {
                        crate::log_error!("teste", "{}", r);
                        return Err("o pedido ao par nao suspendeu");
                    }
                };
                let t = crate::enlace::tomar().ok_or("o pedido nao entrou na fila")?;
                let mut via = ParQueResponde::novo(PAR_DA_ORIGEM, Some(&resposta_do_par("ep:3")));
                crate::enlace::levar_pela_via_de_teste(&t, &mut via);
                if espera.conferir(None) != Some(Desfecho::Chegou) {
                    return Err("quem esperava nao acordou com a resposta do par");
                }
                drop(espera);
                let lido = crate::nativo::responder_de_teste(anterior, &a);
                if !lido.contains(r#""id":"ep:3""#) {
                    crate::log_error!("teste", "{}", lido);
                    return Err("a reexecucao nao leu a resposta do par");
                }
                // Antes da troca, a anterior alcança a entrega remota.
                let consulta = pedido_rpc(
                    "fabric.status",
                    r#"{"device":"dispositivo:par","id":"ep:3"}"#,
                );
                let consultando = match suspende(anterior, &consulta) {
                    Err(e) => e,
                    Ok(_) => return Err("a anterior nao alcancou a entrega remota dela"),
                };
                let ts = crate::enlace::tomar().ok_or("a consulta nao entrou na fila")?;
                let mut via = ParQueResponde::novo(
                    PAR_DA_ORIGEM,
                    Some(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"state":"pending"}}"#),
                );
                crate::enlace::levar_pela_via_de_teste(&ts, &mut via);
                drop(consultando);
                // O segundo vai a caminho, e o terceiro espera na fila.
                let b = envio_ao_par(8, "segundo");
                let esperando_b = suspende(anterior, &b)
                    .err()
                    .ok_or("o segundo pedido ao par nao suspendeu")?;
                let t_b = crate::enlace::tomar().ok_or("o segundo nao entrou na fila")?;
                let esperando_c = suspende(anterior, &envio_ao_par(9, "terceiro"))
                    .err()
                    .ok_or("o terceiro pedido ao par nao suspendeu")?;
                if crate::enlace::pedidos() != 3 {
                    return Err("a fila do enlace nao tem o que a anterior deixou");
                }

                let desde = c.ditar(TROCAR, PARA_SI)?;
                dito_na_malha(desde, "fluxos: pronto ")?;
                let nova = chamador_de(c.fio()).ok_or("a imagem nova nao esta viva")?;

                // A tabela do enlace não tem mais nada dele, e quem esperava
                // acordou.
                if crate::enlace::pedidos() != 0 || crate::enlace::tomar().is_some() {
                    return Err("a troca deixou pedidos do processo na fila do enlace");
                }
                if esperando_b.conferir(None).is_none() || esperando_c.conferir(None).is_none() {
                    return Err("a troca nao acordou quem esperava o par");
                }
                // A entrega remota da anterior: como um id que nunca existiu.
                for id in ["ep:3", "ep:999"] {
                    if estado_remoto(nova, id) != "DENY_RESOURCE" {
                        return Err("a imagem nova alcanca a entrega remota da anterior");
                    }
                }
                // A resposta tardia do par ao segundo, que ia a caminho: não
                // chega a ninguém.
                let mut tardia =
                    ParQueResponde::novo(PAR_DA_ORIGEM, Some(&resposta_do_par("ep:99")));
                crate::enlace::levar_pela_via_de_teste(&t_b, &mut tardia);
                if crate::enlace::pedidos() != 0 {
                    return Err("a resposta tardia do par criou um pedido");
                }
                // O reenvio do segundo, com o mesmo nonce, é um pedido novo.
                let reenvio = suspende(nova, &b)
                    .err()
                    .ok_or("o reenvio do segundo nao suspendeu: era o da anterior")?;
                let t2 = crate::enlace::tomar().ok_or("o reenvio nao entrou na fila")?;
                if t2.id == t_b.id {
                    return Err("o reenvio foi o pedido da anterior");
                }
                let mut via = ParQueResponde::novo(PAR_DA_ORIGEM, Some(&resposta_do_par("ep:5")));
                crate::enlace::levar_pela_via_de_teste(&t2, &mut via);
                let mensagem = Json(via.viu_mensagem.trim_end().as_bytes());
                let rpc = mensagem.member("rpc").ok_or("a mensagem nao tem a linha")?;
                let params = rpc.member("params").ok_or("a linha nao tem parametros")?;
                // A anterior gastou 1 (primeiro), 2 (segundo) e 3 (terceiro):
                // o do reenvio é o 4, com o corpo do segundo.
                if params.member("nonce").and_then(|v| v.as_u64()) != Some(4)
                    || params.member("body").and_then(|v| v.as_str()) != Some("segundo")
                {
                    crate::log_error!("teste", "{}", via.viu_mensagem);
                    return Err("o reenvio nao ganhou o nonce seguinte do enlace");
                }
                if reenvio.conferir(None) != Some(Desfecho::Chegou) {
                    return Err("quem reenviou nao acordou com a resposta do par");
                }
                drop(reenvio);
                // A resposta é a do reenvio, e não a tardia.
                let lido = crate::nativo::responder_de_teste(nova, &b);
                if !lido.contains(r#""id":"ep:5""#) || lido.contains("ep:99") {
                    crate::log_error!("teste", "{}", lido);
                    return Err("o reenvio nao leu a resposta do par a ele");
                }
                if estado_remoto(nova, "ep:99") != "DENY_RESOURCE"
                    || estado_remoto(nova, "ep:3") != "DENY_RESOURCE"
                {
                    return Err("a nova alcanca a entrega remota da anterior ou a tardia");
                }
                if estado_remoto(nova, "ep:5") != "SUSPENSO" {
                    return Err("a nova nao alcanca a entrega remota dela");
                }
                Ok(())
            })();
            encerrar_todas(r, &[&c])
        })();
        let coerente = crate::fluxo::coerente();
        crate::fluxo::esvaziar_de_teste();
        r?;
        if !coerente {
            return Err("a tabela de fluxos ficou incoerente");
        }
        Ok(())
    })
}
