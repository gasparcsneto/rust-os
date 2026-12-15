//! Os casos `pedir:` — a decisão C-PEDIR, de 14/12/2026: os limites antes
//! das recusas do pedido nativo de um processo (o PEDIR, que o executor
//! atende).
//!
//! - **(a)**: o programa que insiste num comando que o manifesto não
//!   declara paga a ficha do papel de quem o lançou antes de a recusa se
//!   gravar; passada a taxa, ouve a recusa da taxa, e a auditoria a agrega.
//! - **(b)**: o processo que ficou sem papel — a pessoa que saiu, o agente
//!   revogado —, com o processo ainda pedindo, fica no teto dos baldes da
//!   AUD-INUNDA: o do processo, o do titular do nascimento — vários
//!   processos, em várias sessões, dividem o dele — e o de todos. Acima do
//!   teto, a mesma recusa, contada; a próxima que se grava diz a soma da
//!   série. Nenhuma recusa some sem agregado.
//! - **Os casos que fecham o teto**, cada um contra um ramo que os
//!   anteriores não separam: o titular do nascimento com processos de
//!   verdade (e não fios de número fixo), a marca do anel, o papel que a
//!   política não tem e o pedido inválido — que também passa pelo teto.
//! - **O controle**: o processo contido paga a taxa antes da recusa da
//!   contenção, como antes, e nada dele passa pelo teto de quem não tem
//!   papel.
//!
//! Os pedidos vão pelo gate inteiro do pedido nativo
//! ([`crate::nativo::responder_de_teste`]), com o processo — um fio de
//! número fixo do caso, a autoridade de quem o lançou e o programa — no
//! chamador, como o executor o monta. Os casos rodam com o journal levando
//! a auditoria, como fora da suíte: é ele quem faz a marca do anel valer.

use alloc::vec::Vec;

use super::inunda::{com_o_journal_drenando, teto};
use super::{Resultado, decisao_do_envelope, esperar_ate, pedido_rpc};
use crate::autorizacao::{AGREGADO_SEM_PAPEL, Autoridade, Chamador, Programa};
use crate::contrapressao::{self, POR_PROCESSO, POR_TITULAR};
use crate::oleoduto;
use crate::pessoas::Console;
use politica::Codigo;

/// Quantos pedidos a insistência de um processo faz.
const PEDIDOS: u64 = 400;

/// O pedido que o manifesto dos casos declara: a leitura de um arquivo que
/// ninguém tem. Sem papel, a decisão o recusa.
const LEITURA: &str = r#"{"path":"/armazem/pedir/negado"}"#;

/// Um programa de usuário cujo manifesto declara só `fs.read`.
fn programa(n: u8) -> Programa {
    Programa::Imagem {
        manifesto: Some(super::manifesto_de_teste("pedir", "fs.read")),
        resumo: [n; 32],
        editor: None,
    }
}

/// Espera `ms` milissegundos, cedendo a CPU.
fn esperar_ms(ms: u64) {
    let ate = crate::tempo::uptime_ms() + ms;
    while crate::tempo::uptime_ms() < ate {
        crate::fios::ceder();
    }
}

/// A decisão do gate sobre `pedido`, pedido por `chamador`.
fn pedir(chamador: Chamador, pedido: &str) -> alloc::string::String {
    decisao_do_envelope(&crate::nativo::responder_de_teste(chamador, pedido))
}

/// Os registros do processo `fio` depois do registro `desde` cujo código
/// `filtro` aceita: quantos, e quantas recusas eles dizem — uma cada, mais
/// a soma da série que um agregado do teto de quem não tem papel leva.
fn registros_de(fio: u64, desde: u64, filtro: impl Fn(Codigo) -> bool) -> (u64, u64) {
    let prefixo = alloc::format!("pelo processo {fio} (");
    let marca = alloc::format!(" {AGREGADO_SEM_PAPEL}; ");
    crate::autorizacao::com_auditoria(|c| {
        let (mut registros, mut recusas) = (0u64, 0u64);
        for r in c.ultimos(crate::autorizacao::CAPACIDADE_DA_AUDITORIA) {
            let e = &r.evento;
            if r.seq <= desde || !filtro(e.codigo) || !e.detalhe.starts_with(prefixo.as_str()) {
                continue;
            }
            registros += 1;
            recusas += 1 + e
                .detalhe
                .split_once(marca.as_str())
                .and_then(|(antes, _)| antes.rsplit(' ').next())
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);
        }
        (registros, recusas)
    })
    .unwrap_or((0, 0))
}

/// Fecha a série do processo `fio` sem papel: pede de novo, uma ficha do
/// processo depois da outra, até um registro dele se gravar — o que leva a
/// soma da série. Cada resposta tem de ser `esperada`. Devolve quantos
/// pedidos fez.
fn fechar_a_serie(
    chamador: Chamador,
    pedido: &str,
    esperada: &str,
    fio: u64,
    desde: u64,
) -> Result<u64, &'static str> {
    let gravados = registros_de(fio, desde, |_| true).0;
    for n in 1..=100 {
        esperar_ms(1_000 / u64::from(POR_PROCESSO.por_segundo) + 10);
        if pedir(chamador, pedido) != esperada {
            return Err("a recusa do processo sem papel mudou ao fechar a serie");
        }
        if registros_de(fio, desde, |_| true).0 > gravados {
            return Ok(n);
        }
    }
    Err("a serie do processo sem papel nao se fechou: nenhum registro voltou a se gravar")
}

// ---------------------------------------------------------------------------
// (a): a taxa do papel antes da recusa do manifesto
// ---------------------------------------------------------------------------

/// O A1 do adversário da AUD-INUNDA, como caso: um programa, sem privilégio
/// nenhum, pede em laço um comando que o manifesto dele não declara. Cada
/// pedido era recusado **e gravado** antes da taxa do papel, acima do teto
/// de todos. Agora ele paga a ficha do papel de quem o lançou antes da
/// recusa: as recusas do manifesto gravadas ficam na taxa do papel, uma
/// por pedido que passou por ela; as outras ouvem `RATE_LIMIT`, e a
/// auditoria as agrega — a primeira de cada série e a soma, gravada quando
/// um pedido passa de novo. Quem tem papel não passa pelo teto de quem não
/// tem.
pub(super) fn o_programa_que_insiste_paga_a_taxa() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(o_programa_que_insiste_por_dentro);
    crate::pessoas::esquecer_registradas();
    r
}

fn o_programa_que_insiste_por_dentro() -> Resultado {
    const FIO: u64 = 7_100_001;
    let taxa = crate::autorizacao::com_politica(|p| p.papel("operador").map(|r| r.taxa))
        .ok_or("o papel operador nao esta na politica")?;
    let sessao =
        crate::pessoas::sessao_de_teste(Console::Terminal(351), "pedir-insiste", "operador");
    let chamador = Chamador::Processo {
        fio: FIO,
        autoridade: Autoridade::Pessoa { sessao },
        programa: programa(0x71),
    };
    let pedido = pedido_rpc("system.info", "{}");
    let contadas = contrapressao::contas().sem_papel_contadas;
    let antes = crate::autorizacao::ultimo_registro();
    let inicio = crate::tempo::uptime_ms();
    let (mut negadas, mut taxadas) = (0u64, 0u64);
    let mut contar = |decisao: &str| -> Result<bool, &'static str> {
        match decisao {
            "DENY_PERMISSION" => negadas += 1,
            "RATE_LIMIT" => taxadas += 1,
            outra => {
                crate::log_error!("teste", "pedir: {}", outra);
                return Err(
                    "o comando nao declarado nao ouviu a recusa do manifesto nem a da taxa",
                );
            }
        }
        Ok(decisao == "DENY_PERMISSION")
    };
    for _ in 0..PEDIDOS {
        contar(&pedir(chamador, &pedido))?;
    }
    // A série da taxa se fecha no primeiro pedido que passa por ela de
    // novo: a soma vai à auditoria com ele.
    let mut fechou = false;
    for _ in 0..100 {
        esperar_ms(1_000 / u64::from(taxa.por_segundo.max(1)) + 10);
        if contar(&pedir(chamador, &pedido))? {
            fechou = true;
            break;
        }
    }
    let ms = crate::tempo::uptime_ms() - inicio;
    let (manifesto, _) = registros_de(FIO, antes, |c| c == Codigo::DenyPermission);
    let pela_taxa = super::orcamento::recusas_na_auditoria(&[FIO], antes);
    let contadas = contrapressao::contas().sem_papel_contadas - contadas;
    crate::log_info!(
        "teste",
        "pedir: {} pedidos nao declarados em {} ms: {} recusas do manifesto ({} gravadas, teto {}), {} pela taxa ({} na auditoria); {} pelo teto de quem nao tem papel",
        negadas + taxadas,
        ms,
        negadas,
        manifesto,
        teto(taxa, ms),
        taxadas,
        pela_taxa,
        contadas
    );
    if !fechou {
        return Err("a taxa do papel nao voltou a dar ficha ao programa que insiste");
    }
    if taxadas == 0 {
        return Err(
            "a insistencia num comando nao declarado nao chegou a taxa do papel: a recusa veio antes dela",
        );
    }
    if manifesto != negadas {
        return Err(
            "as recusas do manifesto que passaram pela taxa nao foram gravadas uma vez cada",
        );
    }
    if manifesto > teto(taxa, ms) {
        return Err("as recusas gravadas do manifesto passaram da taxa do papel");
    }
    if pela_taxa != taxadas {
        return Err("as recusas pela taxa nao chegaram a auditoria agregadas, uma a uma");
    }
    if contadas != 0 {
        return Err("um processo com papel passou pelo teto de quem nao tem papel");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// (b): o teto de quem não tem papel
// ---------------------------------------------------------------------------

/// A sonda da pessoa que sai, como caso: a sessão da pessoa acaba e o
/// processo dela continua pedindo. Sem papel, sem taxa: cada pedido era
/// recusado e gravado. Agora as recusas gravadas ficam no teto do balde do
/// processo; todas as respostas são a mesma recusa; e a soma das séries —
/// cada registro vale um, mais as contadas que um agregado diz — fecha com
/// os pedidos, e com as contas do teto.
pub(super) fn a_pessoa_que_sai_com_o_processo_pedindo() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(a_pessoa_que_sai_por_dentro);
    contrapressao::esquecer_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn a_pessoa_que_sai_por_dentro() -> Resultado {
    const FIO: u64 = 7_100_011;
    const ESPERADA: &str = "DENY_NOT_AUTHENTICATED";
    contrapressao::esquecer_de_teste();
    let sessao = crate::pessoas::sessao_de_teste(Console::Terminal(352), "pedir-saiu", "operador");
    if !crate::pessoas::sair(sessao) {
        return Err("a sessao da pessoa do caso nao acabou");
    }
    let chamador = Chamador::Processo {
        fio: FIO,
        autoridade: Autoridade::Pessoa { sessao },
        programa: programa(0x72),
    };
    let pedido = pedido_rpc("fs.read", LEITURA);
    let contadas = contrapressao::contas().sem_papel_contadas;
    let antes = crate::autorizacao::ultimo_registro();
    let inicio = crate::tempo::uptime_ms();
    for _ in 0..PEDIDOS {
        let decisao = pedir(chamador, &pedido);
        if decisao != ESPERADA {
            crate::log_error!("teste", "pedir: {}", decisao);
            return Err("o processo da pessoa que saiu nao ouviu a mesma recusa acima do teto");
        }
    }
    let ms = crate::tempo::uptime_ms() - inicio;
    let (na_inundacao, _) = registros_de(FIO, antes, |_| true);
    let pedidos = PEDIDOS + fechar_a_serie(chamador, &pedido, ESPERADA, FIO, antes)?;
    let (registros, recusas) = registros_de(FIO, antes, |c| c == Codigo::DenyNotAuthenticated);
    let contadas = contrapressao::contas().sem_papel_contadas - contadas;
    crate::log_info!(
        "teste",
        "pedir: o processo da pessoa que saiu: {} pedidos em {} ms, {} gravados (teto {}); fechada a serie, {} registros dizem {} recusas, {} contadas",
        PEDIDOS,
        ms,
        na_inundacao,
        teto(POR_PROCESSO, ms),
        registros,
        recusas,
        contadas
    );
    if na_inundacao > teto(POR_PROCESSO, ms) {
        return Err(
            "as recusas gravadas do processo da pessoa que saiu passaram do teto do processo",
        );
    }
    if contadas == 0 || registros >= recusas {
        return Err("nenhuma recusa do processo da pessoa que saiu se contou acima do teto");
    }
    if recusas != pedidos {
        return Err(
            "a soma das series do processo da pessoa que saiu nao fecha com os pedidos: uma recusa sumiu sem agregado",
        );
    }
    if contadas != recusas - registros {
        return Err("as recusas contadas nao sao as que os agregados dizem");
    }
    Ok(())
}

/// Os processos de um agente revogado — a chave fora do registro, com os
/// processos vivos —, em duas sessões, pedindo juntos: cada um fica no teto
/// do processo, e todos juntos no do titular — a identidade do
/// nascimento, a chave, em todas as sessões dela —, e não em quatro vezes o
/// de um processo; nem no de um processo só, para todos: o teto é contado
/// por processo **e** por titular. As recusas vêm da decisão — sem papel —,
/// todas iguais, e a soma das séries de cada um fecha com os pedidos dele.
pub(super) fn os_processos_do_agente_revogado_ficam_no_teto_do_titular() -> Resultado {
    let r = com_o_journal_drenando(os_processos_do_agente_revogado_por_dentro);
    contrapressao::esquecer_de_teste();
    r
}

fn os_processos_do_agente_revogado_por_dentro() -> Resultado {
    const FIOS: [u64; 4] = [7_100_021, 7_100_022, 7_100_023, 7_100_024];
    const POR_FIO: u64 = PEDIDOS / 2;
    // Uma chave que nunca esteve no registro: para o gate, a de um agente
    // revogado — sem nome e sem papel.
    const CHAVE: [u8; 32] = [0xC7; 32];
    if crate::identidade::agente(&CHAVE).is_some() {
        return Err("a chave do agente revogado do caso esta no registro");
    }
    contrapressao::esquecer_de_teste();
    let chamadores: Vec<Chamador> = FIOS
        .iter()
        .enumerate()
        .map(|(i, &fio)| Chamador::Processo {
            fio,
            autoridade: Autoridade::Sessao {
                sessao: 3 + (i % 2) as u8,
                chave: Some(CHAVE),
            },
            programa: programa(0x73),
        })
        .collect();
    let pedido = pedido_rpc("fs.read", LEITURA);
    let antes = crate::autorizacao::ultimo_registro();
    let esperada = pedir(chamadores[0], &pedido);
    if esperada == "ALLOW" || esperada == "RATE_LIMIT" {
        crate::log_error!("teste", "pedir: {}", esperada);
        return Err("o processo do agente revogado nao foi recusado pela decisao");
    }
    let inicio = crate::tempo::uptime_ms();
    for _ in 0..POR_FIO {
        for &c in &chamadores {
            if pedir(c, &pedido) != esperada {
                return Err(
                    "um processo do agente revogado nao ouviu a mesma recusa acima do teto",
                );
            }
        }
    }
    let ms = crate::tempo::uptime_ms() - inicio;
    let gravados: Vec<u64> = FIOS
        .iter()
        .map(|&fio| registros_de(fio, antes, |_| true).0)
        .collect();
    let todos: u64 = gravados.iter().sum();
    crate::log_info!(
        "teste",
        "pedir: os 4 processos do agente revogado em 2 sessoes: {} pedidos cada em {} ms, {:?} gravados, {} ao todo (teto do processo {}, do titular {})",
        POR_FIO,
        ms,
        gravados,
        todos,
        teto(POR_PROCESSO, ms),
        teto(POR_TITULAR, ms)
    );
    // O primeiro pedido, antes da conta do tempo, é do primeiro fio.
    if gravados
        .iter()
        .enumerate()
        .any(|(i, &g)| g > teto(POR_PROCESSO, ms) + u64::from(i == 0))
    {
        return Err(
            "as recusas gravadas de um processo do agente revogado passaram do teto do processo",
        );
    }
    if todos > teto(POR_TITULAR, ms) + 1 {
        return Err(
            "as recusas gravadas dos processos do agente revogado, em duas sessoes, passaram do teto do titular",
        );
    }
    if todos <= teto(POR_PROCESSO, ms) + 1 {
        return Err(
            "os processos do agente revogado ficaram juntos no teto de um processo so: o teto foi contado por principal e nao por processo",
        );
    }
    for (i, (&fio, &c)) in FIOS.iter().zip(&chamadores).enumerate() {
        let pedidos =
            POR_FIO + u64::from(i == 0) + fechar_a_serie(c, &pedido, &esperada, fio, antes)?;
        let (_, recusas) = registros_de(fio, antes, |_| true);
        if recusas != pedidos {
            crate::log_error!(
                "teste",
                "pedir: fio {}: {} pedidos, {} recusas",
                fio,
                pedidos,
                recusas
            );
            return Err(
                "a soma das series de um processo do agente revogado nao fecha com os pedidos dele",
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// O controle: o processo contido
// ---------------------------------------------------------------------------

/// O controle: o processo contido — com papel — paga a ficha do papel
/// antes de a contenção gravar a recusa, o precedente da (a), e continua
/// como estava: as recusas da contenção gravadas ficam na taxa, uma por
/// pedido que passou por ela, as outras são da taxa e chegam agregadas, e
/// nada dele passa pelo teto de quem não tem papel.
pub(super) fn o_processo_contido_continua_igual() -> Resultado {
    const FIO: u64 = 7_100_031;
    crate::pessoas::esquecer_registradas();
    let alvo = crate::contencao::Alvo::Processo(FIO);
    let r = com_o_journal_drenando(|| {
        crate::contencao::conter(&alvo)?;
        o_processo_contido_por_dentro(FIO)
    });
    let _ = crate::contencao::soltar(&alvo);
    crate::pessoas::esquecer_registradas();
    r
}

fn o_processo_contido_por_dentro(fio: u64) -> Resultado {
    let taxa = crate::autorizacao::com_politica(|p| p.papel("operador").map(|r| r.taxa))
        .ok_or("o papel operador nao esta na politica")?;
    let sessao =
        crate::pessoas::sessao_de_teste(Console::Terminal(353), "pedir-contido", "operador");
    let chamador = Chamador::Processo {
        fio,
        autoridade: Autoridade::Pessoa { sessao },
        programa: programa(0x74),
    };
    let pedido = pedido_rpc("fs.read", LEITURA);
    let contadas = contrapressao::contas().sem_papel_contadas;
    let antes = crate::autorizacao::ultimo_registro();
    let contencao = pedir(chamador, &pedido);
    if contencao == "ALLOW" || contencao == "RATE_LIMIT" {
        crate::log_error!("teste", "pedir: {}", contencao);
        return Err("o processo contido nao ouviu a recusa da contencao");
    }
    let inicio = crate::tempo::uptime_ms();
    let (mut contidas, mut taxadas) = (1u64, 0u64);
    let mut fechou = false;
    for n in 0..PEDIDOS + 100 {
        if n >= PEDIDOS {
            // Fecha a série da taxa: um pedido que passa por ela de novo.
            esperar_ms(1_000 / u64::from(taxa.por_segundo.max(1)) + 10);
        }
        let decisao = pedir(chamador, &pedido);
        if decisao == "RATE_LIMIT" {
            taxadas += 1;
        } else if decisao == contencao {
            contidas += 1;
            if n >= PEDIDOS {
                fechou = true;
                break;
            }
        } else {
            crate::log_error!("teste", "pedir: {}", decisao);
            return Err("o processo contido ouviu outra recusa que a da contencao ou a da taxa");
        }
    }
    let ms = crate::tempo::uptime_ms() - inicio;
    let (gravadas, _) = registros_de(fio, antes, |c| c != Codigo::RateLimit);
    let pela_taxa = super::orcamento::recusas_na_auditoria(&[fio], antes);
    let contadas = contrapressao::contas().sem_papel_contadas - contadas;
    crate::log_info!(
        "teste",
        "pedir: o processo contido: {} recusas da contencao ({} gravadas, teto {}), {} pela taxa ({} na auditoria); {} pelo teto de quem nao tem papel",
        contidas,
        gravadas,
        teto(taxa, ms) + 1,
        taxadas,
        pela_taxa,
        contadas
    );
    if !fechou {
        return Err("a taxa do papel nao voltou a dar ficha ao processo contido");
    }
    if taxadas == 0 {
        return Err("a insistencia do processo contido nao chegou a taxa do papel");
    }
    if gravadas != contidas {
        return Err(
            "as recusas da contencao que passaram pela taxa nao foram gravadas uma vez cada",
        );
    }
    // A primeira recusa foi antes da conta do tempo.
    if gravadas > teto(taxa, ms) + 1 {
        return Err("as recusas gravadas da contencao passaram da taxa do papel");
    }
    if pela_taxa != taxadas {
        return Err("as recusas pela taxa do processo contido nao chegaram agregadas a auditoria");
    }
    if contadas != 0 {
        return Err("o processo contido, com papel, passou pelo teto de quem nao tem papel");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// (b), os ramos que os casos acima não separam
// ---------------------------------------------------------------------------

/// O titular de um processo sem papel é a identidade do **nascimento**
/// dele, e não a autoridade de agora — com processos de verdade, vivos na
/// tabela, e não fios de número fixo (que não são processo e caem na
/// autoridade). Quatro sessões da mesma pessoa lançam um processo cada, e
/// as quatro acabam, com a quinta ainda aberta: pela autoridade, cada
/// sessão encerrada seria um titular, de balde cheio — quatro vezes o teto
/// do titular; pelo nascimento, os quatro dividem o balde da pessoa.
///
/// Mata: `identidade_do_processo` que devolve sempre `None`, e o titular
/// do teto calculado por `IdentidadeDaCota::de(autoridade)`.
///
/// O balde seco da suíte ([`contrapressao::secar_de_teste`]) é o da pessoa,
/// e fica seco **até o fim** dos pedidos: ele só vale na vez das chamadas
/// de sistema (`vez`), e não na do teto de quem não tem papel
/// (`teto_sem_papel` pede a vez dos baldes direto), de modo que os pedidos
/// do caso têm o balde do titular cheio — e os processos, que dormem na
/// primeira chamada de sistema, ficam vivos o tempo todo, sem gastar ficha
/// nenhuma. Soltá-lo antes deixaria os processos acabarem, e a identidade
/// de um processo que acabou não se resolve mais.
pub(super) fn o_titular_pelo_nascimento_com_processos_de_verdade() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(o_titular_pelo_nascimento_por_dentro);
    contrapressao::esquecer_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn o_titular_pelo_nascimento_por_dentro() -> Resultado {
    use crate::fios::IdentidadeDaCota;
    const FIO_SEM_PROCESSO: u64 = 7_100_041;
    const POR_PROCESSO_DO_CASO: u64 = PEDIDOS / 2;
    const ESPERADA: &str = "DENY_NOT_AUTHENTICATED";
    contrapressao::esquecer_de_teste();
    let sessoes = [354, 355, 356, 357]
        .map(|n| crate::pessoas::sessao_de_teste(Console::Terminal(n), "pedir-nasce", "operador"));
    let ativa = crate::pessoas::sessao_de_teste(Console::Terminal(358), "pedir-nasce", "operador");
    let da_pessoa = IdentidadeDaCota::de(Autoridade::Pessoa { sessao: ativa });
    if sessoes
        .iter()
        .any(|&sessao| IdentidadeDaCota::de(Autoridade::Pessoa { sessao }) != da_pessoa)
    {
        return Err("as sessoes da pessoa do caso nao tem o mesmo titular");
    }
    let caminho = alloc::format!("{}/autoridade", crate::usuario::DIRETORIO_DOS_COMPILADOS);
    let secas = contrapressao::secas_de_teste();
    let mut ids: Vec<u64> = Vec::new();
    contrapressao::secar_de_teste(Some(da_pessoa));
    let r = (|| -> Resultado {
        for &sessao in &sessoes {
            ids.push(crate::usuario::lancar_como(
                Some(&caminho),
                Autoridade::Pessoa { sessao },
            )?);
        }
        // As quatro sessoes acabam, com os processos vivos e a quinta
        // sessao da pessoa aberta.
        for &sessao in &sessoes {
            if !crate::pessoas::sair(sessao) {
                return Err("uma sessao da pessoa do caso nao acabou");
            }
            if IdentidadeDaCota::de(Autoridade::Pessoa { sessao }) == da_pessoa {
                return Err("a sessao encerrada continua com o titular da pessoa pela autoridade");
            }
        }
        if ids.iter().any(|&id| !crate::fios::vivo(id)) {
            return Err("um processo do caso acabou antes dos pedidos");
        }
        // O titular de cada um é o do nascimento — o da pessoa —, e um fio
        // que não é processo não tem titular de nascimento.
        if ids
            .iter()
            .any(|&id| crate::fios::identidade_do_processo(id) != Some(da_pessoa))
        {
            return Err("o titular de um processo nao e o do nascimento dele");
        }
        if crate::fios::identidade_do_processo(FIO_SEM_PROCESSO).is_some() {
            return Err("um fio que nao e processo tem titular de nascimento");
        }
        let pedido = pedido_rpc("fs.read", LEITURA);
        let chamadores: Vec<Chamador> = ids
            .iter()
            .zip(&sessoes)
            .map(|(&fio, &sessao)| Chamador::Processo {
                fio,
                autoridade: Autoridade::Pessoa { sessao },
                programa: programa(0x75),
            })
            .collect();
        let contadas = contrapressao::contas().sem_papel_contadas;
        let antes = crate::autorizacao::ultimo_registro();
        let inicio = crate::tempo::uptime_ms();
        for _ in 0..POR_PROCESSO_DO_CASO {
            for &c in &chamadores {
                let decisao = pedir(c, &pedido);
                if decisao != ESPERADA {
                    crate::log_error!("teste", "pedir: {}", decisao);
                    return Err(
                        "um processo da pessoa que saiu nao ouviu a mesma recusa acima do teto",
                    );
                }
            }
        }
        let ms = crate::tempo::uptime_ms() - inicio;
        let gravados: Vec<u64> = ids
            .iter()
            .map(|&fio| registros_de(fio, antes, |_| true).0)
            .collect();
        let todos: u64 = gravados.iter().sum();
        let contadas = contrapressao::contas().sem_papel_contadas - contadas;
        crate::log_info!(
            "teste",
            "pedir: os 4 processos de 4 sessoes encerradas da mesma pessoa: {} pedidos cada em {} ms, {:?} gravados, {} ao todo (teto do processo {}, do titular {}), {} contadas",
            POR_PROCESSO_DO_CASO,
            ms,
            gravados,
            todos,
            teto(POR_PROCESSO, ms),
            teto(POR_TITULAR, ms),
            contadas
        );
        if gravados.iter().any(|&g| g > teto(POR_PROCESSO, ms)) {
            return Err("as recusas gravadas de um processo passaram do teto do processo");
        }
        if todos > teto(POR_TITULAR, ms) + 1 {
            return Err(
                "as recusas gravadas dos processos das sessoes encerradas passaram do teto do titular: cada sessao virou outro titular",
            );
        }
        if todos <= teto(POR_PROCESSO, ms) + 1 {
            return Err(
                "os processos da pessoa ficaram juntos no teto de um processo so: o teto foi contado por principal e nao por processo",
            );
        }
        if contadas == 0 {
            return Err("nenhuma recusa dos processos da pessoa se contou acima do teto");
        }
        Ok(())
    })();
    // Solto o balde, os processos acabam: nenhum fica para o caso seguinte.
    contrapressao::secar_de_teste(None);
    let esperas = contrapressao::secas_de_teste() - secas;
    let acabaram = esperar_ate(|| ids.iter().all(|&id| !crate::fios::vivo(id)), 1_200).is_ok();
    crate::log_info!(
        "teste",
        "pedir: os processos do titular pelo nascimento: {} esperas pelo balde seco; todos acabaram: {}",
        esperas,
        acabaram
    );
    r?;
    if !acabaram {
        return Err("um processo da pessoa que saiu nao acabou");
    }
    Ok(())
}

/// Na marca do anel — o consumidor do journal uma marca inteira atrás da
/// cabeça —, o processo sem papel não tem a vez, nem com os três baldes
/// cheios: a recusa é a mesma, só se conta, e nenhum registro dela entra no
/// anel que já está no teto. Solta a marca, o pedido seguinte grava, e o
/// registro diz as cinco contadas.
///
/// Mata: `no_teto` ignorado em `teto_sem_papel` (a marca nunca vale).
pub(super) fn a_marca_do_anel_segura_o_processo_sem_papel() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(a_marca_do_anel_por_dentro);
    oleoduto::consumidor_de_teste(None);
    contrapressao::esquecer_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn a_marca_do_anel_por_dentro() -> Resultado {
    const FIO: u64 = 7_100_051;
    const ESPERADA: &str = "DENY_NOT_AUTHENTICATED";
    const NA_MARCA: u64 = 5;
    contrapressao::esquecer_de_teste();
    let sessao = crate::pessoas::sessao_de_teste(Console::Terminal(359), "pedir-marca", "operador");
    if !crate::pessoas::sair(sessao) {
        return Err("a sessao da pessoa do caso nao acabou");
    }
    let chamador = Chamador::Processo {
        fio: FIO,
        autoridade: Autoridade::Pessoa { sessao },
        programa: programa(0x76),
    };
    let pedido = pedido_rpc("fs.read", LEITURA);
    // A cadeia com mais registros que a marca, para o consumidor poder
    // ficar uma marca inteira atras da cabeca.
    while crate::autorizacao::ultimo_registro() <= oleoduto::TETO {
        crate::autorizacao::auditar_do_kernel(
            "teste.marca",
            "",
            Codigo::DenyPermission,
            "a cadeia acima da marca",
        );
    }
    let cabeca = crate::autorizacao::ultimo_registro();
    oleoduto::consumidor_de_teste(Some(cabeca - oleoduto::TETO));
    if !oleoduto::no_teto() {
        return Err("o anel nao chegou a marca do caso");
    }
    let contadas = contrapressao::contas().sem_papel_contadas;
    let antes = crate::autorizacao::ultimo_registro();
    for _ in 0..NA_MARCA {
        let decisao = pedir(chamador, &pedido);
        if decisao != ESPERADA {
            crate::log_error!("teste", "pedir: {}", decisao);
            return Err("o processo da pessoa que saiu nao ouviu a mesma recusa na marca do anel");
        }
    }
    let na_marca = registros_de(FIO, antes, |_| true).0;
    let contadas_na_marca = contrapressao::contas().sem_papel_contadas - contadas;
    // Solta a marca: o consumidor volta a andar, e os baldes — que a marca
    // nao gastou — dao a vez ao pedido seguinte.
    oleoduto::consumidor_de_teste(None);
    esperar_ate(|| !oleoduto::no_teto(), 600)
        .map_err(|_| "o anel nao saiu da marca depois de solta")?;
    if pedir(chamador, &pedido) != ESPERADA {
        return Err("o processo da pessoa que saiu nao ouviu a mesma recusa fora da marca");
    }
    let (registros, recusas) = registros_de(FIO, antes, |c| c == Codigo::DenyNotAuthenticated);
    crate::log_info!(
        "teste",
        "pedir: a marca do anel: {} pedidos, {} gravados e {} contadas na marca; solta, {} registro dizendo {} recusas",
        NA_MARCA,
        na_marca,
        contadas_na_marca,
        registros,
        recusas
    );
    if na_marca != 0 {
        return Err("uma recusa do processo sem papel se gravou na marca do anel");
    }
    if contadas_na_marca != NA_MARCA {
        return Err("as recusas na marca do anel nao se contaram uma a uma");
    }
    if registros != 1 || recusas != NA_MARCA + 1 {
        return Err("solta a marca, o registro seguinte nao disse as recusas contadas nela");
    }
    Ok(())
}

/// O papel que a política não tem é tão sem taxa quanto nenhum papel: a
/// pessoa está de pé, com um papel que a decisão recusa e a taxa não
/// conhece, e o processo dela fica no teto de quem não tem papel — as
/// gravadas no do processo, a mesma recusa em todas as respostas, e a soma
/// das séries fecha com os pedidos.
///
/// Mata: `sem_taxa` reduzido a `papel.is_none()`.
pub(super) fn o_papel_que_a_politica_nao_tem_fica_no_teto() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(o_papel_fora_da_politica_por_dentro);
    contrapressao::esquecer_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn o_papel_fora_da_politica_por_dentro() -> Resultado {
    const FIO: u64 = 7_100_061;
    const PAPEL: &str = "fantasma";
    if crate::autorizacao::com_politica(|p| p.papel(PAPEL).is_some()) {
        return Err("o papel fora da politica do caso esta na politica");
    }
    contrapressao::esquecer_de_teste();
    // A sessao fica aberta: a pessoa existe, tem papel, e a politica nao o
    // conhece.
    let sessao = crate::pessoas::sessao_de_teste(Console::Terminal(360), "pedir-fantasma", PAPEL);
    let chamador = Chamador::Processo {
        fio: FIO,
        autoridade: Autoridade::Pessoa { sessao },
        programa: programa(0x77),
    };
    let pedido = pedido_rpc("fs.read", LEITURA);
    let contadas = contrapressao::contas().sem_papel_contadas;
    let antes = crate::autorizacao::ultimo_registro();
    let inicio = crate::tempo::uptime_ms();
    let mut esperada = alloc::string::String::new();
    for n in 0..PEDIDOS {
        let decisao = pedir(chamador, &pedido);
        if n == 0 {
            if decisao == "ALLOW" || decisao == "RATE_LIMIT" {
                crate::log_error!("teste", "pedir: {}", decisao);
                return Err("o processo do papel fora da politica nao foi recusado pela decisao");
            }
            esperada = decisao;
        } else if decisao != esperada {
            crate::log_error!("teste", "pedir: {} em vez de {}", decisao, esperada);
            return Err(
                "o processo do papel fora da politica nao ouviu a mesma recusa acima do teto",
            );
        }
    }
    let ms = crate::tempo::uptime_ms() - inicio;
    let (na_inundacao, _) = registros_de(FIO, antes, |_| true);
    let pedidos = PEDIDOS + fechar_a_serie(chamador, &pedido, &esperada, FIO, antes)?;
    let (registros, recusas) = registros_de(FIO, antes, |_| true);
    let contadas = contrapressao::contas().sem_papel_contadas - contadas;
    crate::log_info!(
        "teste",
        "pedir: o papel fora da politica: {} pedidos em {} ms, {} gravados (teto {}); fechada a serie, {} registros dizem {} recusas, {} contadas; recusa {}",
        PEDIDOS,
        ms,
        na_inundacao,
        teto(POR_PROCESSO, ms),
        registros,
        recusas,
        contadas,
        esperada
    );
    if na_inundacao > teto(POR_PROCESSO, ms) {
        return Err("as recusas gravadas do papel fora da politica passaram do teto do processo");
    }
    if contadas == 0 || registros >= recusas {
        return Err("nenhuma recusa do papel fora da politica se contou acima do teto");
    }
    if recusas != pedidos {
        return Err(
            "a soma das series do papel fora da politica nao fecha com os pedidos: uma recusa sumiu sem agregado",
        );
    }
    if contadas != recusas - registros {
        return Err("as recusas contadas nao sao as que os agregados dizem");
    }
    Ok(())
}

/// O pedido que não chegou a ser um comando — aqui, um método que não
/// existe — também passa pelo teto de quem não tem papel: o processo da
/// pessoa que saiu, pedindo lixo em laço, não enche a auditoria. Toda
/// resposta é o erro de método não encontrado, as gravadas ficam no teto do
/// processo, e a soma das séries fecha com os pedidos.
///
/// Mata: `auditar_invalido` que grava a recusa direto, sem o teto.
pub(super) fn o_pedido_invalido_do_processo_sem_papel_fica_no_teto() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(o_pedido_invalido_por_dentro);
    contrapressao::esquecer_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn o_pedido_invalido_por_dentro() -> Resultado {
    const FIO: u64 = 7_100_071;
    contrapressao::esquecer_de_teste();
    let sessao =
        crate::pessoas::sessao_de_teste(Console::Terminal(361), "pedir-invalido", "operador");
    if !crate::pessoas::sair(sessao) {
        return Err("a sessao da pessoa do caso nao acabou");
    }
    let chamador = Chamador::Processo {
        fio: FIO,
        autoridade: Autoridade::Pessoa { sessao },
        programa: programa(0x78),
    };
    let pedido = pedido_rpc("nao.existe", "{}");
    let contadas = contrapressao::contas().sem_papel_contadas;
    let antes = crate::autorizacao::ultimo_registro();
    let inicio = crate::tempo::uptime_ms();
    let mut primeira = alloc::string::String::new();
    for n in 0..PEDIDOS {
        let resposta = crate::nativo::responder_de_teste(chamador, &pedido);
        if n == 0 {
            // -32601: o metodo nao encontrado.
            if !resposta.contains("-32601") {
                crate::log_error!("teste", "pedir: {}", resposta);
                return Err(
                    "o pedido de um metodo que nao existe nao ouviu o erro de metodo nao encontrado",
                );
            }
            primeira = resposta;
        } else if resposta != primeira {
            return Err(
                "o pedido invalido do processo sem papel nao ouviu a mesma resposta acima do teto",
            );
        }
    }
    let ms = crate::tempo::uptime_ms() - inicio;
    let esperada = decisao_do_envelope(&primeira);
    let (na_inundacao, _) = registros_de(FIO, antes, |_| true);
    let pedidos = PEDIDOS + fechar_a_serie(chamador, &pedido, &esperada, FIO, antes)?;
    let (registros, recusas) = registros_de(FIO, antes, |c| c == Codigo::InvalidArgument);
    let contadas = contrapressao::contas().sem_papel_contadas - contadas;
    crate::log_info!(
        "teste",
        "pedir: o pedido invalido do processo sem papel: {} pedidos em {} ms, {} gravados (teto {}); fechada a serie, {} registros dizem {} recusas, {} contadas",
        PEDIDOS,
        ms,
        na_inundacao,
        teto(POR_PROCESSO, ms),
        registros,
        recusas,
        contadas
    );
    if na_inundacao > teto(POR_PROCESSO, ms) {
        return Err("as recusas gravadas do pedido invalido passaram do teto do processo");
    }
    if contadas == 0 || registros >= recusas {
        return Err("nenhuma recusa do pedido invalido se contou acima do teto");
    }
    if recusas != pedidos {
        return Err(
            "a soma das series do pedido invalido nao fecha com os pedidos: uma recusa sumiu sem agregado",
        );
    }
    if contadas != recusas - registros {
        return Err("as recusas contadas nao sao as que os agregados dizem");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// (b): a série que sai da vaga não some sem rastro
// ---------------------------------------------------------------------------

/// O achado 1 do adversário do lote: com as vagas das séries cheias, a série
/// de outro processo saía da vaga sem virar registro e sem conta nenhuma.
/// Agora as recusas dela vão às perdidas (`Contas::sem_papel_perdidas`, no
/// `security.metrics`): o teto do titular — a pessoa que saiu — seco pelo
/// gancho da suíte ([`contrapressao::secar_teto_de_teste`]) — antes, quatro
/// processos o secavam por pedidos, e o hospedeiro lento o enchia de novo no
/// meio (a CI 637, no ARM: 13 perdidas, contra 16) —; quatro processos dela
/// com uma série cada, e um pedido de cada um de mais processos dela que as
/// vagas — cada um, sem a vez, abre uma série —: as séries mais velhas saem
/// das vagas, contadas como perdidas. Sem a vez, toda recusa se conta, e
/// saem as séries dos quatro primeiros e as dos primeiros `A_MAIS` a mais: a
/// conta não depende do relógio.
pub(super) fn a_serie_que_sai_da_vaga_conta_como_perdida() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(a_serie_que_sai_da_vaga_por_dentro);
    contrapressao::esquecer_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn a_serie_que_sai_da_vaga_por_dentro() -> Resultado {
    use crate::fios::IdentidadeDaCota;
    const PRIMEIRO: u64 = 7_100_081;
    const SECAM: u64 = 4;
    const POR_PRIMEIRO: u64 = 8;
    const A_MAIS: u64 = 16;
    const ESPERADA: &str = "DENY_NOT_AUTHENTICATED";
    let vagas = crate::fios::VAGAS_DE_TRABALHO as u64;
    contrapressao::esquecer_de_teste();
    let sessao = crate::pessoas::sessao_de_teste(Console::Terminal(359), "pedir-vagas", "operador");
    if !crate::pessoas::sair(sessao) {
        return Err("a sessao da pessoa do caso nao acabou");
    }
    let chamador = |fio: u64| Chamador::Processo {
        fio,
        autoridade: Autoridade::Pessoa { sessao },
        programa: programa(0x76),
    };
    let pedido = pedido_rpc("fs.read", LEITURA);
    // Os fios do caso não são processos: o titular é o da autoridade — o
    // mesmo para todos, a sessão que acabou —, como o gate o resolve.
    let titular = IdentidadeDaCota::de(Autoridade::Pessoa { sessao });
    let antes = contrapressao::contas();
    contrapressao::secar_teto_de_teste(Some(titular));
    let r = (|| -> Resultado {
        // Os quatro primeiros, cada um com a série dele.
        for _ in 0..POR_PRIMEIRO {
            for fio in PRIMEIRO..PRIMEIRO + SECAM {
                if pedir(chamador(fio), &pedido) != ESPERADA {
                    return Err("o processo da pessoa que saiu nao ouviu a mesma recusa");
                }
            }
        }
        // Um pedido de cada um de mais processos que as vagas das séries.
        for fio in PRIMEIRO + SECAM..PRIMEIRO + SECAM + vagas + A_MAIS {
            if pedir(chamador(fio), &pedido) != ESPERADA {
                return Err("um processo da pessoa que saiu nao ouviu a mesma recusa");
            }
        }
        Ok(())
    })();
    contrapressao::secar_teto_de_teste(None);
    r?;
    let depois = contrapressao::contas();
    let contadas = depois.sem_papel_contadas - antes.sem_papel_contadas;
    let perdidas = depois.sem_papel_perdidas - antes.sem_papel_perdidas;
    let pedidos = SECAM * POR_PRIMEIRO + vagas + A_MAIS;
    crate::log_info!(
        "teste",
        "pedir: {} processos sem papel com {} vagas de serie: {} pedidos, {} contadas, {} perdidas",
        SECAM + vagas + A_MAIS,
        vagas,
        pedidos,
        contadas,
        perdidas
    );
    if contadas != pedidos {
        return Err("com o teto seco, uma recusa se gravou ou sumiu sem conta");
    }
    // Saem das vagas `SECAM + A_MAIS` séries, cada uma com uma recusa ao
    // menos.
    if perdidas < SECAM + A_MAIS {
        return Err(
            "as series que sairam das vagas nao foram contadas como perdidas: sumiram sem rastro",
        );
    }
    if perdidas > contadas {
        return Err("as perdidas passaram das contadas");
    }
    Ok(())
}

/// O achado 2 do adversário do lote: um fio do kernel que pede pelo gate como
/// processo nunca passa pela contrapressão, nem sem papel — a (b) é dos
/// processos sem papel, e o kernel não espera nem divide os baldes deles.
/// Um fio do kernel em nome de uma pessoa que saiu: cada recusa se grava,
/// nenhuma se conta.
pub(super) fn o_fio_do_kernel_sem_papel_nao_passa_pelo_teto() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let r = com_o_journal_drenando(o_fio_do_kernel_por_dentro);
    contrapressao::esquecer_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn o_fio_do_kernel_por_dentro() -> Resultado {
    const FIO: u64 = 7_100_141;
    const ESPERADA: &str = "DENY_NOT_AUTHENTICATED";
    contrapressao::esquecer_de_teste();
    let sessao =
        crate::pessoas::sessao_de_teste(Console::Terminal(360), "pedir-kernel", "operador");
    if !crate::pessoas::sair(sessao) {
        return Err("a sessao da pessoa do caso nao acabou");
    }
    let chamador = Chamador::Processo {
        fio: FIO,
        autoridade: Autoridade::Pessoa { sessao },
        programa: Programa::Kernel,
    };
    let pedido = pedido_rpc("fs.read", LEITURA);
    let contadas = contrapressao::contas().sem_papel_contadas;
    let antes = crate::autorizacao::ultimo_registro();
    for _ in 0..PEDIDOS {
        if pedir(chamador, &pedido) != ESPERADA {
            return Err("o fio do kernel da pessoa que saiu nao ouviu a mesma recusa");
        }
    }
    let (registros, _) = registros_de(FIO, antes, |c| c == Codigo::DenyNotAuthenticated);
    let contadas = contrapressao::contas().sem_papel_contadas - contadas;
    crate::log_info!(
        "teste",
        "pedir: o fio do kernel sem papel: {} pedidos, {} gravados, {} contadas",
        PEDIDOS,
        registros,
        contadas
    );
    if registros != PEDIDOS || contadas != 0 {
        return Err("o fio do kernel sem papel passou pelo teto de quem nao tem papel");
    }
    Ok(())
}
