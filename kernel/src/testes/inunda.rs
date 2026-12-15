//! Os casos `inunda:` — a contrapressão das chamadas de sistema dos
//! processos (a AUD-INUNDA, decidida em 7/12/2026: a alternativa (c),
//! complementada por controle hierárquico de carga) — ver
//! `crate::contrapressao` — e o fecho do I1 do adversário da AUD-JUNTO-2 —
//! ver `persistencia::FotografiaNaExecucao`.
//!
//! - um processo inunda e outro principal decide: nada do outro se perde,
//!   só quem inunda espera, e o anel não transborda;
//! - as três camadas: dois processos de uma sessão passam do limite de um
//!   processo — o balde é do processo, e não da sessão —; quatro, em duas
//!   sessões do mesmo titular, ficam no do titular; seis titulares, no de
//!   todos;
//! - o coletor e um serviço essencial seguem durante a inundação; outro
//!   programa do sistema — a mesma imagem com outro resumo — espera;
//! - a marca do anel: o journal atrás segura as chamadas, e a vez volta
//!   quando ele anda;
//! - quem espera não segura trava nenhuma;
//! - a revogação confirmada sob inundação — a chave destruída e o agente
//!   revogado —, com um anel inteiro de registros logo depois da execução
//!   — a janela do I1 —, continua no journal, e o boot não a desfaz;
//! - as correções do adversário da AUD-INUNDA: o processo de uma sessão
//!   de pessoa que acabou continua no titular da pessoa (A2); a desfeita
//!   de uma relação de dispositivo (`device.forget`) e a restauração de uma
//!   cópia, com um anel inteiro de registros depois da execução ou no meio
//!   da E/S da base, continuam no journal e voltam no boot (A3).
//!
//! Os processos são fios do kernel com a autoridade e o programa de um
//! processo, que pedem a vez pela mesma `contrapressao::vez_da_chamada` da
//! chamada de sistema e dormem pelo mesmo prazo do escalonador — sem a
//! armadilha: o ritmo de um processo de verdade é no máximo esse.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

use super::{Resultado, esperar_ate, nucleos_secundarios};
use crate::autorizacao::{Autoridade, Programa};
use crate::contrapressao::{self, NO_TODO, POR_PROCESSO, POR_TITULAR};
use crate::pessoas::Console;
use crate::trava::Mutex;
use politica::Permissao;

/// Quantos fios de inundação um caso lança, no máximo.
const MAIS_FIOS: usize = 16;

/// O recurso das chamadas da inundação: um arquivo que ninguém tem.
const RECURSO: &str = "/armazem/inunda/negado";

static PARAR: AtomicU64 = AtomicU64::new(0);
static PRONTOS: AtomicU64 = AtomicU64::new(0);
static PASSES: [AtomicU64; MAIS_FIOS] = [const { AtomicU64::new(0) }; MAIS_FIOS];
static ESPERAS: [AtomicU64; MAIS_FIOS] = [const { AtomicU64::new(0) }; MAIS_FIOS];
/// O programa de cada fio, posto antes de ele nascer.
static PROGRAMAS: Mutex<[Option<Programa>; MAIS_FIOS]> = Mutex::new([None; MAIS_FIOS]);

/// Um programa de usuário com o manifesto que declara `fs.read`.
fn programa(nome: &str, resumo: [u8; 32]) -> Programa {
    Programa::Imagem {
        manifesto: Some(super::manifesto_de_teste(nome, "fs.read")),
        resumo,
        editor: None,
    }
}

/// Um processo comum do caso: um programa qualquer, de resumo `n`.
fn comum(n: u8) -> Programa {
    programa("inunda", [n; 32])
}

/// Os núcleos onde os fios do caso rodam: os secundários, ou o primeiro.
fn nucleos() -> Vec<usize> {
    let v: Vec<usize> = nucleos_secundarios().collect();
    if v.is_empty() { alloc::vec![0] } else { v }
}

/// Um processo que pede `fs.open` o mais depressa que pode, pela vez da
/// chamada de sistema, até a suíte mandar parar.
extern "C" fn inundar(i: u64) -> ! {
    let i = i as usize;
    let programa =
        crate::arch::sem_interrupcoes(|| PROGRAMAS.lock()[i]).unwrap_or(Programa::Kernel);
    crate::fios::com_programa_de_teste(programa, || {
        while PARAR.load(SeqCst) == 0 {
            if contrapressao::vez_da_chamada() {
                let _ =
                    crate::autorizacao::autorizar_processo(Permissao::FsRead, RECURSO, "fs.open");
                PASSES[i].fetch_add(1, SeqCst);
            } else {
                // O que o backend faz com o processo na volta da chamada:
                // ele dorme até o prazo, e a chamada roda de novo.
                ESPERAS[i].fetch_add(1, SeqCst);
                crate::fios::ceder();
                let _ = crate::fios::tirar_reexecucao();
            }
        }
    });
    PRONTOS.fetch_add(1, SeqCst);
    crate::fios::terminar()
}

/// O que uma inundação deixou: o que cada fio passou e esperou, e quanto
/// ela durou.
struct Inundacao {
    passes: Vec<u64>,
    esperas: Vec<u64>,
    duracao_ms: u64,
}

impl Inundacao {
    fn soma(&self, fios: core::ops::Range<usize>) -> u64 {
        self.passes[fios].iter().sum()
    }
}

/// O teto de uma camada de `taxa` em `ms` milissegundos, a partir de um
/// balde cheio: a rajada e o ritmo, e dois tiques de folga.
pub(super) fn teto(taxa: politica::arquivo::Taxa, ms: u64) -> u64 {
    u64::from(taxa.rajada) + (u64::from(taxa.por_segundo) * (ms + 20)).div_ceil(1000)
}

/// Lança um fio por `(autoridade, programa)`, nos núcleos secundários, por
/// `durante_ms`, com `no_meio` rodando enquanto eles inundam, e espera
/// todos pararem.
fn inundar_com(
    processos: &[(Autoridade, Programa)],
    nome: &'static str,
    durante_ms: u64,
    no_meio: impl FnOnce() -> Resultado,
) -> Result<Inundacao, &'static str> {
    if processos.len() > MAIS_FIOS {
        return Err("o caso pede mais fios que a inundacao tem");
    }
    contrapressao::esquecer_de_teste();
    PARAR.store(0, SeqCst);
    PRONTOS.store(0, SeqCst);
    for i in 0..MAIS_FIOS {
        PASSES[i].store(0, SeqCst);
        ESPERAS[i].store(0, SeqCst);
    }
    crate::arch::sem_interrupcoes(|| {
        let mut p = PROGRAMAS.lock();
        for (i, (_, programa)) in processos.iter().enumerate() {
            p[i] = Some(*programa);
        }
    });
    let nucleos = nucleos();
    let inicio = crate::tempo::uptime_ms();
    let mut lancados = 0u64;
    let r = (|| -> Resultado {
        for (i, (autoridade, _)) in processos.iter().enumerate() {
            crate::fios::criar_no_nucleo_como_de_teste(
                nome,
                inundar,
                i as u64,
                nucleos[i % nucleos.len()],
                *autoridade,
            )?;
            lancados += 1;
        }
        no_meio()?;
        while crate::tempo::uptime_ms() < inicio + durante_ms {
            crate::fios::ceder();
        }
        Ok(())
    })();
    PARAR.store(1, SeqCst);
    let duracao_ms = crate::tempo::uptime_ms() - inicio;
    let pararam = super::esperar_cedendo(|| PRONTOS.load(SeqCst) == lancados, 6_000);
    r?;
    pararam.map_err(|_| "a inundacao nao parou")?;
    Ok(Inundacao {
        passes: (0..processos.len())
            .map(|i| PASSES[i].load(SeqCst))
            .collect(),
        esperas: (0..processos.len())
            .map(|i| ESPERAS[i].load(SeqCst))
            .collect(),
        duracao_ms,
    })
}

/// Roda o caso com o journal levando a auditoria — o coletor gravando
/// sozinho, como fora da suíte, que começa com ele pausado: é ele quem
/// faz o atraso baixar e a marca do anel valer —, e devolve a pausa e o
/// registro das pessoas como estavam: os casos criam sessões de pessoas de
/// teste.
fn com_pessoas(f: impl FnOnce() -> Resultado) -> Resultado {
    let r = com_o_journal_drenando(f);
    crate::pessoas::esquecer_registradas();
    r
}

/// Roda `f` com o coletor gravando a auditoria sozinho, e põe a pausa da
/// suíte de volta como estava.
pub(super) fn com_o_journal_drenando<R>(f: impl FnOnce() -> R) -> R {
    let pausada = crate::persistencia::auditoria_pausada_de_teste();
    crate::persistencia::pausar_a_auditoria_de_teste(false);
    let r = f();
    crate::persistencia::pausar_a_auditoria_de_teste(pausada);
    r
}

/// O atraso do journal agora: a cabeça da auditoria menos a gravada.
fn atraso() -> u64 {
    crate::autorizacao::ultimo_registro().saturating_sub(crate::persistencia::auditoria_gravada())
}

/// Grava a auditoria pendente, e devolve quanto levou por registro, em
/// microssegundos — o ritmo do journal medido.
fn gravar_e_medir() -> Result<(u64, u64), &'static str> {
    let pendentes = atraso();
    let inicio = crate::arch::ciclos();
    crate::persistencia::gravar_auditoria()?;
    let ns = crate::metricas::nanos(crate::metricas::desde(inicio));
    Ok((pendentes, ns / 1000))
}

// ---------------------------------------------------------------------------
// Um processo inunda, outro decide
// ---------------------------------------------------------------------------

/// As decisões do outro principal: o número de cada registro, a latência de
/// cada uma em microssegundos, e quantas vezes ele esperou.
static DO_OUTRO: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
static ESPERAS_DO_OUTRO: AtomicU64 = AtomicU64::new(0);
static OUTRO_PRONTO: AtomicU64 = AtomicU64::new(0);

/// Quantas decisões o outro principal pede.
const DECISOES_DO_OUTRO: usize = 40;

/// O processo do outro principal: pede `fs.open` de `cadencia_ms` em
/// `cadencia_ms`, pela vez da chamada de sistema, e guarda o número do
/// registro e a latência.
extern "C" fn outro(cadencia_ms: u64) -> ! {
    crate::fios::com_programa_de_teste(comum(0x0b), || {
        for n in 0..DECISOES_DO_OUTRO {
            let inicio = crate::arch::ciclos();
            let (numero, esperas) = contrapressao::chamada_de_teste(|| {
                crate::autorizacao::autorizar_processo_com_decisao(
                    Permissao::FsRead,
                    &alloc::format!("/armazem/inunda/outro/{n}"),
                    "fs.open",
                )
                .numero()
            });
            let us = crate::metricas::nanos(crate::metricas::desde(inicio)) / 1000;
            ESPERAS_DO_OUTRO.fetch_add(esperas, SeqCst);
            crate::arch::sem_interrupcoes(|| DO_OUTRO.lock().push((numero, us)));
            let ate = crate::tempo::uptime_ms() + cadencia_ms;
            while crate::tempo::uptime_ms() < ate {
                crate::fios::ceder();
            }
        }
    });
    OUTRO_PRONTO.store(1, SeqCst);
    crate::fios::terminar()
}

/// Um processo de uma pessoa pede as chamadas de sistema o mais depressa
/// que pode, num núcleo, e o processo de outra pessoa decide de 20 em 20
/// ms, em outro. Confere:
///
/// - nenhum registro do outro se perde: cada um continua no anel ou no
///   journal, e a auditoria perdida não cresce, com o journal gravado no
///   fim;
/// - só quem inunda espera: o outro nunca esperou, e a latência dele fica
///   em milissegundos; a de quem inunda é a do balde do processo;
/// - quem inunda fica no limite do processo;
/// - o anel não transborda: o maior atraso do journal medido no meio fica
///   abaixo do anel.
///
/// Mede, e diz no log: o ritmo de quem inunda, as latências, o maior atraso
/// e o tempo do journal por registro.
pub(super) fn um_processo_inunda_e_outro_decide() -> Resultado {
    com_pessoas(um_processo_inunda_e_outro_decide_por_dentro)
}

fn um_processo_inunda_e_outro_decide_por_dentro() -> Resultado {
    let inundador = crate::pessoas::sessao_de_teste(Console::Terminal(150), "inunda-a", "operador");
    let decide = crate::pessoas::sessao_de_teste(Console::Terminal(151), "inunda-b", "operador");
    // A latência do outro sem a inundação: a linha de base.
    let base = {
        let inicio = crate::arch::ciclos();
        for n in 0..8 {
            let _ = crate::autorizacao::autorizar_processo(
                Permissao::FsRead,
                &alloc::format!("/armazem/inunda/base/{n}"),
                "fs.open",
            );
        }
        crate::metricas::nanos(crate::metricas::desde(inicio)) / 8_000
    };
    let (_, us_do_journal_antes) = gravar_e_medir()?;
    let _ = us_do_journal_antes;
    let perdida_antes = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst);
    crate::arch::sem_interrupcoes(|| DO_OUTRO.lock().clear());
    ESPERAS_DO_OUTRO.store(0, SeqCst);
    OUTRO_PRONTO.store(0, SeqCst);
    let maior_atraso = AtomicU64::new(0);
    let nucleos = nucleos();
    let segundo = *nucleos.last().unwrap_or(&0);
    let inundacao = inundar_com(
        &[(Autoridade::Pessoa { sessao: inundador }, comum(0x0a))],
        "teste-inunda",
        2_000,
        || {
            crate::fios::criar_no_nucleo_como_de_teste(
                "teste-inunda-outro",
                outro,
                20,
                segundo,
                Autoridade::Pessoa { sessao: decide },
            )?;
            // O atraso do journal, enquanto inunda.
            let ate = crate::tempo::uptime_ms() + 1_800;
            while crate::tempo::uptime_ms() < ate {
                maior_atraso.fetch_max(atraso(), SeqCst);
                crate::fios::ceder();
            }
            Ok(())
        },
    )?;
    esperar_ate(|| OUTRO_PRONTO.load(SeqCst) == 1, 6_000)
        .map_err(|_| "o outro principal nao acabou")?;
    let (pendentes, us_do_journal) = gravar_e_medir()?;
    let do_outro = crate::arch::sem_interrupcoes(|| core::mem::take(&mut *DO_OUTRO.lock()));
    let passes = inundacao.passes[0];
    let esperas = inundacao.esperas[0];
    let mut latencias: Vec<u64> = do_outro.iter().map(|&(_, us)| us).collect();
    latencias.sort_unstable();
    let maior_do_outro = latencias.last().copied().unwrap_or(0);
    let mediana_do_outro = latencias.get(latencias.len() / 2).copied().unwrap_or(0);
    let media_de_quem_inunda = inundacao.duracao_ms * 1000 / passes.max(1);
    crate::log_info!(
        "teste",
        "inunda: um processo em {} ms: {} chamadas ({}/s), {} esperas, {} us por chamada; o outro: {} decisoes, {} esperas, latencia mediana {} us, maior {} us, base {} us; maior atraso do journal {} de {} (teto {}); o journal gravou {} registros em {} us ({} us por registro)",
        inundacao.duracao_ms,
        passes,
        passes * 1000 / inundacao.duracao_ms.max(1),
        esperas,
        media_de_quem_inunda,
        do_outro.len(),
        ESPERAS_DO_OUTRO.load(SeqCst),
        mediana_do_outro,
        maior_do_outro,
        base,
        maior_atraso.load(SeqCst),
        crate::autorizacao::CAPACIDADE_DA_AUDITORIA,
        crate::oleoduto::TETO,
        pendentes,
        us_do_journal,
        us_do_journal / pendentes.max(1)
    );
    if do_outro.len() != DECISOES_DO_OUTRO {
        return Err("o outro principal nao decidiu todas as vezes");
    }
    if ESPERAS_DO_OUTRO.load(SeqCst) != 0 {
        return Err("o outro principal esperou pela inundacao de quem nao e ele");
    }
    if esperas == 0 || passes > teto(POR_PROCESSO, inundacao.duracao_ms) {
        return Err("o processo que inunda passou do limite do processo");
    }
    // A latência: a de quem inunda é a do balde — dezenas de
    // milissegundos por chamada —; a do outro, a de uma decisão.
    if media_de_quem_inunda < 1_000_000 / u64::from(POR_PROCESSO.por_segundo) / 4 {
        return Err("a latencia de quem inunda nao cresceu");
    }
    // A mediana: uma preempção do núcleo do outro — o quantum de quem roda
    // lá — não é a inundação. A do outro é a de uma decisão no emulador —
    // perto de 1,5 ms —; a de quem inunda, a do balde — perto de 15,6 ms. Um
    // quarto da de quem inunda separa as duas com folga, e a espera do outro,
    // zero, já foi conferida acima.
    if mediana_do_outro * 4 > media_de_quem_inunda {
        return Err("a latencia do outro principal cresceu com a inundacao");
    }
    // Nada do outro se perdeu: cada registro no anel ou no journal, e
    // nenhuma lacuna nova.
    let gravada = crate::persistencia::auditoria_gravada();
    for &(numero, _) in &do_outro {
        let no_anel = crate::autorizacao::com_auditoria(|c| c.registro(numero).is_some());
        if numero == 0 || (no_anel != Some(true) && numero > gravada) {
            return Err("um registro do outro principal se perdeu");
        }
    }
    if crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) != perdida_antes {
        return Err("a inundacao de um processo fez a auditoria perder registros");
    }
    if maior_atraso.load(SeqCst) >= crate::autorizacao::CAPACIDADE_DA_AUDITORIA as u64 {
        return Err("o anel transbordou com a inundacao de um processo");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// As três camadas
// ---------------------------------------------------------------------------

/// O processo, o titular e todos, cada camada com o caso que a mostra:
///
/// 1. dois processos da mesma sessão de uma pessoa: juntos passam do limite
///    de um processo — o balde é de cada processo, e não da sessão nem do
///    principal —, e cada um fica no dele;
/// 2. quatro processos de uma pessoa, em duas sessões: juntos ficam no
///    limite do titular, que os segura — bifurcar ou abrir outra sessão não
///    dá outra rajada;
/// 3. seis pessoas, dois processos cada: juntas ficam no limite de todos,
///    cada uma no do titular, e dividem o ritmo — nenhuma com menos que um
///    terço da maior —; e uma sétima, que pede pouco no meio delas, nunca
///    espera.
///
/// Diz no log o ritmo de cada camada medido. A conta pura de cada camada,
/// sem o relógio, é a de [`as_camadas_pela_conta`].
pub(super) fn as_tres_camadas() -> Resultado {
    com_pessoas(as_tres_camadas_por_dentro)
}

fn as_tres_camadas_por_dentro() -> Resultado {
    let a = crate::pessoas::sessao_de_teste(Console::Terminal(152), "inunda-camadas", "operador");
    let a2 = crate::pessoas::sessao_de_teste(Console::Terminal(153), "inunda-camadas", "operador");
    let pa = Autoridade::Pessoa { sessao: a };
    let pa2 = Autoridade::Pessoa { sessao: a2 };

    // 1. Dois processos de uma sessão.
    let dois = inundar_com(
        &[(pa, comum(1)), (pa, comum(2))],
        "teste-inunda",
        2_000,
        || Ok(()),
    )?;
    let total = dois.soma(0..2);
    let de_um = teto(POR_PROCESSO, dois.duracao_ms);
    crate::log_info!(
        "teste",
        "inunda: dois processos de uma sessao em {} ms: {:?} chamadas, {:?} esperas; teto de um processo {}, do titular {}",
        dois.duracao_ms,
        dois.passes,
        dois.esperas,
        de_um,
        teto(POR_TITULAR, dois.duracao_ms)
    );
    if dois.passes.iter().any(|&p| p > de_um) {
        return Err("um processo passou do limite dele");
    }
    if total * 4 < de_um * 5 {
        return Err(
            "dois processos de uma sessao dividiram um balde so: o limite nao e do processo",
        );
    }

    // 2. Quatro processos do mesmo titular, em duas sessões.
    let antes = contrapressao::contas();
    let quatro = inundar_com(
        &[
            (pa, comum(3)),
            (pa, comum(4)),
            (pa2, comum(5)),
            (pa2, comum(6)),
        ],
        "teste-inunda",
        2_000,
        || Ok(()),
    )?;
    let depois = contrapressao::contas();
    let total = quatro.soma(0..4);
    let do_titular = teto(POR_TITULAR, quatro.duracao_ms);
    crate::log_info!(
        "teste",
        "inunda: quatro processos de um titular em duas sessoes, {} ms: {:?} chamadas, total {} ({}/s); teto do titular {}; esperas pelo titular {}",
        quatro.duracao_ms,
        quatro.passes,
        total,
        total * 1000 / quatro.duracao_ms.max(1),
        do_titular,
        depois.do_titular - antes.do_titular
    );
    if total > do_titular {
        return Err("os processos e as sessoes de um titular contornaram o limite dele");
    }
    if depois.do_titular == antes.do_titular {
        return Err("o limite do titular nao segurou ninguem");
    }

    // 3. Seis titulares contra o de todos.
    let mut processos = Vec::new();
    for p in 0..6u16 {
        let s = crate::pessoas::sessao_de_teste(
            Console::Terminal(160 + p),
            &alloc::format!("inunda-todo-{p}"),
            "operador",
        );
        for k in 0..2u8 {
            processos.push((
                Autoridade::Pessoa { sessao: s },
                comum(0x20 + p as u8 * 2 + k),
            ));
        }
    }
    let leve = crate::pessoas::sessao_de_teste(Console::Terminal(166), "inunda-leve", "operador");
    let antes = contrapressao::contas();
    let perdida_antes = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst);
    let cabeca_antes = crate::autorizacao::ultimo_registro();
    let maior_atraso = AtomicU64::new(0);
    crate::arch::sem_interrupcoes(|| DO_OUTRO.lock().clear());
    ESPERAS_DO_OUTRO.store(0, SeqCst);
    OUTRO_PRONTO.store(0, SeqCst);
    let ultimo_nucleo = *nucleos().last().unwrap_or(&0);
    let todos = inundar_com(&processos, "teste-inunda", 3_000, || {
        let ate = crate::tempo::uptime_ms() + 2_900;
        let mut lancado = false;
        while crate::tempo::uptime_ms() < ate {
            // Com as rajadas dos seis já gastas, um titular que pede menos
            // que a parte dele — vinte por segundo, de 50 em 50 ms: o outro
            // de antes.
            if !lancado && crate::tempo::uptime_ms() + 2_100 >= ate {
                crate::fios::criar_no_nucleo_como_de_teste(
                    "teste-inunda-leve",
                    outro,
                    50,
                    ultimo_nucleo,
                    Autoridade::Pessoa { sessao: leve },
                )?;
                lancado = true;
            }
            maior_atraso.fetch_max(atraso(), SeqCst);
            crate::fios::ceder();
        }
        Ok(())
    })?;
    esperar_ate(|| OUTRO_PRONTO.load(SeqCst) == 1, 6_000)
        .map_err(|_| "o titular que pede pouco nao acabou")?;
    let do_leve = crate::arch::sem_interrupcoes(|| core::mem::take(&mut *DO_OUTRO.lock()));
    let depois = contrapressao::contas();
    let perdida_no_meio = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) - perdida_antes;
    let (pendentes, us) = gravar_e_medir()?;
    crate::log_info!(
        "teste",
        "inunda: seis titulares: a cadeia cresceu {}, maior atraso do journal {}, perdidos no meio {} e no fim {}; o journal gravou {} pendentes em {} us",
        crate::autorizacao::ultimo_registro() - cabeca_antes,
        maior_atraso.load(SeqCst),
        perdida_no_meio,
        crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) - perdida_antes,
        pendentes,
        us
    );
    let total = todos.soma(0..processos.len());
    let de_todos = teto(NO_TODO, todos.duracao_ms);
    let por_titular: Vec<u64> = (0..6).map(|p| todos.soma(2 * p..2 * p + 2)).collect();
    crate::log_info!(
        "teste",
        "inunda: seis titulares em {} ms: {:?} por titular, total {} ({}/s); teto de todos {}; esperas por todos {}, pelo titular {}, no teto {}; o que pede pouco: {} decisoes, {} esperas, maior latencia {} us",
        todos.duracao_ms,
        por_titular,
        total,
        total * 1000 / todos.duracao_ms.max(1),
        de_todos,
        depois.do_todo - antes.do_todo,
        depois.do_titular - antes.do_titular,
        depois.no_teto - antes.no_teto,
        do_leve.len(),
        ESPERAS_DO_OUTRO.load(SeqCst),
        do_leve.iter().map(|&(_, us)| us).max().unwrap_or(0)
    );
    if total > de_todos {
        return Err("seis titulares passaram do limite de todos");
    }
    // A parte de cada um: nenhum fica com menos que um terço do maior.
    let (menor, maior) = (
        por_titular.iter().copied().min().unwrap_or(0),
        por_titular.iter().copied().max().unwrap_or(0),
    );
    if menor * 3 < maior {
        return Err("os titulares nao dividiram o ritmo de todos");
    }
    // E quem pede pouco não espera a vez dos que inundam.
    if do_leve.len() != DECISOES_DO_OUTRO || ESPERAS_DO_OUTRO.load(SeqCst) != 0 {
        return Err("um titular que pede pouco esperou a vez dos que inundam");
    }
    if por_titular
        .iter()
        .any(|&t| t > teto(POR_TITULAR, todos.duracao_ms))
    {
        return Err("um titular passou do limite dele entre os seis");
    }
    if crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) != perdida_antes {
        return Err("seis titulares fizeram a auditoria perder registros");
    }
    Ok(())
}

/// As camadas pela conta pura — um estado só do caso, o instante dito por
/// ele, um pedido de cada processo por milissegundo durante quatro
/// segundos:
///
/// - um processo fica na rajada e no ritmo dele;
/// - quatro processos de um titular, no do titular, e cada um no dele;
/// - doze titulares, dois processos cada, dividem três quartos do ritmo de
///   todos — nenhum com menos que metade do maior —, e um décimo terceiro,
///   que pede a cada 100 ms, nunca espera;
/// - vinte titulares — mais que as dezesseis vagas: os quatro sem vaga
///   dividem um balde — ficam no limite de todos, e cada um no dele.
pub(super) fn as_camadas_pela_conta() -> Resultado {
    use crate::fios::IdentidadeDaCota;
    use contrapressao::{Simulacao, Vez};
    const MS: u64 = 4_000;
    let titular = |i: u8| IdentidadeDaCota::Agente([i; 32]);
    let teto_puro = |taxa: politica::arquivo::Taxa| {
        u64::from(taxa.rajada) + u64::from(taxa.por_segundo) * MS / 1000
    };
    // Um processo.
    let mut s = Simulacao::nova();
    let um = (0..MS)
        .filter(|&ms| s.tentar(1, titular(1), ms) == Vez::Agora)
        .count() as u64;
    // Quatro processos de um titular.
    let mut s = Simulacao::nova();
    let mut quatro = [0u64; 4];
    for ms in 0..MS {
        for (f, n) in quatro.iter_mut().enumerate() {
            if s.tentar(10 + f as u64, titular(2), ms) == Vez::Agora {
                *n += 1;
            }
        }
    }
    // Doze titulares e um que pede pouco.
    let mut s = Simulacao::nova();
    let mut doze = [0u64; 12];
    let mut esperas_do_leve = 0;
    for ms in 0..MS {
        for (k, n) in doze.iter_mut().enumerate() {
            for f in 0..2 {
                if s.tentar(100 + 2 * k as u64 + f, titular(10 + k as u8), ms) == Vez::Agora {
                    *n += 1;
                }
            }
        }
        if ms % 100 == 0 && s.tentar(999, titular(99), ms) != Vez::Agora {
            esperas_do_leve += 1;
        }
    }
    // Vinte titulares.
    let mut s = Simulacao::nova();
    let mut vinte = [0u64; 20];
    for ms in 0..MS {
        for (k, n) in vinte.iter_mut().enumerate() {
            for f in 0..2 {
                if s.tentar(200 + 2 * k as u64 + f, titular(40 + k as u8), ms) == Vez::Agora {
                    *n += 1;
                }
            }
        }
    }
    let soma = |v: &[u64]| v.iter().sum::<u64>();
    crate::log_info!(
        "teste",
        "inunda: pela conta, em {} ms: um processo {} (teto {}); quatro de um titular {:?} = {} (teto {}); doze titulares {:?} = {}, o leve esperou {}; vinte titulares = {} (teto de todos {})",
        MS,
        um,
        teto_puro(POR_PROCESSO),
        quatro,
        soma(&quatro),
        teto_puro(POR_TITULAR),
        doze,
        soma(&doze),
        esperas_do_leve,
        soma(&vinte),
        teto_puro(NO_TODO)
    );
    if um > teto_puro(POR_PROCESSO) || um + 4 < teto_puro(POR_PROCESSO) {
        return Err("pela conta, um processo nao ficou na rajada e no ritmo dele");
    }
    if soma(&quatro) > teto_puro(POR_TITULAR)
        || soma(&quatro) + 8 < teto_puro(POR_TITULAR)
        || quatro.iter().any(|&n| n > teto_puro(POR_PROCESSO))
    {
        return Err("pela conta, quatro processos de um titular nao ficaram no limite dele");
    }
    let tres_quartos =
        (u64::from(NO_TODO.rajada) + u64::from(NO_TODO.por_segundo) * MS / 1000) * 3 / 4;
    let (menor, maior) = (
        doze.iter().copied().min().unwrap_or(0),
        doze.iter().copied().max().unwrap_or(0),
    );
    if soma(&doze) > tres_quartos + u64::from(NO_TODO.rajada) / 4 || menor * 2 < maior {
        return Err("pela conta, doze titulares nao dividiram tres quartos do ritmo de todos");
    }
    if esperas_do_leve != 0 {
        return Err("pela conta, um titular que pede pouco esperou a vez dos que inundam");
    }
    if soma(&vinte) > teto_puro(NO_TODO) || vinte.iter().any(|&n| n > teto_puro(POR_TITULAR)) {
        return Err("pela conta, vinte titulares passaram do limite de todos");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// O coletor e os serviços essenciais
// ---------------------------------------------------------------------------

static ESSENCIAL: AtomicU64 = AtomicU64::new(0);
static ESPERAS_DO_ESSENCIAL: AtomicU64 = AtomicU64::new(0);
static RESUMO_DO_ESSENCIAL: Mutex<[u8; 32]> = Mutex::new([0; 32]);

/// Quantas decisões o serviço essencial pede de uma vez: mais que a rajada
/// de todas as camadas.
const DO_ESSENCIAL: u64 = NO_TODO.rajada as u64 + 64;

/// O servidor de janelas, como o kernel o carregou: a imagem e o resumo
/// reconhecidos, com a autoridade do sistema — pede `DO_ESSENCIAL` decisões
/// seguidas.
extern "C" fn essencial(_: u64) -> ! {
    let resumo = crate::arch::sem_interrupcoes(|| *RESUMO_DO_ESSENCIAL.lock());
    crate::fios::com_programa_de_teste(programa("janelas", resumo), || {
        for _ in 0..DO_ESSENCIAL {
            let ((), esperas) = contrapressao::chamada_de_teste(|| {
                let _ =
                    crate::autorizacao::autorizar_processo(Permissao::FsRead, RECURSO, "fs.open");
            });
            ESPERAS_DO_ESSENCIAL.fetch_add(esperas, SeqCst);
        }
    });
    ESSENCIAL.store(1, SeqCst);
    crate::fios::terminar()
}

/// Durante a inundação de quatro titulares — e de um programa do sistema
/// que não é serviço essencial: a imagem `janelas` com outro resumo —:
///
/// - o serviço essencial reconhecido decide mais que a rajada de todas as
///   camadas sem esperar nenhuma vez;
/// - o programa do sistema que não é ele espera como os outros, e fica no
///   limite do processo: a isenção não é do titular `sistema`;
/// - o coletor segue: o journal anda durante a inundação — a auditoria
///   gravada cresce —, e a auditoria não perde registro.
pub(super) fn o_coletor_e_o_essencial_seguem() -> Resultado {
    com_pessoas(o_coletor_e_o_essencial_seguem_por_dentro)
}

fn o_coletor_e_o_essencial_seguem_por_dentro() -> Resultado {
    use crate::fios::ServicoEssencial;
    // O resumo do servidor de janelas que o kernel guardou — ou, sem o
    // servidor no ar, um do caso, guardado como o lançamento o guardaria —,
    // e o de antes de volta no fim.
    let guardado = crate::fios::servico_essencial_de_teste(ServicoEssencial::Janelas);
    let resumo = guardado.unwrap_or([0xe5; 32]);
    crate::fios::reconhecer_servico_essencial(ServicoEssencial::Janelas, resumo);
    let r = o_essencial_com(resumo);
    match guardado {
        Some(g) => crate::fios::reconhecer_servico_essencial(ServicoEssencial::Janelas, g),
        None => crate::fios::esquecer_servico_essencial_de_teste(ServicoEssencial::Janelas),
    }
    r
}

fn o_essencial_com(resumo: [u8; 32]) -> Resultado {
    crate::arch::sem_interrupcoes(|| *RESUMO_DO_ESSENCIAL.lock() = resumo);
    let mut outro_resumo = resumo;
    outro_resumo[0] ^= 0xff;
    let mut processos = alloc::vec![(Autoridade::Sistema, programa("janelas", outro_resumo))];
    for p in 0..4u16 {
        let s = crate::pessoas::sessao_de_teste(
            Console::Terminal(170 + p),
            &alloc::format!("inunda-coletor-{p}"),
            "operador",
        );
        for k in 0..2u8 {
            processos.push((
                Autoridade::Pessoa { sessao: s },
                comum(0x40 + p as u8 * 2 + k),
            ));
        }
    }
    ESSENCIAL.store(0, SeqCst);
    ESPERAS_DO_ESSENCIAL.store(0, SeqCst);
    let gravada_antes = crate::persistencia::auditoria_gravada();
    let perdida_antes = crate::metricas::AUDITORIA_PERDIDA.load(SeqCst);
    let isentas_antes = contrapressao::contas().isentas;
    let gravada_no_meio = AtomicU64::new(0);
    let essencial_ms = AtomicU64::new(0);
    let inundacao = inundar_com(&processos, "teste-inunda", 3_000, || {
        // Meio segundo de inundação, e então o serviço essencial, como um
        // processo do sistema.
        let ate = crate::tempo::uptime_ms() + 500;
        while crate::tempo::uptime_ms() < ate {
            crate::fios::ceder();
        }
        let inicio = crate::tempo::uptime_ms();
        crate::fios::criar_no_nucleo_como_de_teste(
            crate::fios::NOME_DO_PROCESSO,
            essencial,
            0,
            0,
            Autoridade::Sistema,
        )?;
        super::esperar_cedendo(|| ESSENCIAL.load(SeqCst) == 1, 2_000)
            .map_err(|_| "o servico essencial nao acabou durante a inundacao")?;
        essencial_ms.store(crate::tempo::uptime_ms() - inicio, SeqCst);
        gravada_no_meio.store(crate::persistencia::auditoria_gravada(), SeqCst);
        Ok(())
    })?;
    gravar_e_medir()?;
    let sistema = inundacao.passes[0];
    let isentas = contrapressao::contas().isentas - isentas_antes;
    crate::log_info!(
        "teste",
        "inunda: o servico essencial decidiu {} vezes em {} ms, {} esperas, {} isentas; o programa do sistema que nao e ele: {} chamadas, {} esperas em {} ms (teto do processo {}); a auditoria gravada andou {} durante a inundacao",
        DO_ESSENCIAL,
        essencial_ms.load(SeqCst),
        ESPERAS_DO_ESSENCIAL.load(SeqCst),
        isentas,
        sistema,
        inundacao.esperas[0],
        inundacao.duracao_ms,
        teto(POR_PROCESSO, inundacao.duracao_ms),
        gravada_no_meio.load(SeqCst).saturating_sub(gravada_antes)
    );
    if ESPERAS_DO_ESSENCIAL.load(SeqCst) != 0 || isentas < DO_ESSENCIAL {
        return Err("o servico essencial esperou durante a inundacao");
    }
    if inundacao.esperas[0] == 0 || sistema > teto(POR_PROCESSO, inundacao.duracao_ms) {
        return Err("um programa do sistema que nao e servico essencial nao esperou");
    }
    if gravada_no_meio.load(SeqCst) <= gravada_antes {
        return Err("o coletor nao levou a auditoria ao journal durante a inundacao");
    }
    if crate::metricas::AUDITORIA_PERDIDA.load(SeqCst) != perdida_antes {
        return Err("a inundacao fez a auditoria perder registros");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Um processo de verdade
// ---------------------------------------------------------------------------

/// Um processo de verdade — o `autoridade`, lançado pelo `user.run` de um
/// agente operador, que abre, bifurca e executa pelas chamadas de sistema
/// e confere de dentro cada resposta — com o titular dele sem fichas: quatro
/// fios do mesmo agente gastam o balde do titular o tempo todo. As
/// chamadas dele esperam pela vez — o fio dorme pelo prazo do escalonador,
/// e o backend roda a chamada de novo, no x86 de dentro do despacho e no
/// ARM pelo `svc` repetido —, e a resposta de cada uma é a do gate: o
/// programa sai com o código de quem conferiu tudo, como sem a inundação.
pub(super) fn um_processo_de_verdade_espera_e_roda_a_chamada_de_novo() -> Resultado {
    com_o_journal_drenando(|| super::com_agentes_de_teste(processo_de_verdade_por_dentro))
}

fn processo_de_verdade_por_dentro() -> Resultado {
    let (mut agente, mut sessao) = super::conectado(1)?;
    crate::identidade::atribuir(&super::nome_de_teste(1), "operador")
        .map_err(|_| "a atribuicao falhou")?;
    let chave = sigilo::publica_de(&super::chave_de_teste(1));
    let titular = Autoridade::Sessao {
        sessao: 1,
        chave: Some(chave),
    };
    let caminho = alloc::format!("{}/autoridade", crate::usuario::DIRETORIO_DOS_COMPILADOS);
    let antes = contrapressao::contas();
    let mut lancado = alloc::string::String::new();
    let mut acabou = false;
    let mut desde = 0;
    let inundacao = inundar_com(
        // Quatro fios: o dobro do ritmo do titular. Com dois, a soma dos
        // baldes deles é o ritmo do titular, e ele ficava sem fichas só às
        // vezes — o caso reprovava ao acaso (zero esperas do processo).
        &[
            (titular, comum(0x90)),
            (titular, comum(0x91)),
            (titular, comum(0x92)),
            (titular, comum(0x93)),
        ],
        "teste-inunda",
        4_000,
        || {
            // As rajadas do titular gastas, e então o programa.
            let ate = crate::tempo::uptime_ms() + 500;
            while crate::tempo::uptime_ms() < ate {
                crate::fios::ceder();
            }
            desde = crate::log::total_emitidos();
            lancado = super::pela_porta(
                &mut agente,
                &mut sessao,
                "user.run",
                &alloc::format!(r#"{{"path":"{caminho}"}}"#),
            )?;
            acabou = esperar_ate(|| encerrou_com_72(desde), 300).is_ok();
            Ok(())
        },
    );
    // Quatro fios disputam o titular com ele, e o processo pode não ter
    // acabado dentro da inundação — mais no ARM —: com o titular de volta
    // às fichas, acaba. O que o caso confere é que ele esperou e que a
    // resposta de cada chamada foi a do gate, e não o prazo.
    if !acabou && !lancado.is_empty() {
        acabou = esperar_ate(|| encerrou_com_72(desde), 600).is_ok();
    }
    let inundacao = inundacao?;
    let depois = contrapressao::contas();
    let esperas = (depois.do_processo + depois.do_titular + depois.do_todo + depois.no_teto)
        - (antes.do_processo + antes.do_titular + antes.do_todo + antes.no_teto);
    let dos_fios: u64 = inundacao.esperas.iter().sum();
    crate::log_info!(
        "teste",
        "inunda: o processo de verdade com o titular sem fichas: {} esperas dele, {} dos fios do titular ({} chamadas); acabou com 72: {}",
        esperas.saturating_sub(dos_fios),
        dos_fios,
        inundacao.passes.iter().sum::<u64>(),
        acabou
    );
    if !lancado.contains(r#""launched":true"#) {
        crate::log_error!("teste", "{}", lancado);
        return Err("o agente nao lancou o programa do caso");
    }
    if !acabou {
        return Err("o processo de verdade nao acabou conferindo tudo com o titular sem fichas");
    }
    if esperas <= dos_fios {
        return Err("o processo de verdade nao esperou pela vez: o caso nao confere a repeticao");
    }
    Ok(())
}

/// O processo lançado depois do registro `desde` do log encerrou com o
/// código de quem conferiu tudo, 72.
fn encerrou_com_72(desde: u64) -> bool {
    let mut achou = false;
    crate::log::ultimos(64, crate::log::Level::Trace, |r| {
        achou |= r.seq >= desde
            && r.subsistema == "usuario"
            && r.mensagem() == "processo encerrou com codigo 72";
    });
    achou
}

// ---------------------------------------------------------------------------
// A marca do anel
// ---------------------------------------------------------------------------

/// O journal três quartos de anel atrás — um consumidor simulado do caminho
/// da auditoria, parado — segura a chamada de um processo com os baldes
/// cheios, pela marca: `Depois`, no teto. O consumidor andando, ela passa.
/// O kernel não espera nem na marca.
pub(super) fn a_marca_do_anel() -> Resultado {
    contrapressao::esquecer_de_teste();
    // A cadeia com mais registros que a marca, para o consumidor poder ficar
    // uma marca inteira atrás da cabeça.
    while crate::autorizacao::ultimo_registro() <= crate::oleoduto::TETO {
        crate::autorizacao::auditar_do_kernel(
            "teste.marca",
            "",
            politica::Codigo::DenyPermission,
            "a cadeia acima da marca",
        );
    }
    let cabeca = crate::autorizacao::ultimo_registro();
    crate::oleoduto::consumidor_de_teste(Some(cabeca - crate::oleoduto::TETO));
    // O fio do caso como um processo do sistema de outro programa: nem
    // kernel, nem serviço essencial.
    let r = crate::fios::com_programa_de_teste(comum(0x50), || {
        let parado = contrapressao::vez();
        crate::oleoduto::consumidor_de_teste(Some(cabeca));
        let andou = contrapressao::vez();
        (parado, andou)
    });
    let do_kernel = {
        crate::oleoduto::consumidor_de_teste(Some(cabeca - crate::oleoduto::TETO));
        let v = contrapressao::vez();
        crate::oleoduto::consumidor_de_teste(None);
        v
    };
    crate::oleoduto::consumidor_de_teste(None);
    let (parado, andou) = r;
    if parado
        != (contrapressao::Vez::Depois {
            ms: contrapressao::ESPERA_NO_TETO_MS,
            camada: contrapressao::Camada::Teto,
        })
    {
        crate::log_error!("teste", "inunda: na marca: {:?}", parado);
        return Err("o journal na marca nao segurou a chamada do processo");
    }
    if andou != contrapressao::Vez::Agora {
        return Err("o journal andou e a chamada continuou presa na marca");
    }
    if do_kernel != contrapressao::Vez::Agora {
        return Err("um fio do kernel esperou na marca");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Quem espera não segura nada
// ---------------------------------------------------------------------------

/// A conferência de quem vai dormir — `ordem_das_travas::nada_na_mao`, que
/// a contrapressão pergunta a cada espera e cuja resposta falsa é um pânico
/// — vê as três coisas que um fio pode segurar: uma trava do kernel, a ordem
/// das gravações e a vez da hora. E um processo esperando pela contrapressão
/// — a inundação de um — não segura a ordem: a gravação de outro fio a toma
/// enquanto ele dorme, sem esperar por ele.
pub(super) fn quem_espera_nao_segura_nada() -> Resultado {
    com_pessoas(quem_espera_nao_segura_nada_por_dentro)
}

fn quem_espera_nao_segura_nada_por_dentro() -> Resultado {
    if !crate::ordem_das_travas::nada_na_mao() {
        return Err("o fio do caso tem alguma coisa na mao antes de tudo");
    }
    static UMA: Mutex<u8> = Mutex::new(0);
    let com_trava = crate::arch::sem_interrupcoes(|| {
        let _g = UMA.lock();
        crate::ordem_das_travas::nada_na_mao()
    });
    let com_a_ordem = crate::persistencia::em_ordem(crate::ordem_das_travas::nada_na_mao);
    let com_a_vez_da_hora = crate::hora::com_a_vez_de_teste(crate::ordem_das_travas::nada_na_mao);
    if com_trava || com_a_ordem || com_a_vez_da_hora {
        return Err("a conferencia de quem vai dormir nao ve o que esta na mao");
    }
    // Um processo dorme pela contrapressão — a cada espera, a conferência —,
    // e a gravação de outro fio toma a ordem no meio, sem esperar.
    let s = crate::pessoas::sessao_de_teste(Console::Terminal(176), "inunda-trava", "operador");
    let tomadas = AtomicU64::new(0);
    let maior_ms = AtomicU64::new(0);
    let inundacao = inundar_com(
        &[(Autoridade::Pessoa { sessao: s }, comum(0x60))],
        "teste-inunda",
        1_500,
        || {
            let ate = crate::tempo::uptime_ms() + 1_300;
            while crate::tempo::uptime_ms() < ate {
                let inicio = crate::tempo::uptime_ms();
                crate::persistencia::em_ordem(|| ());
                maior_ms.fetch_max(crate::tempo::uptime_ms() - inicio, SeqCst);
                tomadas.fetch_add(1, SeqCst);
                crate::fios::ceder();
            }
            Ok(())
        },
    )?;
    crate::log_info!(
        "teste",
        "inunda: {} esperas do processo; a ordem tomada {} vezes no meio, a maior espera por ela {} ms",
        inundacao.esperas[0],
        tomadas.load(SeqCst),
        maior_ms.load(SeqCst)
    );
    if inundacao.esperas[0] == 0 {
        return Err("o processo do caso nao esperou: a conferencia nao rodou");
    }
    if tomadas.load(SeqCst) == 0 {
        return Err("a ordem das gravacoes nao foi tomada enquanto o processo dormia");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A revogação confirmada não volta
// ---------------------------------------------------------------------------

/// Mais que o anel inteiro.
const MAIS_QUE_O_ANEL: usize = crate::autorizacao::CAPACIDADE_DA_AUDITORIA + 16;

/// A janela do I1, de propósito: logo depois de a execução de uma operação
/// entrar no anel, com a ordem na mão, mais que um anel inteiro de
/// registros — a preempção do fio com a ordem, com os outros núcleos
/// registrando.
fn enxurrada_depois_da_execucao() {
    for i in 0..MAIS_QUE_O_ANEL {
        crate::autorizacao::auditar_do_kernel(
            "teste.enxurrada",
            &alloc::format!("{i}"),
            politica::Codigo::DenyPermission,
            "a enxurrada logo depois da execucao",
        );
    }
}

/// A revogação confirmada durante a inundação — a chave destruída
/// (`key.destroy`) e o agente revogado (`agent.revoke`), que anula as
/// chaves dele —, com processos de dois titulares inundando pelas chamadas
/// de sistema e, logo depois de cada execução ser registrada, mais que um
/// anel inteiro de registros — a janela do I1 do adversário da AUD-JUNTO-2:
///
/// - a resposta diz feita, e a persistência continua de pé;
/// - o journal tem a mudança com a execução no registro dela;
/// - o boot — o journal reposto sobre a imagem — não a desfaz: a chave
///   continua destruída, o agente continua fora, e as chaves dele
///   anuladas;
/// - a execução estava a mais de um anel da cabeça quando a gravação
///   copiou: a janela foi aberta de verdade.
///
/// Com a fotografia tirada depois do registro — o código de antes —, a
/// execução sai do anel na janela, a gravação a recusa, e a revogação vale
/// só até o boot.
pub(super) fn a_revogacao_confirmada_nao_volta_no_boot() -> Resultado {
    let anterior = crate::persistencia::estado();
    let r = com_o_journal_drenando(|| super::com_chaves(a_revogacao_por_dentro));
    crate::persistencia::depois_da_execucao_de_teste(None);
    super::persistencia_de_volta(anterior);
    r
}

fn a_revogacao_por_dentro() -> Resultado {
    use crate::autorizacao::Chamador;
    let anterior = crate::persistencia::estado();
    {
        let mut processos = Vec::new();
        for p in 0..2u16 {
            let s = crate::pessoas::sessao_de_teste(
                Console::Terminal(180 + p),
                &alloc::format!("inunda-boot-{p}"),
                "operador",
            );
            for k in 0..2u8 {
                processos.push((
                    Autoridade::Pessoa { sessao: s },
                    comum(0x70 + p as u8 * 2 + k),
                ));
            }
        }
        let sessao =
            crate::pessoas::sessao_de_teste(Console::Terminal(185), "inunda-chave", "operador");
        let dono = crate::pessoas::dona_da_sessao(sessao)
            .ok_or("a sessao de teste nao tem dona")?
            .texto();
        let quem = Chamador::Pessoa(sessao);
        for nome in ["chave:bancada", "chave:bancada-2"] {
            if !super::fs_verdade(&super::criar_chave(quem, nome), "created") {
                return Err("uma chave do caso nao nasceu");
            }
        }
        crate::identidade::registrar_administrador_de_teste(
            sigilo::publica_de(&super::ADMIN_DE_TESTE),
            "administrador",
        );
        let (chave_do_agente, agente) = super::processo_de_agente_operador(43);
        for nome in ["chave:bancada", "chave:bancada-2"] {
            if !super::fs_verdade(&super::criar_chave(agente, nome), "created") {
                return Err("uma chave do agente nao nasceu");
            }
        }
        let mut distancias = [0u64; 2];
        let mut destruida = alloc::string::String::new();
        let mut revogado = alloc::string::String::new();
        let antes = contrapressao::contas();
        let inundacao = inundar_com(&processos, "teste-inunda", 1_000, || {
            crate::persistencia::depois_da_execucao_de_teste(Some(enxurrada_depois_da_execucao));
            destruida = super::chave_so(quem, "key.destroy", "chave:bancada");
            distancias[0] = crate::persistencia::medida_da_morte_de_teste()[2];
            let p = alloc::format!(r#"{{"key":"{}"}}"#, sigilo::hex(&chave_do_agente));
            let a = super::executar_admin_com(0, &super::ADMIN_DE_TESTE, "agent.revoke", &p, &p);
            distancias[1] = crate::persistencia::medida_da_morte_de_teste()[2];
            crate::persistencia::depois_da_execucao_de_teste(None);
            revogado = a?;
            Ok(())
        });
        crate::persistencia::depois_da_execucao_de_teste(None);
        let inundacao = inundacao?;
        let depois = contrapressao::contas();
        let [d, d2] = distancias;
        crate::log_info!(
            "teste",
            "inunda: a revogacao sob inundacao: {} chamadas e {} esperas dos processos ({} no teto); a execucao da morte a {} registros da cabeca na gravacao, a da revogacao a {}, de {}",
            inundacao.passes.iter().sum::<u64>(),
            inundacao.esperas.iter().sum::<u64>(),
            depois.no_teto - antes.no_teto,
            d,
            d2,
            crate::autorizacao::CAPACIDADE_DA_AUDITORIA
        );
        if d <= crate::autorizacao::CAPACIDADE_DA_AUDITORIA as u64
            || d2 <= crate::autorizacao::CAPACIDADE_DA_AUDITORIA as u64
        {
            return Err("a enxurrada depois da execucao nao passou do anel: a janela nao se abriu");
        }
        // A chave destruída: feita, gravada com a execução, e o boot não a
        // traz de volta.
        super::a_morte_ficou(&destruida, &dono, "chave:bancada", anterior)?;
        // O agente revogado: feito, com a persistência de pé.
        if !revogado.contains(r#""executed":true"#) {
            crate::log_error!("teste", "{}", super::sem_segredo(&revogado, &[]));
            return Err("a revogacao do agente sob inundacao nao ficou gravada");
        }
        if crate::persistencia::estado() != anterior {
            return Err("a revogacao do agente sob inundacao deixou a persistencia indisponivel");
        }
        let fora = |etapa: &str| -> Resultado {
            if crate::identidade::agentes()
                .iter()
                .any(|a| a.chave == chave_do_agente)
            {
                crate::log_error!("teste", "inunda: {}", etapa);
                return Err("o agente revogado sob inundacao voltou");
            }
            if crate::chaves::contagem_de_teste() != (1, 4) {
                crate::log_error!(
                    "teste",
                    "inunda: {}: {:?}",
                    etapa,
                    crate::chaves::contagem_de_teste()
                );
                return Err("uma chave morta sob inundacao voltou viva");
            }
            Ok(())
        };
        fora("antes do boot")?;
        // O boot: o journal reposto sobre a imagem.
        super::estado_do_journal()?;
        fora("depois do boot")?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// As correções do adversário da AUD-INUNDA
// ---------------------------------------------------------------------------

/// A sessão que o gancho do nascimento encerra — ver
/// [`encerrar_no_nascimento`].
static ENCERRAR_NO_NASCIMENTO: Mutex<Option<crate::pessoas::IdSessao>> = Mutex::new(None);

/// O gancho do meio do nascimento (`fios::no_meio_do_nascimento_de_teste`):
/// a sessão do processo que nasce acaba depois de a identidade da cota dele
/// ser resolvida e antes de ele rodar a primeira instrução — sem corrida
/// com a primeira chamada dele.
fn encerrar_no_nascimento(_: u64) {
    if let Some(s) = crate::arch::sem_interrupcoes(|| ENCERRAR_NO_NASCIMENTO.lock().take()) {
        let _ = crate::pessoas::sair(s);
    }
}

/// A sessão de pessoa que acaba não vira outro titular para a vez (a A2 do
/// adversário da AUD-INUNDA): um processo de verdade da sessão S1 de uma
/// pessoa — S1 encerrada no meio do nascimento dele —, com o balde do
/// titular da pessoa seco, espera pela vez: o titular dele é a identidade da
/// cota do nascimento, a da COTA-SOMA, e não a autoridade de agora — pela
/// qual a sessão encerrada era outro titular, com um balde cheio e mais uma
/// parte do de todos.
///
/// O balde seco é o da suíte ([`contrapressao::secar_de_teste`]), e não o
/// de fios que o esvaziam: o processo faz só duas chamadas que o gate decide
/// — a abertura recusada e a bifurcação, que o gate recusa à sessão que
/// acabou —, e, com fios gastando ao mesmo tempo, as duas podiam achar a
/// ficha que o balde acabou de ganhar e passar sem esperar (a CI 622, no
/// x86_64 e no aarch64). Seco, ele não ganha ficha nenhuma enquanto o caso
/// não o solta: o processo espera se, e só se, o titular dele é o da pessoa.
pub(super) fn a_sessao_encerrada_nao_vira_outro_titular() -> Resultado {
    com_pessoas(a_sessao_encerrada_por_dentro)
}

fn a_sessao_encerrada_por_dentro() -> Resultado {
    use crate::fios::IdentidadeDaCota;
    let s1 = crate::pessoas::sessao_de_teste(Console::Terminal(172), "inunda-saiu", "operador");
    let s2 = crate::pessoas::sessao_de_teste(Console::Terminal(173), "inunda-saiu", "operador");
    let da_pessoa = IdentidadeDaCota::de(Autoridade::Pessoa { sessao: s2 });
    // O controle: antes de acabar, as duas sessões são do mesmo titular.
    if IdentidadeDaCota::de(Autoridade::Pessoa { sessao: s1 }) != da_pessoa {
        return Err("as duas sessoes da pessoa nao tem o mesmo titular");
    }
    let caminho = alloc::format!("{}/autoridade", crate::usuario::DIRETORIO_DOS_COMPILADOS);
    let secas = contrapressao::secas_de_teste();
    let mut processo = None;
    let mut encerrada = false;
    crate::arch::sem_interrupcoes(|| *ENCERRAR_NO_NASCIMENTO.lock() = Some(s1));
    crate::fios::no_meio_do_nascimento_de_teste(Some(encerrar_no_nascimento));
    contrapressao::secar_de_teste(Some(da_pessoa));
    let r = (|| -> Resultado {
        let lancado =
            crate::usuario::lancar_como(Some(&caminho), Autoridade::Pessoa { sessao: s1 });
        crate::fios::no_meio_do_nascimento_de_teste(None);
        let sobrou = crate::arch::sem_interrupcoes(|| ENCERRAR_NO_NASCIMENTO.lock().take());
        let id = lancado?;
        processo = Some(id);
        encerrada = sobrou.is_none() && crate::pessoas::dona_da_sessao(s1).is_none();
        if !encerrada {
            return Err("a sessao do processo nao acabou no meio do nascimento dele");
        }
        // O controle do outro lado: acabada, a sessão, pela autoridade de
        // agora, seria outro titular — o que o processo não pode virar.
        if IdentidadeDaCota::de(Autoridade::Pessoa { sessao: s1 }) == da_pessoa {
            return Err("a sessao encerrada continua com o titular da pessoa pela autoridade");
        }
        // Ou ele espera pelo titular seco, ou acaba sem ter esperado.
        esperar_ate(
            || contrapressao::secas_de_teste() > secas || !crate::fios::vivo(id),
            600,
        )
        .map_err(|_| "o processo da sessao encerrada nem esperou nem acabou")
    })();
    // Solto o balde, o processo acaba: nenhum fica para o caso seguinte.
    contrapressao::secar_de_teste(None);
    crate::fios::no_meio_do_nascimento_de_teste(None);
    crate::arch::sem_interrupcoes(|| ENCERRAR_NO_NASCIMENTO.lock().take());
    let esperas = contrapressao::secas_de_teste() - secas;
    let acabou = processo.is_none_or(|id| esperar_ate(|| !crate::fios::vivo(id), 600).is_ok());
    crate::log_info!(
        "teste",
        "inunda: o processo da sessao encerrada com o balde do titular da pessoa seco: {} esperas por ele; a sessao acabou no nascimento: {}",
        esperas,
        encerrada
    );
    r?;
    if esperas == 0 {
        return Err(
            "o processo da sessao encerrada nao esperou pelo titular da pessoa: virou outro titular",
        );
    }
    if !acabou {
        return Err("o processo da sessao encerrada nao acabou");
    }
    Ok(())
}

/// A desfeita de uma relação de dispositivo (`device.forget`), uma
/// revogação, com mais que um anel inteiro de registros logo depois da
/// execução — a janela do I1 —, continua no journal, e o boot não a desfaz
/// (a A3 do adversário da AUD-INUNDA): a execução é registrada pelo fecho
/// da gravação, com a fotografia tirada no anexo dela. Registrada antes da
/// gravação — o código de antes —, ela saía do anel, a gravação a recusava,
/// a persistência caía, e a relação voltava no boot.
pub(super) fn a_desfeita_confirmada_nao_volta_no_boot() -> Resultado {
    // O boot de teste deixa o registro de identidade, a política e as
    // pessoas como o journal os diz: o invólucro devolve os da imagem.
    super::com_o_registro_devolvido(a_desfeita_por_dentro)
}

fn a_desfeita_por_dentro() -> Resultado {
    let anterior = crate::persistencia::estado();
    let mut relacao = None;
    let r = super::pareamento::com_uma_relacao_pareada(|sessao, r| {
        relacao = Some(r);
        crate::persistencia::depois_da_execucao_de_teste(Some(enxurrada_depois_da_execucao));
        let resposta = super::pareamento::esquecer_a_pareada(sessao);
        let distancia = crate::persistencia::medida_da_morte_de_teste()[2];
        crate::persistencia::depois_da_execucao_de_teste(None);
        crate::log_info!(
            "teste",
            "inunda: a desfeita sob enxurrada: a execucao a {} registros da cabeca na gravacao, de {}",
            distancia,
            crate::autorizacao::CAPACIDADE_DA_AUDITORIA
        );
        if !super::fs_verdade(&resposta, "forgotten") {
            crate::log_error!("teste", "{}", resposta);
            return Err("a desfeita sob enxurrada nao foi feita");
        }
        if crate::persistencia::estado() != anterior {
            return Err("a desfeita sob enxurrada deixou a persistencia indisponivel");
        }
        if distancia <= crate::autorizacao::CAPACIDADE_DA_AUDITORIA as u64 {
            return Err("a enxurrada depois da execucao nao passou do anel: a janela nao se abriu");
        }
        Ok(())
    });
    crate::persistencia::depois_da_execucao_de_teste(None);
    let r = r.and_then(|()| {
        let r = relacao.ok_or("a relacao do caso nao nasceu")?;
        let fora = |etapa: &str| -> Resultado {
            if crate::dispositivos::relacoes()
                .iter()
                .any(|(_, _, x)| x.id == r)
            {
                crate::log_error!("teste", "inunda: {}", etapa);
                return Err("a relacao desfeita sob enxurrada voltou");
            }
            Ok(())
        };
        fora("antes do boot")?;
        // O boot: o journal reposto sobre a imagem.
        super::estado_do_journal()?;
        fora("depois do boot")
    });
    super::persistencia_de_volta(anterior);
    r
}

/// Mais que um anel inteiro de registros na auditoria, no meio da E/S da
/// base de uma restauração e logo depois da execução dela.
fn enxurrada_na_restauracao() {
    enxurrada_depois_da_execucao();
}

/// A restauração de uma cópia com mais que um anel inteiro de registros no
/// meio da E/S da base — onde a execução, registrada antes dela, saía do
/// anel — e outro logo depois da execução: feita, a persistência e o volume
/// de pé, e o boot a repõe (a A3 do adversário da AUD-INUNDA). A execução é
/// registrada com a base escrita, logo antes do ponto de commit, com a
/// fotografia tirada no anexo dela.
pub(super) fn a_restauracao_sob_enxurrada_fica_gravada() -> Resultado {
    // Como em `a_desfeita_confirmada_nao_volta_no_boot`: o boot de teste
    // deixa o registro de identidade como o journal o diz.
    super::com_o_registro_devolvido(a_restauracao_por_dentro)
}

fn a_restauracao_por_dentro() -> Resultado {
    let (agente, _) = super::copia_agente(0x7C, "agente-copia-inunda", "operador", 7_400_611);
    let unico = crate::tempo::uptime_ms();
    let p = alloc::format!("/armazem/compartilhado/inunda{unico}");
    let anterior = crate::persistencia::estado();
    let resultado = (|| -> Resultado {
        super::copia_arvore(agente, &p, "inunda")?;
        let original = super::copia_subarvore(&p);
        let (n, _, bytes) = super::copia_baixada(agente, &p)?;
        super::copia_exigir(
            &super::fs_pedir(
                agente,
                "fs.backup",
                &alloc::format!(r#"{{"path":"{p}","copy":{n},"discard":true}}"#),
            ),
            "a copia nao foi descartada",
        )?;
        let a = alloc::format!("{p}/a.txt");
        super::copia_exigir(
            &super::fs_gravar(agente, &a, super::versao_no_armazem(&a), "depois"),
            "a mudanca nao entrou",
        )?;
        crate::armazem::vencer_rascunhos_de_teste();
        let d = super::copia_enviada(agente, &p, &bytes)?;
        crate::volume::depois_da_base_de_teste(Some(enxurrada_na_restauracao));
        crate::persistencia::depois_da_execucao_de_teste(Some(enxurrada_na_restauracao));
        let r = super::copia_restaurar(agente, &p, d, super::versao_no_armazem(&p));
        crate::persistencia::depois_da_execucao_de_teste(None);
        crate::volume::depois_da_base_de_teste(None);
        let distancia = crate::persistencia::medida_da_morte_de_teste()[2];
        crate::log_info!(
            "teste",
            "inunda: a restauracao sob enxurrada: a execucao a {} registros da cabeca na gravacao, de {}",
            distancia,
            crate::autorizacao::CAPACIDADE_DA_AUDITORIA
        );
        super::copia_exigir(&r, "a restauracao sob enxurrada foi recusada")?;
        if crate::persistencia::estado() != anterior {
            return Err("a restauracao sob enxurrada deixou a persistencia indisponivel");
        }
        if crate::volume::estado() != crate::volume::Estado::Disponivel {
            return Err("a restauracao sob enxurrada deixou o volume indisponivel");
        }
        if distancia <= crate::autorizacao::CAPACIDADE_DA_AUDITORIA as u64 {
            return Err("a enxurrada depois da execucao nao passou do anel: a janela nao se abriu");
        }
        if super::copia_subarvore(&p) != original {
            return Err("a restauracao sob enxurrada nao trouxe a subarvore de volta");
        }
        // O boot: o journal de estado reposto sobre a imagem, e o volume
        // pelo que ele confirma.
        super::estado_do_journal()?;
        if super::copia_subarvore(&p) != original {
            return Err("a restauracao sob enxurrada nao voltou no boot");
        }
        Ok(())
    })();
    crate::persistencia::depois_da_execucao_de_teste(None);
    crate::volume::depois_da_base_de_teste(None);
    super::persistencia_de_volta(anterior);
    crate::identidade::esquecer_registrados();
    resultado
}
