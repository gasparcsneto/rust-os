//! O temporizador do processo (HO-D1, alternativa (t1), e a HO-RELOGIO):
//! um programa pede ao kernel que o acorde, no canal de eventos dele, daqui
//! a tanto — e só isso.
//!
//! # Por que
//!
//! Um processo do Duke tem um fio só, e o laço do runtime só acorda por
//! evento (`programas::laco`). O prazo de um programa — os 60 s da pergunta
//! do acolhedor, os 10 s do `PEDIR`, os 90 s e os 40 s da origem do handoff
//! — só vencia no próximo acordar, e o pior caso era de minutos. O
//! temporizador é o evento que faltava: o programa arma o prazo mais próximo
//! que lhe interessa, dorme no laço, e acorda nele.
//!
//! # O que é
//!
//! - **Um por processo, de um tiro.** `time.wake` arma — ou rearma, trocando
//!   o prazo de antes — o temporizador do processo que pede. Nada acumula: o
//!   limite por processo é um. O programa arma o prazo mais próximo, e ao
//!   acordar lê o relógio e decide.
//! - **O evento** é um [`RELOGIO`](protocolo::usuario::evento::tipo::RELOGIO),
//!   com a geração do armamento em `a` e nada mais: não leva dado, não leva
//!   identidade, não concede nada. Só acorda. Cada ação depois dele é um
//!   pedido ao gate, com a autoridade de quem lançou o processo.
//! - **A permissão** é `time.read`, a do relógio: quem arma um temporizador
//!   já podia ler o `system.uptime` e esperar girando. O comando não tem
//!   recurso, e o gate o decide como a todos — a Policy é a de sempre.
//! - **O canal** é o `notify` do pedido, resolvido por
//!   [`crate::aviso::canal_do_pedido`]: um canal de eventos que o processo
//!   que pede escuta. O filho de um `fork` tem o descritor do pai e não o
//!   canal, e não herda o temporizador — a tabela é por fio.
//!
//! # Os limites
//!
//! - [`TETO_POR_TITULAR`] armados por identidade da cota de processos
//!   ([`IdentidadeDaCota`], a régua da COTA-SOMA): o titular que gira mil
//!   sessões não ganha mil temporizadores. O rearme do mesmo processo não
//!   conta de novo. Passado o teto, `DENY_QUOTA`, e nada é armado.
//! - [`TETO_GLOBAL`] armados na máquina — o tamanho da tabela de fios —, com
//!   a mesma recusa.
//! - O prazo vai de 1 ms a [`MAIOR_PRAZO_MS`] (dez minutos): fora disso, o
//!   pedido é inválido, e o de antes continua armado.
//!
//! # A hora, e o canal lateral
//!
//! A resolução é a do tique (10 ms), a do `system.uptime`: o coletor de fios
//! passa uma vez por tique ([`passada_do_coletor`]) e entrega o que venceu —
//! o evento chega no primeiro tique depois do prazo, nunca antes. O
//! temporizador não dá ao programa régua mais fina do que o relógio que ele
//! já tinha com `time.read`, nem o deixa medir o que `time.read` não deixa:
//! a geração é um contador **do processo**, e não da máquina — não diz
//! quantos temporizadores os outros armaram —, e o prazo devolvido
//! (`due_ms`) é o uptime que o `system.uptime` já dá.
//!
//! # A entrega
//!
//! O que venceu é publicado no canal do processo. **O canal cheio deixa o
//! evento devido**: a passada seguinte tenta de novo, até haver vaga — nunca
//! se perde. Se o processo não escuta mais o canal (fechou o descritor,
//! morreu), o temporizador sai sem publicar. O evento vencido e publicado é
//! o último daquele armamento: o temporizador fica desarmado, e só a geração
//! — para o próximo — fica guardada.
//!
//! # Onde ele morre
//!
//! Com o processo: [`largar_do_processo`] e [`trocou_de_imagem`], chamados de
//! `malha::encerrar_o_canal` — o caminho único do fim de um canal de
//! processo, que o aviso da malha também usa. A imagem nova não ouve o
//! evento da anterior: a troca de imagem descarta também o que esperava na
//! fila. E uma passada de limpeza tira da tabela o fio sem processo — a
//! geração que ficou de quem já acabou.
//!
//! # A ordem das travas
//!
//! A trava da tabela fica na mão enquanto se publica — a dos canais vem
//! depois dela, e a do escalonador depois desta, quando o canal acorda o
//! ouvinte —, como a das designações do aviso. É o que garante que nada é
//! publicado depois de o fim ou o rearme o terem tirado: quem tira o faz
//! pela mesma trava. A pergunta ao escalonador pela identidade da cota
//! fica **fora** dela.
//!
//! # O que ele não é
//!
//! Não é autoridade, nem persistência, nem auditoria: a decisão de armar vai
//! ao gate e à auditoria como a de qualquer comando, e as medidas contam o
//! resto ([`medidas`]). Não atravessa o enlace: cada Duke acorda os
//! processos dele.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::eventos::{Chave, NaoPublicado};
use crate::fios::IdentidadeDaCota;
use crate::trava::Mutex;
use protocolo::usuario::evento::{self, Evento};

/// Quantos temporizadores um titular tem armados ao mesmo tempo — o teto por
/// [`IdentidadeDaCota`]. O rearme do mesmo processo não conta de novo.
pub const TETO_POR_TITULAR: usize = 16;

/// Quantos temporizadores a máquina tem armados ao mesmo tempo: o tamanho da
/// tabela de fios — um por processo.
pub const TETO_GLOBAL: usize = crate::fios::MAX_FIOS;

/// O menor prazo, em milissegundos. A resolução é a do tique (10 ms): o
/// prazo de 1 ms vence no primeiro tique.
pub const MENOR_PRAZO_MS: u64 = 1;

/// O maior prazo, em milissegundos: dez minutos.
pub const MAIOR_PRAZO_MS: u64 = 600_000;

/// De quantas em quantas passadas a limpeza da geração de quem já acabou
/// roda: uma por segundo, com o tique de 10 ms.
const PASSADAS_DA_LIMPEZA: u64 = 100;

/// O temporizador de um processo — e a geração dele, que sobrevive ao
/// disparo e ao cancelamento: a do armamento seguinte cresce sobre ela.
struct Entrada {
    /// O canal de eventos do processo.
    chave: Chave,
    /// A identidade da cota de quem armou: a régua do teto por titular.
    cota: IdentidadeDaCota,
    /// A geração do último armamento do processo; zero antes do primeiro.
    geracao: u64,
    /// Quando vence, em ms desde o boot, se está armado.
    alvo_ms: Option<u64>,
    /// Venceu e o canal estava cheio: a passada seguinte tenta de novo. A
    /// medida dos devidos conta a primeira vez de cada um.
    devido: bool,
}

/// A tabela: um fio, um temporizador.
static TABELA: Mutex<BTreeMap<u64, Entrada>> = Mutex::new(BTreeMap::new());

/// Quantas entradas há: o atalho do coletor sem temporizador nenhum.
static QUANTAS: AtomicUsize = AtomicUsize::new(0);

/// As passadas do coletor, para a limpeza espaçada.
static PASSADAS: AtomicU64 = AtomicU64::new(0);

static ARMADOS: AtomicU64 = AtomicU64::new(0);
static REARMADOS: AtomicU64 = AtomicU64::new(0);
static DISPARADOS: AtomicU64 = AtomicU64::new(0);
static DEVIDOS: AtomicU64 = AtomicU64::new(0);
static DESARMADOS: AtomicU64 = AtomicU64::new(0);
static DESCARTADOS: AtomicU64 = AtomicU64::new(0);
static RECUSADOS_PELO_TETO: AtomicU64 = AtomicU64::new(0);

fn com_tabela<R>(f: impl FnOnce(&mut BTreeMap<u64, Entrada>) -> R) -> R {
    crate::arch::sem_interrupcoes(|| {
        let mut t = TABELA.lock();
        let r = f(&mut t);
        QUANTAS.store(t.len(), Ordering::Release);
        r
    })
}

/// Por que um armamento foi recusado.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recusa {
    /// O titular já tem [`TETO_POR_TITULAR`] armados.
    PorTitular,
    /// A máquina já tem [`TETO_GLOBAL`] armados.
    Global,
    /// Sem timer não há tempo a esperar.
    SemRelogio,
    /// O processo não está vivo.
    SemProcesso,
}

impl Recusa {
    /// O código da política da recusa: os tetos são cotas.
    pub const fn codigo(self) -> politica::Codigo {
        match self {
            Recusa::PorTitular | Recusa::Global => politica::Codigo::DenyQuota,
            Recusa::SemRelogio | Recusa::SemProcesso => politica::Codigo::Error,
        }
    }

    /// O motivo, para o processo e para a auditoria: nada de quem tem os
    /// outros temporizadores.
    pub const fn motivo(self) -> &'static str {
        match self {
            Recusa::PorTitular => "o titular ja tem o maximo de temporizadores armados",
            Recusa::Global => "a maquina ja tem o maximo de temporizadores armados",
            Recusa::SemRelogio => "sem relogio nesta maquina",
            Recusa::SemProcesso => "o processo nao esta vivo",
        }
    }
}

/// O que um armamento deu: a geração e o prazo, em ms desde o boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Armamento {
    pub geracao: u64,
    pub vence_em_ms: u64,
}

/// Arma, ou rearma, o temporizador do processo `fio`, para daqui a `ms`
/// milissegundos, com o evento no canal `chave` — que o chamador já conferiu
/// ser de `fio` ([`crate::aviso::canal_do_pedido`]). `ms` já vem de
/// [`MENOR_PRAZO_MS`] a [`MAIOR_PRAZO_MS`]: fora disso é bug de quem chama, e
/// o prazo é cortado ao limite.
pub fn armar(fio: u64, chave: Chave, ms: u64) -> Result<Armamento, Recusa> {
    if crate::tempo::frequencia_hz() == 0 {
        return Err(Recusa::SemRelogio);
    }
    // A pergunta ao escalonador fica fora da trava da tabela.
    let cota = crate::fios::identidade_do_processo(fio).ok_or(Recusa::SemProcesso)?;
    armar_com(fio, chave, cota, ms)
}

/// [`armar`], com a identidade da cota dada.
fn armar_com(fio: u64, chave: Chave, cota: IdentidadeDaCota, ms: u64) -> Result<Armamento, Recusa> {
    let ms = ms.clamp(MENOR_PRAZO_MS, MAIOR_PRAZO_MS);
    let alvo = crate::tempo::uptime_ms().saturating_add(ms);
    let r = com_tabela(|t| {
        let rearme = t.get(&fio).is_some_and(|e| e.alvo_ms.is_some());
        if !rearme {
            let armados = || t.values().filter(|e| e.alvo_ms.is_some());
            if armados().filter(|e| e.cota == cota).count() >= TETO_POR_TITULAR {
                return Err(Recusa::PorTitular);
            }
            if armados().count() >= TETO_GLOBAL {
                return Err(Recusa::Global);
            }
        }
        let e = t.entry(fio).or_insert(Entrada {
            chave,
            cota,
            geracao: 0,
            alvo_ms: None,
            devido: false,
        });
        e.chave = chave;
        e.cota = cota;
        e.geracao = e.geracao.saturating_add(1);
        e.alvo_ms = Some(alvo);
        e.devido = false;
        if rearme {
            REARMADOS.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Armamento {
            geracao: e.geracao,
            vence_em_ms: alvo,
        })
    });
    match r {
        Ok(a) => {
            ARMADOS.fetch_add(1, Ordering::Relaxed);
            Ok(a)
        }
        Err(e) => {
            RECUSADOS_PELO_TETO.fetch_add(1, Ordering::Relaxed);
            Err(e)
        }
    }
}

/// Desarma o temporizador do processo `fio`, se há. Diz se havia. A geração
/// fica: o armamento seguinte cresce sobre ela.
pub fn desarmar(fio: u64) -> bool {
    let havia = com_tabela(|t| {
        t.get_mut(&fio)
            .and_then(|e| {
                e.devido = false;
                e.alvo_ms.take()
            })
            .is_some()
    });
    if havia {
        DESARMADOS.fetch_add(1, Ordering::Relaxed);
    }
    havia
}

/// O processo `fio` acabou: o temporizador dele sai, com a geração.
pub fn largar_do_processo(fio: u64) {
    if QUANTAS.load(Ordering::Acquire) == 0 {
        return;
    }
    com_tabela(|t| t.remove(&fio));
}

/// O processo `fio` trocou de imagem: o temporizador sai, e o evento que
/// ainda esperava na fila dos canais dele também — a imagem nova herda os
/// descritores, e não deve acordar por um prazo que a anterior pediu.
pub fn trocou_de_imagem(fio: u64) {
    largar_do_processo(fio);
    crate::eventos::descartar(fio, evento::tipo::RELOGIO);
}

/// O evento do armamento de geração `geracao`: só a geração.
fn evento_do_relogio(geracao: u64) -> Evento {
    Evento {
        tipo: evento::tipo::RELOGIO,
        a: i64::try_from(geracao).unwrap_or(i64::MAX),
        b: 0,
        c: 0,
    }
}

/// A passada do coletor de fios — uma por tique —: entrega o que venceu, e
/// a cada [`PASSADAS_DA_LIMPEZA`] tira da tabela a geração de quem já acabou.
pub fn passada_do_coletor() {
    if QUANTAS.load(Ordering::Acquire) == 0 {
        return;
    }
    let agora = crate::tempo::uptime_ms();
    com_tabela(|t| {
        let vencidos: Vec<u64> = t
            .iter()
            .filter(|(_, e)| e.alvo_ms.is_some_and(|a| a <= agora))
            .map(|(fio, _)| *fio)
            .collect();
        for fio in vencidos {
            let Some(e) = t.get(&fio) else {
                continue;
            };
            let (chave, geracao) = (e.chave, e.geracao);
            // O processo não escuta mais este canal: nada a avisar.
            if !crate::eventos::e_ouvinte(chave, fio) {
                t.remove(&fio);
                DESCARTADOS.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match crate::eventos::publicar_em(chave, evento_do_relogio(geracao)) {
                Ok(()) => {
                    if let Some(e) = t.get_mut(&fio) {
                        e.alvo_ms = None;
                        e.devido = false;
                    }
                    DISPARADOS.fetch_add(1, Ordering::Relaxed);
                }
                Err(NaoPublicado::Cheio) => {
                    // Fica devido: a passada seguinte tenta de novo.
                    if let Some(e) = t.get_mut(&fio)
                        && !e.devido
                    {
                        e.devido = true;
                        DEVIDOS.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(NaoPublicado::SemOuvinte) => {
                    t.remove(&fio);
                    DESCARTADOS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    if PASSADAS
        .fetch_add(1, Ordering::Relaxed)
        .is_multiple_of(PASSADAS_DA_LIMPEZA)
    {
        limpar_os_sem_processo();
    }
}

/// Tira da tabela o fio sem processo e sem temporizador armado: só a geração
/// dele ficou. O armado de quem acabou sai pelo caminho do fim, ou, no
/// pior caso, quando vence — e então é descartado.
fn limpar_os_sem_processo() {
    let ociosos: Vec<u64> = com_tabela(|t| {
        t.iter()
            .filter(|(_, e)| e.alvo_ms.is_none())
            .map(|(fio, _)| *fio)
            .collect()
    });
    // O escalonador, fora da trava da tabela.
    let mortos: Vec<u64> = ociosos
        .into_iter()
        .filter(|fio| crate::fios::identidade_do_processo(*fio).is_none())
        .collect();
    if mortos.is_empty() {
        return;
    }
    com_tabela(|t| {
        for fio in mortos {
            // Pode ter armado de novo entre uma e outra: só sai o ocioso.
            if t.get(&fio).is_some_and(|e| e.alvo_ms.is_none()) {
                t.remove(&fio);
            }
        }
    });
}

/// O que se mede do temporizador.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Medidas {
    /// As entradas da tabela — as armadas, e as que só guardam a geração.
    pub entradas: usize,
    /// Os armamentos aceitos, e os rearmes entre eles.
    pub armados: u64,
    pub rearmados: u64,
    /// Os eventos publicados.
    pub disparados: u64,
    /// Os que acharam o canal cheio e ficaram devidos.
    pub devidos: u64,
    /// Os cancelamentos que desarmaram um.
    pub desarmados: u64,
    /// Os que saíram sem publicar: o processo não ouvia mais o canal.
    pub descartados: u64,
    /// Os armamentos recusados pelo teto — o do titular, ou o global.
    pub recusados_pelo_teto: u64,
}

pub fn medidas() -> Medidas {
    Medidas {
        entradas: QUANTAS.load(Ordering::Acquire),
        armados: ARMADOS.load(Ordering::Relaxed),
        rearmados: REARMADOS.load(Ordering::Relaxed),
        disparados: DISPARADOS.load(Ordering::Relaxed),
        devidos: DEVIDOS.load(Ordering::Relaxed),
        desarmados: DESARMADOS.load(Ordering::Relaxed),
        descartados: DESCARTADOS.load(Ordering::Relaxed),
        recusados_pelo_teto: RECUSADOS_PELO_TETO.load(Ordering::Relaxed),
    }
}

/// Só para a suíte: o temporizador armado de `fio` — a geração e o prazo.
#[cfg(feature = "modo-teste")]
pub fn armado_de_teste(fio: u64) -> Option<(u64, u64)> {
    com_tabela(|t| t.get(&fio).and_then(|e| e.alvo_ms.map(|a| (e.geracao, a))))
}

/// Só para a suíte: quantos temporizadores o titular `cota` tem armados.
#[cfg(feature = "modo-teste")]
pub fn armados_da_cota_de_teste(cota: IdentidadeDaCota) -> usize {
    com_tabela(|t| {
        t.values()
            .filter(|e| e.alvo_ms.is_some() && e.cota == cota)
            .count()
    })
}

/// Só para a suíte: arma como o processo `fio`, de identidade `cota` —
/// que pode não existir —, sem conferir o escalonador: o teto por titular
/// precisa de mais processos do que a cota de processos deixa criar.
#[cfg(feature = "modo-teste")]
pub fn armar_como_de_teste(
    fio: u64,
    chave: Chave,
    cota: IdentidadeDaCota,
    ms: u64,
) -> Result<Armamento, Recusa> {
    armar_com(fio, chave, cota, ms)
}

/// Só para a suíte: a tabela vazia — o caso que armou fios que não existem
/// os tira.
#[cfg(feature = "modo-teste")]
pub fn esvaziar_de_teste() {
    com_tabela(|t| t.clear());
}

/// Destrava a tabela à força, para uso exclusivo do caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução.
pub unsafe fn destravar() {
    unsafe {
        TABELA.force_unlock();
    }
}
