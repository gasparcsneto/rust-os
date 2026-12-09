//! O fecho do PCR 8 (R13-BOOT, I3).
//!
//! # O que é
//!
//! Depois da última abertura do boot — as sementes, em
//! [`crate::persistencia::abrir`] —, o kernel estende o PCR 8 do TPM com um
//! evento fixo, [`atualizacao::medicao::FECHO`]. Dali até o próximo reset do
//! TPM, nenhuma política medida que espere o PCR 8 deste boot se satisfaz:
//! um selo preso ao "kernel de M, antes do fecho" não abre mais, nem para o
//! próprio kernel, nem para o que vier a rodar nele. Os PCR 0–15 só voltam a
//! zero num reset da plataforma.
//!
//! Hoje nenhum selo de produção depende do PCR 8 — os selos medidos são a
//! I4, que espera decisões (a C-1 e a C-2 da R13-BOOT) —, e o fecho só afasta
//! o PCR. Ele vem antes, para que a I4 já o encontre em todo caminho.
//!
//! # Onde
//!
//! - no boot, logo depois de [`crate::persistencia::abrir`], **com qualquer
//!   desfecho**: aberta, recusada ou indisponível; e antes da reconciliação
//!   da atualização, de qualquer serviço, programa, porta de agente ou canal
//!   (`kernel/src/main.rs`);
//! - no pânico e na falha fatal, antes de parar, reiniciar ou servir o
//!   post-mortem, se o boot ainda não o fez ([`no_fim`]).
//!
//! **Uma vez só por boot**: o segundo pedido não estende de novo. O fecho do
//! boot toma a vez por uma troca atômica; o do fim, que só roda com um
//! núcleo, tenta uma vez só, e não tenta de novo se a falha vier de dentro
//! dele.
//!
//! # Como
//!
//! Pelo caminho da âncora, e por nenhum outro: o `TPM2_PCR_Event(PCR 8,
//! FECHO)` pela sessão salgada, com a resposta autenticada e conferida, e a
//! leitura autenticada do próprio PCR depois
//! ([`ancora::Ancora::registrar_evento_pcr`]). A âncora é a da persistência
//! aberta, com a EK conferida contra a fixada no journal; sem ela — a
//! persistência recusada, por exemplo —, uma conectada só para o fecho
//! ([`crate::persistencia::com_uma_ancora`]). Se ela falha, uma nova, com a
//! EK da persistência aberta conferida ([`estender_com_recuo`]), no boot e
//! no fim. O PCR 8 é lido antes e depois, e o depois tem de ser o antes
//! estendido pelo fecho: um PCR que andou de outro jeito é um fecho que
//! falhou.
//!
//! **Todo banco alocado** do PCR 8 anda: o `TPM2_PCR_Event` leva o evento, e
//! não um resumo, e o TPM calcula o resumo dele e estende cada banco — o
//! SHA-1, o SHA-256, o SHA-384 e o SHA-512 do `swtpm`. Na primeira forma do
//! fecho, a da I3, ele era um `TPM2_PCR_Extend` com o resumo SHA-256 só, e
//! os outros bancos ficavam com o valor de antes dele. A conferência segue
//! no banco SHA-256 — o das políticas da âncora ([`ancora::medida`]) —, onde
//! o valor é o mesmo de antes: `H(antes ‖ H(FECHO))`. Os outros bancos, a
//! âncora não lê. A resposta do TPM, autenticada, traz um resumo por
//! algoritmo de hash que ele **implementa** — e não por banco alocado —, e
//! é a leitura autenticada depois que prova o banco SHA-256 alocado. Um
//! algoritmo que a âncora não conhece faz a resposta ser recusada com o PCR
//! já estendido: o fecho fica `failed`, uma falha fechada — nenhum selo
//! preso ao PCR 8 de antes abre.
//!
//! Sem TPM, o fecho não se faz — não há o que fechar —, e o kernel diz isso
//! no log e no `system.info`.
//!
//! # O que não é
//!
//! Nem autorização, nem decisão: nada recusa, nem rebaixa, pelo fecho. Ele só
//! afasta o PCR 8 de um valor.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::trava::Mutex;

/// O PCR do fecho: o mesmo em que o iniciador mede o kernel.
pub const PCR: u32 = atualizacao::medicao::PCR;

/// Em que pé está o fecho deste boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Estado {
    /// Ninguém pediu ainda.
    Pendente = 0,
    /// Pedido, e em curso.
    EmCurso = 1,
    /// O PCR 8 estendido, e conferido pela leitura autenticada.
    Feito = 2,
    /// Sem TPM: nada a fechar.
    SemTpm = 3,
    /// O TPM recusou, não respondeu, ou o PCR não ficou como devia.
    Falhou = 4,
}

impl Estado {
    fn do_byte(b: u8) -> Estado {
        match b {
            1 => Estado::EmCurso,
            2 => Estado::Feito,
            3 => Estado::SemTpm,
            4 => Estado::Falhou,
            _ => Estado::Pendente,
        }
    }

    /// Para o `system.info`.
    pub fn em_ingles(self) -> &'static str {
        match self {
            Estado::Pendente => "pending",
            Estado::EmCurso => "in_progress",
            Estado::Feito => "done",
            Estado::SemTpm => "no_tpm",
            Estado::Falhou => "failed",
        }
    }
}

/// Por que caminho o fecho foi feito, ou tentado.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Via {
    Nenhuma = 0,
    /// O boot, depois da última abertura.
    Boot = 1,
    /// O pânico.
    Panico = 2,
    /// A falha fatal.
    Fatal = 3,
}

impl Via {
    fn do_byte(b: u8) -> Via {
        match b {
            1 => Via::Boot,
            2 => Via::Panico,
            3 => Via::Fatal,
            _ => Via::Nenhuma,
        }
    }

    /// Para o `system.info`.
    pub fn em_ingles(self) -> &'static str {
        match self {
            Via::Nenhuma => "none",
            Via::Boot => "boot",
            Via::Panico => "panic",
            Via::Fatal => "fatal",
        }
    }
}

static ESTADO: AtomicU8 = AtomicU8::new(Estado::Pendente as u8);
static VIA: AtomicU8 = AtomicU8::new(Via::Nenhuma as u8);
/// Se o caminho do fim já tentou: uma falha de dentro dele não tenta de
/// novo.
static TENTADO_NO_FIM: AtomicBool = AtomicBool::new(false);
/// Se a abertura da persistência já tinha terminado quando o fecho foi
/// pedido.
static DEPOIS_DA_ABERTURA: AtomicBool = AtomicBool::new(false);

/// O que o fecho do boot viu: o motivo de uma falha, e o PCR 8 de antes e
/// de depois.
#[derive(Clone, Copy, Debug)]
pub struct Relato {
    pub motivo: &'static str,
    pub antes: Option<[u8; 32]>,
    pub depois: Option<[u8; 32]>,
}

static RELATO: Mutex<Relato> = Mutex::new(Relato {
    motivo: "",
    antes: None,
    depois: None,
});

/// O estado do fecho deste boot.
pub fn estado() -> Estado {
    Estado::do_byte(ESTADO.load(Ordering::Acquire))
}

/// Por onde o fecho foi feito, ou tentado.
pub fn via() -> Via {
    Via::do_byte(VIA.load(Ordering::Acquire))
}

/// Se o fecho foi pedido depois de a abertura da persistência terminar.
pub fn depois_da_abertura() -> bool {
    DEPOIS_DA_ABERTURA.load(Ordering::Acquire)
}

/// O que o fecho do boot viu.
pub fn relato() -> Relato {
    crate::arch::sem_interrupcoes(|| *RELATO.lock())
}

/// Só com o kernel em falha irrecuperável e os outros núcleos parados.
///
/// # Safety
///
/// Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe { RELATO.force_unlock() };
}

/// O resumo que o fecho estende: o SHA-256 do evento fixo.
pub fn resumo() -> [u8; 32] {
    ancora::medida::resumo_do_evento(atualizacao::medicao::FECHO)
}

/// Estende o PCR `pcr` com o fecho, pela âncora, e o confere: lido antes, e
/// depois — e o depois é o antes estendido pelo fecho. Devolve os dois.
///
/// O `pcr` é sempre [`PCR`], menos no caso da suíte que faz um fecho de
/// teste noutro lugar.
pub(crate) fn estender_e_conferir(
    pcr: u32,
    nova: bool,
) -> Result<([u8; 32], [u8; 32]), ancora::Erro> {
    estender_evento_e_conferir(pcr, atualizacao::medicao::FECHO, nova)
}

/// [`estender_e_conferir`] com outro `evento`: o caminho por que o kernel
/// estende o PCR 8, o mesmo do fecho. Só dois eventos passam por aqui no
/// PCR 8 (R13-I4, A16): o fecho e o da configuração
/// ([`crate::configuracao::medir`]) — nunca o de um kernel; o `cargo xtask
/// invariantes` confere quem chama.
pub(crate) fn estender_evento_e_conferir(
    pcr: u32,
    evento: &[u8],
    nova: bool,
) -> Result<([u8; 32], [u8; 32]), ancora::Erro> {
    let resumo = ancora::medida::resumo_do_evento(evento);
    let so_ele = ancora::medida::Selecao::nova(&[pcr]).ok_or(ancora::Erro::RespostaMalformada(
        "o PCR do fecho nao e um dos 24",
    ))?;
    let passo = |a: &mut ancora::Ancora, t: &mut crate::tpm::Interface| {
        // O `and_then`, e não o `?`: o `?` sobre a `Medicao` — 24 resumos —
        // a copiava mais vezes no quadro desta função, que está no pior
        // caminho da pilha do fim (no x86, a IST do double fault).
        let ler = |a: &mut ancora::Ancora, t: &mut crate::tpm::Interface| {
            a.ler_pcrs(t, so_ele, &mut crate::persistencia::Sorteio)
                .and_then(|m| {
                    m.valor(pcr)
                        .copied()
                        .ok_or(ancora::Erro::RespostaMalformada(
                            "a leitura nao trouxe o PCR",
                        ))
                })
        };
        let antes = ler(a, t)?;
        a.registrar_evento_pcr(t, pcr, evento, &mut crate::persistencia::Sorteio)?;
        let depois = ler(a, t)?;
        if depois != ancora::medida::estendido(&antes, &resumo) {
            return Err(ancora::Erro::RespostaMalformada(
                "o PCR depois do evento nao e o de antes estendido por ele",
            ));
        }
        Ok((antes, depois))
    };
    if nova {
        crate::persistencia::com_uma_ancora_nova(crate::persistencia::ek_fixada().as_ref(), passo)
    } else {
        crate::persistencia::com_uma_ancora(passo)
    }
}

/// O fecho com o recuo, o mesmo no boot e no fim: pela âncora de
/// [`crate::persistencia::com_uma_ancora`]; se ela falhar — a sessão dela
/// pode ter ficado fora de passo com o TPM num comando anterior —, por uma
/// âncora conectada só para isto, com a EK conferida contra a da
/// persistência quando ela está aberta. Dois fechos só afastam mais o PCR.
///
/// A EK conferida no recuo é o que impede um barramento que mente de
/// trocar a falha da primeira tentativa por um "fechado" forjado: sem ela,
/// a segunda sessão seria salgada para qualquer chave que respondesse.
pub(crate) fn estender_com_recuo(pcr: u32) -> Result<([u8; 32], [u8; 32]), ancora::Erro> {
    estender_e_conferir(pcr, false).or_else(|_| estender_e_conferir(pcr, true))
}

/// O PCR antes e depois de um evento, e a EK do TPM que o estendeu.
pub(crate) type EventoEstendido = ([u8; 32], [u8; 32], [u8; 64]);

/// O evento da configuração, com o recuo: as duas tentativas numa âncora
/// conectada só para ela, com a EK conferida com `ek` antes de qualquer
/// sessão — a EK deste boot, fixada pela área do selo antes da medição (o
/// I1 do adversário do lote 1 da R13-I4) —, ou aceita como vier, sem ela.
/// Devolve o PCR antes e depois, e a EK que respondeu.
///
/// O fecho não passa por aqui: ele fecha com qualquer TPM que responda.
pub(crate) fn estender_evento_com_recuo(
    pcr: u32,
    evento: &[u8],
    ek: Option<&[u8; 64]>,
) -> Result<EventoEstendido, ancora::Erro> {
    let resumo = ancora::medida::resumo_do_evento(evento);
    let so_ele = ancora::medida::Selecao::nova(&[pcr]).ok_or(ancora::Erro::RespostaMalformada(
        "o PCR do evento nao e um dos 24",
    ))?;
    let tentar = || {
        crate::persistencia::com_uma_ancora_nova(ek, |a, t| {
            let ler = |a: &mut ancora::Ancora, t: &mut crate::tpm::Interface| {
                a.ler_pcrs(t, so_ele, &mut crate::persistencia::Sorteio)
                    .and_then(|m| {
                        m.valor(pcr)
                            .copied()
                            .ok_or(ancora::Erro::RespostaMalformada(
                                "a leitura nao trouxe o PCR",
                            ))
                    })
            };
            let antes = ler(a, t)?;
            a.registrar_evento_pcr(t, pcr, evento, &mut crate::persistencia::Sorteio)?;
            let depois = ler(a, t)?;
            if depois != ancora::medida::estendido(&antes, &resumo) {
                return Err(ancora::Erro::RespostaMalformada(
                    "o PCR depois do evento nao e o de antes estendido por ele",
                ));
            }
            Ok((antes, depois, a.ponto_do_tpm()))
        })
    };
    tentar().or_else(|_| tentar())
}

/// O fecho do boot: depois da última abertura, com qualquer desfecho dela.
/// Idempotente: o segundo pedido não estende de novo.
pub fn fechar() {
    if ESTADO
        .compare_exchange(
            Estado::Pendente as u8,
            Estado::EmCurso as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        crate::log_info!(
            "fecho",
            "o fecho ja foi pedido neste boot ({}): o PCR {} nao se estende de novo",
            estado().em_ingles(),
            PCR
        );
        return;
    }
    DEPOIS_DA_ABERTURA.store(crate::persistencia::abertura_terminou(), Ordering::Release);
    VIA.store(Via::Boot as u8, Ordering::Release);
    if !crate::tpm::presente() {
        ESTADO.store(Estado::SemTpm as u8, Ordering::Release);
        crate::log_warn!(
            "fecho",
            "sem TPM: o fecho do PCR {} nao se faz — nao ha selo medido a fechar",
            PCR
        );
        return;
    }
    match estender_com_recuo(PCR) {
        Ok((antes, depois)) => {
            crate::arch::sem_interrupcoes(|| {
                *RELATO.lock() = Relato {
                    motivo: "",
                    antes: Some(antes),
                    depois: Some(depois),
                }
            });
            ESTADO.store(Estado::Feito as u8, Ordering::Release);
            crate::log_info!(
                "fecho",
                "o PCR {} estendido com o fecho: {} -> {}",
                PCR,
                crate::slots::hex(&antes),
                crate::slots::hex(&depois)
            );
        }
        Err(e) => {
            crate::arch::sem_interrupcoes(|| RELATO.lock().motivo = e.motivo());
            ESTADO.store(Estado::Falhou as u8, Ordering::Release);
            crate::log_error!(
                "fecho",
                "o fecho do PCR {} falhou: {} — o pânico e a falha fatal tentam de novo",
                PCR,
                e.motivo()
            );
        }
    }
}

/// O fecho no pânico e na falha fatal, se o boot ainda não o fez. Devolve o
/// desfecho — o texto do que houve, `Ok` se o PCR ficou fechado — para quem
/// chama escrever na serial ou no log, conforme o que tem; ou `None` se não
/// havia o que fazer.
///
/// Não escreve no log, nem toma outra trava além das do TPM, da
/// persistência, do gerador e do relato, que quem chama já destravou. Tenta
/// uma vez só: uma falha de dentro dela, que volte aqui, não tenta de novo.
/// Com a persistência aberta, usa a âncora dela; se ela falhar — a falha
/// pode ter vindo no meio de um comando dela —, uma conectada só para isto.
/// Dois fechos seguidos só afastam mais o PCR.
pub fn no_fim(via: Via) -> Option<Result<&'static str, &'static str>> {
    if TENTADO_NO_FIM.swap(true, Ordering::AcqRel) {
        return None;
    }
    match estado() {
        Estado::Feito | Estado::SemTpm => return None,
        Estado::Pendente | Estado::EmCurso | Estado::Falhou => {}
    }
    VIA.store(via as u8, Ordering::Release);
    if !crate::tpm::presente() {
        ESTADO.store(Estado::SemTpm as u8, Ordering::Release);
        return Some(Ok("nenhum TPM iniciado: nada a fechar"));
    }
    ESTADO.store(Estado::EmCurso as u8, Ordering::Release);
    let r = estender_com_recuo(PCR);
    Some(match r {
        Ok((antes, depois)) => {
            *RELATO.lock() = Relato {
                motivo: "",
                antes: Some(antes),
                depois: Some(depois),
            };
            ESTADO.store(Estado::Feito as u8, Ordering::Release);
            Ok("o PCR 8 estendido com o fecho antes de parar")
        }
        Err(e) => {
            RELATO.lock().motivo = e.motivo();
            ESTADO.store(Estado::Falhou as u8, Ordering::Release);
            Err(e.motivo())
        }
    })
}
