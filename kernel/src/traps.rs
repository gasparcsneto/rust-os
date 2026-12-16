//! Contabilidade e tratamento de falhas, neutra de arquitetura.
//!
//! # O problema
//!
//! Quando um kernel encontra uma exceção que não sabe tratar, o desfecho
//! normal é morrer — e, pior, morrer *mudo*. Num x86 sem handler instalado, um
//! page fault vira double fault, que vira triple fault, que reinicia a máquina
//! sem deixar rastro. É a pior experiência de depuração que existe: a máquina
//! simplesmente some.
//!
//! # A resposta deste kernel
//!
//! Toda falha é contabilizada por tipo e a última é preservada com contexto
//! (endereço da instrução, endereço acusado, código de erro bruto). O agente
//! lê isso por `traps.stats`.
//!
//! E para falhas não recuperáveis existe o **modo post-mortem**: em vez de
//! parar a CPU, o kernel volta a atender o canal do agente. O sistema está
//! morto para qualquer trabalho útil, mas continua capaz de responder o que
//! aconteceu — qual exceção, onde, com que código, e todo o histórico de log
//! que antecedeu. Um cadáver que responde à autópsia.
//!
//! É exatamente o tipo de coisa que só vale a pena construir num OS projetado
//! para ser operado por um agente, e é barata porque o canal já existe.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::trava::Mutex;

/// Quantos tipos distintos de falha conseguimos contabilizar.
const MAX_TIPOS: usize = 32;

#[derive(Clone, Copy)]
struct Contador {
    nome: &'static str,
    total: u64,
}

/// Uma falha, com o contexto que a arquitetura conseguiu fornecer.
#[derive(Clone, Copy)]
pub struct Falha {
    /// Nome canônico do tipo (`"page_fault"`, `"data_abort"`, ...).
    pub nome: &'static str,
    /// Endereço da instrução que falhou.
    pub pc: u64,
    /// Endereço de memória acusado, quando a falha tem um.
    pub endereco: Option<u64>,
    /// Código de erro bruto da arquitetura, preservado sem interpretação.
    ///
    /// Guardamos o valor cru de propósito: qualquer decodificação que
    /// fizéssemos perderia bits que podem importar, e o agente tem como
    /// consultar o manual da arquitetura. Mentir menos é melhor que
    /// interpretar mais.
    pub codigo: u64,
    /// Ordem global desta falha desde o boot.
    pub seq: u64,
}

struct Estado {
    contadores: [Contador; MAX_TIPOS],
    n: usize,
    ultima: Option<Falha>,
}

static ESTADO: Mutex<Estado> = Mutex::new(Estado {
    contadores: [Contador { nome: "", total: 0 }; MAX_TIPOS],
    n: 0,
    ultima: None,
});

/// Total de falhas desde o boot.
///
/// Vive fora do `Mutex` de propósito. É o único número que **precisa** estar
/// certo mesmo quando o detalhamento não pôde ser gravado — ver [`registrar`].
static TOTAL: AtomicU64 = AtomicU64::new(0);

/// Falhas cujo detalhamento se perdeu porque a trava estava ocupada.
///
/// Um valor diferente de zero aqui significa que uma exceção aconteceu dentro
/// de uma seção crítica deste módulo. É raro, e é exatamente o tipo de coisa
/// que precisa aparecer em vez de sumir.
static DETALHES_PERDIDOS: AtomicU64 = AtomicU64::new(0);

/// Falhas de um tipo que não coube na tabela de contadores.
///
/// Diferente de [`DETALHES_PERDIDOS`], que conta a disputa da trava: aqui a
/// trava foi obtida e o que faltou foi vaga. O efeito para quem lê é o mesmo —
/// a soma de `by_type` deixa de bater com `total` — e a causa é outra, então
/// o número é outro.
///
/// Sem ele, a discrepância existiria e nada a explicaria. O módulo já tinha a
/// regra escrita para o outro caso e não a aplicava a este.
static TIPOS_PERDIDOS: AtomicU64 = AtomicU64::new(0);

/// Uma falha que o código em execução espera provocar de propósito.
///
/// Existe para um único caso, e um caso que não teria outra forma de ser
/// testado: verificar que um estouro de pilha realmente é detectado. Não há
/// como retornar de um double fault nem de um abort na guard page — a pilha
/// que permitiria voltar é justamente a que estourou. Então, em vez de
/// retomar, o handler reconhece que esta era a falha esperada e encerra o
/// emulador com sucesso.
static ESPERADA: Mutex<Option<&'static str>> = Mutex::new(None);

/// Declara que a próxima falha fatal com este nome é esperada.
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
pub fn esperar(nome: &'static str) {
    crate::arch::sem_interrupcoes(|| *ESPERADA.lock() = Some(nome));
}

/// Contabiliza uma falha e devolve seu número de sequência.
///
/// # Por que esta função não pode bloquear
///
/// Ela roda dentro de handlers de exceção, e uma exceção acontece em
/// *qualquer* instrução — inclusive numa que já segure esta trava. Mascarar
/// interrupções, que é a disciplina do resto do kernel, não ajuda aqui:
/// mascarar impede que um *handler de interrupção* preempte o dono da trava,
/// mas não impede uma exceção síncrona. Um `lock()` normal giraria para
/// sempre esperando uma trava que só o código interrompido pode soltar.
///
/// E o desfecho seria o pior possível: o kernel travaria em silêncio
/// exatamente no instante em que deveria relatar a falha.
///
/// A saída tem duas partes. O contador total é atômico, então nunca depende
/// da trava. O detalhamento — contagem por tipo e a última falha — é tentado
/// com `try_lock`, e quando não dá, contabilizamos a perda em vez de esperar.
pub fn registrar(nome: &'static str, pc: u64, endereco: Option<u64>, codigo: u64) -> u64 {
    let seq = TOTAL.fetch_add(1, Ordering::Relaxed);

    // A máscara evita o caso comum de disputa (um handler de interrupção
    // preemptando uma leitura de `traps.stats`); o `try_lock` cobre o caso
    // que a máscara não alcança, que é a exceção síncrona.
    crate::arch::sem_interrupcoes(|| {
        let Some(mut estado) = ESTADO.try_lock() else {
            DETALHES_PERDIDOS.fetch_add(1, Ordering::Relaxed);
            return;
        };

        // Busca linear: com no máximo algumas dezenas de tipos, uma tabela
        // hash custaria mais em complexidade do que economizaria em ciclos — e
        // este caminho roda dentro de um handler de exceção, onde simplicidade
        // vale mais que velocidade.
        let mut achou = false;
        let n = estado.n;
        for contador in estado.contadores[..n].iter_mut() {
            if contador.nome == nome {
                contador.total += 1;
                achou = true;
                break;
            }
        }
        if !achou {
            if estado.n < MAX_TIPOS {
                let n = estado.n;
                estado.contadores[n] = Contador { nome, total: 1 };
                estado.n = n + 1;
            } else {
                TIPOS_PERDIDOS.fetch_add(1, Ordering::Relaxed);
            }
        }

        estado.ultima = Some(Falha {
            nome,
            pc,
            endereco,
            codigo,
            seq,
        });
    });

    seq
}

/// Percorre os contadores por tipo.
pub fn com_contadores<F: FnMut(&'static str, u64)>(mut f: F) {
    crate::arch::sem_interrupcoes(|| {
        let estado = ESTADO.lock();
        for contador in &estado.contadores[..estado.n] {
            f(contador.nome, contador.total);
        }
    });
}

/// A falha mais recente, se houve alguma.
pub fn ultima() -> Option<Falha> {
    crate::arch::sem_interrupcoes(|| ESTADO.lock().ultima)
}

/// Total de falhas desde o boot.
pub fn total() -> u64 {
    TOTAL.load(Ordering::Relaxed)
}

/// Quantos `#DB` do passo chegaram ao anel 0 e voltaram, com o `TF` apagado
/// do quadro — o passo que um `mov ss` de um processo adia até depois da
/// `syscall` (o cenário do CVE-2018-8897; ver `arch::x86_64::idt`, no
/// tratador do `#DB`). Não é uma falha: o processo morre pelo caminho de
/// sempre, na volta, e é aquela morte que se conta em [`registrar`].
///
/// Só um atômico: quem conta é o tratador do `#DB`, na pilha da IST, no
/// meio de qualquer instrução do anel 0 — com uma trava qualquer na mão.
/// Zero no ARM, que não tem esse caminho.
static PASSOS_DO_ANEL_0: AtomicU64 = AtomicU64::new(0);

/// Conta um passo do anel 0 que voltou — ver [`PASSOS_DO_ANEL_0`].
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
pub fn contar_passo_do_anel_0() {
    PASSOS_DO_ANEL_0.fetch_add(1, Ordering::Relaxed);
}

/// Quantos passos do anel 0 voltaram desde o boot — ver
/// [`PASSOS_DO_ANEL_0`].
pub fn passos_do_anel_0() -> u64 {
    PASSOS_DO_ANEL_0.load(Ordering::Relaxed)
}

/// O kernel entrou em post-mortem: uma falha fatal aconteceu, e daqui em
/// diante ele só responde.
static EM_POST_MORTEM: AtomicBool = AtomicBool::new(false);

/// O kernel está em post-mortem?
///
/// Para quem faria trabalho que o post-mortem não admite — hoje, a interface,
/// que apagaria a tela de falha: ver [`crate::ui::agir`].
pub fn em_post_mortem() -> bool {
    EM_POST_MORTEM.load(Ordering::Acquire)
}

/// Quantas falhas ficaram sem detalhamento por disputa da trava.
pub fn detalhes_perdidos() -> u64 {
    DETALHES_PERDIDOS.load(Ordering::Relaxed)
}

/// Quantas falhas ficaram sem contador por a tabela de tipos estar cheia.
pub fn tipos_perdidos() -> u64 {
    TIPOS_PERDIDOS.load(Ordering::Relaxed)
}

/// Executa `f` com a trava de detalhamento na mão.
///
/// Existe só para a suíte de testes, e testa algo que de outra forma não teria
/// como ser testado: que [`registrar`] não bloqueia quando a trava está
/// ocupada. Esse é o cenário da exceção que acontece dentro de uma seção
/// crítica deste módulo — raro, impossível de provocar de fora, e exatamente
/// o que travaria o kernel no pior momento possível.
#[cfg(feature = "modo-teste")]
pub fn com_trava_ocupada<R>(f: impl FnOnce() -> R) -> R {
    crate::arch::sem_interrupcoes(|| {
        let _guarda = ESTADO.lock();
        f()
    })
}

/// Recursão sem fundo, de propósito, na pilha de quem chama — um handler de
/// exceção, pelo `debug.trigger` de estouro. Nunca volta.
pub fn afundar_de_proposito() -> ! {
    afundar(0);
    // Inalcançável: `afundar` só termina na guarda.
    crate::arch::halt_forever()
}

/// Cada nível prende meio KiB que o compilador não pode dispensar, e usa o
/// bloco **depois** da chamada: sem isso a recursão é de cauda, e o release a
/// transformaria num laço que nunca chega à guarda.
///
/// O bloco não é zerado: zerado, o release o preenche com uma chamada a
/// `memset`, e é ela que toca a guarda — o relatório apontaria o `memset`, e
/// não quem afundou. Sem zerar, quem toca a guarda é o prólogo daqui.
#[inline(never)]
fn afundar(nivel: u64) -> u64 {
    let mut bloco = core::mem::MaybeUninit::<[u8; 512]>::uninit();
    let primeiro = bloco.as_mut_ptr().cast::<u8>();
    // SAFETY: `primeiro` é o primeiro byte do bloco, que é deste quadro.
    unsafe { core::ptr::write_volatile(primeiro, nivel as u8) };
    core::hint::black_box(&mut bloco);
    if core::hint::black_box(nivel) == u64::MAX {
        return 0;
    }
    let abaixo = afundar(nivel + 1);
    // SAFETY: o mesmo byte, escrito acima, ainda no quadro deste nível.
    abaixo.wrapping_add(u64::from(unsafe { core::ptr::read_volatile(primeiro) }))
}

// ---------------------------------------------------------------------------
// As mortes selecionadas, que a auditoria registra (a AUD-FALHA)
// ---------------------------------------------------------------------------

/// A categoria de uma falha que a auditoria registra — a alternativa (c) da
/// AUD-FALHA, decidida em 30/11/2026: só a leitura de um contador e a
/// instrução privilegiada, as sondagens do que o kernel guarda para si. As
/// outras mortes por falha — a falha de página, a divisão por zero, o
/// `ud2`, o `brk`, o ponto flutuante — continuam só no log e na
/// contabilidade ([`registrar`]).
///
/// A categoria sai da instrução que falhou, e não só da exceção: no x86 o
/// `#GP` do anel 3 vem de muita coisa — um endereço não canônico, um
/// seletor, o portão de DPL 0 do `int3` —, e só os opcodes de
/// [`categoria_x86`] são selecionados; no ARM a classe diz quase tudo
/// ([`categoria_arm`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Categoria {
    /// A leitura de um contador que o kernel tirou do processo: o `rdtsc`,
    /// o `rdtscp` e o `rdpmc` no x86 (o `CR4.TSD` ligado e o `CR4.PCE`
    /// desligado); o temporizador genérico, a PMU e os monitores de
    /// atividade no ARM (o `CNTKCTL_EL1` e o `PMUSERENR_EL0` em zero).
    Contador,
    /// Uma instrução que só o kernel executa: a de sistema, a de E/S, a que
    /// para o núcleo, a que mexe nas tabelas do processador ou nas
    /// interrupções.
    InstrucaoPrivilegiada,
}

impl Categoria {
    /// Como a auditoria a escreve: o recurso do registro.
    pub const fn recurso(self) -> &'static str {
        match self {
            Categoria::Contador => "contador",
            Categoria::InstrucaoPrivilegiada => "instrucao-privilegiada",
        }
    }

    /// O lugar dela nas contas dos suprimidos.
    pub const fn indice(self) -> usize {
        match self {
            Categoria::Contador => 0,
            Categoria::InstrucaoPrivilegiada => 1,
        }
    }
}

/// Uma morte selecionada: a categoria e onde. `Copy`, sem nada no heap — o
/// tratador da exceção a põe no fio ([`crate::fios::marcar_morto_por_falha`])
/// e o coletor a leva à auditoria, depois: o registro nunca é gravado no
/// tratador.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MorteSelecionada {
    pub categoria: Categoria,
    /// O endereço da instrução que falhou.
    pub pc: u64,
}

/// A categoria da instrução do anel 3 que deu o `#GP`, pelos bytes dela —
/// `None` se ela não é uma das selecionadas. Pura, sem arquitetura: a
/// suíte a confere nas duas.
///
/// Os prefixos legados e o REX são pulados — no máximo 14, o resto do
/// teto de 15 bytes de uma instrução —; o opcode decide:
///
/// - **contador**: o `rdtsc` (`0F 31`), o `rdpmc` (`0F 33`), o `rdtscp`
///   (`0F 01 F9`) e o `rdpru` (`0F 01 FD`), que o `CR4.TSD` também prende;
/// - **instrução privilegiada**: o `hlt` (`F4`), o `cli` e o `sti` (`FA`,
///   `FB`), o `in`, o `out`, o `ins` e o `outs` (`E4`–`E7`, `EC`–`EF`,
///   `6C`–`6F`); o `sldt`, o `str`, o `lldt`, o `ltr` e o `lkgs` (`0F 00 /0`–`/3`,
///   `/6`); o
///   `sgdt`, o `sidt`, o `lgdt`, o `lidt`, o `smsw`, o `lmsw` e o `invlpg`
///   (`0F 01 /0`–`/4`, `/6`, `/7` com memória; o `smsw` e o `lmsw` com
///   registrador, e o `swapgs`, `0F 01 F8`); o `clts`, o `sysret`, o `invd`
///   e o `wbinvd` (`0F 06`–`0F 09`); o `mov` de e para os registradores de
///   controle e de depuração (`0F 20`–`0F 23`); o `wrmsr` e o `rdmsr`
///   (`0F 30`, `0F 32`); o `sysexit` (`0F 35`); o `xsetbv`, o `pconfig`, o
///   `wrmsrns` — e o `rdmsrlist` e o `wrmsrlist`, os dois com o prefixo —,
///   o `invlpgb` e o `tlbsync` (`0F 01 D1`, `C5`, `C6`, `FE`, `FF`); o
///   `invpcid` (`66 0F 38 82`); e o `xrstors` e o `xsaves` (`0F C7 /3`,
///   `/5`, com memória). Estas últimas o `qemu64` da bancada não tem — são
///   `#UD` nele, e a suíte as confere pela regra —; num processador que
///   as tem, o anel 3 as executa com o `#GP` do CPL.
///
/// Fora: o `sysenter`, que não é privilegiado (o `#GP` dele num Intel é o do
/// `IA32_SYSENTER_CS` em zero, e o `#UD` num AMD), o `int n` do portão de
/// DPL 0 e todo `#GP` de memória ou de seletor — o `verr` e o `verw`
/// (`0F 00 /4`, `/5`), o `xsavec` (`0F C7 /4`), o `cmpxchg8b` e o
/// `rdrand` são do anel 3.
#[cfg_attr(
    not(any(target_arch = "x86_64", feature = "modo-teste")),
    allow(dead_code)
)]
pub fn categoria_x86(bytes: &[u8]) -> Option<Categoria> {
    let mut i = 0;
    while i < 14 {
        match bytes.get(i)? {
            0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 => i += 1,
            0x40..=0x4F => i += 1,
            _ => break,
        }
    }
    let privilegiada = Some(Categoria::InstrucaoPrivilegiada);
    match *bytes.get(i)? {
        0xF4 | 0xFA | 0xFB | 0xE4..=0xE7 | 0xEC..=0xEF | 0x6C..=0x6F => privilegiada,
        0x0F => match *bytes.get(i + 1)? {
            0x31 | 0x33 => Some(Categoria::Contador),
            0x00 => {
                let reg = (*bytes.get(i + 2)? >> 3) & 7;
                (reg <= 3 || reg == 6).then_some(Categoria::InstrucaoPrivilegiada)
            }
            0x01 => {
                let modrm = *bytes.get(i + 2)?;
                let reg = (modrm >> 3) & 7;
                if modrm == 0xF9 || modrm == 0xFD {
                    Some(Categoria::Contador)
                } else if modrm >> 6 == 3 {
                    (reg == 4
                        || reg == 6
                        || matches!(modrm, 0xC5 | 0xC6 | 0xD1 | 0xF8 | 0xFE | 0xFF))
                    .then_some(Categoria::InstrucaoPrivilegiada)
                } else {
                    (reg != 5).then_some(Categoria::InstrucaoPrivilegiada)
                }
            }
            0x38 => (*bytes.get(i + 2)? == 0x82).then_some(Categoria::InstrucaoPrivilegiada),
            0xC7 => {
                let modrm = *bytes.get(i + 2)?;
                let reg = (modrm >> 3) & 7;
                (modrm >> 6 != 3 && (reg == 3 || reg == 5))
                    .then_some(Categoria::InstrucaoPrivilegiada)
            }
            0x06..=0x09 | 0x20..=0x23 | 0x30 | 0x32 | 0x35 => privilegiada,
            _ => None,
        },
        _ => None,
    }
}

/// A categoria da exceção síncrona do EL0 da classe `ec`, com o `iss` dela
/// e, na classe 0x00, a palavra da instrução — `None` se não é uma das
/// selecionadas. Pura, sem arquitetura, como [`categoria_x86`].
///
/// - A classe 0x18 — o `mrs`, o `msr` ou a instrução de sistema presa —:
///   **contador** se o registro é do temporizador genérico (`op0` 3, `op1`
///   3, `CRn` 14 — o `CNTVCT_EL0`, o `CNTPCT_EL0`, o `CNTFRQ_EL0`, os
///   `PMEVCNTR<n>_EL0` —), da PMU (`CRn` 9 — o `PMCCNTR_EL0`) ou dos
///   monitores de atividade (`CRn` 13, `CRm` 2 ou mais); senão,
///   **instrução privilegiada** — o `msr daif`, o canal do depurador, a
///   manutenção do cache presa.
/// - A classe 0x01 — o `wfi` e o `wfe` presos —: **instrução
///   privilegiada**, como o `hlt` do x86.
/// - A classe 0x00 — a instrução desconhecida —: **instrução
///   privilegiada** só se a palavra é uma de sistema (`mrs`, `msr`, `sys`,
///   `sysl`: os bits 31–22 em `1101010100`) — o registro do EL1 lido ou
///   escrito do EL0 —, ou o `eret`, o `eretaa`, o `eretab`, o `drps`, o
///   `hvc` ou o `smc`. O `udf` e o lixo ficam de fora, como o `ud2`.
#[cfg_attr(
    not(any(target_arch = "aarch64", feature = "modo-teste")),
    allow(dead_code)
)]
pub fn categoria_arm(ec: u64, iss: u64, palavra: Option<u32>) -> Option<Categoria> {
    match ec {
        0x18 => {
            let op0 = (iss >> 20) & 3;
            let op1 = (iss >> 14) & 7;
            let crn = (iss >> 10) & 0xF;
            let crm = (iss >> 1) & 0xF;
            let contador = op0 == 3 && op1 == 3 && (crn == 9 || crn == 14 || crn == 13 && crm >= 2);
            Some(if contador {
                Categoria::Contador
            } else {
                Categoria::InstrucaoPrivilegiada
            })
        }
        0x01 => Some(Categoria::InstrucaoPrivilegiada),
        0x00 => palavra
            .filter(|&w| {
                w & 0xFFC0_0000 == 0xD500_0000
                    || matches!(w, 0xD69F_03E0 | 0xD69F_0BFF | 0xD69F_0FFF | 0xD6BF_03E0)
                    || w & 0xFFE0_001F == 0xD400_0002
                    || w & 0xFFE0_001F == 0xD400_0003
            })
            .map(|_| Categoria::InstrucaoPrivilegiada),
        _ => None,
    }
}

/// Trata uma falha não recuperável: registra, reporta e entra em post-mortem.
///
/// Chamado pelos handlers de exceção de cada arquitetura quando não há como
/// retomar a execução normal.
pub fn fatal(nome: &'static str, pc: u64, endereco: Option<u64>, codigo: u64) -> ! {
    // Antes de destravar: só um núcleo pode conduzir o fim, e os outros
    // precisam estar parados quando as travas forem abertas à força. Um
    // núcleo que falhe junto para aqui dentro — ver
    // `nucleos::reivindicar_o_fim`.
    crate::nucleos::reivindicar_o_fim();

    // Antes de qualquer outra coisa, destravamos os locks que precisamos usar.
    //
    // Isto é inseguro no caso geral, e deliberado: a exceção pode ter
    // interrompido uma seção crítica que segurava exatamente estes locks, e um
    // spinlock não é reentrante. Sem isto, a tentativa de *relatar* a falha
    // travaria o kernel — trocaríamos uma morte explicada por um silêncio.
    //
    // O risco é real (podemos observar estado parcialmente escrito), mas
    // aceitável: o sistema já está morto, e um relatório possivelmente
    // inconsistente vale infinitamente mais que nenhum.
    //
    // A lista precisa cobrir **tudo** que o canal do agente toca, e não só o
    // que este módulo usa para escrever o relatório. Ela cobria cinco travas,
    // e o post-mortem oferece vinte e cinco comandos que tocam o dobro disso.
    //
    // E ficou para trás de novo: o teclado, o USB, o VFS e a pilha gráfica
    // entraram depois dela e não entraram nela — `keyboard.read`, `fs.read` e
    // `display.info` penduravam o canal se a falha os pegasse com a trava na
    // mão. Agora `cargo xtask invariantes` reprova todo módulo com uma trava
    // estática que não seja destravado aqui.
    //
    // Medido, provocando uma falha de página com a tranca do disco na mão: o
    // cadáver respondia `traps.stats` e `system.info` perfeitamente, e
    // `disk.info` pendurava — a tranca continuava na mão do fio morto, e
    // `com_o_disco` girava nela para sempre. E o travamento acontece *dentro*
    // de `agent::servir`, então aquele comando não derrubava só a si mesmo:
    // derrubava o canal inteiro, e com ele o resto da autópsia.
    //
    // A conferência da ordem das travas para aqui: depois do destravamento à
    // força, ela não sabe mais quem tem o quê.
    #[cfg(feature = "modo-teste")]
    crate::ordem_das_travas::desligar();
    // SAFETY: os outros núcleos foram parados logo acima, e a alternativa é
    // o deadlock.
    unsafe {
        ESTADO.force_unlock();
        ESPERADA.force_unlock();
        crate::log::destravar();
        crate::serial::destravar();
        crate::tarefas::entrada::destravar();

        crate::arch::destravar_paginacao();
        crate::frames::destravar();
        crate::heap::destravar();
        crate::machine::destravar();
        crate::irq::destravar();
        crate::pci::destravar();
        #[cfg(target_arch = "x86_64")]
        crate::arch::pci::destravar();
        crate::relogio::destravar();
        crate::fios::destravar();
        crate::tarefas::relogio::destravar();
        crate::tarefas::executor::destravar();
        crate::bloco::destravar();
        #[cfg(feature = "modo-teste")]
        crate::nvme::destravar();
        crate::tpm::destravar();
        crate::persistencia::destravar();
        crate::fecho::destravar();
        crate::registro_tcg::destravar();
        crate::configuracao::destravar();
        crate::configuracao_nova::destravar();
        crate::selo::destravar();
        crate::boot_medido::destravar();
        crate::virtio::net::destravar();
        crate::e1000::destravar();
        crate::imagem::destravar();
        crate::rede::destravar();
        crate::rede::pilha::destravar();
        crate::rede::canal::destravar();
        crate::rede::captura::destravar();
        #[cfg(feature = "modo-teste")]
        crate::rede::bancada_dns::destravar();
        #[cfg(feature = "modo-teste")]
        crate::rede::bancada_hora::destravar();
        crate::seguranca::destravar();
        crate::botao::destravar();
        crate::energia::destravar();
        crate::hora::destravar();
        crate::hora::civil::destravar();
        crate::virtio::teclado::destravar();
        crate::virtio::console::destravar();
        crate::virtio::entropia::destravar();
        crate::aleatorio::destravar();
        crate::identidade::destravar();
        crate::chaves::destravar();
        crate::autorizacao::destravar();
        crate::pessoas::destravar();
        crate::coordenacao::destravar();
        crate::rastro::destravar();
        crate::contencao::destravar();
        crate::dispositivos::destravar();
        crate::enlace::destravar();
        crate::pareamento::destravar();
        crate::mensagens::destravar();
        crate::malha::destravar();
        crate::fluxo::destravar();
        crate::fluxo::par::destravar();
        crate::aviso::destravar();
        crate::temporizador::destravar();
        crate::armazem::destravar();
        crate::volume::destravar();
        crate::nativo::destravar();
        crate::oleoduto::destravar();
        crate::contrapressao::destravar();
        crate::atividade::destravar();
        crate::sessoes::destravar();
        crate::usb::xhci::destravar();
        crate::teclado::destravar();
        crate::vfs::destravar();
        crate::grafico::destravar();
        crate::grafico::memoria::destravar();
        crate::virtio::gpu::destravar();
        crate::interpretador::destravar();
        crate::barra::destravar();
        crate::superficies::destravar();
        crate::ponteiro::destravar();
        crate::eventos::destravar();
        crate::pseudoterminal::destravar();
        crate::slots::destravar();
    }

    // Para o escalonador antes de qualquer outra coisa. Com multitarefa
    // preemptiva, o timer continuaria trocando de fio enquanto montamos o
    // relatório: os outros fios rodariam por cima de um estado que já se sabe
    // corrompido, e disputariam o canal do agente com a própria autópsia.
    //
    // A partir daqui o fio que falhou é o único que roda.
    crate::fios::congelar();

    // Se esta falha era a esperada, ela é o resultado de um teste e não um
    // acidente. Conferimos antes de qualquer registro para que a saída
    // complete a linha que o executor deixou pela metade.
    #[cfg(feature = "modo-teste")]
    if *ESPERADA.lock() == Some(nome) {
        crate::serial_println!("ok");
        crate::qemu::encerrar(crate::qemu::Resultado::Sucesso)
    }

    let seq = registrar(nome, pc, endereco, codigo);

    crate::log_error!(
        "traps",
        "FALHA FATAL #{}: {} em pc={:#x} codigo={:#x}",
        seq,
        nome,
        pc,
        codigo
    );
    if let Some(endereco) = endereco {
        crate::log_error!("traps", "endereco acusado: {:#x}", endereco);
    }
    crate::log_warn!(
        "traps",
        "entrando em modo post-mortem; o canal do agente segue respondendo"
    );

    // O fecho do PCR 8, se o boot ainda não o fez — antes de reiniciar ou
    // de servir o post-mortem: a falha antes do fecho não deixa o TPM
    // abrível enquanto a máquina responde pela serial. Ver `fecho::no_fim`.
    match crate::fecho::no_fim(crate::fecho::Via::Fatal) {
        Some(Ok(texto)) => crate::log_warn!("fecho", "{}", texto),
        Some(Err(motivo)) => crate::log_error!("fecho", "o fecho falhou: {}", motivo),
        None => {}
    }

    // Numa tentativa da atualização A/B, a falha reinicia em vez de ficar
    // em post-mortem: o iniciador já contou esta tentativa, e o boot
    // seguinte tenta de novo ou volta para a versão velha. O post-mortem
    // seguraria a máquina na versão que caiu.
    #[cfg(not(feature = "modo-teste"))]
    if crate::slots::em_tentativa() {
        crate::log_error!("traps", "tentativa da versao nova: reiniciando");
        crate::arch::reiniciar_a_maquina()
    }

    // Daqui em diante, o post-mortem: quem faria trabalho que ele não admite
    // pergunta por isto.
    EM_POST_MORTEM.store(true, Ordering::Release);

    // E a tela, se houver uma. Ela é o único canal que sobra quando a serial
    // não chegou a subir, ou quando o que matou o kernel a levou junto — e é
    // a única coisa aqui que um humano na frente da máquina consegue ver.
    //
    // Depois dos logs, e não antes: desenhar nunca deve atrasar o que o canal
    // do agente vai ler.
    crate::tela::falha();

    // O sistema não pode mais fazer trabalho útil, mas pode explicar-se.
    crate::agent::servir()
}
