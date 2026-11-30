//! Logging estruturado do kernel.
//!
//! # A diferença entre isto e um `println!`
//!
//! Um kernel que só imprime texto obriga qualquer ferramenta a *adivinhar* o
//! significado do que saiu, tipicamente com expressões regulares frágeis que
//! quebram na primeira mudança de formato. Para um OS projetado para ser
//! operado por um agente, isso é inaceitável.
//!
//! Aqui todo evento vira um [`Record`] tipado, com nível, subsistema e número
//! de sequência. Os registros vão para um **ring buffer** em memória, de onde
//! o agente pode lê-los de forma estruturada pelo comando `log.tail`. O texto
//! legível que aparece na COM1 é apenas uma *renderização* desses registros —
//! não a fonte da verdade.
//!
//! # Por que tamanho fixo
//!
//! O buffer é um array estático de registros com mensagem de capacidade fixa.
//! Isso não é preguiça: nesta fase o kernel ainda não tem heap, e mesmo depois
//! de ter, o caminho de log precisa continuar funcionando *dentro do alocador*
//! e dentro de handlers de pânico — ou seja, exatamente nos lugares onde
//! alocar é proibido ou perigoso. Um buffer estático nunca falha.

use core::fmt::{self, Write as _};
// Só a guarda de callback travado usa atômicos, e ela só existe na suíte.
#[cfg(feature = "modo-teste")]
use core::sync::atomic::Ordering;

use crate::trava::Mutex;

/// Severidade de um registro.
///
/// A ordem numérica é deliberada: `Error` é 0 e `Trace` é 4, então "nível
/// mínimo `Info`" vira a comparação `nivel <= Info`, que inclui `Error`,
/// `Warn` e `Info`. O `derive(PartialOrd)` segue a ordem de declaração.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

impl Level {
    /// Nome canônico, usado no protocolo do agente.
    pub const fn nome(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Trace => "trace",
        }
    }

    /// Converte o nome usado no protocolo de volta para o nível.
    pub fn de_nome(s: &str) -> Option<Self> {
        Some(match s {
            "error" => Level::Error,
            "warn" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            "trace" => Level::Trace,
            _ => return None,
        })
    }
}

/// Quantos registros o ring buffer guarda antes de sobrescrever os antigos.
const CAPACIDADE: usize = 128;

/// Capacidade em bytes da mensagem de cada registro.
const MSG_MAX: usize = 160;

/// Um evento do kernel.
#[derive(Clone, Copy)]
pub struct Record {
    /// Número de sequência global, monotônico desde o boot.
    ///
    /// Serve para o agente detectar registros perdidos: se as sequências
    /// pularem entre duas chamadas de `log.tail`, houve sobrescrita no anel.
    pub seq: u64,
    /// Milissegundos desde o boot, ou zero enquanto não houver timer.
    ///
    /// O número de sequência diz *ordem*; este campo diz *quando*. Para quem
    /// tenta descobrir se o sistema travou ou apenas está lento, é a
    /// diferença entre diagnosticar e adivinhar.
    pub uptime_ms: u64,
    pub level: Level,
    /// Subsistema de origem (`"boot"`, `"agent"`, `"mem"`, ...).
    pub subsistema: &'static str,
    tam: u16,
    bytes: [u8; MSG_MAX],
    /// Quantos bytes da mensagem não couberam.
    ///
    /// Uma mensagem cortada em [`MSG_MAX`] termina numa fronteira de caractere
    /// e fica com cara de mensagem inteira. Medido: trezentos caracteres
    /// entraram, cento e sessenta ficaram, e nada no registro dizia que havia
    /// mais — um agente lendo `log.tail` via um fato que o kernel não afirmou.
    ///
    /// Com um número aqui, "a mensagem acabou" e "a mensagem foi cortada"
    /// deixam de ser indistinguíveis.
    perdidos: u16,
}

impl Record {
    const VAZIO: Self = Self {
        seq: 0,
        uptime_ms: 0,
        level: Level::Info,
        subsistema: "",
        tam: 0,
        bytes: [0; MSG_MAX],
        perdidos: 0,
    };

    /// A mensagem renderizada.
    pub fn mensagem(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.tam as usize]).unwrap_or("<utf-8 invalido>")
    }

    /// Quantos bytes da mensagem original não couberam neste registro.
    pub fn perdidos(&self) -> u16 {
        self.perdidos
    }
}

struct Anel {
    registros: [Record; CAPACIDADE],
    /// Onde o próximo registro será gravado.
    proximo: usize,
    /// Total de registros já emitidos (não o total guardado).
    total: u64,
}

static ANEL: Mutex<Anel> = Mutex::new(Anel {
    registros: [Record::VAZIO; CAPACIDADE],
    proximo: 0,
    total: 0,
});

/// Escreve dentro de um buffer de tamanho fixo, truncando com segurança.
struct Cursor<'a> {
    buf: &'a mut [u8; MSG_MAX],
    tam: usize,
    /// Bytes que chegaram depois de o buffer encher.
    ///
    /// Contar custa uma subtração e é o que separa um relato honesto de um
    /// relato que parece completo.
    perdidos: usize,
}

impl fmt::Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let espaco = self.buf.len() - self.tam;
        let mut n = s.len().min(espaco);

        // Truncar no meio de um caractere multibyte produziria UTF-8 inválido
        // e tornaria a mensagem inteira ilegível. Recuamos até uma fronteira
        // de caractere — nomes de subsistema e mensagens em português têm
        // acentos, então este caso acontece de verdade.
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }

        self.buf[self.tam..self.tam + n].copy_from_slice(&s.as_bytes()[..n]);
        self.tam += n;
        self.perdidos += s.len() - n;
        Ok(())
    }
}

/// Grava um registro. Use as macros [`log_info!`] e companhia.
#[doc(hidden)]
/// Devolve quantos bytes da mensagem couberam no registro.
///
/// Quem só quer registrar ignora o número — as macros descartam. Quem precisa
/// dele é [`crate::usuario::escrever`], que responde a um programa de usuário
/// quantos bytes foram de fato aceitos: devolver o tamanho pedido depois de
/// guardar menos é mentir para quem chamou.
pub fn registrar(nivel: Level, subsistema: &'static str, args: fmt::Arguments) -> usize {
    // Registrar de dentro de um callback que roda sob trava é o caminho para
    // um núcleo travado. Aqui só se conta; quem reprova é a suíte. Ver
    // [`SobTrava`].
    #[cfg(feature = "modo-teste")]
    if profundidade_aqui().load(Ordering::Relaxed) > 0 {
        REGISTROS_SOB_TRAVA.fetch_add(1, Ordering::Relaxed);
    }

    let (seq, guardados) = crate::arch::sem_interrupcoes(|| {
        let mut anel = ANEL.lock();

        let seq = anel.total;
        anel.total += 1;
        let idx = anel.proximo;
        anel.proximo = (idx + 1) % CAPACIDADE;

        let registro = &mut anel.registros[idx];
        registro.seq = seq;
        registro.uptime_ms = crate::tempo::uptime_ms();
        registro.level = nivel;
        registro.subsistema = subsistema;

        // Escopo para soltar o empréstimo mutável de `bytes` antes de mexer
        // em `tam`.
        let (tam, perdidos) = {
            let mut cursor = Cursor {
                buf: &mut registro.bytes,
                tam: 0,
                perdidos: 0,
            };
            let _ = cursor.write_fmt(args);
            (cursor.tam, cursor.perdidos)
        };
        registro.tam = tam as u16;
        registro.perdidos = perdidos.min(u16::MAX as usize) as u16;

        (seq, tam)
    });

    // O eco humano acontece *fora* do lock do anel. Se fizéssemos isso com o
    // anel travado, estaríamos segurando dois locks em ordem fixa — o começo
    // de um deadlock assim que outro caminho pegasse os mesmos locks na ordem
    // inversa.
    // Os argumentos vão todos por posição. Captura implícita (`{seq}`) não
    // funciona aqui: a string de formato chega via `concat!` dentro da macro
    // `serial_println!`, e o `format_args!` se recusa a capturar variáveis do
    // escopo quando o literal veio de uma expansão de macro.
    //
    // Por cima da linha de comando, e não no meio dela: ver
    // [`crate::interpretador::por_cima`].
    let agora = crate::tempo::uptime_ms();
    let ecoar = || {
        crate::serial_println!(
            "[{:>5}] {:>8}ms {:<5} {:<8} {}",
            seq,
            agora,
            nivel.nome(),
            subsistema,
            args
        )
    };
    if subsistema == DOS_PROCESSOS {
        // O que os processos escrevem: com o console por cima, só na porta
        // — ver [`DOS_PROCESSOS`].
        crate::interpretador::por_cima_do_processo(
            || {
                crate::serial::_print_na_porta(format_args!(
                    "[{:>5}] {:>8}ms {:<5} {:<8} {}\n",
                    seq,
                    agora,
                    nivel.nome(),
                    subsistema,
                    args
                ))
            },
            ecoar,
        );
    } else {
        crate::interpretador::por_cima(ecoar);
    }

    guardados
}

/// O subsistema do que os processos escrevem no log — a saída deles, pelos
/// descritores 1 e 2 que todo processo recebe ao nascer, sem o gate
/// (`usuario::escrever`) —, e do que o kernel diz deles.
///
/// Com o console por cima — a sequência de atenção (a DT-1, a 2(d)) —, estas
/// linhas não são ecoadas na tela: vão ao anel e à porta serial, e o console
/// de verdade mostra só o que o kernel escreve. Ecoadas, com apagares e
/// quebras de linha, a saída de um processo de qualquer principal apagava o
/// que o console mostrava e forjava nele uma linha do kernel — "digite a
/// senha de ..." — logo acima da linha da Pessoa (o adversário do sub-lote
/// (c)). Ver [`crate::interpretador::por_cima_do_processo`].
pub const DOS_PROCESSOS: &str = "usuario";

/// Percorre os registros mais recentes, do mais antigo para o mais novo.
///
/// `max` limita quantos registros são *examinados*; o filtro de nível é
/// aplicado depois, então o callback pode ser chamado menos vezes que `max`.
///
/// # Por que a *leitura* também mascara interrupções
///
/// Porque a escrita acontece de dentro de handlers. Um handler que precise
/// registrar algo — o de breakpoint faz isso — encontraria a trava na mão de
/// quem ele interrompeu, e giraria para sempre esperando alguém que só volta a
/// rodar quando ele retornar.
///
/// Sem preempção esse cenário era estreito: um fio só, e o único jeito de
/// chegar nele era provocar uma exceção durante a própria leitura. Com o
/// escalonador preemptivo deixou de ser: qualquer fio pode estar aqui dentro
/// quando outro provocar a exceção.
pub fn ultimos<F: FnMut(&Record)>(max: usize, nivel_minimo: Level, mut f: F) {
    crate::arch::sem_interrupcoes(|| {
        let anel = ANEL.lock();
        let _sob_trava = SobTrava::nova();

        let guardados = (anel.total as usize).min(CAPACIDADE);
        let quantos = max.min(guardados);

        for k in (0..quantos).rev() {
            let idx = (anel.proximo + CAPACIDADE - 1 - k) % CAPACIDADE;
            let registro = &anel.registros[idx];
            if registro.level <= nivel_minimo {
                f(registro);
            }
        }
    });
}

/// Destrava o ring buffer à força, para uso exclusivo do caminho de pânico.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Destravar um mutex que alguém ainda usa
/// permite corrida de dados — aqui isso é aceito porque a alternativa é um
/// deadlock que engoliria o relatório da falha.
pub unsafe fn destravar() {
    unsafe { ANEL.force_unlock() }
}

// ---------------------------------------------------------------------------
// A regra que este kernel tinha em quatro lugares e escrita em nenhum
// ---------------------------------------------------------------------------

/// Marca que, até o fim do escopo, roda código de fora com uma trava deste
/// kernel na mão.
///
/// # O que ela existe para pegar
///
/// Quatro APIs entregam um callback **segurando a trava delas**, e com as
/// interrupções mascaradas: [`ultimos`] com o anel, `machine::com_regioes`
/// com o mapa, `pci::com_dispositivos` com o inventário e
/// `irq::com_contadores` com os nomes das linhas. Um callback que registre
/// uma linha de log dali de dentro trava o núcleo — `Mutex` de spin não é
/// reentrante, e ninguém pode soltá-lo, porque as interrupções estão
/// mascaradas e não há outro núcleo.
///
/// Hoje **nenhum** callback faz isso: os drivers copiam o que acharam para
/// uma local e registram depois, e os comandos do agente escrevem numa
/// porta que já está travada por quem os chamou. A regra é obedecida por
/// todos e não estava escrita em lugar nenhum — que é como ela sobrevive
/// até o dia em que alguém escreve o callback óbvio.
///
/// `fios::com_inscricoes` é a exceção que mostra a saída: ela monta um
/// retrato sob a trava e chama o callback **fora** dela. Onde isso cabe, é
/// melhor que qualquer regra.
///
/// # Por que contar em vez de parar
///
/// Porque parar seria registrar uma linha sobre não poder registrar. O
/// contador transforma a regra numa afirmação da suíte — ver o caso `log:
/// ninguem registra com a trava de outro na mao` —, e o custo fora do modo
/// de teste é zero: a guarda inteira some.
pub struct SobTrava;

/// A profundidade de escopos [`SobTrava`] abertos, **por núcleo**.
///
/// # Por que por núcleo
///
/// Porque a pergunta é "este código está dentro de um callback travado?", e
/// só o núcleo que está rodando o código pode responder. Com um contador
/// global, um registro perfeitamente legítimo num núcleo seria contado como
/// infração só porque **outro** núcleo estava, naquele instante, dentro de
/// um callback — e o caso que conta as infrações reprovaria por uma coisa
/// que não aconteceu.
///
/// Ler o contador do núcleo atual é seguro mesmo com as interrupções
/// ligadas: todo escopo `SobTrava` roda mascarado, então um fio dentro de um
/// não pode ser levado a outro núcleo no meio dele. Se o contador deste
/// núcleo diz zero, este fio não está em escopo nenhum.
#[cfg(feature = "modo-teste")]
static PROFUNDIDADE: [core::sync::atomic::AtomicUsize; crate::nucleos::MAX_NUCLEOS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; crate::nucleos::MAX_NUCLEOS];

#[cfg(feature = "modo-teste")]
fn profundidade_aqui() -> &'static core::sync::atomic::AtomicUsize {
    &PROFUNDIDADE[crate::nucleos::atual().min(crate::nucleos::MAX_NUCLEOS - 1)]
}
#[cfg(feature = "modo-teste")]
static REGISTROS_SOB_TRAVA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl SobTrava {
    /// Abre o escopo. Fora do modo de teste não faz nada.
    pub fn nova() -> Self {
        #[cfg(feature = "modo-teste")]
        profundidade_aqui().fetch_add(1, Ordering::Relaxed);
        SobTrava
    }
}

impl Drop for SobTrava {
    fn drop(&mut self) {
        #[cfg(feature = "modo-teste")]
        profundidade_aqui().fetch_sub(1, Ordering::Relaxed);
    }
}

/// Quantas linhas foram registradas de dentro de um callback travado.
///
/// Zero é a única resposta certa. Ver [`SobTrava`].
#[cfg(feature = "modo-teste")]
pub fn registros_sob_trava() -> u64 {
    REGISTROS_SOB_TRAVA.load(Ordering::Relaxed)
}

/// Total de registros emitidos desde o boot.
pub fn total_emitidos() -> u64 {
    crate::arch::sem_interrupcoes(|| ANEL.lock().total)
}

// As cinco macros são escritas por extenso em vez de geradas por uma
// meta-macro: gerar `macro_rules!` de dentro de `macro_rules!` exige a
// sintaxe `$$`, que ainda não é estável. Repetição explícita é preferível a
// depender de um recurso instável no caminho de log do kernel.
//
// E chamam o `format_args!` pelo caminho absoluto, `::core::format_args!`,
// desde o lote A9: o nome sozinho se resolve onde o registro é invocado, e
// um `macro_rules! format_args` — ou um `use … as format_args` — no arquivo
// de quem registra trocaria o que o registro escreve ali. O `::` do começo
// só olha os pacotes, e nenhum item do módulo o sombreia; e o `cargo xtask
// invariantes` recusa o que daria o nome `core` a outro pacote — um
// `extern crate … as core;` na raiz do crate, uma dependência renomeada.
// Três delas — o `log_error!`, o `log_warn!` e o `log_info!` — são as que
// as funções da carga de um programa podem invocar, e o `invariantes`
// confere o corpo delas, token a token (`CORPO_DE_UM_REGISTRO`, no
// `xtask`): um braço novo, ou outro nome no corpo, muda a lista de lá, e a
// mudança é revisada.

/// Registra um evento de erro: algo falhou e o kernel não pôde cumprir a ação.
#[macro_export]
macro_rules! log_error {
    ($sub:expr, $fmt:expr) => {
        { let _ = $crate::log::registrar($crate::log::Level::Error, $sub, ::core::format_args!($fmt)); }
    };
    ($sub:expr, $fmt:expr, $($arg:tt)*) => {
        { let _ = $crate::log::registrar($crate::log::Level::Error, $sub, ::core::format_args!($fmt, $($arg)*)); }
    };
}

/// Registra um aviso: algo inesperado, mas recuperável.
#[macro_export]
macro_rules! log_warn {
    ($sub:expr, $fmt:expr) => {
        { let _ = $crate::log::registrar($crate::log::Level::Warn, $sub, ::core::format_args!($fmt)); }
    };
    ($sub:expr, $fmt:expr, $($arg:tt)*) => {
        { let _ = $crate::log::registrar($crate::log::Level::Warn, $sub, ::core::format_args!($fmt, $($arg)*)); }
    };
}

/// Registra um marco normal da operação do kernel.
#[macro_export]
macro_rules! log_info {
    ($sub:expr, $fmt:expr) => {
        { let _ = $crate::log::registrar($crate::log::Level::Info, $sub, ::core::format_args!($fmt)); }
    };
    ($sub:expr, $fmt:expr, $($arg:tt)*) => {
        { let _ = $crate::log::registrar($crate::log::Level::Info, $sub, ::core::format_args!($fmt, $($arg)*)); }
    };
}

/// Registra detalhe útil para depuração.
#[macro_export]
macro_rules! log_debug {
    ($sub:expr, $fmt:expr) => {
        { let _ = $crate::log::registrar($crate::log::Level::Debug, $sub, ::core::format_args!($fmt)); }
    };
    ($sub:expr, $fmt:expr, $($arg:tt)*) => {
        { let _ = $crate::log::registrar($crate::log::Level::Debug, $sub, ::core::format_args!($fmt, $($arg)*)); }
    };
}

/// Registra rastreamento fino (muito verboso).
#[macro_export]
macro_rules! log_trace {
    ($sub:expr, $fmt:expr) => {
        { let _ = $crate::log::registrar($crate::log::Level::Trace, $sub, ::core::format_args!($fmt)); }
    };
    ($sub:expr, $fmt:expr, $($arg:tt)*) => {
        { let _ = $crate::log::registrar($crate::log::Level::Trace, $sub, ::core::format_args!($fmt, $($arg)*)); }
    };
}
