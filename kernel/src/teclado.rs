//! O teclado: o que uma pessoa digita chega ao kernel.
//!
//! # Uma tabela para dois barramentos
//!
//! O teclado PS/2 do x86 e o `virtio-input` do ARM entregam números
//! diferentes de jeitos diferentes — e os **mesmos** números. Os códigos de
//! tecla do Linux, que o virtio-input usa, foram derivados do conjunto 1 de
//! scancodes do AT: `ESC` é 1 nos dois, `A` é 30 nos dois, `ENTER` é 28 nos
//! dois. Não é coincidência que valha para as teclas que importam aqui; é
//! herança direta.
//!
//! Então a tradução de código para caractere é uma só, e o que cada driver
//! faz é extrair o par `(código, pressionada)` do formato dele: o PS/2
//! carrega o "soltou" no bit alto do byte, o virtio-input num campo separado.
//!
//! Isso importa além da economia. Duas tabelas seriam duas oportunidades de
//! divergir, e divergiriam na arquitetura que alguém testasse menos — que é
//! exatamente o defeito que este kernel já pagou caro três vezes.
//!
//! # O que este módulo não é
//!
//! Não é um mapa de teclado configurável. O layout é o americano, que é o que
//! o emulador entrega por padrão, e está numa tabela só para poder ser
//! trocado quando houver quem escolha. Um teclado ABNT2 difere nos símbolos,
//! não nas letras nem nos dígitos.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::tarefas::fila::Fila;

/// Quantos caracteres cabem esperando serem lidos.
///
/// Uma pessoa digitando não chega perto disto. O tamanho existe para o caso
/// contrário — ninguém lendo — e o que ele garante é que o excesso vira um
/// contador em vez de crescer sem limite.
const CAPACIDADE: usize = 64;

static TECLADO: Fila<char, CAPACIDADE> = Fila::nova();

/// Quantas teclas o histórico guarda.
pub const HISTORIA: usize = 256;

/// O que foi digitado, para quem pergunta de fora — `keyboard.read`.
///
/// # Quando uma tecla entra
///
/// A do console físico, quando o console a **consome** — ver [`consumida`]
/// —, e não quando ela chega: só aí se sabe se a linha pede uma senha. A
/// senha digitada adiantado — antes de o console tratar o Enter que a pede,
/// com ele ocupado ou com a máquina carregada — chegava antes de o console
/// passar a pedi-la, e entrava. A de uma janela, quando chega: ela vai ao
/// dono da janela, e o kernel não a consome.
///
/// Por isso o que se lê aqui é o que o console físico consumiu, e não o que
/// chegou, e:
///
/// - com o console esperando um comando suspenso, a tecla aparece depois
///   que ele responde e o console a consome;
/// - a tecla que a fila cheia descartou não aparece — o `dropped` de
///   `keyboard.read` a conta;
/// - numa troca de foco com teclas do físico ainda na fila, as da janela
///   podem aparecer antes delas;
/// - as teclas que chegaram com o console pedindo uma senha e que ele
///   consome já pedindo um comando aparecem: elas não são a senha.
///
/// # Por que não a fila do teclado
///
/// Porque a fila do teclado tem **dono**: o interpretador, que atende quem
/// está na frente da máquina. Um segundo consumidor tirando dela não observa
/// o que foi digitado — ele rouba. Medido: com o canal do agente e o
/// interpretador lendo a mesma fila, a sonda de fumaça recebeu `a` das três
/// teclas que mandou, e as outras duas foram para o interpretador.
///
/// # Por que um anel com cursores, e não uma fila
///
/// Porque uma fila tem o mesmo defeito entre os leitores de fora: dois
/// agentes lendo, um rouba do outro. O histórico é um anel das últimas
/// [`HISTORIA`] teclas, numeradas desde o boot, e cada leitor tem o seu
/// cursor — ver [`ler_para`]: cada um lê tudo o que foi digitado desde a
/// última leitura dele, e não tira nada de ninguém. O que sai do anel antes
/// de um leitor ler é contado como perdido para ele.
struct Historia {
    teclas: [char; HISTORIA],
    /// Quantas teclas entraram desde o boot: a de número `n` está em
    /// `teclas[n % HISTORIA]`, enquanto `n` for maior que `total - HISTORIA`.
    total: u64,
}

// Tomada por `sem_interrupcoes`: a tarefa do interpretador, quando um
// console consome a tecla ou decide a de uma janela, e os leitores. O
// tratador da interrupção não a toma: a tecla de uma janela entra quando a
// tarefa a trata. Solta no caminho fatal.
static HISTORICO: crate::trava::Mutex<Historia> = crate::trava::Mutex::new(Historia {
    teclas: ['\0'; HISTORIA],
    total: 0,
});

/// O cursor de cada leitor: a autoridade de quem lê — a sessão do agente, a
/// sessão da pessoa, o sistema — e o número da próxima tecla que ele não
/// leu. Com teto: um leitor esquecido sai, e começa de novo do mais antigo
/// que o anel guarda.
static CURSORES: crate::trava::Mutex<alloc::vec::Vec<(crate::autorizacao::Autoridade, u64)>> =
    crate::trava::Mutex::new(alloc::vec::Vec::new());

/// Quantos leitores têm cursor ao mesmo tempo.
const MAIS_LEITORES: usize = 32;

/// As teclas para uma janela, esperando a tarefa do interpretador — cada
/// uma com a geração da janela que tinha o foco quando a Pessoa a digitou.
///
/// # Por que não entregar já, na interrupção
///
/// Porque antes de entregar há o que decidir: a tecla edita o campo que a
/// janela declara, e esse campo é um recurso arrendável — ver
/// [`crate::coordenacao`]. Decidir e gravar na auditoria não é trabalho de
/// um tratador de interrupção, então a tecla espera aqui e quem decide é a
/// tarefa, como para o console.
///
/// # Por que a geração vai junto
///
/// O clique da Pessoa muda o foco na interrupção, e a tecla que ela digitou
/// antes dele pode ainda estar aqui: entregue a quem tivesse o foco quando a
/// tarefa a decide, ela iria à janela clicada depois — a senha digitada no
/// Terminal, à janela de outro principal. A tecla é da janela em que a
/// Pessoa a digitou (a DT-1, os eventos pendentes).
static PARA_JANELAS: Fila<(char, u64), CAPACIDADE> = Fila::nova();

/// Os consoles que estão pedindo uma senha agora, um bit cada.
///
/// Enquanto houver algum, nada entra no [`HISTORICO`]: o histórico é o que
/// `keyboard.read` devolve, e uma senha digitada — no console físico ou na
/// janela de um Terminal, que recebe as teclas pelo canal dela — não é
/// diagnóstico de ninguém. O kernel não sabe para qual janela uma tecla vai
/// virar senha, então não grava tecla nenhuma até o último console sair do
/// pedido de senha.
///
/// O interpretador escreve o bit de um console na mesma seção da trava do
/// console que muda o modo da linha — no tratamento de uma tecla, no aviso
/// da cerimônia de pareamento, que vem de fora, e na abertura e no
/// fechamento do console —: o bit segue a ordem da trava, e quem o escreve
/// por último é quem mudou o modo por último. Antes, o aviso o escrevia
/// depois de soltar a trava, e um aviso parado entre as duas apagava o bit
/// que o Enter da Pessoa tinha ligado nesse meio-tempo (o achado 3 do
/// adversário do passo 1c).
///
/// O bit é conferido quando um console **consome** a tecla ([`consumida`]):
/// o físico, e o de um Terminal, que a recebe da janela dele pelo
/// pseudo-terminal. No consumo, o bit do console é o modo da linha, ou o
/// engolir — o fim da cerimônia de pareamento, que só sai de um modo
/// secreto, o deixa ligado enquanto o console engole o resto da senha —: a
/// senha digitada adiantado, num ou noutro, fica de fora (a DT-1, a 3(a); o
/// X3 do adversário ξ). Numa janela que não é de Terminal, a tecla é
/// conferida quando a tarefa a decide.
static PEDINDO_SENHA: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Marca se o console `indice` está pedindo uma senha. Chamada pelo
/// interpretador, na seção da trava do console que muda o modo da linha —
/// ver o `PEDINDO_SENHA`.
pub fn pedindo_senha(indice: usize, pedindo: bool) {
    let bit = 1u32 << (indice % 32);
    if pedindo {
        PEDINDO_SENHA.fetch_or(bit, Ordering::Relaxed);
    } else {
        PEDINDO_SENHA.fetch_and(!bit, Ordering::Relaxed);
    }
}

/// Algum console pede uma senha agora — o bit de [`pedindo_senha`], de
/// qualquer um: os relatórios do `system.read` retêm os contadores
/// enquanto isso (a DT-1, a 3(c); ver [`crate::rastro`]).
pub fn pedindo_alguma_senha() -> bool {
    PEDINDO_SENHA.load(Ordering::Relaxed) != 0
}

/// Guarda no histórico, se nenhum console estiver pedindo senha.
fn registrar_no_historico(c: char) {
    if PEDINDO_SENHA.load(Ordering::Relaxed) == 0 {
        crate::arch::sem_interrupcoes(|| {
            let mut h = HISTORICO.lock();
            let i = (h.total % HISTORIA as u64) as usize;
            h.teclas[i] = c;
            h.total += 1;
        });
    }
}

/// Os modificadores da sequência de atenção — ver [`ATENCAO`]: um bit por
/// tecla, a da esquerda e a da direita, para que soltar uma não solte a
/// outra que continua apertada.
static MODIFICADORES: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
const CTRL: u8 = 0b0011;
const ALT: u8 = 0b1100;

/// Alguma das duas teclas de shift está pressionada?
///
/// Uma só para as duas: o hardware distingue a esquerda da direita, e nada
/// que este kernel faça com elas distingue. Guardar as duas separadas seria
/// estado que ninguém consulta.
static SHIFT: AtomicBool = AtomicBool::new(false);

/// Quantas teclas chegaram, ao todo.
///
/// Conta **eventos de pressionar** que viraram caractere, e não bytes do
/// hardware: é o número que responde "o teclado está chegando?" para quem
/// olha de fora, e o que a suíte e o canal do agente consultam.
static PRESSIONADAS: AtomicU64 = AtomicU64::new(0);

/// Os códigos que este kernel entende, na numeração comum ao PS/2 e ao evdev.
mod codigo {
    pub const ESC: u8 = 1;
    pub const BACKSPACE: u8 = 14;
    pub const TAB: u8 = 15;
    pub const ENTER: u8 = 28;
    pub const CTRL_ESQ: u8 = 29;
    pub const SHIFT_ESQ: u8 = 42;
    pub const SHIFT_DIR: u8 = 54;
    pub const ALT_ESQ: u8 = 56;
    pub const ESPACO: u8 = 57;
    // As teclas que o teclado original do PC não tinha: o PS/2 as anuncia
    // com o prefixo `0xE0`, e o `evdev` lhes dá números próprios, que o
    // driver do PS/2 e o do USB traduzem para estes.
    pub const CTRL_DIR: u8 = 97;
    pub const ALT_DIR: u8 = 100;
    pub const DELETE: u8 = 111;
    pub const F1: u8 = 59;
    pub const F10: u8 = 68;
    pub const F11: u8 = 87;
    pub const F12: u8 = 88;
}

/// O caractere que uma tecla de função produz na fila do interpretador.
///
/// # Por que um caractere, e não outra fila
///
/// Porque a fila do teclado já tem dono — o interpretador — e já é o caminho
/// de quem está na frente da máquina. Uma tecla de função precisa chegar a
/// ele na ordem em que foi apertada em relação às letras, e fora do handler
/// de interrupção: o que ela aciona pode ser limpar a tela inteira, e isso
/// não é trabalho para dentro de uma interrupção.
///
/// Os valores são os que a Apple usa para as teclas de função
/// (`NSF1FunctionKey` é U+F704): área de uso privado do Unicode, que nenhum
/// texto de verdade contém. Não entram no histórico que `keyboard.read`
/// devolve, que é o que foi **digitado**.
pub const fn tecla_de_funcao(n: u8) -> char {
    // De U+F704 a U+F70F é sempre um escalar válido, e o `None` não
    // acontece; mas `char::from_u32` é o que existe num `const fn`.
    match char::from_u32(0xF704 + n as u32 - 1) {
        Some(c) => c,
        None => '\u{F704}',
    }
}

/// F1: a tecla do botão da barra superior.
pub const F1: char = tecla_de_funcao(1);

/// F2: a tecla do botão "Sobre" da barra superior.
pub const F2: char = tecla_de_funcao(2);

/// F3: a tecla do botão "Terminal".
pub const F3: char = tecla_de_funcao(3);

/// Um clique do ponteiro, na fila do interpretador.
///
/// Pelo mesmo motivo das teclas de função: o interpretador é quem atende a
/// pessoa, e o clique precisa chegar a ele na ordem, fora da interrupção.
/// Onde foi o clique fica em [`crate::ponteiro::ultimo_clique`].
pub const CLIQUE: char = '\u{F8FE}';

/// Enfileira um clique para o interpretador. Chamado pelo ponteiro.
pub fn clique() {
    let _ = TECLADO.enfileirar(CLIQUE);
    #[cfg(not(feature = "modo-teste"))]
    despertar();
}

// ---------------------------------------------------------------------------
// A sequência de atenção segura
// ---------------------------------------------------------------------------

/// A sequência de atenção segura (a DT-1, a 2(d)): **Ctrl+Alt+Del** — o
/// `ctrl` e o `alt` de qualquer lado, apertados, e o `delete`.
///
/// # O que ela faz
///
/// Leva a Pessoa ao console de verdade: o físico, que o kernel desenha, por
/// cima de todas as janelas — que deixam de ser compostas e de receber o
/// ponteiro —, com o foco do teclado nele, segurado enquanto ele está por
/// cima — nenhum pedido de processo o tira, nem o de uma janela que acaba de
/// abrir; ver [`crate::superficies::trazer_o_console`]. E solta os
/// arrendamentos da linha de comando do físico, gravados
/// ([`crate::interpretador::atender_a_atencao`]). O `Esc` a desfaz: as
/// janelas voltam, e o foco fica no console até a Pessoa clicar numa delas.
///
/// Não concede autoridade nenhuma, e não passa pelo gate: como o clique
/// fora das janelas, que devolve o foco ao kernel — o precedente dela —, é
/// roteamento da entrada, e não decisão. Quem age depois dela é a sessão de
/// quem está no console, pelo gate de sempre.
///
/// # Por que só daqui
///
/// Porque esta função só recebe o que um teclado entrega: o PS/2, o
/// `virtio-input` e o USB chamam [`evento`] com o código da tecla, e mais
/// ninguém. O que um programa escreve num pseudo-terminal, o que um agente
/// pede pela árvore (`press`, `ui.act`, `ui.claim`), um evento publicado num
/// canal, a malha — tudo isso é caractere ou pedido, e chega depois daqui,
/// nas filas: nenhum caractere vira a sequência, e ela não é um caractere
/// em fila nenhuma — é um estado, mudado aqui, e um passo que a tarefa do
/// interpretador completa ([`atencao_pendente`]). A suíte a aperta pelo
/// mesmo caminho: [`evento`], e a tradução de cada driver.
///
/// # O que ela não é
///
/// Uma proteção para quem não a aperta: a janela que se passa pelo console
/// continua enganando quem digita nela sem apertar a sequência antes. É um
/// hábito, como o Ctrl+Alt+Del de outros sistemas — e não é exigida antes
/// de credencial nenhuma.
///
/// # O estado
///
/// A sequência foi apertada, ou desfeita, e a tarefa do interpretador ainda
/// não completou o passo dela: um bit para cada.
static ATENCAO: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
const APERTADA: u8 = 1;
const DESFEITA: u8 = 2;

/// Quantas vezes a sequência foi apertada, e desfeita, desde o boot.
static SEQUENCIAS: AtomicU64 = AtomicU64::new(0);
static SAIDAS: AtomicU64 = AtomicU64::new(0);

/// Ctrl+Alt+Del, de um teclado: o console por cima, com o foco, já — aqui,
/// na interrupção, como o clique fora das janelas devolve o foco —, e o
/// resto na vez da tarefa do interpretador.
///
/// E o console limpo, também já ([`crate::interpretador::limpar`], o botão
/// Limpar da barra): o console de verdade recomeça com o prompt e a linha
/// que estava sendo digitada, e nada do que se escreveu nele antes da
/// sequência — a saída forjada de um processo, escrita com as janelas por
/// cima dele — fica na tela; o que um processo escreve depois não chega a
/// ela ([`crate::interpretador::por_cima_do_processo`]). A limpeza suja a
/// tela inteira, e a composição dela — já, ou no tique seguinte do núcleo
/// dos dispositivos, se outro núcleo estiver compondo — tira as janelas da
/// tela sem esperar a tarefa do interpretador, que pode estar atrás de um
/// comando ou de outra tarefa do executor (o adversário do sub-lote (c)).
fn sequencia_de_atencao() {
    crate::superficies::trazer_o_console();
    crate::interpretador::limpar();
    crate::ponteiro::soltar_a_captura();
    SEQUENCIAS.fetch_add(1, Ordering::Relaxed);
    ATENCAO.fetch_or(APERTADA, Ordering::Release);
    #[cfg(not(feature = "modo-teste"))]
    despertar();
}

/// O `Esc` de um teclado, com o console por cima: as janelas voltam. O foco
/// fica com o console.
fn sair_da_atencao() {
    crate::superficies::soltar_o_console();
    SAIDAS.fetch_add(1, Ordering::Relaxed);
    ATENCAO.fetch_or(DESFEITA, Ordering::Release);
    #[cfg(not(feature = "modo-teste"))]
    despertar();
}

/// O passo da sequência que espera a tarefa do interpretador: se ela foi
/// apertada, e se foi desfeita, desde a última vez — e zera os dois.
pub fn tirar_a_atencao() -> (bool, bool) {
    let a = ATENCAO.swap(0, Ordering::Acquire);
    (a & APERTADA != 0, a & DESFEITA != 0)
}

/// Há um passo da sequência esperando a tarefa do interpretador.
pub fn atencao_pendente() -> bool {
    ATENCAO.load(Ordering::Acquire) != 0
}

/// Quantas vezes a sequência foi apertada e desfeita desde o boot. Para a
/// suíte.
#[cfg(feature = "modo-teste")]
pub fn sequencias() -> (u64, u64) {
    (
        SEQUENCIAS.load(Ordering::Relaxed),
        SAIDAS.load(Ordering::Relaxed),
    )
}

/// Qual tecla de função um código é, de 1 a 12.
fn funcao(codigo_da_tecla: u8) -> Option<u8> {
    match codigo_da_tecla {
        codigo::F1..=codigo::F10 => Some(codigo_da_tecla - codigo::F1 + 1),
        codigo::F11 => Some(11),
        codigo::F12 => Some(12),
        _ => None,
    }
}

/// O que cada código produz sem shift, na ordem em que os códigos crescem.
///
/// Um `\0` marca um código sem caractere — modificadores, teclas de função,
/// tudo que não é texto. Uma tabela densa indexada pelo código, e não um
/// `match` com dezenas de braços: a densidade é o que torna óbvio, olhando,
/// que nenhum código foi esquecido no meio.
const SEM_SHIFT: [u8; 58] = *b"\0\0\
1234567890-=\x08\
\tqwertyuiop[]\n\
\0asdfghjkl;'`\
\0\\zxcvbnm,./\0\
*\0 ";

/// O mesmo, com shift. Difere só onde o layout americano difere.
const COM_SHIFT: [u8; 58] = *b"\0\0\
!@#$%^&*()_+\x08\
\tQWERTYUIOP{}\n\
\0ASDFGHJKL:\"~\
\0|ZXCVBNM<>?\0\
*\0 ";

// As duas tabelas descrevem o mesmo teclado, então uma linha a mais numa e
// não na outra é um desalinhamento silencioso: a partir dali, shift passaria
// a devolver o caractere de outra tecla.
const _: () = assert!(SEM_SHIFT.len() == COM_SHIFT.len());
const _: () = assert!(SEM_SHIFT.len() > codigo::ESPACO as usize);

// E os índices, conferidos onde eles importam. As tabelas são escritas à mão,
// contando caracteres; um a mais ou a menos em qualquer trecho desloca tudo
// que vem depois, e o sintoma seria uma tecla produzindo a letra da vizinha —
// nada que quebre, nada que apareça num teste que não digite.
//
// O compilador conta melhor que eu.
const _: () = assert!(SEM_SHIFT[2] == b'1');
const _: () = assert!(SEM_SHIFT[codigo::BACKSPACE as usize] == 0x08);
const _: () = assert!(SEM_SHIFT[codigo::TAB as usize] == b'\t');
const _: () = assert!(SEM_SHIFT[16] == b'q');
const _: () = assert!(SEM_SHIFT[codigo::ENTER as usize] == b'\n');
const _: () = assert!(SEM_SHIFT[30] == b'a');
const _: () = assert!(SEM_SHIFT[44] == b'z');
const _: () = assert!(SEM_SHIFT[codigo::ESPACO as usize] == b' ');
const _: () = assert!(SEM_SHIFT[codigo::SHIFT_ESQ as usize] == 0);
const _: () = assert!(SEM_SHIFT[codigo::SHIFT_DIR as usize] == 0);

const _: () = assert!(COM_SHIFT[2] == b'!');
const _: () = assert!(COM_SHIFT[16] == b'Q');
const _: () = assert!(COM_SHIFT[30] == b'A');
const _: () = assert!(COM_SHIFT[44] == b'Z');
const _: () = assert!(COM_SHIFT[codigo::ENTER as usize] == b'\n');
const _: () = assert!(COM_SHIFT[codigo::ESPACO as usize] == b' ');

/// Um evento de tecla, já traduzido do formato do barramento.
///
/// `pressionada` falsa é o soltar, e ele importa: sem ele o shift ficaria
/// preso para sempre no primeiro uso.
pub fn evento(codigo_da_tecla: u8, pressionada: bool) {
    match codigo_da_tecla {
        codigo::SHIFT_ESQ | codigo::SHIFT_DIR => {
            SHIFT.store(pressionada, Ordering::Relaxed);
            return;
        }
        codigo::CTRL_ESQ | codigo::CTRL_DIR | codigo::ALT_ESQ | codigo::ALT_DIR => {
            let bit = match codigo_da_tecla {
                codigo::CTRL_ESQ => 0b0001,
                codigo::CTRL_DIR => 0b0010,
                codigo::ALT_ESQ => 0b0100,
                _ => 0b1000,
            };
            if pressionada {
                MODIFICADORES.fetch_or(bit, Ordering::Relaxed);
            } else {
                MODIFICADORES.fetch_and(!bit, Ordering::Relaxed);
            }
            return;
        }
        // Soltar qualquer outra tecla não produz nada. É o pressionar que
        // gera texto, e tratar os dois geraria cada letra em dobro.
        _ if !pressionada => return,
        _ => {}
    }

    // A sequência de atenção e a saída dela: do kernel, antes do foco e de
    // qualquer fila — nenhuma das duas vira caractere, e nada que um
    // programa ou um agente escreve chega aqui. Ver [`ATENCAO`].
    match codigo_da_tecla {
        codigo::DELETE => {
            let m = MODIFICADORES.load(Ordering::Relaxed);
            if m & CTRL != 0 && m & ALT != 0 {
                sequencia_de_atencao();
            }
            return;
        }
        codigo::ESC => {
            if crate::superficies::console_por_cima() {
                sair_da_atencao();
            }
            return;
        }
        _ => {}
    }

    if let Some(n) = funcao(codigo_da_tecla) {
        PRESSIONADAS.fetch_add(1, Ordering::Relaxed);
        let _ = TECLADO.enfileirar(tecla_de_funcao(n));
        #[cfg(not(feature = "modo-teste"))]
        despertar();
        return;
    }

    let Some(c) = caractere(codigo_da_tecla) else {
        return;
    };

    PRESSIONADAS.fetch_add(1, Ordering::Relaxed);

    // Com o foco numa janela, o caractere é do dono dela — mas quem o
    // entrega é a tarefa do interpretador, depois de decidir: ver
    // [`PARA_JANELAS`]. Vai com a geração da janela de agora, e é a ela que
    // a tarefa o entrega, mesmo que o foco mude antes. Se, na hora de
    // entregar, ela não existir mais ou não houver quem escute — o dono
    // morreu e o coletor ainda não passou —, ele segue para o console, em
    // vez de sumir. Não entra no histórico agora: entra quando a tarefa o
    // decide, numa janela que não é de Terminal, ou quando o console de um
    // Terminal o consome — ver [`consumida`].
    let janela = crate::superficies::geracao_do_foco();
    if janela != 0 {
        let _ = PARA_JANELAS.enfileirar((c, janela));
        #[cfg(not(feature = "modo-teste"))]
        despertar();
        return;
    }

    // Fila cheia é fila cheia: o contador de descartados da própria fila
    // guarda quantos se perderam, e não há para quem reclamar aqui dentro —
    // isto roda num handler de interrupção.
    //
    // O histórico, não: a tecla do console físico entra nele quando o
    // console a consome, já sabendo se a linha pede uma senha — ver
    // [`consumida`].
    let _ = TECLADO.enfileirar(c);

    // E avisar quem espera. Depois de enfileirar, nunca antes: um waker
    // acordado para uma fila ainda vazia faz a tarefa consultar, não achar
    // nada e voltar a dormir — e ninguém a acorda de novo.
    #[cfg(not(feature = "modo-teste"))]
    despertar();
}

/// O caractere que um código produz, com o shift que estiver valendo.
pub fn caractere(codigo_da_tecla: u8) -> Option<char> {
    let bruto = match codigo_da_tecla {
        codigo::ESC => return None,
        c if (c as usize) < SEM_SHIFT.len() => {
            if SHIFT.load(Ordering::Relaxed) {
                COM_SHIFT[c as usize]
            } else {
                SEM_SHIFT[c as usize]
            }
        }
        _ => return None,
    };

    (bruto != 0).then_some(bruto as char)
}

/// Tira o próximo caractere digitado, se houver algum.
///
/// É por aqui que o interpretador lê, e ele é o único que deveria: ver a nota
/// de [`HISTORICO`] sobre por que um segundo leitor rouba em vez de observar.
pub fn ler() -> Option<char> {
    TECLADO.desenfileirar()
}

/// A tecla `c`, que um console consome agora — a da fila do teclado da
/// máquina, no físico; a da janela de um Terminal, no console dele; a de uma
/// janela que não é de Terminal, quando a tarefa a decide —: vai ao
/// histórico se é um caractere digitado — as teclas
/// de função e o clique, que a mesma fila leva, são da área de uso privado
/// do Unicode, e o histórico é o que foi **digitado** — e nenhum console
/// pede uma senha.
///
/// Chamada pelo interpretador antes de tratar a tecla, e não depois: vale o
/// estado em que ela é consumida. O Enter do nome ainda entra; a primeira
/// letra da senha, com o console já pedindo-a, não; o Enter da senha
/// também não. Ver [`HISTORICO`].
pub fn consumida(c: char) {
    if c.is_ascii() {
        registrar_no_historico(c);
    }
}

/// O que um leitor leu do histórico.
pub struct Leitura {
    /// As teclas que saíram do anel antes de o leitor lê-las.
    pub perdidas: u64,
    /// As que ainda esperam por ele, depois desta leitura.
    pub esperando: u64,
}

/// Lê do histórico, para `leitor`, até `max` teclas, a partir do cursor
/// dele — chamando `f` com cada uma —, e avança o cursor. Não tira nada de
/// nenhum outro leitor.
pub fn ler_para(
    leitor: crate::autorizacao::Autoridade,
    max: usize,
    mut f: impl FnMut(char),
) -> Leitura {
    // A cópia sai da trava antes de `f` rodar: `f` escreve no canal.
    let (teclas, perdidas, esperando) = crate::arch::sem_interrupcoes(|| {
        let h = HISTORICO.lock();
        let mut cursores = CURSORES.lock();
        let mais_antiga = h.total.saturating_sub(HISTORIA as u64);
        let i = match cursores.iter().position(|(l, _)| *l == leitor) {
            Some(i) => i,
            None => {
                if cursores.len() >= MAIS_LEITORES {
                    cursores.remove(0);
                }
                cursores.push((leitor, mais_antiga));
                cursores.len() - 1
            }
        };
        let cursor = cursores[i].1;
        let perdidas = mais_antiga.saturating_sub(cursor);
        let desde = cursor.max(mais_antiga);
        let ate = h.total.min(desde + max as u64);
        let mut teclas = alloc::vec::Vec::with_capacity((ate - desde) as usize);
        for n in desde..ate {
            teclas.push(h.teclas[(n % HISTORIA as u64) as usize]);
        }
        cursores[i].1 = ate;
        (teclas, perdidas, h.total - ate)
    });
    for c in teclas {
        f(c);
    }
    Leitura {
        perdidas,
        esperando,
    }
}

/// Tira a próxima tecla do histórico para o leitor do sistema. Para a suíte,
/// que observa o histórico como um leitor.
#[cfg(feature = "modo-teste")]
pub fn observar() -> Option<char> {
    let mut lida = None;
    ler_para(crate::autorizacao::Autoridade::Sistema, 1, |c| {
        lida = Some(c)
    });
    lida
}

/// Quantas teclas viraram caractere desde o boot.
pub fn pressionadas() -> u64 {
    PRESSIONADAS.load(Ordering::Relaxed)
}

/// Quantos caracteres se perderam por ninguém ler a tempo: na fila do
/// console e na das janelas — perder ali é perder o que alguém digitou. O
/// que um leitor do histórico perdeu é dele, e vai na leitura dele.
pub fn descartados() -> u64 {
    TECLADO.descartados() + PARA_JANELAS.descartados()
}

/// Devolve o teclado ao estado de quem não digitou nada. Para a suíte.
#[cfg(feature = "modo-teste")]
pub fn esvaziar() {
    while TECLADO.desenfileirar().is_some() {}
    while PARA_JANELAS.desenfileirar().is_some() {}
    crate::arch::sem_interrupcoes(|| {
        HISTORICO.lock().total = 0;
        CURSORES.lock().clear();
    });
    SHIFT.store(false, Ordering::Relaxed);
    MODIFICADORES.store(0, Ordering::Relaxed);
}

/// Se o shift ficou apertado. Para a suíte, que confere o estado que cada
/// caso devolve: o shift é global, e um caso que o deixasse apertado faria o
/// seguinte da mesma rodada digitar maiúsculas — e não achar a tecla de uma
/// minúscula.
#[cfg(feature = "modo-teste")]
pub fn shift_apertado_de_teste() -> bool {
    SHIFT.load(Ordering::Relaxed) || MODIFICADORES.load(Ordering::Relaxed) != 0
}

/// Solta o shift, o `ctrl` e o `alt`, sem mexer em mais nada do teclado.
/// Para a suíte.
#[cfg(feature = "modo-teste")]
pub fn soltar_o_shift_de_teste() {
    SHIFT.store(false, Ordering::Relaxed);
    MODIFICADORES.store(0, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// Esperar por uma tecla sem girar
// ---------------------------------------------------------------------------

/// Quem acordar quando uma tecla chegar.
///
/// Mesma estrutura de [`crate::tarefas::entrada`], e pela mesma razão: uma
/// tarefa que espera entrada não deve ser repolada até haver entrada. A
/// diferença é o que acorda — lá um byte do agente, aqui uma tecla de uma
/// pessoa — e as duas convivem no mesmo executor.
#[cfg(not(feature = "modo-teste"))]
static DESPERTADOR: crate::trava::Mutex<Option<core::task::Waker>> = crate::trava::Mutex::new(None);

#[cfg(not(feature = "modo-teste"))]
fn despertar() {
    crate::arch::sem_interrupcoes(|| {
        if let Some(waker) = DESPERTADOR.lock().as_ref() {
            waker.wake_by_ref();
        }
    });
}

/// Acorda o interpretador: há o que ler numa fila de entrada de um
/// pseudo-terminal. Na suíte não há tarefa para acordar.
pub fn despertar_o_interpretador() {
    #[cfg(not(feature = "modo-teste"))]
    despertar();
}

/// Há teclas esperando a vez de ir à janela com o foco: a tarefa do
/// interpretador ainda não as decidiu. Para quem confere se a Pessoa digita
/// numa janela antes de a fechar pela árvore — ver `ui::conferir_o_fechar`.
pub fn teclas_para_a_janela() -> bool {
    !PARA_JANELAS.vazia()
}

/// Há teclas esperando a vez de ir à janela de geração `geracao` — as que a
/// Pessoa digitou com o foco nela, e que a tarefa do interpretador ainda não
/// decidiu —, tenha ela o foco agora ou não.
pub fn teclas_para(geracao: u64) -> bool {
    PARA_JANELAS.alguma(|&(_, janela)| janela == geracao)
}

/// Há o que a Pessoa digitou esperando a vez de ir ao console físico: a
/// tarefa do interpretador ainda não o consumiu. Para quem confere se o foco
/// pode sair do console agora — a tecla a caminho pode ser o Enter que faz a
/// linha pedir uma credencial (a DT-1, a 2(b); ver
/// `superficies::pedir_o_foco`).
pub fn teclas_para_o_console() -> bool {
    !TECLADO.vazia()
}

/// Tira a próxima tecla para uma janela, se houver: o caractere e a
/// geração da janela em que a Pessoa o digitou.
pub fn ler_para_janela() -> Option<(char, u64)> {
    PARA_JANELAS.desenfileirar()
}

/// O que chega à tarefa do interpretador.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entrada {
    /// Um caractere para um console: do teclado da máquina para o físico,
    /// ou de um pseudo-terminal para o console dele.
    Console(crate::pessoas::Console, char),
    /// Uma tecla para uma janela: o caractere e a geração da janela em que a
    /// Pessoa o digitou.
    Janela(char, u64),
}

/// A próxima entrada: uma tecla para uma janela, uma do teclado da máquina
/// para o console físico, ou um caractere digitado num pseudo-terminal.
///
/// `ocupados` diz, pela posição na tabela do interpretador — o físico no
/// bit 0, o Terminal `i` no bit `1 + i` —, os consoles que esperam um
/// comando suspenso: a entrada deles fica na fila até ele responder.
fn proxima(ocupados: u32) -> Option<Entrada> {
    ler_para_janela()
        .map(|(c, janela)| Entrada::Janela(c, janela))
        .or_else(|| {
            (ocupados & 1 == 0)
                .then(ler)
                .flatten()
                .map(|c| Entrada::Console(crate::pessoas::Console::Fisico, c))
        })
        .or_else(|| {
            crate::pseudoterminal::proxima_entrada(|i| ocupados & (1 << (1 + i)) != 0)
                .map(|(c, ch)| Entrada::Console(c, ch))
        })
}

/// Só para a suíte: [`proxima`], sem a tarefa do interpretador.
#[cfg(feature = "modo-teste")]
pub fn proxima_de_teste(ocupados: u32) -> Option<Entrada> {
    proxima(ocupados)
}

/// Só para a suíte: uma tecla na fila do console físico, como o handler a
/// poria sem janela com o foco.
#[cfg(feature = "modo-teste")]
pub fn enfileirar_de_teste(c: char) {
    let _ = TECLADO.enfileirar(c);
}

/// A próxima entrada de algum console que não está em `ocupados`, quando
/// houver uma — ver [`proxima`].
#[cfg(not(feature = "modo-teste"))]
pub fn proxima_entrada(ocupados: u32) -> ProximaEntrada {
    ProximaEntrada { ocupados }
}

/// O futuro devolvido por [`proxima_entrada`].
///
/// Só com os consoles ocupados: o resto de que precisa está nos `static` do
/// módulo e das filas dos pseudo-terminais.
#[cfg(not(feature = "modo-teste"))]
pub struct ProximaEntrada {
    ocupados: u32,
}

#[cfg(not(feature = "modo-teste"))]
impl core::future::Future for ProximaEntrada {
    type Output = Entrada;

    fn poll(
        self: core::pin::Pin<&mut Self>,
        contexto: &mut core::task::Context,
    ) -> core::task::Poll<Self::Output> {
        let ocupados = self.ocupados;
        // Caminho rápido: com entrada na fila, nem tocamos no waker.
        if let Some(e) = proxima(ocupados) {
            return core::task::Poll::Ready(e);
        }

        crate::arch::sem_interrupcoes(|| {
            let mut guarda = DESPERTADOR.lock();
            // `will_wake` evita clonar um waker idêntico ao guardado, que é o
            // caso em toda repolagem da mesma tarefa.
            if guarda
                .as_ref()
                .is_some_and(|atual| atual.will_wake(contexto.waker()))
            {
                return;
            }
            *guarda = Some(contexto.waker().clone());
        });

        // Segunda consulta, agora com o waker no lugar. Sem ela, uma tecla que
        // chegasse entre a primeira consulta e o registro acordaria um waker
        // que ainda não existia, e o aviso se perderia — a tarefa dormiria
        // para sempre com a tecla na fila.
        match proxima(ocupados) {
            Some(e) => core::task::Poll::Ready(e),
            None => core::task::Poll::Pending,
        }
    }
}

/// Destrava as filas do teclado e quem espera por elas à força, para uso exclusivo do caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe {
        TECLADO.destravar();
        HISTORICO.force_unlock();
        CURSORES.force_unlock();
        PARA_JANELAS.destravar();
        #[cfg(not(feature = "modo-teste"))]
        DESPERTADOR.force_unlock();
    }
}
