//! O rastro da tecla nos relatórios: os contadores retidos enquanto um
//! console pede uma senha (a DT-1, a 3(c)).
//!
//! # O problema
//!
//! Os relatórios do `system.read` — que o papel `observador` tem, e um
//! programa que um agente lança, pelo `pedir` — contavam a atividade do
//! sistema ao vivo: a linha do teclado em `irq.stats`, o `scheduled` do fio
//! do Terminal e do servidor de janelas em `threads.list` e `process.list`,
//! os despertares das tarefas, as trocas de contexto, as chamadas de
//! sistema. Cada tecla anda com eles, também a de uma senha: quem os lê em
//! laço tem o comprimento dela e o ritmo da digitação (o A3). O
//! `keyboard.read`, que só o `sistema` tem, também: o histórico dele deixa a
//! senha de fora de propósito, e a conta das teclas — `pressed`, `dropped`,
//! `device_events`, `usb_reports` — dava ao mesmo leitor o comprimento e o
//! ritmo dela, ao vivo (o A4 do adversário do sub-lote (d)).
//!
//! # A regra
//!
//! Enquanto algum console pede uma senha — o modo secreto da linha, ou o
//! resto de uma senha que ele engole, o mesmo bit que tira a tecla do
//! histórico do teclado ([`crate::teclado::pedindo_alguma_senha`]) —, os
//! contadores desses relatórios ficam **retidos**: cada um mostra o valor
//! que mostrou na última leitura de antes da linha, e não anda até a linha
//! sair do modo secreto — o Enter. Então volta a ser o de agora, com tudo o
//! que se acumulou no meio. Os relatórios dizem `"held": true` enquanto
//! retêm. Numa lista cujo elemento aparece com a atividade — a linha de
//! interrupção que dispara pela primeira vez —, o que não aparecia não
//! aparece durante a retenção.
//!
//! # A primeira leitura não é de dentro da linha
//!
//! "A última leitura de antes" existe para todo contador, e quem lê durante
//! a linha não escolhe a hora em que um valor se fixa (o A5 do adversário
//! do sub-lote (d) da DT-1):
//!
//! - **os contadores globais** e os elementos que existem no boot — os
//!   fios e os processos de então, as linhas de interrupção que já
//!   dispararam, os dispositivos virtio, as contas do teclado — são lidos
//!   uma vez no fim do boot, antes de o primeiro console abrir
//!   (`agent::commands::semear_o_rastro`): ficam na tabela desde então, e
//!   cada leitura de fora da retenção os atualiza. Antes, o que ninguém
//!   tinha lido desde o boot se fixava na primeira leitura durante a linha,
//!   na hora que o leitor escolhesse;
//! - **um fio ou um processo que a lista não mostrou** antes da linha —
//!   nascido depois da última leitura dela, como um Terminal aberto depois
//!   — aparece, durante a retenção, com o valor do nascimento, zero
//!   ([`mostrado_desde_o_nascimento`]), e não com o do instante da primeira
//!   leitura.
//!
//! É a opção "dobrá-los com a versão" da proposta: como a versão, o prazo e
//! o `revision` de uma linha de credencial (a 3(d)), os contadores só
//! andam no Enter. Não muda a quem os relatórios são dados.
//!
//! # O que fica de fora
//!
//! - O que não é contador: o estado e o núcleo de cada fio, de agora — uma
//!   leitura em laço pode pegar o Terminal no meio do trabalho de uma tecla.
//! - O total que o Enter solta: o salto de cada contador soma tudo o que
//!   aconteceu durante a linha, as teclas dela também; o da linha do
//!   teclado, num sistema parado, é o número de teclas — o comprimento da
//!   senha —, e o ritmo, não.
//! - A senha digitada adiantado, antes de a linha pedir a senha: o
//!   console ainda não sabe, e os contadores andam com ela.
//! - O tempo: quanto a linha secreta durou, e o tempo que cada tecla toma
//!   de quem roda — no mesmo núcleo, a CPU; noutro, a trava do escalonador
//!   e a do heap, que a tecla também toma: um fio que cronometra a si mesmo
//!   vê o ritmo, sem ler relatório nenhum.
//! - Um contador de um elemento que aparece durante a própria linha — um
//!   dispositivo, uma lista nova —: a primeira leitura o fixa.
//!
//! Ver a fechada da DT-1, em `docs/DECISOES.md`.

use alloc::collections::BTreeMap;

use crate::trava::Mutex;

/// O último valor que cada contador mostrou: pelo nome do campo e o número
/// do que ele conta — o fio, o processo, a linha —, ou zero.
static MOSTRADOS: Mutex<BTreeMap<(&'static str, u64), u64>> = Mutex::new(BTreeMap::new());

/// Os contadores estão retidos agora: algum console pede uma senha.
pub fn retidos() -> bool {
    crate::teclado::pedindo_alguma_senha()
}

/// O valor que os relatórios mostram do contador `nome` do número `id`, que
/// vale `vivo` agora: ele mesmo, fora da retenção — e fica guardado —; o
/// guardado, dentro dela — ou `vivo`, que passa a ser o guardado, se não
/// há nenhum: o de um contador que a semeadura do boot não alcançou, que
/// nasceu durante a linha.
///
/// A retenção é conferida com a tabela na mão: a primeira leitura que a vê
/// fixa o valor, e nenhuma outra, noutro núcleo, que a conferiu antes e
/// grava depois, o troca no meio dela.
pub fn mostrado(nome: &'static str, id: u64, vivo: u64) -> u64 {
    crate::arch::sem_interrupcoes(|| {
        let mut m = MOSTRADOS.lock();
        if retidos() {
            *m.entry((nome, id)).or_insert(vivo)
        } else {
            m.insert((nome, id), vivo);
            vivo
        }
    })
}

/// [`mostrado`], para o contador de um elemento que nasce com ele em zero —
/// o `scheduled` de um fio ou de um processo: dentro da retenção, o
/// elemento que a tabela não guarda — nascido depois da última leitura da
/// lista, antes ou durante a linha — mostra o valor do nascimento, zero, e
/// não o do instante da primeira leitura, que o leitor escolheria (o A5 do
/// adversário do sub-lote (d) da DT-1). O zero fica guardado até o Enter,
/// como o de qualquer outro.
pub fn mostrado_desde_o_nascimento(nome: &'static str, id: u64, vivo: u64) -> u64 {
    crate::arch::sem_interrupcoes(|| {
        let mut m = MOSTRADOS.lock();
        if retidos() {
            *m.entry((nome, id)).or_insert(0)
        } else {
            m.insert((nome, id), vivo);
            vivo
        }
    })
}

/// A tabela já foi semeada com os contadores do boot — ver
/// `agent::commands::semear_o_rastro`.
static SEMEADA: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Marca que a tabela foi semeada: chamada por
/// `agent::commands::semear_o_rastro`, depois de ler cada contador retido.
pub fn marcar_semeada() {
    SEMEADA.store(true, core::sync::atomic::Ordering::SeqCst);
}

/// A tabela foi semeada no boot? Só para a suíte, que confere que o boot a
/// semeou antes de o primeiro console abrir.
#[cfg(feature = "modo-teste")]
pub fn semeada() -> bool {
    SEMEADA.load(core::sync::atomic::Ordering::SeqCst)
}

/// Esquece tudo o que a tabela guarda, como no boot antes da semeadura. Só
/// para a suíte, fora da retenção: o caso da primeira leitura refaz o boot
/// — a tabela vazia, e a semeadura.
#[cfg(feature = "modo-teste")]
pub fn esquecer_de_teste() {
    crate::arch::sem_interrupcoes(|| MOSTRADOS.lock().clear());
}

/// O número que marca, na tabela, que a lista do campo foi lida — o que
/// aparece nela depois, durante uma retenção, é novo.
const LIDA: u64 = u64::MAX;

/// Uma lista — os fios, os processos, as linhas — vai ser lida inteira
/// pelo campo `nome`: fica com a marca de lida. Devolve se esta é a
/// primeira leitura da lista durante uma retenção que começou sem ela lida:
/// então ela fixa o que mostra — ver [`mostrado_na_lista`].
///
/// Não tira nada da tabela: o que morreu sai no fim da leitura, por
/// [`podar_a_lista`]. Antes, a leitura de fora da retenção tirava, no
/// começo, tudo o que se guardara da lista; a que a linha secreta cortava —
/// começada fora dela, com os elementos mostrados depois de ela começar —
/// deixava a lista sem nada guardado até o Enter: a linha de interrupção
/// que a lista mostrava sumia dela (o achado do adversário do sub-lote (d)
/// da DT-1).
pub fn ler_a_lista(nome: &'static str) -> bool {
    crate::arch::sem_interrupcoes(|| {
        let mut m = MOSTRADOS.lock();
        let primeira = m.insert((nome, LIDA), 0).is_none();
        primeira && retidos()
    })
}

/// O fim da leitura da lista `nome`, que mostrou os elementos de número
/// `vistos` — os fios e os processos, cujos números só crescem e nunca
/// voltam: o guardado de um que ela não mostrou, de número menor que o maior
/// que ela mostrou, é de quem morreu, e sai — também durante a retenção: um
/// morto não volta à lista, e o que se guardou dele só ocupava a tabela.
/// O de número maior pode ser de quem nasceu depois do retrato desta
/// leitura, e fica para a próxima.
///
/// Sem ela, a tabela crescia com cada fio e cada processo que um leitor via
/// nascer e morrer durante uma linha secreta: memória do kernel sem teto, a
/// cada bifurcação de um programa que lê os relatórios, enquanto a linha
/// ficasse aberta (o achado do adversário do sub-lote (d) da DT-1).
pub fn podar_a_lista(nome: &'static str, vistos: &mut [u64]) {
    vistos.sort_unstable();
    let Some(&maior) = vistos.last() else {
        return;
    };
    crate::arch::sem_interrupcoes(|| {
        MOSTRADOS.lock().retain(|(n, id), _| {
            *n != nome || *id == LIDA || *id >= maior || vistos.binary_search(id).is_ok()
        });
    });
}

/// [`mostrado`], para um elemento de uma lista cujo aparecimento também é
/// rastro — uma linha de interrupção que dispara pela primeira vez: durante
/// a retenção, o elemento que a lista não mostrava não aparece, menos na
/// `primeira` leitura dela ([`ler_a_lista`]), que o fixa.
pub fn mostrado_na_lista(nome: &'static str, id: u64, vivo: u64, primeira: bool) -> Option<u64> {
    crate::arch::sem_interrupcoes(|| {
        let mut m = MOSTRADOS.lock();
        if !retidos() {
            m.insert((nome, id), vivo);
            return Some(vivo);
        }
        match m.get(&(nome, id)) {
            Some(v) => Some(*v),
            None if primeira => {
                m.insert((nome, id), vivo);
                Some(vivo)
            }
            None => None,
        }
    })
}

/// Quantos valores a tabela guarda agora. Só para a suíte, que confere que
/// ela não cresce sem teto.
#[cfg(feature = "modo-teste")]
pub fn quantos_de_teste() -> usize {
    crate::arch::sem_interrupcoes(|| MOSTRADOS.lock().len())
}

/// Destrava a tabela à força, para uso exclusivo do caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe {
        MOSTRADOS.force_unlock();
    }
}
