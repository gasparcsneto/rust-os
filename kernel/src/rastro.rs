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
//! laço tem o comprimento dela e o ritmo da digitação (o A3).
//!
//! # A regra
//!
//! Enquanto algum console pede uma senha — o modo secreto da linha, ou o
//! resto de uma senha que ele engole, o mesmo bit que tira a tecla do
//! histórico do teclado ([`crate::teclado::pedindo_alguma_senha`]) —, os
//! contadores desses relatórios ficam **retidos**: cada um mostra o valor
//! que mostrou na última leitura de antes, ou, se ninguém o leu desde a
//! última retenção, o da primeira leitura durante ela, e não anda até a
//! linha sair do modo secreto — o Enter. Então volta a ser o de agora, com
//! tudo o que se acumulou no meio. Os relatórios dizem `"held": true`
//! enquanto retêm. Numa lista cujo elemento aparece com a atividade — a
//! linha de interrupção que dispara pela primeira vez —, o que não
//! aparecia não aparece durante a retenção.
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
//! - O tempo: quanto a linha secreta durou, e o tempo de CPU que cada
//!   tecla toma de quem roda no mesmo núcleo.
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
/// há nenhum.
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

/// O número que marca, na tabela, que a lista do campo foi lida — o que
/// aparece nela depois, durante uma retenção, é novo.
const LIDA: u64 = u64::MAX;

/// Uma lista — os fios, os processos, as linhas — vai ser lida inteira
/// pelo campo `nome`. Fora da retenção, o que se guardou dela sai, e fica
/// só o que esta leitura mostrar — o que morreu não ocupa a tabela para
/// sempre —, com a marca de lida. Devolve se esta é a primeira leitura da
/// lista durante uma retenção que começou sem ela lida: então ela fixa o
/// que mostra — ver [`mostrado_na_lista`].
pub fn ler_a_lista(nome: &'static str) -> bool {
    crate::arch::sem_interrupcoes(|| {
        let mut m = MOSTRADOS.lock();
        let primeira = !m.contains_key(&(nome, LIDA));
        if !retidos() {
            m.retain(|(n, _), _| *n != nome);
        }
        m.insert((nome, LIDA), 0);
        primeira && retidos()
    })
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
