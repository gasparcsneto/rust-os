//! Fila circular de capacidade fixa, segura dentro de um handler.
//!
//! # Por que não `VecDeque`
//!
//! Esta fila é escrita de dentro de handlers de interrupção e lida de dentro
//! de tarefas. Um `VecDeque` num `Mutex` teria dois defeitos graves nesse
//! papel:
//!
//! - **Ele aloca.** Quando enche, pede memória ao heap. Alocar dentro de um
//!   handler significa tomar o lock do alocador num ponto arbitrário do
//!   programa, e ainda pode falhar ou demorar se o heap estiver fragmentado.
//! - **Ele não tem teto.** Um dispositivo que dispare rápido demais consumiria
//!   memória até o sistema morrer, em vez de descartar o excesso e dizer
//!   quanto perdeu.
//!
//! Uma fila de capacidade fixa não tem nenhum dos dois problemas: o
//! armazenamento é um array, o custo por operação é constante, e o excesso
//! vira um contador de descartes que o agente pode consultar.
//!
//! # Por que não precisamos de uma fila *lock-free*
//!
//! A literatura resolve este problema com estruturas atômicas (a `ArrayQueue`
//! do `crossbeam`, por exemplo), porque um `Mutex` comum aqui seria deadlock:
//! se uma tarefa segura o lock e a interrupção chega, o handler gira para
//! sempre esperando um lock que só a tarefa interrompida pode soltar.
//!
//! Este kernel já resolve essa classe inteira de outro jeito, e de forma mais
//! geral: **todo lock compartilhado com um handler é tomado com as
//! interrupções mascaradas** ([`crate::arch::sem_interrupcoes`]). Com um único
//! núcleo, isso torna o cenário do deadlock impossível de existir — nenhum
//! handler chega a rodar enquanto o lock está na mão de alguém. É a mesma
//! disciplina que já protege o heap, o ring buffer de log e as tabelas de
//! página.
//!
//! Com vários núcleos, a máscara continua necessária e passa a não bastar
//! sozinha — e por isso a fila nunca dependeu só dela: o anel mora atrás de
//! uma [trava](crate::trava::Mutex), e é a trava que exclui um núcleo do
//! outro. A máscara exclui o handler **deste** núcleo; um handler em outro
//! núcleo espera a vez na trava, sem deadlock, porque quem a tem não
//! depende dele para soltá-la.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::trava::Mutex;

/// Uma fila FIFO com capacidade `N`, escrevível de dentro de um handler.
///
/// Os métodos pedem `&self` e não `&mut self` de propósito: a fila vive num
/// `static` ou dentro de um [`alloc::sync::Arc`] compartilhado, onde não há
/// como obter uma referência mutável.
pub struct Fila<T: Copy, const N: usize> {
    interior: Mutex<Anel<T, N>>,
    /// Quantos itens foram descartados por fila cheia.
    ///
    /// Um descarte silencioso é a pior falha possível numa fila: o sintoma
    /// aparece longe da causa, como uma requisição truncada ou uma tecla que
    /// não chegou. Contar torna o problema visível em `tasks.stats`.
    descartados: AtomicU64,
}

struct Anel<T: Copy, const N: usize> {
    itens: [Option<T>; N],
    inicio: usize,
    tam: usize,
}

impl<T: Copy, const N: usize> Fila<T, N> {
    pub const fn nova() -> Self {
        // Capacidade zero tornaria os `% N` das duas operações uma divisão por
        // zero. Como `N` é sempre uma constante escolhida por nós, dá para
        // recusar em tempo de compilação em vez de descobrir com um pânico
        // dentro de um handler de interrupção.
        const { assert!(N > 0, "uma fila precisa de capacidade maior que zero") };

        Self {
            interior: Mutex::new(Anel {
                itens: [const { None }; N],
                inicio: 0,
                tam: 0,
            }),
            descartados: AtomicU64::new(0),
        }
    }

    /// Enfileira um item. Devolve `Err(item)` se a fila estiver cheia.
    pub fn enfileirar(&self, item: T) -> Result<(), T> {
        crate::arch::sem_interrupcoes(|| {
            let mut anel = self.interior.lock();
            if anel.tam == N {
                self.descartados.fetch_add(1, Ordering::Relaxed);
                return Err(item);
            }
            let posicao = (anel.inicio + anel.tam) % N;
            anel.itens[posicao] = Some(item);
            anel.tam += 1;
            Ok(())
        })
    }

    /// Enfileira deixando `reserva` vagas intocadas.
    ///
    /// Existe para que quem enche a fila não possa tomar a última vaga de quem
    /// precisa dela para **fechar** o que encheu. No canal do agente é assim
    /// que o delimitador de quadro sobrevive a um transbordo: os bytes comuns
    /// param uma vaga antes do fim, e a vaga que sobra é sempre do `\n`.
    ///
    /// Sem isso, o byte perdido podia ser justamente o delimitador — que é o
    /// último de cada requisição, ou seja, exatamente o que chega quando a
    /// fila está mais cheia.
    //
    // # Nenhum caso protege esta reserva, e o motivo é que ela não é o que faz
    //   funcionar — é o que faz deixar de depender do tempo
    //
    // Medido, desligando-a: a suíte passa (o enquadrador do agente só existe
    // de pé no laço de produção, então ela nem o alcança) e a sonda de despejo
    // do teste de fumaça também passa, três vezes seguidas no ARM.
    //
    // Passa porque, sem a reserva, o `\n` ainda costuma caber: entre o momento
    // em que a fila enche e o delimitador chegar, a tarefa já drenou espaço.
    // "Costuma" é a palavra. A reserva troca isso por uma garantia que não
    // depende de quem correu mais rápido — e é justamente essa diferença que
    // esta sessão passou sete rodadas removendo do resto do kernel.
    pub fn enfileirar_com_reserva(&self, item: T, reserva: usize) -> Result<(), T> {
        crate::arch::sem_interrupcoes(|| {
            let mut anel = self.interior.lock();
            if anel.tam + reserva >= N {
                self.descartados.fetch_add(1, Ordering::Relaxed);
                return Err(item);
            }
            let posicao = (anel.inicio + anel.tam) % N;
            anel.itens[posicao] = Some(item);
            anel.tam += 1;
            Ok(())
        })
    }

    /// Retira o item mais antigo, se houver.
    pub fn desenfileirar(&self) -> Option<T> {
        crate::arch::sem_interrupcoes(|| {
            let mut anel = self.interior.lock();
            if anel.tam == 0 {
                return None;
            }
            let inicio = anel.inicio;
            let item = anel.itens[inicio].take();
            anel.inicio = (inicio + 1) % N;
            anel.tam -= 1;
            item
        })
    }

    pub fn vazia(&self) -> bool {
        crate::arch::sem_interrupcoes(|| self.interior.lock().tam == 0)
    }

    /// Algum item na fila satisfaz `f`? Sem tirar nada.
    pub fn alguma(&self, f: impl Fn(&T) -> bool) -> bool {
        crate::arch::sem_interrupcoes(|| {
            let anel = self.interior.lock();
            (0..anel.tam).any(|i| anel.itens[(anel.inicio + i) % N].as_ref().is_some_and(&f))
        })
    }

    pub fn ocupacao(&self) -> usize {
        crate::arch::sem_interrupcoes(|| self.interior.lock().tam)
    }

    pub const fn capacidade(&self) -> usize {
        N
    }

    pub fn descartados(&self) -> u64 {
        self.descartados.load(Ordering::Relaxed)
    }

    /// Destrava a fila à força, para uso exclusivo do caminho de falha fatal.
    ///
    /// # Safety
    ///
    /// Só pode ser chamada quando o kernel já está em falha irrecuperável e
    /// não há outro núcleo em execução. Ver [`crate::traps::fatal`].
    pub unsafe fn destravar(&self) {
        unsafe { self.interior.force_unlock() }
    }
}
