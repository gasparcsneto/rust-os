//! O Terminal: o interpretador do kernel numa janela.
//!
//! # O que ele é
//!
//! Uma [`Janela`] do runtime com uma grade de texto dentro, e um
//! pseudo-terminal do kernel do outro lado — ver
//! [`TERMINAL`](protocolo::usuario::numero::TERMINAL). O pseudo-terminal é
//! um console do interpretador, só deste Terminal: com a linha, o login e a
//! sessão dele. O que se digita na janela é escrito ali; o que o console
//! imprime — o eco, o prompt, as respostas — é lido dali e desenhado na
//! grade. O console físico continua embaixo, com o log do kernel: ele é o
//! fundo, e a reserva — o que se vê no boot, sem Terminal, e na falha.
//!
//! # Uma espera só
//!
//! Tudo chega pelo canal [`CANAL_DO_TERMINAL`]: o ponteiro e as teclas da
//! janela — a entrada da superfície aponta para ele —, o aviso de que o
//! pseudo-terminal tem saída, e o pedido da barra para vir para a frente. O
//! programa dorme na leitura do canal, e o pseudo-terminal se lê sem
//! bloquear, até ele devolver zero.
//!
//! # A grade
//!
//! Uma [`AreaDeTexto`] do toolkit, de [`COLUNAS`] por [`LINHAS`]: a grade
//! que o Terminal tinha, e que agora é um widget como os outros — ela se desenha, se descreve para
//! a árvore com o fim do que está nela, e redesenha só a linha que mudou.
//! O programa só escreve nela o que o pseudo-terminal entrega, e pede o
//! desenho do que mudou: [`Janela::atualizar`].
//!
//! As teclas não são da grade: vão ao pseudo-terminal, e voltam como eco.
//!
//! # O agente, pelo mesmo caminho
//!
//! A grade tem uma [`LinhaDeComando`]: o que está digitado depois do prompt,
//! na árvore como um campo — lido da grade, e portanto o que a pessoa vê.
//! O `set_value`, o `confirm` e o `cancel` do agente nela viram o que digitar,
//! e vão ao pseudo-terminal pelo mesmo `Terminal::digitar` das teclas: o
//! agente digita no Terminal como a pessoa. O Enter dele é outro caractere,
//! para o log do interpretador dizer quem executou — ver
//! `protocolo::usuario::terminal`.
//!
//! Menos na linha que pede o nome, uma senha ou um passo do pareamento: ali
//! o kernel recusa a ação da árvore quando ela entra, pela regra da linha do
//! console físico, e ela não chega aqui. E a que entrou antes de a linha
//! mudar — o Enter da pessoa já ia a caminho — chega, mas marcada: o apagar
//! da linha e o texto que a árvore pede vão ao pseudo-terminal com a marca
//! da árvore ([`da_arvore`]), e o console confere a mesma regra quando os
//! consome, contra a linha de agora — na linha da pessoa, descarta, e solta
//! o arrendamento que a ação tomou. O Enter do agente ele reconhece, e
//! nessas linhas não confirma. As teclas da pessoa vão sem marca.
//!
//! # A senha passa por aqui
//!
//! O que a pessoa digita na janela — a senha do login, a da `senha`, a do
//! pareamento — vem pelo canal e vai ao pseudo-terminal por este programa. O
//! que ele guarda no caminho é zerado assim que o pseudo-terminal o aceita:
//! a fila do que espera, o bloco que ela larga ao crescer, a tecla e os
//! eventos de tecla do lote. E, no fim — também quando ele sai no meio de
//! um lote —, o que sobrou do lote e o bloco inteiro da fila. A leitura do
//! canal, no runtime, zera o que o kernel escreveu
//! ([`programas::sistema::ler_eventos`]); do lado do kernel, o anel do
//! canal e as pilhas da leitura e da escrita também não guardam a tecla.
//!
//! Cada coisa que o programa faz de notável vira uma linha no log,
//! `terminal: ...`: é por elas que a suíte acompanha o que aconteceu.
//!
//! O manifesto declara o que o kernel decide pelo gate: `terminal.attach`, o
//! pseudo-terminal, e `system.listen`, o [`CANAL_DO_TERMINAL`] — um nome do
//! sistema, de quem a política e o manifesto deixam (a DT-1, a 1(b)).

#![no_std]
#![no_main]

programas::manifesto!("terminal", "terminal.attach", "system.listen");

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use programas::janela::{Gesto, Janela};
use programas::sistema;
use programas::{escreverln, esquecer_as_teclas, zerar};

use protocolo::usuario::evento::origem;
use protocolo::usuario::evento::{BOTAO_ESQUERDO, CANAL_DO_TERMINAL, Evento, janela, tipo};
use protocolo::usuario::terminal::{
    CONFIRMAR_PELO_AGENTE, PROMPT, confirmar_pelo_agente, da_arvore,
};
use toolkit::{AreaDeTexto, Indice, Interface, LinhaDeComando};

/// A grade: colunas e linhas.
const COLUNAS: usize = 80;
const LINHAS: usize = 24;

/// Onde a janela abre.
const X: i32 = 24;
const Y: i32 = 40;

/// A base dos identificadores na árvore: a caixa de fechar é a base, a
/// grade a seguinte, e a linha de comando dentro dela a outra.
const BASE: i64 = 1;
/// A grade e a linha de comando, na interface.
const GRADE: Indice = 0;
const LINHA: Indice = 1;

/// O código da linha de comando: há o que digitar.
const DIGITAR: u32 = 1;

struct Terminal {
    janela: Janela,
    pty: u64,
    botoes: i64,
    /// O que foi digitado e o pseudo-terminal ainda não aceitou: a fila do
    /// teclado do kernel estava cheia.
    ///
    /// Em bytes, e não num `String`, para poder zerar: pode ser uma senha.
    /// O que o pseudo-terminal aceita é zerado antes de sair da conta — um
    /// `drain` só moveria o resto, e os bytes aceitos ficariam no bloco —, o
    /// bloco que a fila larga ao crescer volta zerado ao alocador, e na saída
    /// o bloco inteiro é zerado. Ver [`zerar`].
    pendente: Vec<u8>,
}

/// Como o laço do Terminal acaba.
enum Fim {
    /// A janela foi fechada: a caixa de fechar, pelo clique ou pelo `press`
    /// da árvore.
    Fechado,
    /// O pedido de encerrar, que só a suíte manda.
    Encerrado,
    /// A leitura do canal falhou: o código de saída.
    Falha(i64),
}

impl Terminal {
    /// Lê o que o kernel imprimiu, até o pseudo-terminal devolver zero, e
    /// escreve na grade. Devolve se veio alguma coisa.
    fn ler_a_saida(&mut self) -> bool {
        let mut bytes = [0u8; 512];
        let mut veio = false;
        loop {
            let n = sistema::ler(self.pty, &mut bytes);
            if n <= 0 {
                return veio;
            }
            self.janela
                .com_widget::<AreaDeTexto, _>(GRADE, |g| g.receber(&bytes[..n as usize]));
            veio = true;
        }
    }

    /// Digita no interpretador o que estiver pendente.
    fn digitar_pendente(&mut self) {
        if self.pendente.is_empty() {
            return;
        }
        let aceitos = sistema::escrever(self.pty, &self.pendente);
        if aceitos > 0 {
            // O resto vai para o começo, e o que fica atrás dele — o que o
            // pseudo-terminal aceitou, ou a cópia velha do resto — é zerado
            // antes de sair da conta.
            let aceitos = (aceitos as usize).min(self.pendente.len());
            let resto = self.pendente.len() - aceitos;
            self.pendente.copy_within(aceitos.., 0);
            zerar(&mut self.pendente[resto..]);
            self.pendente.truncate(resto);
        }
    }

    /// Digita no interpretador — o caminho da pessoa e o do agente.
    fn digitar(&mut self, texto: &str) {
        let preciso = self.pendente.len() + texto.len();
        if preciso > self.pendente.capacity() {
            // Cresce à mão: o bloco antigo volta ao alocador zerado, e não
            // com o que esperava nele.
            let capacidade = preciso.max(2 * self.pendente.capacity()).max(64);
            let mut maior = Vec::with_capacity(capacidade);
            maior.extend_from_slice(&self.pendente);
            let mut antigo = core::mem::replace(&mut self.pendente, maior);
            let inteiro = antigo.capacity();
            antigo.resize(inteiro, 0);
            zerar(&mut antigo);
        }
        self.pendente.extend_from_slice(texto.as_bytes());
        self.digitar_pendente();
    }

    fn tecla(&mut self, codigo: i64) {
        if let Some(c) = u32::try_from(codigo).ok().and_then(char::from_u32) {
            let mut um = [0u8; 4];
            self.digitar(c.encode_utf8(&mut um));
            zerar(&mut um);
        }
    }

    /// Uma ação da árvore: a caixa de fechar, ou a linha de comando.
    /// `quem` é o `c` do evento — ver `protocolo::usuario::evento::origem`.
    /// Devolve se a janela foi fechada.
    fn acao(&mut self, elemento: i64, qual: i64, quem: i64) -> bool {
        match self.janela.acao(elemento, qual) {
            Some(Gesto::Fechar) => true,
            Some(Gesto::Acionado(DIGITAR)) => {
                // O widget pede o Enter "de um agente"; quem recebeu a ação
                // sabe qual, e é ele que o diz ao interpretador. Só a pessoa
                // confirma com o Enter dela: uma origem que este programa não
                // conhece não confirma nada — o texto vai, a linha fica
                // aberta. Confirmar por ela em nome da pessoa faria do
                // Terminal o deputado de quem quer que o kernel um dia
                // passe a pôr aqui.
                let enter = if quem == origem::PESSOA {
                    Some('\n')
                } else {
                    origem::sessao(quem).map(confirmar_pelo_agente)
                };
                // O apagar da linha e o texto vão marcados: o console sabe
                // que vieram da árvore, e confere a regra da linha da pessoa
                // quando os consome — ver `protocolo::usuario::terminal::da_arvore`.
                let pedido: String = self
                    .janela
                    .com_widget::<LinhaDeComando, _>(LINHA, |l| l.tirar_pedido())
                    .unwrap_or_default()
                    .chars()
                    .filter_map(|c| {
                        if c == CONFIRMAR_PELO_AGENTE {
                            enter
                        } else {
                            // Do pedido da árvore só se digita texto: um `\n`
                            // ou o Enter de outra sessão dentro de um valor
                            // confirmariam a linha em nome de outro. O kernel
                            // já recusa o valor com eles; aqui, de novo — a
                            // marca não os tem.
                            da_arvore(c)
                        }
                    })
                    .collect();
                self.digitar(&pedido);
                escreverln!(
                    "terminal: o agente digitou {} caractere(s)",
                    pedido.chars().count()
                );
                false
            }
            _ => false,
        }
    }

    /// A barra de título acende; e o log diz, se ela estava apagada.
    fn focar(&mut self) {
        if !self.janela.com_foco() {
            self.janela.focar(true);
            escreverln!("terminal: foco");
        }
    }

    /// Devolve se a pessoa fechou a janela.
    fn ponteiro(&mut self, x: i64, y: i64, botoes: i64) -> bool {
        let apertou = botoes & BOTAO_ESQUERDO != 0 && self.botoes & BOTAO_ESQUERDO == 0;
        let soltou = botoes & BOTAO_ESQUERDO == 0 && self.botoes & BOTAO_ESQUERDO != 0;
        self.botoes = botoes;
        if self.janela.arrastando() {
            if let Some((jx, jy)) = self.janela.arrastar(x, y, soltou) {
                escreverln!("terminal: arrastado para {} {}", jx, jy);
            }
            return false;
        }
        if !apertou || !self.janela.contem(x, y) {
            return false;
        }
        // O aperto já trouxe o foco — o kernel o dá —, e traz a janela para
        // a frente.
        let _ = self.janela.superficie().trazer_para_frente();
        self.focar();
        self.janela.apertar_em(x, y) == Gesto::Fechar
    }

    /// A barra pediu o Terminal: para a frente — e com o foco, se a Pessoa
    /// o chamou. O kernel sabe quem apertou a barra: o pedido do foco vale
    /// uma vez depois do aperto dela — o botão ou a F3 —, e é recusado
    /// depois do `press` de um agente, ou de um clique dela noutro lugar, e
    /// com a linha de um console pedindo uma credencial (a DT-1, a 2(f) e a
    /// 2(b)). A barra de título só acende com o foco dado.
    fn vir_para_a_frente(&mut self) {
        let _ = self.janela.superficie().trazer_para_frente();
        if self.janela.superficie().focar().is_ok() {
            self.focar();
            escreverln!("terminal: frente");
        } else {
            escreverln!("terminal: frente sem foco");
        }
    }

    /// Sai, por qualquer caminho do laço: o que ainda esperava o
    /// pseudo-terminal — pode ser uma senha — é zerado, o bloco inteiro da
    /// fila, e não só o que ela tem; e o código de saída.
    ///
    /// Fechado pela caixa de fechar, o Terminal fecha o pseudo-terminal
    /// antes de sair: o console dele fecha, a sessão de quem estava nele
    /// acaba, e o registro do `logout` diz quem fechou — o `press` pela
    /// árvore, de um agente ou da pessoa, que o kernel anotou, ou o clique
    /// da pessoa. Sem
    /// isso, o coletor acharia o dono morto, e o registro diria só que o
    /// terminal morreu — o mesmo da queda. O log vem depois: quem espera
    /// `terminal: fechado` já acha o `logout` gravado. O encerrar e as
    /// falhas não fecham: caem no coletor.
    fn sair(&mut self, fim: Fim) -> i64 {
        let inteiro = self.pendente.capacity();
        self.pendente.resize(inteiro, 0);
        zerar(&mut self.pendente);
        self.pendente.clear();
        match fim {
            Fim::Fechado => {
                sistema::fechar(self.pty);
                escreverln!("terminal: fechado");
                0
            }
            Fim::Encerrado => {
                escreverln!("terminal: encerrado");
                0
            }
            Fim::Falha(codigo) => codigo,
        }
    }
}

#[unsafe(no_mangle)]
fn principal() -> i64 {
    // O que veio de quem o lançou — o servidor de janelas bifurca e troca
    // de imagem — não é deste programa.
    for descritor in 3..16 {
        sistema::fechar(descritor);
    }

    let canal = sistema::escutar(CANAL_DO_TERMINAL);
    if canal == sistema::erro::NEGADO {
        // Sem `system.listen` — a política, ou o manifesto —, este processo
        // não é o Terminal: o gate recusou, e gravou.
        escreverln!("terminal: o canal do terminal foi negado ({})", canal);
        return 1;
    }
    if canal < 0 {
        // `OCUPADO`: já há um Terminal, e é ele que atende.
        escreverln!("terminal: ja ha um terminal no ar ({})", canal);
        return 1;
    }
    let canal = canal as u64;
    let pty = sistema::terminal(canal);
    if pty < 0 {
        escreverln!("terminal: o pseudo-terminal nao abriu: {}", pty);
        return 2;
    }

    let grade = AreaDeTexto::nova("terminal", COLUNAS, LINHAS)
        .com_linha_de_comando(LinhaDeComando::nova("linha de comando", PROMPT, DIGITAR));
    // As teclas vão sempre à linha de comando — pelo pseudo-terminal —, e a
    // descrição o declara: é o campo cujo arrendamento o kernel confere
    // antes de entregar uma tecla.
    let interface = Interface::nova(grade).com_campo_das_teclas(LINHA);
    let mut janela = match Janela::com_interface("Terminal", interface, BASE, X, Y) {
        Ok(j) => j,
        Err(e) => {
            escreverln!("terminal: sem janela: {}", e);
            return 3;
        }
    };
    if janela.opaca().is_err() || janela.superficie().entrada(canal).is_err() {
        return 4;
    }
    let mut t = Terminal {
        janela,
        pty: pty as u64,
        botoes: 0,
        pendente: Vec::new(),
    };
    // O que o console já imprimiu: o convite para entrar.
    t.ler_a_saida();
    t.janela.atualizar(GRADE);
    if t.janela.mostrar().is_err() {
        return 5;
    }
    // O foco na abertura: o kernel o dá uma vez, pela permissão deste
    // programa (`system.listen`, decidida pelo gate), a menos que a Pessoa
    // tenha clicado noutro lugar desde que a janela nasceu, ou que a linha
    // de um console peça uma credencial (a DT-1, a 2(a), a 2(b) e a 2(f)).
    // Sem ele, a janela abre apagada, e a Pessoa clica.
    if t.janela.superficie().focar().is_ok() {
        t.focar();
    } else {
        escreverln!("terminal: aberto sem foco");
    }
    escreverln!("terminal: pronto");

    let mut eventos = [Evento::default(); 16];
    let fim = loop {
        let n = match sistema::ler_eventos(canal, &mut eventos) {
            Ok(n) => n,
            Err(e) => {
                escreverln!("terminal: a leitura do canal falhou: {}", e);
                break Fim::Falha(6);
            }
        };
        let mut mudou = false;
        // O laço do lote não sai do programa: marca o fim, e o lote acaba —
        // o que sobrou dele ainda é zerado, logo abaixo.
        let mut fim = None;
        for e in &eventos[..n] {
            match e.tipo {
                tipo::SAIDA => mudou |= t.ler_a_saida(),
                tipo::TECLA => t.tecla(e.a),
                tipo::PONTEIRO => {
                    if t.ponteiro(e.a, e.b, e.c) {
                        fim = Some(Fim::Fechado);
                        break;
                    }
                }
                tipo::FOCO_PERDIDO => t.janela.focar(false),
                tipo::ABRIR if e.a == janela::TERMINAL => t.vir_para_a_frente(),
                // O `press` do agente na caixa de fechar — o mesmo fechar do
                // clique —, ou uma ação na linha de comando.
                tipo::ACAO => {
                    if t.acao(e.a, e.b, e.c) {
                        fim = Some(Fim::Fechado);
                        break;
                    }
                }
                tipo::ENCERRAR => {
                    fim = Some(Fim::Encerrado);
                    break;
                }
                _ => {}
            }
        }
        // As teclas do lote saem dos eventos — as tratadas, que já estão na
        // fila do que digitar, e as que um fim deixou para trás: o caractere
        // delas pode ser uma letra da senha.
        esquecer_as_teclas(&mut eventos[..n]);
        if let Some(fim) = fim {
            break fim;
        }
        // O que ficou pendente numa fila cheia: o interpretador já andou.
        t.digitar_pendente();
        if mudou {
            t.janela.atualizar(GRADE);
        }
    };
    t.sair(fim)
}
