//! Um formulário feito com o toolkit: dois campos e dois botões.
//!
//! É o outro lado do caso da suíte que confere o toolkit dentro do Duke: a
//! janela com interface do runtime, o campo de texto, e o caminho de um
//! agente até ele — o `set_value`, que deixa o texto no kernel e avisa, e a
//! chamada `valor`, que o traz. A suíte age pela árvore e pelo teclado, e
//! confere pelo que o programa diz no log — `formulario: ...` — e pela
//! descrição que a janela publica.
//!
//! Sai com [`CODIGO`] quando a suíte pede o fim, ou quando a janela é
//! fechada — pela caixa, ou pelo `press` do agente nela.
//!
//! A suíte também pode pedir, com um evento de teste — ver [`SONDAR`] —,
//! que o próximo texto seja lido primeiro num buffer pequeno demais: a
//! chamada `valor` recusa, e o texto continua na fila para a janela.
//!
//! # Continuar em outro Duke (o handoff, `docs/HANDOFF.md`, incremento 6)
//!
//! O formulário é a segunda atividade do handoff — a **origem** e o
//! **retomado**, com a mesma semântica da `conversa`, sobre o mesmo runtime
//! ([`programas::continuacao`] e [`programas::passagem`]):
//!
//! - Depois dos botões, a janela tem a situação do handoff (quatro linhas), o
//!   campo do nome do outro Duke e os botões "Continuar em", "Conferir" e
//!   "Continuar aqui". Os campos do formulário continuam os de índice 2 e 3.
//! - O estado é [`Estado::Formulario`]: o texto dos dois campos **como a
//!   árvore os tem** — o que a Pessoa digitou ou o que um agente pôs com o
//!   `set_value` — e nada do arrendamento nem da coordenação. Como na
//!   conversa, o texto viaja como a janela o mostra: sem controle, e com `?`
//!   no lugar das marcas de direção e dos caracteres de largura zero.
//! - **A edição congelada**, do código que conferiu até o `CONTINUADO`, o
//!   prazo ou o fim do fluxo: nem a tecla, nem o `set_value` ou o `cancel` de
//!   um agente mudam os campos — ainda acordam os prazos —, e a caixa de
//!   fechar espera (`formulario: fechar espera o handoff`). O `ENCERRAR` do
//!   sistema continua valendo.
//! - **Soltar** é só com o `CONTINUADO`: o formulário esquece o estado e sai
//!   com [`CODIGO_CONTINUADA`].
//! - **O retomado**: no começo, antes da janela, o formulário pergunta ao
//!   acolhedor local se há um estado para ele. Se há, confere, preenche os dois
//!   campos e só então diz `ASSUMI`; senão, ou com qualquer erro, abre vazio,
//!   como sempre.
//! - **O log**: este programa diz os valores dos campos (`formulario: agora
//!   [..] [..]`) — é a instrumentação da suíte do toolkit, e vale como sempre
//!   valeu —, **menos** enquanto um handoff está em curso — o estado a caminho
//!   de outro Duke não vai ao log — e no retomado, que nunca os diz: o estado
//!   que ele recebeu é texto de outro Duke.
//! - **O canal**: o nome fixo da suíte, `teste-formulario`, se está livre;
//!   tomado — por outro formulário no ar, de qualquer principal —, um canal só
//!   deste processo, para o retomado subir num Duke com um formulário aberto.
//!
//! Nada daqui concede autoridade: cada passo do handoff é um pedido ao gate,
//! com o manifesto abaixo — a descoberta e o fluxo no outro Duke, o
//! `random.read` do código e o `time.read` do relógio dos prazos (a HO-RELOGIO).

#![no_std]
#![no_main]

extern crate alloc;

programas::manifesto!(
    "formulario",
    "fabric.send",
    "fabric.stream",
    "fabric.remote",
    "random.read",
    "time.read"
);

use alloc::string::String;
use alloc::vec::Vec;
use programas::continuacao::{self, Retomada};
use programas::escreverln;
use programas::janela::{Gesto, Janela};
use programas::laco::{Acontecimento, Laco};
use programas::passagem::Passagem;
use programas::sistema::{self, erro};
use protocolo::handoff::{Atividade, Estado, ajustar, para_a_tela, zerar};
use protocolo::usuario::evento::{BOTAO_ESQUERDO, acao, tipo};
use protocolo::usuario::superficie::operacao;
use toolkit::{Botao, Campo, Coluna, Interface, Linha, Rotulo, Widget};

/// O código de saída quando tudo conferiu.
const CODIGO: i64 = 71;

/// O código de saída de quem soltou: a atividade continuou em outro Duke.
const CODIGO_CONTINUADA: i64 = 72;

/// O canal da entrada, e o que a suíte publica para pedir o fim.
const CANAL: &str = "teste-formulario";

/// Os códigos que o programa dá ao que se aciona.
const NOME: u32 = 1;
const SOBRENOME: u32 = 2;
const OK: u32 = 3;
const LIMPAR: u32 = 4;
/// O que o campo do nome do outro Duke e o botão "Continuar em" respondem, e
/// os botões da dúvida.
const CONTINUAR_EM: u32 = 5;
const CONFERIR: u32 = 6;
const CONTINUAR_AQUI: u32 = 7;

/// Os índices dos widgets na árvore (a coluna é 0, e a ordem é a da criação):
/// os campos do formulário são o 2 e o 3 — a suíte os lê assim —, e a
/// situação do handoff e o campo do nome do outro Duke vêm depois dos botões.
const NOME_NO: u32 = 2;
const SOBRENOME_NO: u32 = 3;
const SITUACAO_NO: u32 = 7;
const NOME_DO_PAR_NO: u32 = 8;

/// O texto inicial da situação: as linhas que ela pode ter, para a janela
/// nascer do tamanho dela.
const SITUACAO_VAZIA: &str = "\n\n\n";

/// A base dos identificadores desta janela na árvore.
const BASE: i64 = 1000;

/// O `a` do evento de teste com que a suíte arma a sonda. Os outros eventos
/// de teste — os que ela usa para encher o canal — têm `a` zero.
const SONDAR: i64 = 1;

fn valores(janela: &Janela) -> (&str, &str) {
    // Os campos são o segundo e o terceiro filhos da coluna, e o toolkit os
    // acha pelo índice na árvore: 2 e 3.
    let mut nome = "";
    let mut sobrenome = "";
    toolkit::arvore::percorrer(
        janela.interface().raiz(),
        Default::default(),
        &mut |i, w, _| {
            if let Some(s) = w.semantica() {
                match i {
                    2 => nome = s.valor,
                    3 => sobrenome = s.valor,
                    _ => {}
                }
            }
        },
    );
    (nome, sobrenome)
}

/// O texto do campo `no`, como o estado o leva: sem controle, sem direção, no
/// teto — o que a janela mostra, e o que a fotografia guarda.
fn texto_do_campo(janela: &mut Janela, no: u32) -> String {
    let texto = janela
        .com_widget::<Campo, _>(no, |c| String::from(c.valor()))
        .unwrap_or_default();
    ajustar(&para_a_tela(&texto))
}

/// Os bytes do estado de agora: os dois campos, como a árvore os tem. Vazio se
/// não se montam — e a origem, que confere a fotografia, fica.
fn estado_bytes(janela: &mut Janela) -> Vec<u8> {
    let nome = texto_do_campo(janela, NOME_NO);
    let sobrenome = texto_do_campo(janela, SOBRENOME_NO);
    Estado::Formulario { nome, sobrenome }
        .codificar()
        .unwrap_or_default()
}

/// Esquece o estado na memória, o melhor que o Rust deixa: os campos são
/// sobrescritos com espaços e esvaziados, e a situação também.
fn esquecer_o_estado(janela: &mut Janela, passagem: &mut Passagem) {
    for no in [NOME_NO, SOBRENOME_NO] {
        let n = janela
            .com_widget::<Campo, _>(no, |c| c.valor().len())
            .unwrap_or(0);
        let apagar = " ".repeat(n);
        janela.com_widget::<Campo, _>(no, |c| {
            let _ = c.definir_valor(&apagar);
            let _ = c.definir_valor("");
        });
    }
    passagem.dizer(janela, "");
}

/// O estado que o acolhedor entregou, conferido como entrada não confiável: o
/// texto dos dois campos — sem controle nem direção — e a [`Retomada`] a que o
/// programa diz `ASSUMI` depois de mostrar. Sem acolhedor, com `NADA`, ou com
/// um estado que não confere (`NAO_ASSUMI`), nada: o formulário abre vazio.
fn retomar() -> Option<((String, String), Retomada)> {
    let (mut bytes, retomada) = continuacao::pedir_o_estado(Atividade::Formulario)?;
    let conferido = Estado::conferir(Atividade::Formulario, &bytes);
    zerar(&mut bytes);
    match conferido {
        Ok(Estado::Formulario { nome, sobrenome }) => Some((
            (
                ajustar(&para_a_tela(&nome)),
                ajustar(&para_a_tela(&sobrenome)),
            ),
            retomada,
        )),
        _ => {
            let _ = escreverln!("formulario: o estado nao confere");
            retomada.nao_assumi();
            None
        }
    }
}

#[unsafe(no_mangle)]
fn principal() -> i64 {
    // O canal é um nome fixo — o da suíte —, e um nome é do primeiro processo
    // que o escuta, de qualquer principal. Com ele tomado — outro formulário
    // no ar, o da Pessoa ou o de qualquer outro —, este escuta um canal só
    // dele: senão o retomado que o acolhedor lança num Duke com um formulário
    // aberto não subiria, e o handoff acabaria sempre no prazo do retomado.
    let mut laco = match Laco::com_nome(CANAL) {
        Ok(l) => l,
        Err(e) if e == erro::OCUPADO => match Laco::novo() {
            Ok(l) => l,
            Err(_) => return 1,
        },
        Err(_) => return 1,
    };

    // O retomado: se este programa foi lançado pelo acolhedor com um estado
    // aceito, ele está esperando — antes da janela. Sem acolhedor, sem estado,
    // ou com um que não confere, o formulário abre vazio.
    let (inicial, retomada) = match retomar() {
        Some((campos, r)) => (Some(campos), Some(r)),
        None => (None, None),
    };
    // O retomado não diz no log os valores dos campos: o estado que ele
    // recebeu é o texto de outro Duke, e nem o acolhedor nem o retomado o
    // escrevem no log.
    let retomado = retomada.is_some();

    let interface = Interface::nova(
        Coluna::nova()
            .recuo(aparencia::medidas::RECUO_DO_CONTEUDO)
            .espaco(aparencia::medidas::ESPACO_DO_CONTEUDO)
            .fundo(aparencia::uso::FUNDO_DO_CONTEUDO.argb())
            .com(Rotulo::novo("instrucao", "Quem é você?"))
            .com(Campo::novo("nome", 20, NOME))
            .com(Campo::novo("sobrenome", 20, SOBRENOME))
            .com(
                Linha::nova()
                    .espaco(6)
                    .com(Botao::novo("OK", OK))
                    .com(Botao::novo("Limpar", LIMPAR)),
            )
            .com(Rotulo::novo("situacao", SITUACAO_VAZIA))
            .com(Campo::novo("nome do outro Duke", 32, CONTINUAR_EM))
            .com(Botao::novo("Continuar em", CONTINUAR_EM))
            .com(Botao::novo("Conferir", CONFERIR))
            .com(Botao::novo("Continuar aqui", CONTINUAR_AQUI)),
    );
    let mut janela = match Janela::com_interface("Formulário", interface, BASE, 60, 80) {
        Ok(j) => j,
        Err(e) => {
            escreverln!("formulario: sem janela: {}", e);
            return 2;
        }
    };
    // O estado do retomado entra nos campos antes de a janela aparecer: o que
    // a Pessoa vê é o que o acolhedor vai gravar como continuado.
    if let Some((nome, sobrenome)) = inicial {
        janela.com_widget::<Campo, _>(NOME_NO, |c| {
            let _ = c.definir_valor(&nome);
        });
        janela.com_widget::<Campo, _>(SOBRENOME_NO, |c| {
            let _ = c.definir_valor(&sobrenome);
        });
        janela.redesenhar();
    }

    // A chamada `valor` recusa o que não é superfície, e diz quando não há
    // texto esperando.
    let mut bytes = [0u8; 8];
    if sistema::valor(laco.descritor(), &mut bytes) != erro::DESCRITOR_INVALIDO {
        return 3;
    }
    if sistema::valor(janela.descritor(), &mut bytes) != erro::NAO_ENCONTRADO {
        return 4;
    }

    if janela.superficie().entrada(laco.descritor()).is_err() || janela.mostrar().is_err() {
        return 5;
    }
    // O foco na abertura é só de quem a política deixa escutar os nomes do
    // sistema (a DT-1, a 2(f)): este programa não o declara, e o kernel
    // recusa o pedido — `NEGADO`. A janela abre apagada, e a Pessoa clica
    // nela. Pedir assim mesmo é o que a suíte confere.
    match sistema::controlar(janela.descritor(), operacao::FOCO, 1) {
        0 => {
            janela.focar(true);
            escreverln!("formulario: com foco");
        }
        erro::NEGADO => {
            escreverln!("formulario: foco negado");
        }
        // A linha de um console pede uma credencial (a 2(b)).
        erro::OCUPADO => {
            escreverln!("formulario: foco segurado");
        }
        _ => return 6,
    }
    let mut passagem = Passagem::nova(
        Atividade::Formulario,
        SITUACAO_NO,
        NOME_DO_PAR_NO,
        CODIGO_CONTINUADA,
    );
    passagem.dizer(&mut janela, "");
    // O retomado só diz `ASSUMI` depois de mostrar.
    if let Some(r) = retomada {
        r.assumi();
        escreverln!("formulario: assumi");
    }
    escreverln!("formulario: pronto");

    let mut botoes = 0;
    let mut sondar = false;
    loop {
        // O prazo da origem acorda o laço: o temporizador do processo, no
        // mais próximo (a HO-D1).
        passagem.armar_o_prazo(&laco);
        let acontecimentos = match laco.esperar() {
            Ok(v) => v,
            Err(_) => return 6,
        };
        // O relógio dos prazos da origem: só quando o acordar é de alguém — um
        // clique, uma tecla, uma ação —, e não do ponteiro que passeia.
        let mut mexeu = false;
        for a in acontecimentos {
            // A HO-A3, a (b), decidida em 7/12/2026: começar o handoff exige
            // a manifestação da Pessoa — o clique do ponteiro ou o Enter do
            // teclado, que o kernel só entrega dos dispositivos físicos —, e
            // a ação genérica da árvore (o `press` ou o `confirm` de um agente
            // pelo `ui.act`, ou o da Pessoa pelo console) não basta: ela não
            // começa nada.
            let pela_arvore = matches!(
                a,
                Acontecimento::Evento(e) if e.tipo == tipo::ACAO
            );
            let gesto = match a {
                // O prazo venceu: o relógio dos prazos da origem anda, sem
                // ninguém ter mexido.
                Acontecimento::Relogio { geracao } => {
                    mexeu = true;
                    passagem.relogio_disparou(geracao);
                    Gesto::Nada
                }
                Acontecimento::Fluxo { numero, .. } => {
                    mexeu = true;
                    if passagem.e_do_fluxo(numero) {
                        passagem.andar(&mut janela, numero, &mut estado_bytes);
                    }
                    Gesto::Nada
                }
                // O formulário não oferece nada: nenhum endpoint avisa.
                Acontecimento::Endpoint { .. } => Gesto::Nada,
                Acontecimento::Evento(e) => match e.tipo {
                    tipo::PONTEIRO => {
                        let apertou = e.c & BOTAO_ESQUERDO != 0 && botoes & BOTAO_ESQUERDO == 0;
                        botoes = e.c;
                        if apertou {
                            mexeu = true;
                            janela.apertar_em(e.a, e.b)
                        } else {
                            Gesto::Nada
                        }
                    }
                    // Com a edição congelada a tecla não é lida — mas acorda os
                    // prazos: é um evento da Pessoa.
                    tipo::TECLA if passagem.congelada() => {
                        mexeu = true;
                        Gesto::Nada
                    }
                    tipo::TECLA => {
                        mexeu = true;
                        match u32::try_from(e.a).ok().and_then(char::from_u32) {
                            Some(c) => janela.tecla(c),
                            None => Gesto::Nada,
                        }
                    }
                    tipo::TESTE => {
                        sondar |= e.a == SONDAR;
                        Gesto::Nada
                    }
                    tipo::ACAO => {
                        mexeu = true;
                        if sondar && e.b == acao::DEFINIR_VALOR {
                            sondar = false;
                            let mut um = [0u8; 1];
                            let r = sistema::valor(janela.descritor(), &mut um);
                            escreverln!("formulario: sonda {}", r);
                        }
                        if passagem.congelada() && e.b == acao::DEFINIR_VALOR {
                            // Nem o texto que um agente quer pôr: ele espera no
                            // kernel e se descarta, um por aviso, para não ficar
                            // na fila.
                            let mut lixo = [0u8; protocolo::usuario::descricao::MAIOR_TEXTO];
                            let _ = sistema::valor(janela.descritor(), &mut lixo);
                            Gesto::Nada
                        } else if passagem.congelada() && e.b == acao::CANCELAR {
                            // Nem o `cancel`, que esvazia um campo: o estado
                            // fica o da fotografia.
                            Gesto::Nada
                        } else {
                            janela.acao(e.a, e.b).unwrap_or(Gesto::Nada)
                        }
                    }
                    tipo::ENCERRAR => {
                        escreverln!("formulario: encerrado");
                        return CODIGO;
                    }
                    _ => Gesto::Nada,
                },
            };
            // Enquanto um handoff está em curso o estado a caminho de B não vai
            // ao log: os valores dos campos ficam de fora — e, no retomado,
            // sempre.
            let mascarar = retomado || passagem.em_curso();
            let (nome, sobrenome) = valores(&janela);
            let _ = match gesto {
                Gesto::Acionado(CONTINUAR_EM) if pela_arvore => {
                    let _ =
                        escreverln!("formulario: o Continuar em pela arvore nao comeca o handoff");
                    0
                }
                Gesto::Acionado(CONTINUAR_EM) => {
                    passagem.continuar_em(&mut janela, &laco);
                    0
                }
                Gesto::Acionado(CONFERIR) => {
                    passagem.conferir(&mut janela, &laco, &mut estado_bytes);
                    0
                }
                Gesto::Acionado(CONTINUAR_AQUI) => {
                    passagem.continuar_aqui(&mut janela, &mut estado_bytes);
                    0
                }
                Gesto::Acionado(c) if mascarar => escreverln!("formulario: acionado {}", c),
                Gesto::Acionado(c) => {
                    escreverln!("formulario: acionado {} [{}] [{}]", c, nome, sobrenome)
                }
                Gesto::Redesenhada if mascarar => escreverln!("formulario: agora"),
                Gesto::Redesenhada => {
                    escreverln!("formulario: agora [{}] [{}]", nome, sobrenome)
                }
                // Com a edição congelada o estado está a caminho de B, que o
                // esquece se o fluxo acaba antes do `TOMA`: fechar agora
                // perderia a atividade nos dois. A caixa de fechar espera o
                // `CONTINUADO`, o prazo ou o fim do fluxo; o `ENCERRAR` do
                // sistema continua valendo.
                Gesto::Fechar if passagem.congelada() => {
                    escreverln!("formulario: fechar espera o handoff")
                }
                Gesto::Fechar => {
                    escreverln!("formulario: fechado");
                    return CODIGO;
                }
                _ => 0,
            };
            if passagem.saindo().is_some() {
                break;
            }
        }
        if mexeu && passagem.saindo().is_none() {
            passagem.tempo(&mut janela, &mut estado_bytes);
        }
        if let Some(codigo) = passagem.saindo() {
            // A atividade continuou em outro Duke: o estado sai da memória, e o
            // processo sai com o código de quem soltou.
            esquecer_o_estado(&mut janela, &mut passagem);
            return codigo;
        }
    }
}
