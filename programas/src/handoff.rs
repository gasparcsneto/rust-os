//! O handoff, do lado de quem acolhe: o laço do acolhedor da Pessoa — o
//! endpoint, a janela da pergunta e os fluxos — sobre a máquina pura de
//! [`protocolo::handoff`].
//!
//! É o runtime do programa `acolhedor` (`programas/src/bin/acolhedor.rs`), no
//! desenho de `docs/HANDOFF.md`: o programa da Pessoa em B que oferece
//! `handoff.continuar` e `handoff.retomar`, aceita o fluxo de A, pergunta à
//! Pessoa, lança o programa da atividade e entrega o estado a ele. A decisão
//! de cada passo é da máquina ([`protocolo::handoff::Acolhedor`]); este
//! módulo faz o que ela manda — escreve nos fluxos, mostra a pergunta,
//! lança — e lhe diz o que aconteceu.
//!
//! # O que este módulo é, e o que não é
//!
//! - **Não é autoridade.** Cada operação daqui — oferecer, aceitar, ler,
//!   escrever, lançar — é um pedido ao gate de B, com a autoridade da
//!   Pessoa que lançou o acolhedor e o manifesto dele. Nada viaja com o
//!   handoff além do estado, e o estado é lido como entrada não confiável.
//! - **A tabela do lançamento só restringe.** [`caminho`] diz, para cada
//!   atividade, o programa da imagem de B que se lança: o caminho nunca vem
//!   de uma mensagem, e o `process.run` sobre ele ainda é decidido pelo gate,
//!   no ponto sem volta da troca de imagem.
//! - **O pedido remoto não lança nada.** A `OFERTA` só põe uma pergunta na
//!   tela; o lançamento é efeito do aceite da Pessoa, que a máquina só
//!   produz depois do `ESTADO` conferido. E, enquanto a fonte do código do
//!   aceite não existe (abaixo), nenhum aceite acontece: a atividade fica em
//!   A.
//!
//! # A fonte do código do aceite espera a DH-4
//!
//! A pergunta mostra a atividade, o nome do dispositivo e o campo do código,
//! e termina na recusa da Pessoa — o botão Recusar ou a caixa de fechar,
//! pelo ponteiro — ou no prazo. **De onde vem o código** que a Pessoa digita
//! em B é a decisão DH-4 \[C\], do dono (as quatro alternativas estão em
//! `docs/HANDOFF.md`, "A decisão que espera"): é uma função só, no programa,
//! e hoje ela não aceita nunca. Aqui não há tecla que monte código, entrega
//! de remetente nulo que o leia, nem console: [`Acolhedor::digitou`] só é
//! chamado com o código que essa função der, e ela não dá. O `TECLA` e a
//! `ACAO` da janela são ignorados — a `ACAO` de um agente nem aceita, nem
//! recusa, nem fecha.
//!
//! # O que fica no log
//!
//! O id (os 8 primeiros dígitos), a atividade, o tipo e o tamanho de cada
//! mensagem. Nunca o texto do estado, nem o código, nem texto de A — nem o
//! motivo que A pôs no `fechar` do fluxo, que o kernel devolve como
//! `par: <texto>` e o log reduz a `par`.
//!
//! # Os prazos
//!
//! Antes de cada mensagem e de cada evento, o laço lê o relógio
//! (`system.uptime`, que pede `time.read`) e deixa a máquina vencer o que
//! passou do prazo. E o prazo não espera mais o acordar de outro: antes de
//! dormir no laço, o acolhedor arma o temporizador do processo (`time.wake`,
//! a HO-D1, também `time.read`) no prazo mais próximo que a máquina tem
//! pendente — a pergunta de 60 s, o `ESTADO` de 30 s, o `PEDIR` e o `ASSUMI`
//! de 10 s —, e o kernel o acorda com um evento
//! [`Acontecimento::Relogio`] quando vence; sem prazo pendente, desarma. O
//! evento só acorda: a máquina vence o prazo pela leitura do relógio, como
//! sempre, e um temporizador que não se arma — o gate, o teto — deixa o
//! acolhedor como era, acordando por evento. O fluxo tem a inatividade dele
//! (120 s), no kernel.
//!
//! # O filho
//!
//! O lançamento é `bifurcar` e `executar` o caminho da tabela, e o filho não
//! faz mais nada: o canal de eventos e a superfície continuam do fio do
//! acolhedor, e o `executar` não leva nenhum fluxo dele. O retomado começa
//! sem nada do acolhedor, e pede o estado por um fluxo novo de
//! `handoff.retomar`. O acolhedor não espera o filho (`esperar` bloqueia, e
//! o laço não pode): um retomado que sai fica zumbi até o acolhedor sair.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use protocolo::handoff::{self as proto, Atividade, Codigo, Continuar, MAIOR_CORPO, Saida};
use toolkit::{Botao, Coluna, Interface, Rotulo};

use crate::escreverln;
use crate::fluxo::{self, EscritaPendente, Fluxo, Origem};
use crate::janela::{Gesto, Janela};
use crate::laco::{Acontecimento, Laco, Prontidao, numero_do_id};
use crate::quadro::{self, Entrada, FalhaDoQuadro, Lido};
use crate::relogio::Despertador;
use crate::{malha, nativo, sistema};
use protocolo::usuario::evento::{BOTAO_ESQUERDO, Evento, tipo};

/// A intenção do fluxo entre A e B.
pub const CONTINUAR: &str = "handoff.continuar";

/// A intenção do fluxo local entre o acolhedor e o retomado.
pub const RETOMAR: &str = "handoff.retomar";

/// O código de saída do acolhedor no fim pedido.
pub const CODIGO: i64 = 105;

/// O que o botão da pergunta aciona.
const RECUSAR: u32 = 1;

/// A base dos identificadores da janela na árvore.
const BASE: i64 = 5000;

/// Os índices dos rótulos na árvore da pergunta: a coluna é 0, o título 1, e
/// os outros em seguida.
const CODIGO_NA_JANELA: u32 = 5;
const TENTATIVAS_NA_JANELA: u32 = 6;

/// O que o campo do código mostra enquanto nenhum dígito entrou.
const CAMPO_VAZIO: &str = "______";

/// Quantos caracteres do nome do dispositivo a pergunta mostra: o
/// `dispositivo:` (12) e o maior nome que o registro aceita (32,
/// `politica::arquivo::MAIOR_NOME`) — o nome inteiro, sempre. Um corte
/// faria dois dispositivos que só diferem no fim aparecerem iguais.
const MAIOR_NOME: usize = 12 + 32;

/// O programa de cada atividade, no disco dos programas — a tabela fechada
/// do lançamento. Ela só restringe: o acolhedor lança o que está aqui, e o
/// que está aqui ainda passa pelo gate (`process.run`).
#[cfg(target_arch = "x86_64")]
const CONVERSA: &str = "/programas/x86_64/conversa";
#[cfg(target_arch = "aarch64")]
const CONVERSA: &str = "/programas/aarch64/conversa";
#[cfg(target_arch = "x86_64")]
const FORMULARIO: &str = "/programas/x86_64/formulario";
#[cfg(target_arch = "aarch64")]
const FORMULARIO: &str = "/programas/aarch64/formulario";

/// O caminho do programa da `atividade`: a tabela do lançamento.
pub const fn caminho(atividade: Atividade) -> &'static str {
    match atividade {
        Atividade::Conversa => CONVERSA,
        Atividade::Formulario => FORMULARIO,
    }
}

/// Lança o programa da `atividade`: `bifurcar` e `executar` o caminho da
/// tabela, no filho, que só troca de imagem ou sai com o erro da troca. O
/// pai não espera: o que ele sabe do filho é o `PEDIR` que o retomado manda.
pub fn lancar(atividade: Atividade) -> Result<(), i64> {
    match sistema::bifurcar() {
        0 => {
            // O filho: nada do acolhedor — nem uma linha de log, nem um
            // fluxo —, só a troca de imagem.
            let erro = sistema::executar(caminho(atividade));
            sistema::sair(erro)
        }
        filho if filho > 0 => Ok(()),
        erro => Err(erro),
    }
}

/// A atividade do programa que abriu um fluxo local: a da tabela cujo nome é
/// o do programa que o kernel conferiu, e **sem** editor — o código da
/// imagem do disco dos programas, e não um selado de fora. Qualquer outro,
/// ou um dispositivo, não é o retomado.
pub fn atividade_de(origem: &Origem) -> Option<Atividade> {
    if origem.dispositivo.is_some() || origem.publisher.is_some() {
        return None;
    }
    let (nome, _) = origem.programa.as_ref()?;
    [Atividade::Conversa, Atividade::Formulario]
        .into_iter()
        .find(|a| a.programa() == nome)
}

/// O nome de um dispositivo como a pergunta o mostra: só letras, dígitos e
/// os sinais ASCII — o resto vira `?` —, até 44 caracteres (o `MAIOR_NOME`
/// daqui). É o nome que o registro de B dá a A, e não texto de A; mesmo
/// assim, nada que o registro tenha vai à tela como veio.
pub fn nome_para_a_tela(nome: &str) -> String {
    nome.chars()
        .take(MAIOR_NOME)
        .map(|c| {
            if c.is_ascii_graphic() || c.is_alphanumeric() {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// O motivo do fim de um fluxo como o log o diz. O kernel guarda o motivo
/// que o par mandou no `fechar` como `par: <texto>` — texto de A, até 40
/// caracteres —; o log diz só `par`, e o resto, que é do kernel, como veio.
fn sem_o_par(motivo: &str) -> &str {
    match motivo.find("par:") {
        Some(i) => &motivo[..i + 3],
        None => motivo,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dominio {
    Continuar,
    Retomar,
}

/// Um fluxo aceito: o de A, ou o local do retomado.
struct Ponta {
    f: Fluxo,
    dominio: Dominio,
    saida: EscritaPendente,
    entrada: Entrada,
    /// Em `handoff.continuar`: o nome do dispositivo que abriu, pronto para
    /// a tela.
    de: String,
    /// Em `handoff.retomar`: a atividade do programa que abriu, se ele é o
    /// da tabela, da imagem e sem editor.
    quem: Option<Atividade>,
}

/// O acolhedor: o canal de eventos, os dois endpoints, a máquina, os fluxos
/// aceitos e a janela da pergunta.
pub struct Acolhedor {
    laco: Laco,
    continuar: String,
    retomar: String,
    n_continuar: u64,
    n_retomar: u64,
    maquina: proto::Acolhedor,
    pontas: BTreeMap<u64, Ponta>,
    janela: Option<Janela>,
    /// O último relógio lido, em milissegundos: o tempo não anda para trás.
    agora: u64,
    /// Os botões do ponteiro no último evento.
    botoes: i64,
    /// O temporizador do processo, no prazo mais próximo da máquina.
    despertador: Despertador,
}

impl Acolhedor {
    /// Escuta o canal, oferece as duas intenções — com o aviso — e lê o
    /// relógio. O erro é o código de saída do programa.
    pub fn novo() -> Result<Acolhedor, i64> {
        let laco = match Laco::novo() {
            Ok(l) => l,
            Err(e) => {
                let _ = escreverln!("acolhedor: escutar devolveu {}", e);
                return Err(1);
            }
        };
        let continuar = match malha::oferecer_avisando(CONTINUAR, &laco) {
            Ok(e) => e,
            Err(f) => {
                let _ = escreverln!("acolhedor: oferecer {} {}", CONTINUAR, f.codigo());
                return Err(2);
            }
        };
        let retomar = match malha::oferecer_avisando(RETOMAR, &laco) {
            Ok(e) => e,
            Err(f) => {
                let _ = escreverln!("acolhedor: oferecer {} {}", RETOMAR, f.codigo());
                return Err(3);
            }
        };
        let (Some(n_continuar), Some(n_retomar)) =
            (numero_do_id(&continuar), numero_do_id(&retomar))
        else {
            let _ = escreverln!("acolhedor: o endpoint nao tem numero");
            return Err(4);
        };
        // Sem relógio os prazos não valem, e quem pergunta sem prazo não
        // pergunta.
        let agora = nativo::uptime_ms();
        if agora == 0 {
            let _ = escreverln!("acolhedor: sem relogio");
            return Err(5);
        }
        Ok(Acolhedor {
            laco,
            continuar,
            retomar,
            n_continuar,
            n_retomar,
            maquina: proto::Acolhedor::novo(),
            pontas: BTreeMap::new(),
            janela: None,
            agora,
            botoes: 0,
            despertador: Despertador::novo(),
        })
    }

    /// A linha de log que diz que o acolhedor está de pé: os dois endpoints
    /// e o canal.
    pub fn pronto(&self) {
        let _ = escreverln!(
            "acolhedor: pronto {} {} {}",
            self.continuar,
            self.retomar,
            self.laco.nome()
        );
    }

    /// Espera os acontecimentos — o único lugar em que o processo dorme —,
    /// com o temporizador no prazo mais próximo da máquina: o que vence acorda
    /// o laço, e não espera o acordar de outro.
    pub fn esperar(&mut self) -> Result<Vec<Acontecimento>, i64> {
        self.despertador
            .ate(&self.laco, self.maquina.proximo_prazo(), self.agora);
        self.laco.esperar()
    }

    /// Se a pergunta está na tela.
    pub fn perguntando(&self) -> bool {
        self.janela.is_some()
    }

    /// O código que a Pessoa digitou em B, da fonte que a DH-4 decidir: o
    /// `ACEITO`. A máquina só o aceita com uma pergunta aberta.
    pub fn digitou(&mut self, codigo: Codigo) {
        let agora = self.relogio();
        let s = self.maquina.digitou(codigo, agora);
        self.executar(None, s);
    }

    /// Um acontecimento do laço. `Some(código)` é o fim do programa.
    pub fn acontecer(&mut self, a: Acontecimento) -> Option<i64> {
        self.passar_o_tempo();
        match a {
            Acontecimento::Endpoint { numero, prontidao } => self.endpoint(numero, prontidao),
            Acontecimento::Fluxo { numero, .. } => self.andar(numero),
            // O prazo venceu: o tempo já passou, no começo desta função — a
            // máquina venceu o que passou —, e o temporizador desse
            // armamento acabou.
            Acontecimento::Relogio { geracao } => self.despertador.disparou(geracao),
            Acontecimento::Evento(e) => return self.evento(e),
        }
        None
    }

    /// O relógio de agora, sem andar para trás.
    fn relogio(&mut self) -> u64 {
        let t = nativo::uptime_ms();
        if t > self.agora {
            self.agora = t;
        }
        self.agora
    }

    /// Lê o relógio e deixa a máquina vencer o que passou do prazo.
    fn passar_o_tempo(&mut self) {
        let agora = self.relogio();
        let s = self.maquina.tempo(agora);
        self.executar(None, s);
    }

    /// O aviso de um endpoint: descarta as entregas, que o acolhedor não usa
    /// — ele não declara `fabric.send` e não lê entrega —, e aceita os
    /// pedidos de fluxo, com o aviso da ponta aceita no laço.
    fn endpoint(&mut self, numero: u64, prontidao: Prontidao) {
        let (endpoint, dominio) = if numero == self.n_continuar {
            (self.continuar.clone(), Dominio::Continuar)
        } else if numero == self.n_retomar {
            (self.retomar.clone(), Dominio::Retomar)
        } else {
            return;
        };
        if prontidao.entrega() {
            let _ = malha::descartar_entregas(&endpoint);
        }
        while let Ok(Some((f, origem))) = fluxo::aceitar_avisando(&endpoint, &self.laco) {
            self.aceito(dominio, f, origem);
        }
    }

    /// Guarda o fluxo aceito, ou o larga: em `handoff.continuar` só um
    /// dispositivo — outro Duke, pela relação — abre o handoff; em
    /// `handoff.retomar`, quem abre é conferido na hora das mensagens.
    fn aceito(&mut self, dominio: Dominio, f: Fluxo, origem: Origem) {
        let Some(n) = f.numero() else {
            let _ = f.fechar();
            return;
        };
        let (de, quem) = match dominio {
            Dominio::Continuar => {
                let Some(d) = &origem.dispositivo else {
                    // Fecha primeiro e diz depois: quem lê o log vê o fluxo
                    // já fechado.
                    let _ = f.fechar();
                    let _ = escreverln!("acolhedor: {} sem dispositivo, fechado", n);
                    return;
                };
                (nome_para_a_tela(d), None)
            }
            Dominio::Retomar => (String::new(), atividade_de(&origem)),
        };
        let _ = escreverln!("acolhedor: aceitei {} de {}", n, origem.descrever());
        self.pontas.insert(
            n,
            Ponta {
                f,
                dominio,
                saida: EscritaPendente::nova(),
                entrada: Entrada::nova(MAIOR_CORPO),
                de,
                quem,
            },
        );
    }

    /// O aviso de um fluxo: escoa o que esperava, lê as mensagens inteiras e
    /// as dá à máquina, uma a uma, depois de deixar o tempo passar.
    fn andar(&mut self, numero: u64) {
        let Some(p) = self.pontas.get_mut(&numero) else {
            return;
        };
        if p.saida.escoar(&p.f).is_err() {
            return self.perdeu(numero);
        }
        let mut chegou = Vec::new();
        let fim = loop {
            match p.entrada.ler(&p.f) {
                Ok(Lido::Mensagem(m)) => chegou.push(m),
                Ok(Lido::Falta) => break false,
                Ok(Lido::Fim) => {
                    let _ = escreverln!("acolhedor: fluxo {} fim do sentido", numero);
                    break true;
                }
                Err(e) => {
                    // O motivo é o do kernel ou do quadro — e, do `fechar`
                    // de A, só que veio do par: o texto dele não vai ao log.
                    let _ = match e {
                        FalhaDoQuadro::Fluxo(f) => escreverln!(
                            "acolhedor: fluxo {} {} {}",
                            numero,
                            f.codigo(),
                            sem_o_par(f.motivo())
                        ),
                        FalhaDoQuadro::Quadro(q) => {
                            escreverln!("acolhedor: fluxo {} quadro {:?}", numero, q)
                        }
                    };
                    break true;
                }
            }
        };
        for m in chegou {
            if !self.pontas.contains_key(&numero) {
                break;
            }
            self.passar_o_tempo();
            self.mensagem(numero, &m);
        }
        if fim && self.pontas.contains_key(&numero) {
            self.perdeu(numero);
        }
    }

    /// Uma mensagem inteira no fluxo `numero`, para a máquina do domínio
    /// dele.
    fn mensagem(&mut self, numero: u64, corpo: &[u8]) {
        let Some(p) = self.pontas.get(&numero) else {
            return;
        };
        let (dominio, quem) = (p.dominio, p.quem);
        let _ = escreverln!(
            "acolhedor: recebi {} tipo {} tamanho {}",
            numero,
            corpo.first().copied().unwrap_or(0),
            corpo.len()
        );
        let agora = self.agora;
        let s = match dominio {
            Dominio::Continuar => self.maquina.chegou(numero, corpo, agora),
            Dominio::Retomar => self.maquina.pediu(numero, quem, corpo, agora),
        };
        self.executar(Some(numero), s);
    }

    /// O fluxo `numero` acabou, ou deu erro: fecha, esquece, e diz à máquina.
    fn perdeu(&mut self, numero: u64) {
        let s = self.tirar(numero);
        self.executar(None, s);
    }

    /// Tira o fluxo da tabela e o fecha; o que a máquina faz com o fim dele.
    fn tirar(&mut self, numero: u64) -> Vec<Saida> {
        let Some(p) = self.pontas.remove(&numero) else {
            return Vec::new();
        };
        let dominio = p.dominio;
        let _ = p.f.fechar();
        let _ = escreverln!("acolhedor: fluxo {} acabou", numero);
        match dominio {
            Dominio::Continuar => self.maquina.fim(numero),
            Dominio::Retomar => self.maquina.fim_local(numero),
        }
    }

    /// Um evento do canal: o ponteiro — o clique da Pessoa no botão ou na
    /// caixa de fechar —, o foco que sai, o fim pedido. A tecla, a ação da
    /// árvore e o resto **não** são lidos: nem aceitam, nem recusam, nem
    /// fecham — a fonte do código espera a DH-4.
    fn evento(&mut self, e: Evento) -> Option<i64> {
        match e.tipo {
            tipo::PONTEIRO => {
                let apertou = e.c & BOTAO_ESQUERDO != 0 && self.botoes & BOTAO_ESQUERDO == 0;
                self.botoes = e.c;
                if !apertou {
                    return None;
                }
                let gesto = match self.janela.as_mut() {
                    Some(j) => {
                        // O aperto trouxe o foco — o kernel o dá.
                        j.focar(true);
                        j.apertar_em(e.a, e.b)
                    }
                    None => Gesto::Nada,
                };
                if matches!(gesto, Gesto::Acionado(RECUSAR) | Gesto::Fechar) {
                    let agora = self.agora;
                    let s = self.maquina.recusar(agora);
                    self.executar(None, s);
                }
                None
            }
            tipo::FOCO_PERDIDO => {
                if let Some(j) = self.janela.as_mut() {
                    j.focar(false);
                }
                None
            }
            tipo::ENCERRAR => {
                let _ = escreverln!("acolhedor: encerrado");
                Some(CODIGO)
            }
            _ => None,
        }
    }

    /// Faz o que a máquina mandou, na ordem; o que o fazer produz — o
    /// lançamento que não deu, a pergunta que não se mostrou — entra no fim
    /// da fila. `contexto` é o fluxo cuja mensagem produziu `saidas`.
    fn executar(&mut self, contexto: Option<u64>, saidas: Vec<Saida>) {
        let mut fila: VecDeque<Saida> = saidas.into();
        while let Some(s) = fila.pop_front() {
            match s {
                Saida::Mandar(f, m) => {
                    if let Continuar::Recusado { id, motivo } = &m {
                        let _ = escreverln!("acolhedor: recusei {} motivo {}", id, *motivo as u8);
                    }
                    if let Continuar::Aceito { id, .. } = &m {
                        // O código não vai ao log, nem o `Debug` o mostra.
                        let _ = escreverln!("acolhedor: aceito {}", id);
                    }
                    if let Continuar::Continuado { id } = &m {
                        let _ = escreverln!("acolhedor: continuado {}", id);
                    }
                    let corpo = m.codificar();
                    fila.extend(self.mandar(f, corpo));
                }
                Saida::Responder(l, m) => {
                    let corpo = m.codificar();
                    fila.extend(self.mandar(l, corpo));
                }
                Saida::Fechar(f) => {
                    if let Some(mut p) = self.pontas.remove(&f) {
                        let _ = p.saida.escoar(&p.f);
                        let _ = p.f.fechar();
                    }
                }
                Saida::Perguntar {
                    atividade,
                    restantes,
                } => {
                    if !self.perguntar(contexto, atividade, restantes) {
                        let agora = self.agora;
                        fila.extend(self.maquina.recusar(agora));
                    }
                }
                Saida::TirarPergunta => self.janela = None,
                Saida::Lancar(atividade) => {
                    if let Some((id, _, _)) = self.maquina.em_curso() {
                        let _ = escreverln!("acolhedor: lancei {} {}", id, atividade.programa());
                    }
                    if let Err(e) = lancar(atividade) {
                        let _ = escreverln!("acolhedor: lancar devolveu {}", e);
                        let agora = self.agora;
                        fila.extend(self.maquina.nao_lancou(agora));
                    }
                }
                Saida::Continuou(id) => {
                    let _ = escreverln!("acolhedor: continuou {}", id);
                }
                Saida::Protocolo(f) => {
                    let _ = escreverln!("acolhedor: protocolo no fluxo {}", f);
                }
            }
        }
    }

    /// Escreve a mensagem `corpo` no fluxo `f`. Se o fluxo não aceita mais,
    /// ele acaba, e o que a máquina faz com isso volta.
    fn mandar(&mut self, f: u64, corpo: Result<Vec<u8>, proto::Erro>) -> Vec<Saida> {
        let Some(p) = self.pontas.get_mut(&f) else {
            return Vec::new();
        };
        let ok = match corpo {
            Ok(c) => quadro::juntar(&mut p.saida, &c).is_ok() && p.saida.escoar(&p.f).is_ok(),
            Err(_) => false,
        };
        if ok { Vec::new() } else { self.tirar(f) }
    }

    /// Mostra a pergunta — a atividade, o nome do dispositivo, o campo do
    /// código e as tentativas — ou a atualiza. `false` se a janela não
    /// abriu: sem como perguntar, a Pessoa não aceitou.
    fn perguntar(&mut self, contexto: Option<u64>, atividade: Atividade, restantes: u8) -> bool {
        if let Some(id) = self.maquina.em_curso().map(|(id, _, _)| id) {
            let _ = escreverln!(
                "acolhedor: pergunta {} {} restam {}",
                id,
                atividade.programa(),
                restantes
            );
        }
        let tentativas = format!("tentativas: {restantes}");
        if let Some(j) = self.janela.as_mut() {
            j.com_widget::<Rotulo, _>(CODIGO_NA_JANELA, |r| r.definir_texto(CAMPO_VAZIO));
            j.com_widget::<Rotulo, _>(TENTATIVAS_NA_JANELA, |r| r.definir_texto(&tentativas));
            j.redesenhar();
            return true;
        }
        let de = contexto
            .and_then(|n| self.pontas.get(&n))
            .map(|p| p.de.clone())
            .unwrap_or_default();
        let coluna = Coluna::nova()
            .recuo(aparencia::medidas::RECUO_DO_CONTEUDO)
            .espaco(aparencia::medidas::ESPACO_DO_CONTEUDO)
            .fundo(aparencia::uso::FUNDO_DO_CONTEUDO.argb())
            .com(Rotulo::novo("titulo", "Continuar aqui"))
            .com(Rotulo::novo(
                "atividade",
                &format!("continuar a {}", atividade.programa()),
            ))
            .com(Rotulo::novo("de", &format!("vinda de {de}")))
            .com(Rotulo::novo(
                "instrucao",
                "digite o codigo que aparece no outro Duke",
            ))
            .com(Rotulo::novo("codigo", CAMPO_VAZIO))
            .com(Rotulo::novo("tentativas", &tentativas))
            .com(Botao::novo("Recusar", RECUSAR));
        let mut janela =
            match Janela::com_interface("Continuar aqui", Interface::nova(coluna), BASE, 90, 70) {
                Ok(j) => j,
                Err(e) => {
                    let _ = escreverln!("acolhedor: sem janela: {}", e);
                    return false;
                }
            };
        // Sem o foco na abertura: a Pessoa clica na janela, e o que ela
        // digita noutra janela não é tomado (DT-1, 2(f)). O acolhedor não
        // declara `system.listen`, e não o pede.
        if janela.superficie().entrada(self.laco.descritor()).is_err() || janela.mostrar().is_err()
        {
            let _ = escreverln!("acolhedor: a janela nao abriu");
            return false;
        }
        self.janela = Some(janela);
        true
    }
}
