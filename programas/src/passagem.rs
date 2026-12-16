//! A passagem de uma atividade para outro Duke, do lado da **janela** da
//! origem: o que a `conversa` e o `formulario` têm em comum no handoff
//! (`docs/HANDOFF.md`, incrementos 4 e 6).
//!
//! O [`Continuacao`] é a origem sem janela —
//! a máquina, os fluxos, os prazos —; a [`Passagem`] é o que o programa da
//! atividade faz com ela na janela dele:
//!
//! - guarda o handoff em curso e o texto da **situação** — o rótulo de quatro
//!   linhas que diz o código a digitar, o que se espera, a dúvida, o
//!   desfecho —, e o troca sem deixar o código antigo na janela;
//! - lê o nome do outro Duke do campo, e começa o handoff (**Continuar em**);
//! - leva a **Conferir**, a **Continuar aqui**, ao tempo e aos avisos do fluxo
//!   o que a origem pede de volta: a **fotografia** do estado — que só o
//!   programa sabe tirar — e a saída, depois do `CONTINUADO`.
//!
//! O programa tem de fazer só o que é da atividade: **congelar a edição** —
//! enquanto [`Passagem::congelada`] —, dar o estado de agora a cada pedido de
//! fotografia, e mostrar o que esperou durante o congelamento. Nada daqui
//! concede autoridade: cada passo é um pedido ao gate, pelo
//! [`Continuacao`], com o manifesto do
//! programa.
//!
//! O estado vai e volta em bytes, pelo `atual`: uma função que, com a janela,
//! devolve o estado codificado de **agora** — vazio se ele não se monta, e a
//! origem, que confere a fotografia, fica.

use alloc::string::String;
use alloc::vec::Vec;

use protocolo::handoff::{Atividade, para_a_tela, quebrar_em_linhas, zerar};
use toolkit::{Campo, Rotulo};

use crate::continuacao::{self, Continuacao, Efeito};
use crate::escreverln;
use crate::janela::Janela;
use crate::laco::Laco;
use crate::relogio::Despertador;

/// O estado de agora da atividade, em bytes, como o `ESTADO` o leva.
pub type Atual<'a> = &'a mut dyn FnMut(&mut Janela) -> Vec<u8>;

/// A origem do handoff de uma atividade, na janela dela.
pub struct Passagem {
    atividade: Atividade,
    /// O índice do rótulo da situação na árvore da janela.
    situacao_no: u32,
    /// O índice do campo do nome do outro Duke.
    nome_no: u32,
    /// O código de saída do programa quando a atividade continuou em outro Duke.
    codigo_da_saida: i64,
    /// O handoff em curso, ou o último, enquanto o texto dele está na janela.
    continuacao: Option<Continuacao>,
    /// O texto da situação na janela: o do handoff, ou o aviso que o começo
    /// dele não deixou passar.
    situacao: String,
    /// O código de saída, quando a origem soltou.
    saindo: Option<i64>,
    /// O temporizador do processo, no próximo prazo da origem.
    despertador: Despertador,
}

impl Passagem {
    /// A passagem da `atividade`, com a situação e o campo do nome nos
    /// índices dados da árvore, e o `codigo_da_saida` de quem soltou.
    pub fn nova(
        atividade: Atividade,
        situacao_no: u32,
        nome_no: u32,
        codigo_da_saida: i64,
    ) -> Passagem {
        Passagem {
            atividade,
            situacao_no,
            nome_no,
            codigo_da_saida,
            continuacao: None,
            situacao: String::new(),
            saindo: None,
            despertador: Despertador::novo(),
        }
    }

    /// Arma o temporizador do processo no próximo prazo da origem — o 90 s da
    /// `OFERTA`, o 40 s do `ESTADO` ou da `CONSULTA` —, ou o desarma sem
    /// prazo: o programa chama antes de dormir no laço, e o prazo vence sem
    /// esperar o acordar de outro. O evento só acorda ([`Passagem::tempo`] faz
    /// o que o prazo manda).
    pub fn armar_o_prazo(&mut self, laco: &Laco) {
        let (prazo, agora) = match self.continuacao.as_ref().filter(|h| !h.acabou()) {
            Some(h) => (h.proximo_prazo(), h.agora()),
            None => (None, 0),
        };
        self.despertador.ate(laco, prazo, agora);
    }

    /// O temporizador venceu — o evento `geracao` chegou.
    pub fn relogio_disparou(&mut self, geracao: u64) {
        self.despertador.disparou(geracao);
    }

    /// A edição está congelada: a atividade deu a fotografia e espera.
    pub fn congelada(&self) -> bool {
        self.continuacao
            .as_ref()
            .is_some_and(Continuacao::congelada)
    }

    /// Há um handoff em curso: que ainda não soltou nem ficou.
    pub fn em_curso(&self) -> bool {
        self.continuacao.as_ref().is_some_and(|h| !h.acabou())
    }

    /// O código de saída, se a origem soltou: o programa esquece o estado e
    /// sai com ele.
    pub fn saindo(&self) -> Option<i64> {
        self.saindo
    }

    /// `numero` é um fluxo do handoff em curso.
    pub fn e_do_fluxo(&self, numero: u64) -> bool {
        self.continuacao
            .as_ref()
            .is_some_and(|h| h.e_do_fluxo(numero))
    }

    /// Troca o texto da situação na janela. O que estava lá é sobrescrito
    /// antes — o código a digitar é segredo de um minuto — e o texto novo
    /// ocupa o lugar dele.
    pub fn dizer(&mut self, janela: &mut Janela, texto: &str) {
        // Sempre as mesmas linhas: a situação que muda de altura move o campo
        // e os botões debaixo dela.
        let mut texto = String::from(texto);
        while texto.matches('\n').count() + 1 < continuacao::LINHAS_DA_SITUACAO {
            texto.push('\n');
        }
        let texto = texto.as_str();
        let antigo = self.situacao.len();
        let apagar = " ".repeat(antigo);
        janela.com_widget::<Rotulo, _>(self.situacao_no, |r| r.definir_texto(&apagar));
        let mut velho = core::mem::take(&mut self.situacao).into_bytes();
        zerar(&mut velho);
        self.situacao = String::from(texto);
        janela.com_widget::<Rotulo, _>(self.situacao_no, |r| r.definir_texto(texto));
        janela.redesenhar();
    }

    /// Põe na janela o texto do handoff em curso.
    fn atualizar_situacao(&mut self, janela: &mut Janela) {
        let texto = self
            .continuacao
            .as_ref()
            .map_or_else(String::new, Continuacao::situacao);
        if self.situacao.trim_end_matches('\n') != texto {
            self.dizer(janela, &texto);
        }
    }

    /// O botão "Continuar em", ou o Enter no campo do nome.
    pub fn continuar_em(&mut self, janela: &mut Janela, laco: &Laco) {
        if self.em_curso() {
            // Um handoff de cada vez.
            return;
        }
        let nome = janela
            .com_widget::<Campo, _>(self.nome_no, |c| String::from(c.valor()))
            .unwrap_or_default();
        // O anterior, acabado, sai: o texto dele cede ao do novo.
        self.continuacao = None;
        match Continuacao::iniciar(nome.trim(), self.atividade, laco) {
            Ok(h) => {
                self.continuacao = Some(h);
                self.atualizar_situacao(janela);
            }
            Err(motivo) => {
                let _ = escreverln!("{}: nao continuei: {}", self.atividade.programa(), motivo);
                let aviso = quebrar_em_linhas(
                    &para_a_tela(&motivo),
                    continuacao::LARGURA,
                    continuacao::LINHAS_DA_SITUACAO,
                );
                self.dizer(janela, &aviso);
            }
        }
    }

    /// O botão "Conferir", na dúvida.
    pub fn conferir(&mut self, janela: &mut Janela, laco: &Laco, atual: Atual) {
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.conferir(laco);
        self.aplicar(janela, &mut h, efeitos, atual);
        self.continuacao = Some(h);
        self.atualizar_situacao(janela);
    }

    /// O botão "Continuar aqui": desiste antes do estado, e esquece o handoff
    /// na dúvida.
    pub fn continuar_aqui(&mut self, janela: &mut Janela, atual: Atual) {
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.ficar_aqui();
        self.aplicar(janela, &mut h, efeitos, atual);
        self.continuacao = Some(h);
        self.atualizar_situacao(janela);
    }

    /// O tempo passou: os prazos da origem. Só acorda a origem que ainda
    /// espera alguma coisa.
    pub fn tempo(&mut self, janela: &mut Janela, atual: Atual) {
        if !self.em_curso() {
            return;
        }
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.tempo();
        self.aplicar(janela, &mut h, efeitos, atual);
        self.continuacao = Some(h);
        self.atualizar_situacao(janela);
    }

    /// O aviso de um fluxo da origem.
    pub fn andar(&mut self, janela: &mut Janela, numero: u64, atual: Atual) {
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.andar(numero, || atual(janela));
        self.aplicar(janela, &mut h, efeitos, atual);
        self.continuacao = Some(h);
        self.atualizar_situacao(janela);
    }

    /// Faz o que a origem pediu ao programa: a fotografia, e a saída.
    fn aplicar(
        &mut self,
        janela: &mut Janela,
        h: &mut Continuacao,
        efeitos: Vec<Efeito>,
        atual: Atual,
    ) {
        let mut fila = efeitos;
        let mut i = 0;
        while i < fila.len() {
            match fila[i] {
                Efeito::Fotografar => {
                    // A edição já está congelada — a fase da origem —, e o
                    // estado de agora é o que B vai ter.
                    let mut estado = atual(janela);
                    let mais = h.fotografia(&estado);
                    zerar(&mut estado);
                    fila.extend(mais);
                }
                Efeito::Soltou => self.saindo = Some(self.codigo_da_saida),
                Efeito::Ficou | Efeito::Duvida => {}
            }
            i += 1;
        }
    }
}
