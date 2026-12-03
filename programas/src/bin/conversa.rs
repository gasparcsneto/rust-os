//! A conversa: uma janela e um fluxo nos dois sentidos no mesmo laço — o
//! exemplo do SDK da janela e do fluxo.
//!
//! Duas conversas da mesma Pessoa — neste Duke, ou uma em cada, pelo
//! enlace — trocam linhas de texto. A janela tem as últimas [`LINHAS`]
//! linhas, um campo e o botão "Enviar"; o texto digitado vai pelo fluxo,
//! em mensagens do [`programas::quadro`], e o que chega aparece na janela.
//! A entrada da janela e os avisos do fluxo e do endpoint chegam no mesmo
//! canal: o processo dorme num lugar só, e nem a tecla espera o fluxo, nem
//! o fluxo espera a tecla.
//!
//! - **Começar**: escuta o laço, oferece [`INTENCAO`] com o aviso, abre a
//!   janela com a entrada no laço e diz `conversa: pronta <endpoint>
//!   <canal>`.
//! - **A primeira mensagem** acha a outra conversa — a descoberta, aqui, ou
//!   no dispositivo que [`PAR`] diz, se esse arquivo existe — e abre o
//!   fluxo; a outra aceita pelo aviso `PEDIDO`. Se as duas abrirem ao mesmo
//!   tempo, fica o fluxo aberto pela de endpoint maior: as duas fazem a
//!   mesma conta com os mesmos dois endpoints, e o outro fluxo é fechado.
//! - **Mandar**: o Enter no campo, ou o botão. O que não coube espera o
//!   `GRAVAVEL`, e a janela segue.
//! - **Receber**: cada mensagem inteira vira uma linha; `conversa: recebi
//!   <texto>`.
//!
//! O texto é entrada não confiável: a mensagem tem o teto de quem lê
//! ([`MAIOR_MENSAGEM`]), e só o que é texto aparece — sem os caracteres de
//! controle, nem os de direção e de largura zero, que viram `?`
//! ([`protocolo::handoff::para_a_tela`]). O `ENCERRAR` no canal, ou a caixa
//! de fechar, encerra com [`CODIGO`] — a caixa, não com a edição congelada
//! (abaixo).
//!
//! # Continuar em outro Duke (o handoff, `docs/HANDOFF.md`)
//!
//! A conversa é a **origem** e o **retomado** do handoff:
//!
//! - **O botão "Continuar em"** — ou o Enter no campo do nome — faz do nome que
//!   a Pessoa digitou, o que ela deu ao outro Duke no pareamento, o
//!   `dispositivo:<nome>`: o programa procura o acolhedor dele, abre o fluxo,
//!   tira o código do `random.read` e o **mostra na janela** — "digite 482913
//!   no `<nome>`". A Pessoa o digita no teclado do outro Duke, na pergunta do
//!   acolhedor; o código **não vai em mensagem nenhuma** daqui. Enquanto espera,
//!   ela continua editando.
//! - **A edição congelada**: com o código certo, a conversa tira a fotografia
//!   do estado — as linhas e o rascunho — e **congela** a edição até o
//!   `CONTINUADO`, o prazo ou o fim do fluxo: nem a tecla, nem o `set_value`
//!   ou o `cancel` de um agente, nem uma linha que chega a mudam; o que chega
//!   espera, e aparece quando a edição volta. A tecla ignorada ainda acorda
//!   os prazos, e a caixa de fechar espera: o estado está a caminho de B, que
//!   o esquece se o fluxo acaba antes do `TOMA`.
//! - **A dúvida**: o `CONTINUADO` que não veio deixa a atividade aqui, e a
//!   janela diz "nao sei se continuou": **Conferir** pergunta ao mesmo
//!   acolhedor, e **Continuar aqui** esquece o handoff. Antes do estado, o
//!   mesmo botão desiste.
//! - **Soltar**: só com o `CONTINUADO` do handoff — ou, na dúvida, da
//!   conferência, se nada mudou aqui desde a fotografia — a janela fecha e o
//!   processo sai com [`CODIGO_CONTINUADA`], depois de esquecer o estado.
//! - **O retomado**: no começo, antes da janela, a conversa pergunta ao
//!   acolhedor local se há um estado para ela (`handoff.retomar`). Se há, confere
//!   como entrada não confiável, mostra e diz `ASSUMI`; senão, ou com qualquer
//!   erro, começa vazia, como sempre.
//!
//! Nada daqui concede autoridade: cada passo é um pedido ao gate, com o
//! manifesto abaixo — o `random.read` do código e do id, e o `system.read` do
//! relógio dos prazos —, e a conferência do acolhedor, e o que vale em B, são
//! do gate e da Pessoa de lá.

#![no_std]
#![no_main]

extern crate alloc;

programas::manifesto!(
    "conversa",
    "fabric.offer",
    "fabric.send",
    "fabric.stream",
    "fabric.remote",
    "fs.read",
    "random.read",
    "system.read"
);

use alloc::string::String;
use alloc::vec::Vec;
use programas::continuacao::{self, Continuacao, Efeito};
use programas::escreverln;
use programas::fluxo::{self, EscritaPendente, Fluxo};
use programas::janela::{Gesto, Janela};
use programas::laco::{Acontecimento, Laco};
use programas::quadro::{self, Entrada, Lido};
use programas::{malha, sistema};
use protocolo::handoff::{
    Atividade, Estado, LINHAS as LINHAS_DO_ESTADO, ajustar, para_a_tela, quebrar_em_linhas, zerar,
};
use protocolo::usuario::evento::{BOTAO_ESQUERDO, Evento, acao, tipo};
use toolkit::{Botao, Campo, Coluna, Interface, Rotulo, Widget};

/// A intenção que a conversa oferece e procura — uma das de exemplo da
/// política padrão.
const INTENCAO: &str = "imagem.compartilhar";

/// O nome que o manifesto diz, pelo qual a descoberta acha a outra.
const NOME: &str = "conversa";

/// O arquivo que diz o dispositivo da outra conversa, se ela é de outro
/// Duke: `dispositivo:<nome>`.
const PAR: &str = "/armazem/compartilhado/conversa/par";

/// Quantas linhas a janela mostra.
const LINHAS: usize = 6;

/// A maior mensagem que esta conversa aceita.
const MAIOR_MENSAGEM: usize = 512;

/// O que o campo e o botão respondem.
const ENVIAR: u32 = 1;

/// O que o campo do nome e o botão "Continuar em" respondem, e os botões da
/// dúvida.
const CONTINUAR_EM: u32 = 2;
const CONFERIR: u32 = 3;
const CONTINUAR_AQUI: u32 = 4;

/// A base dos identificadores da janela na árvore.
const BASE: i64 = 3000;

/// O código de saída no fim.
const CODIGO: i64 = 59;

/// O código de saída de quem soltou: a atividade continuou em outro Duke.
const CODIGO_CONTINUADA: i64 = 60;

/// Os índices na árvore: a coluna é 0, o título 1, as linhas a seguir, e
/// depois o campo e o botão.
const PRIMEIRA_LINHA: u32 = 2;
const CAMPO: u32 = PRIMEIRA_LINHA + LINHAS as u32;
/// E, depois do botão "Enviar" (`CAMPO + 1`): a situação do handoff, o campo
/// do nome do outro Duke, e os botões "Continuar em", "Conferir" e "Continuar
/// aqui".
const SITUACAO: u32 = CAMPO + 2;
const NOME_DO_PAR: u32 = CAMPO + 3;

/// O texto inicial da situação: as linhas que ela pode ter, para a janela
/// nascer do tamanho dela.
const SITUACAO_VAZIA: &str = "\n\n\n";

/// O fluxo da conversa, e onde ele está.
struct Ligacao {
    f: Fluxo,
    saida: EscritaPendente,
    entrada: Entrada,
    /// O endpoint da outra conversa, quando foi esta que abriu: o
    /// desempate de quando as duas abrem ao mesmo tempo.
    par: Option<String>,
    /// O fluxo já abriu: o aceito, sempre; o aberto daqui, no primeiro
    /// aviso — o da abertura. Antes dele o fluxo está pedido, e escrever
    /// seria recusado: o que se manda espera na saída.
    aberta: bool,
}

/// As linhas da janela são as do estado: as mesmas seis.
const _: () = assert!(LINHAS == LINHAS_DO_ESTADO);

struct Conversa {
    laco: Laco,
    janela: Janela,
    endpoint: String,
    ligacao: Option<Ligacao>,
    /// As últimas linhas, já ajustadas — sem controle, sem direção, no teto:
    /// o que a janela mostra e o que a fotografia leva.
    linhas: Vec<String>,
    /// O handoff em curso, ou o último, enquanto o texto dele está na janela.
    continuacao: Option<Continuacao>,
    /// O texto da situação na janela: o do handoff, ou o aviso que o começo
    /// dele não deixou passar.
    situacao: String,
    /// As linhas que chegaram com a edição congelada, esperando.
    em_espera: Vec<String>,
    /// O código de saída, quando a origem soltou.
    saindo: Option<i64>,
}

impl Conversa {
    /// Põe `texto` no fim da janela — com a edição congelada, ele espera.
    fn mostrar(&mut self, texto: &str) {
        let linha = ajustar(&para_a_tela(texto));
        if self.congelada() {
            if self.em_espera.len() == LINHAS {
                self.em_espera.remove(0);
            }
            self.em_espera.push(linha);
            return;
        }
        self.acrescentar(linha);
    }

    /// Acrescenta `linha`, já ajustada, e pinta.
    fn acrescentar(&mut self, linha: String) {
        if self.linhas.len() == LINHAS {
            self.linhas.remove(0);
        }
        self.linhas.push(linha);
        self.pintar();
    }

    /// Pinta as linhas na janela.
    fn pintar(&mut self) {
        for i in 0..LINHAS {
            let indice = PRIMEIRA_LINHA + i as u32;
            let l = self.linhas.get(i).map_or("", String::as_str);
            self.janela
                .com_widget::<Rotulo, _>(indice, |r| r.definir_texto(l));
        }
        self.janela.redesenhar();
    }

    /// A edição está congelada: a conversa deu a fotografia e espera.
    fn congelada(&self) -> bool {
        self.continuacao
            .as_ref()
            .is_some_and(Continuacao::congelada)
    }

    /// O texto do campo da mensagem, como o estado o leva: ajustado.
    fn rascunho(&mut self) -> String {
        let texto = self
            .janela
            .com_widget::<Campo, _>(CAMPO, |c| String::from(c.valor()))
            .unwrap_or_default();
        ajustar(&para_a_tela(&texto))
    }

    /// Os bytes do estado de agora: as linhas e o rascunho do campo. Vazio se
    /// não se montam — e a origem, que confere a fotografia, fica.
    fn estado_bytes(&mut self) -> Vec<u8> {
        let rascunho = self.rascunho();
        Estado::Conversa {
            linhas: self.linhas.clone(),
            rascunho,
        }
        .codificar()
        .unwrap_or_default()
    }

    /// Troca o texto da situação na janela. O que estava lá é sobrescrito
    /// antes — o código a digitar é segredo de um minuto — e o texto novo
    /// ocupa o lugar dele.
    fn dizer(&mut self, texto: &str) {
        // Sempre as mesmas linhas: a situação que muda de altura move o campo
        // e os botões debaixo dela.
        let mut texto = String::from(texto);
        while texto.matches('\n').count() + 1 < continuacao::LINHAS_DA_SITUACAO {
            texto.push('\n');
        }
        let texto = texto.as_str();
        let antigo = self.situacao.len();
        let apagar = " ".repeat(antigo);
        self.janela
            .com_widget::<Rotulo, _>(SITUACAO, |r| r.definir_texto(&apagar));
        let mut velho = core::mem::take(&mut self.situacao).into_bytes();
        zerar(&mut velho);
        self.situacao = String::from(texto);
        self.janela
            .com_widget::<Rotulo, _>(SITUACAO, |r| r.definir_texto(texto));
        self.janela.redesenhar();
    }

    /// Põe na janela o texto do handoff em curso.
    fn atualizar_situacao(&mut self) {
        let texto = self
            .continuacao
            .as_ref()
            .map_or_else(String::new, Continuacao::situacao);
        if self.situacao.trim_end_matches('\n') != texto {
            self.dizer(&texto);
        }
    }

    /// Mostra as linhas que chegaram com a edição congelada, se ela voltou.
    fn descongelar(&mut self) {
        if self.congelada() || self.em_espera.is_empty() {
            return;
        }
        for linha in core::mem::take(&mut self.em_espera) {
            self.acrescentar(linha);
        }
    }

    /// Esquece o estado na memória, o melhor que o Rust deixa: as linhas, o
    /// rascunho e a situação são sobrescritos — na janela e aqui — e zerados.
    fn esquecer_o_estado(&mut self) {
        for i in 0..LINHAS {
            let indice = PRIMEIRA_LINHA + i as u32;
            let n = self.linhas.get(i).map_or(0, String::len);
            let apagar = " ".repeat(n);
            self.janela.com_widget::<Rotulo, _>(indice, |r| {
                r.definir_texto(&apagar);
                r.definir_texto("");
            });
        }
        let n = self
            .janela
            .com_widget::<Campo, _>(CAMPO, |c| c.valor().len())
            .unwrap_or(0);
        let apagar = " ".repeat(n);
        self.janela.com_widget::<Campo, _>(CAMPO, |c| {
            let _ = c.definir_valor(&apagar);
            let _ = c.definir_valor("");
        });
        for l in core::mem::take(&mut self.linhas)
            .into_iter()
            .chain(core::mem::take(&mut self.em_espera))
        {
            let mut b = l.into_bytes();
            zerar(&mut b);
        }
        self.dizer("");
    }

    // -----------------------------------------------------------------------
    // O handoff: a origem.
    // -----------------------------------------------------------------------

    /// O botão "Continuar em", ou o Enter no campo do nome.
    fn continuar_em(&mut self) {
        if self.continuacao.as_ref().is_some_and(|h| !h.acabou()) {
            // Um handoff de cada vez.
            return;
        }
        let nome = self
            .janela
            .com_widget::<Campo, _>(NOME_DO_PAR, |c| String::from(c.valor()))
            .unwrap_or_default();
        // O anterior, acabado, sai: o texto dele cede ao do novo.
        self.continuacao = None;
        match Continuacao::iniciar(nome.trim(), Atividade::Conversa, &self.laco) {
            Ok(h) => {
                self.continuacao = Some(h);
                self.atualizar_situacao();
            }
            Err(motivo) => {
                let _ = escreverln!("conversa: nao continuei: {}", motivo);
                let aviso = quebrar_em_linhas(
                    &para_a_tela(&motivo),
                    continuacao::LARGURA,
                    continuacao::LINHAS_DA_SITUACAO,
                );
                self.dizer(&aviso);
            }
        }
    }

    /// O botão "Conferir", na dúvida.
    fn conferir(&mut self) {
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.conferir(&self.laco);
        self.aplicar(&mut h, efeitos);
        self.continuacao = Some(h);
        self.depois_do_handoff();
    }

    /// O botão "Continuar aqui": desiste antes do estado, e esquece o handoff
    /// na dúvida.
    fn continuar_aqui(&mut self) {
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.ficar_aqui();
        self.aplicar(&mut h, efeitos);
        self.continuacao = Some(h);
        self.depois_do_handoff();
    }

    /// O tempo passou: os prazos da origem. Só acorda a origem que ainda
    /// espera alguma coisa.
    fn tempo_do_handoff(&mut self) {
        if !self.continuacao.as_ref().is_some_and(|h| !h.acabou()) {
            return;
        }
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.tempo();
        self.aplicar(&mut h, efeitos);
        self.continuacao = Some(h);
        self.depois_do_handoff();
    }

    /// O aviso de um fluxo da origem.
    fn andar_o_handoff(&mut self, numero: u64) {
        let Some(mut h) = self.continuacao.take() else {
            return;
        };
        let efeitos = h.andar(numero, || self.estado_bytes());
        self.aplicar(&mut h, efeitos);
        self.continuacao = Some(h);
        self.depois_do_handoff();
    }

    /// Faz o que a origem pediu ao programa: a fotografia, e a saída.
    fn aplicar(&mut self, h: &mut Continuacao, efeitos: Vec<Efeito>) {
        let mut fila = efeitos;
        let mut i = 0;
        while i < fila.len() {
            match fila[i] {
                Efeito::Fotografar => {
                    // A edição já está congelada — a fase da origem —, e o
                    // estado de agora é o que B vai ter.
                    let mut estado = self.estado_bytes();
                    let mais = h.fotografia(&estado);
                    zerar(&mut estado);
                    fila.extend(mais);
                }
                Efeito::Soltou => self.saindo = Some(CODIGO_CONTINUADA),
                Efeito::Ficou | Efeito::Duvida => {}
            }
            i += 1;
        }
    }

    /// O que muda na janela depois de a origem andar.
    fn depois_do_handoff(&mut self) {
        self.atualizar_situacao();
        self.descongelar();
    }

    /// O dispositivo da outra conversa, se ela é de outro Duke.
    fn dispositivo() -> Option<String> {
        let d = sistema::abrir(PAR);
        if d < 0 {
            return None;
        }
        let mut b = [0u8; 80];
        let n = sistema::ler(d as u64, &mut b);
        sistema::fechar(d as u64);
        let texto = core::str::from_utf8(&b[..n.max(0) as usize]).ok()?.trim();
        (!texto.is_empty()).then(|| String::from(texto))
    }

    /// Acha a outra conversa e abre o fluxo, com o aviso.
    fn ligar(&mut self) -> Result<(), String> {
        let dispositivo = Conversa::dispositivo();
        let candidatos = match &dispositivo {
            Some(d) => malha::Par(d).descobrir(INTENCAO),
            None => malha::descobrir(INTENCAO),
        }
        .map_err(|f| alloc::format!("descobrir {}", f.codigo()))?;
        let outro = candidatos
            .into_iter()
            .find(|c| c.programa == NOME && c.endpoint != self.endpoint)
            .ok_or_else(|| String::from("nenhuma outra conversa"))?;
        let f = match &dispositivo {
            Some(d) => fluxo::abrir_no_par_avisando(d, &outro.endpoint, INTENCAO, &self.laco),
            None => fluxo::abrir_avisando(&outro.endpoint, INTENCAO, &self.laco),
        }
        .map_err(|e| alloc::format!("abrir {} {}", e.codigo(), e.motivo()))?;
        let _ = escreverln!("conversa: abri {}", f.numero().unwrap_or(0));
        self.ligacao = Some(Ligacao {
            f,
            saida: EscritaPendente::nova(),
            entrada: Entrada::nova(MAIOR_MENSAGEM),
            par: Some(outro.endpoint),
            aberta: false,
        });
        Ok(())
    }

    /// O texto do campo vai pelo fluxo, e o campo fica vazio.
    fn enviar(&mut self) {
        // Congelada, a edição não anda: o texto fica no campo.
        if self.congelada() {
            return;
        }
        let texto = self
            .janela
            .com_widget::<Campo, _>(CAMPO, |c| String::from(c.valor()))
            .unwrap_or_default();
        if texto.is_empty() {
            return;
        }
        if self.ligacao.is_none()
            && let Err(e) = self.ligar()
        {
            let _ = escreverln!("conversa: sem a outra: {}", e);
            self.mostrar("(ninguem para conversar)");
            return;
        }
        let Some(l) = self.ligacao.as_mut() else {
            return;
        };
        if quadro::juntar(&mut l.saida, texto.as_bytes()).is_err() {
            return;
        }
        // Com o fluxo ainda pedido, a mensagem espera o aviso da abertura.
        let r = if l.aberta {
            l.saida.escoar(&l.f).map(|_| ())
        } else {
            Ok(())
        };
        self.janela.com_widget::<Campo, _>(CAMPO, |c| {
            let _ = c.definir_valor("");
        });
        let _ = escreverln!("conversa: mandei {}", texto);
        self.mostrar(&alloc::format!("> {texto}"));
        if let Err(e) = r {
            self.perdeu(e.motivo());
        }
    }

    /// O fluxo acabou: a janela diz, e a próxima mensagem liga de novo.
    fn perdeu(&mut self, motivo: &str) {
        if let Some(l) = self.ligacao.take() {
            let _ = l.f.fechar();
        }
        let _ = escreverln!("conversa: o fluxo acabou: {}", motivo);
        self.mostrar("(a outra saiu)");
    }

    /// O aviso do fluxo: escreve o que esperava, e lê as mensagens inteiras.
    fn andar(&mut self, numero: u64) {
        let Some(l) = self.ligacao.as_mut() else {
            return;
        };
        if l.f.numero() != Some(numero) {
            return;
        }
        // O primeiro aviso de um fluxo aberto daqui é o da abertura.
        l.aberta = true;
        if let Err(e) = l.saida.escoar(&l.f) {
            return self.perdeu(e.motivo());
        }
        let mut chegou = Vec::new();
        let fim = loop {
            match l.entrada.ler(&l.f) {
                Ok(Lido::Mensagem(m)) => chegou.push(m),
                Ok(Lido::Falta) => break None,
                Ok(Lido::Fim) => break Some(String::from("a outra terminou")),
                Err(e) => break Some(alloc::format!("{e:?}")),
            }
        };
        for m in chegou {
            let texto = String::from_utf8_lossy(&m).into_owned();
            let _ = escreverln!("conversa: recebi {}", texto);
            self.mostrar(&alloc::format!("< {texto}"));
        }
        if let Some(motivo) = fim {
            self.perdeu(&motivo);
        }
    }

    /// O aviso do endpoint: aceita o pedido, com o aviso. Se as duas
    /// abriram ao mesmo tempo, fica o fluxo aberto pelo endpoint maior — a
    /// outra faz a mesma conta, com os mesmos dois endpoints.
    fn aceitar(&mut self, prontidao: programas::laco::Prontidao) {
        if prontidao.entrega() {
            let _ = malha::descartar_entregas(&self.endpoint);
        }
        while let Ok(Some((f, origem))) = fluxo::aceitar_avisando(&self.endpoint, &self.laco) {
            let _ = escreverln!("conversa: aceitei de {}", origem.descrever());
            let novo = Ligacao {
                f,
                saida: EscritaPendente::nova(),
                entrada: Entrada::nova(MAIOR_MENSAGEM),
                par: None,
                aberta: true,
            };
            let par = self.ligacao.as_ref().map(|l| l.par.clone());
            match par {
                None => self.ligacao = Some(novo),
                Some(Some(par)) if self.endpoint > par => {
                    let _ = novo.f.fechar();
                }
                Some(Some(_)) => {
                    if let Some(velho) = self.ligacao.replace(novo) {
                        let _ = velho.f.fechar();
                    }
                }
                // Já havia uma, aceita: esta sobra.
                Some(None) => {
                    let _ = novo.f.fechar();
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
fn principal() -> i64 {
    let laco = match Laco::novo() {
        Ok(l) => l,
        Err(e) => {
            let _ = escreverln!("conversa: escutar devolveu {}", e);
            return 1;
        }
    };
    let endpoint = match malha::oferecer_avisando(INTENCAO, &laco) {
        Ok(e) => e,
        Err(f) => {
            let _ = escreverln!("conversa: oferecer {}", f.codigo());
            return 2;
        }
    };
    // O retomado: se este programa foi lançado pelo acolhedor com um estado
    // aceito, ele está esperando — antes da janela. Sem acolhedor, sem estado,
    // ou com um que não confere, a conversa começa vazia.
    let (linhas, rascunho, retomada) = retomar();
    let mut coluna = Coluna::nova()
        .recuo(aparencia::medidas::RECUO_DO_CONTEUDO)
        .espaco(aparencia::medidas::ESPACO_DO_CONTEUDO)
        .fundo(aparencia::uso::FUNDO_DO_CONTEUDO.argb())
        .com(Rotulo::novo("titulo", "Conversa"));
    for i in 0..LINHAS {
        coluna = coluna.com(Rotulo::novo(&alloc::format!("linha {i}"), ""));
    }
    let coluna = coluna
        .com(Campo::novo("mensagem", 32, ENVIAR))
        .com(Botao::novo("Enviar", ENVIAR))
        .com(Rotulo::novo("situacao", SITUACAO_VAZIA))
        .com(Campo::novo("nome do outro Duke", 32, CONTINUAR_EM))
        .com(Botao::novo("Continuar em", CONTINUAR_EM))
        .com(Botao::novo("Conferir", CONFERIR))
        .com(Botao::novo("Continuar aqui", CONTINUAR_AQUI));
    let mut janela = match Janela::com_interface("Conversa", Interface::nova(coluna), BASE, 80, 60)
    {
        Ok(j) => j,
        Err(e) => {
            let _ = escreverln!("conversa: sem janela: {}", e);
            return 3;
        }
    };
    if janela.superficie().entrada(laco.descritor()).is_err() || janela.mostrar().is_err() {
        return 4;
    }
    // Aberta pela pessoa, a janela pede o foco: o que ela digita vai ao
    // campo, até ela escolher outra. O kernel só o dá na abertura a quem a
    // política deixa escutar os nomes do sistema (a DT-1, a 2(f)) — a
    // conversa de uma pessoa abre sem ele, e ela clica na janela.
    if janela.superficie().focar().is_ok() {
        janela.focar(true);
    }
    let _ = escreverln!("conversa: pronta {} {}", endpoint, laco.nome());
    let mut c = Conversa {
        laco,
        janela,
        endpoint,
        ligacao: None,
        linhas,
        continuacao: None,
        situacao: String::new(),
        em_espera: Vec::new(),
        saindo: None,
    };
    c.pintar();
    c.dizer("");
    if let Some(r) = rascunho {
        c.janela.com_widget::<Campo, _>(CAMPO, |campo| {
            let _ = campo.definir_valor(&r);
        });
        c.janela.redesenhar();
    }
    // O retomado só diz `ASSUMI` depois de mostrar: o que a Pessoa vê é o que
    // o acolhedor vai gravar como continuado.
    if let Some(r) = retomada {
        r.assumi();
        let _ = escreverln!("conversa: assumi {} linhas", c.linhas.len());
    }
    let mut botoes = 0;
    loop {
        let acontecimentos = match c.laco.esperar() {
            Ok(v) => v,
            Err(e) => {
                let _ = escreverln!("conversa: o laco falhou: {}", e);
                return 5;
            }
        };
        // O relógio dos prazos da origem: só quando o acordar é de alguém — uma
        // mensagem, um clique, uma tecla —, e não do ponteiro que passeia.
        let mut mexeu = false;
        for a in acontecimentos {
            let gesto = match a {
                Acontecimento::Endpoint { prontidao, .. } => {
                    mexeu = true;
                    c.aceitar(prontidao);
                    Gesto::Nada
                }
                Acontecimento::Fluxo { numero, .. } => {
                    mexeu = true;
                    if c.continuacao.as_ref().is_some_and(|h| h.e_do_fluxo(numero)) {
                        c.andar_o_handoff(numero);
                    } else {
                        c.andar(numero);
                    }
                    Gesto::Nada
                }
                Acontecimento::Evento(Evento {
                    tipo: t,
                    a,
                    b,
                    c: e_c,
                }) => match t {
                    tipo::PONTEIRO => {
                        let apertou = e_c & BOTAO_ESQUERDO != 0 && botoes & BOTAO_ESQUERDO == 0;
                        botoes = e_c;
                        if apertou {
                            mexeu = true;
                            // O aperto trouxe o foco — o kernel o dá.
                            c.janela.focar(true);
                            c.janela.apertar_em(a, b)
                        } else {
                            Gesto::Nada
                        }
                    }
                    // Com a edição congelada a tecla não é lida — mas acorda
                    // os prazos: é um evento da Pessoa.
                    tipo::TECLA if c.congelada() => {
                        mexeu = true;
                        Gesto::Nada
                    }
                    tipo::TECLA => {
                        mexeu = true;
                        match u32::try_from(a).ok().and_then(char::from_u32) {
                            Some(ch) => c.janela.tecla(ch),
                            None => Gesto::Nada,
                        }
                    }
                    // Nem o texto que um agente quer pôr: ele espera no kernel
                    // e se descarta, um por aviso, para não ficar na fila.
                    tipo::ACAO if c.congelada() && b == acao::DEFINIR_VALOR => {
                        mexeu = true;
                        let mut lixo = [0u8; protocolo::usuario::descricao::MAIOR_TEXTO];
                        let _ = sistema::valor(c.janela.descritor(), &mut lixo);
                        Gesto::Nada
                    }
                    // Nem o `cancel`, que esvazia um campo: o rascunho fica o
                    // da fotografia.
                    tipo::ACAO if c.congelada() && b == acao::CANCELAR => {
                        mexeu = true;
                        Gesto::Nada
                    }
                    tipo::ACAO => {
                        mexeu = true;
                        c.janela.acao(a, b).unwrap_or(Gesto::Nada)
                    }
                    tipo::FOCO_PERDIDO => {
                        c.janela.focar(false);
                        Gesto::Nada
                    }
                    tipo::ENCERRAR => {
                        let _ = escreverln!("conversa: encerrada");
                        return CODIGO;
                    }
                    _ => Gesto::Nada,
                },
            };
            match gesto {
                Gesto::Acionado(ENVIAR) => c.enviar(),
                Gesto::Acionado(CONTINUAR_EM) => c.continuar_em(),
                Gesto::Acionado(CONFERIR) => c.conferir(),
                Gesto::Acionado(CONTINUAR_AQUI) => c.continuar_aqui(),
                // Com a edição congelada o estado está a caminho de B, que o
                // esquece se o fluxo acaba antes do `TOMA`: fechar agora
                // perderia a atividade nos dois. A caixa de fechar espera o
                // `CONTINUADO`, o prazo ou o fim do fluxo; o `ENCERRAR` do
                // sistema continua valendo.
                Gesto::Fechar if c.congelada() => {
                    let _ = escreverln!("conversa: fechar espera o handoff");
                }
                Gesto::Fechar => {
                    let _ = escreverln!("conversa: fechada");
                    return CODIGO;
                }
                _ => {}
            }
            if c.saindo.is_some() {
                break;
            }
        }
        if mexeu && c.saindo.is_none() {
            c.tempo_do_handoff();
        }
        if let Some(codigo) = c.saindo {
            // A atividade continuou em outro Duke: o estado sai da memória, e o
            // processo sai com o código de quem soltou.
            c.esquecer_o_estado();
            return codigo;
        }
    }
}

/// O estado que o acolhedor entregou, conferido como entrada não confiável:
/// as linhas — sem controle nem direção — e o rascunho, e a [`Retomada`] a
/// que o programa diz `ASSUMI` depois de mostrar. Sem acolhedor, com `NADA`, ou
/// com um estado que não confere (`NAO_ASSUMI`), nada: a conversa começa vazia.
///
/// [`Retomada`]: continuacao::Retomada
fn retomar() -> (Vec<String>, Option<String>, Option<continuacao::Retomada>) {
    let Some((mut bytes, retomada)) = continuacao::pedir_o_estado(Atividade::Conversa) else {
        return (Vec::new(), None, None);
    };
    let conferido = Estado::conferir(Atividade::Conversa, &bytes);
    zerar(&mut bytes);
    match conferido {
        Ok(Estado::Conversa { linhas, rascunho }) => {
            let linhas = linhas
                .iter()
                .map(|l| ajustar(&para_a_tela(l)))
                .collect::<Vec<_>>();
            let rascunho = ajustar(&para_a_tela(&rascunho));
            (linhas, Some(rascunho), Some(retomada))
        }
        _ => {
            let _ = escreverln!("conversa: o estado nao confere");
            retomada.nao_assumi();
            (Vec::new(), None, None)
        }
    }
}
