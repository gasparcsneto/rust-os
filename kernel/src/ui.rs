//! A árvore semântica: o que está na tela, e o que se pode fazer com cada
//! coisa.
//!
//! # O problema
//!
//! Um agente que opera uma interface gráfica hoje, em quase todo sistema,
//! tira uma captura da tela e adivinha onde está o botão. Funciona até o tema
//! mudar, a janela abrir noutro lugar ou o texto ser traduzido — e aí quebra
//! sem dizer por quê. O agente está lendo a renderização em vez da coisa.
//!
//! # A resposta, e de onde ela vem
//!
//! A mesma que o macOS dá à acessibilidade: cada elemento da interface é um
//! nó com **papel**, **rótulo**, **valor**, **moldura** e uma lista de
//! **ações** que ele aceita — o `AXUIElement`, com `AXRole`, `AXValue` e
//! `AXPress`. Um leitor de tela e um teste automatizado leem a mesma árvore
//! que o agente lê, e agem pelas mesmas ações.
//!
//! O vocabulário das ações é o da Apple, e o formato é o deste projeto: a
//! árvore sai pelo canal do agente em `ui.tree`, e as ações entram por
//! `ui.act`. Nada do código deles está aqui — só o desenho, que é público.
//!
//! # A regra que a faz valer alguma coisa
//!
//! A árvore é **gerada** do estado que produz a tela, e nunca escrita à mão.
//! O texto do console é o que [`crate::tela::console`] guardou ao desenhar; a
//! linha de comando é o buffer que o interpretador edita; as molduras saem da
//! geometria da tela. Uma árvore mantida ao lado da interface seria a segunda
//! superfície que este projeto existe para não ter — e divergiria na primeira
//! mudança que só uma das duas recebesse.
//!
//! # O que existe hoje
//!
//! Pouco, porque a interface é pouca: a tela, o console de texto sobre ela, a
//! linha de comando do interpretador, e a barra superior com o nome, o
//! relógio e os botões **Limpar** — o primeiro elemento que aceita `press` —,
//! **Sobre** e **Terminal**. Cada um é acionado por três caminhos, e todos
//! chegam em [`agir`]: o `ui.act` do agente, a tecla (F1, F2, F3) e o clique
//! da pessoa. As camadas do compositor acima do
//! console aparecem como janelas — as do servidor de janelas, e as que a
//! suíte cria.

use core::sync::atomic::{AtomicU64, Ordering};

/// O que um elemento é. O nome é o que a árvore publica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Papel {
    /// A tela inteira: a raiz.
    Tela,
    /// Texto que se lê e não se edita — o console, e a grade do Terminal.
    AreaDeTexto,
    /// Texto que se edita e se confirma — a linha de comando.
    CampoDeTexto,
    /// Uma camada do compositor acima do console: uma janela, do servidor
    /// de janelas, do Terminal ou de outro processo.
    Janela,
    /// A barra no topo da tela — `AXMenuBar`.
    BarraSuperior,
    /// Algo que se aciona — `AXButton`.
    Botao,
    /// Texto que só se lê, dentro de outro elemento — `AXStaticText`.
    Texto,
}

impl Papel {
    pub const fn nome(self) -> &'static str {
        match self {
            Papel::Tela => "screen",
            Papel::AreaDeTexto => "text_area",
            Papel::CampoDeTexto => "text_field",
            Papel::Janela => "window",
            Papel::BarraSuperior => "menu_bar",
            Papel::Botao => "button",
            Papel::Texto => "static_text",
        }
    }
}

/// O que se pode fazer com um elemento.
///
/// Os nomes são os das ações de acessibilidade do macOS, sem o prefixo `AX`:
/// quem conhece aquele vocabulário reconhece este.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acao {
    /// `AXPress`: acionar, como um clique num botão.
    Pressionar,
    /// `AXConfirm`: confirmar, como o Enter num campo.
    Confirmar,
    /// `AXCancel`: desistir, como o Esc — aqui, esvaziar o campo.
    Cancelar,
    /// Trocar o valor, como escrever `AXValue`.
    DefinirValor,
}

impl Acao {
    pub const TODAS: [Acao; 4] = [
        Acao::Pressionar,
        Acao::Confirmar,
        Acao::Cancelar,
        Acao::DefinirValor,
    ];

    pub const fn nome(self) -> &'static str {
        match self {
            Acao::Pressionar => "press",
            Acao::Confirmar => "confirm",
            Acao::Cancelar => "cancel",
            Acao::DefinirValor => "set_value",
        }
    }

    pub fn de_nome(nome: &str) -> Option<Acao> {
        Acao::TODAS.into_iter().find(|a| a.nome() == nome)
    }
}

/// Quem pediu uma ação.
///
/// Vai para o log junto com o que foi feito. É o começo do que a fase 13 do
/// roteiro chama de auditoria: se um agente pode fazer tudo que uma pessoa
/// faz, o registro precisa dizer qual dos dois fez.
///
/// E, com vários agentes ao mesmo tempo, **qual** agente: o da sessão por
/// onde o pedido chegou — ver [`crate::agent::sessao`]. O número é o da
/// sessão, que o kernel atribui pelo canal, e não um nome que o agente diz.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origem {
    Pessoa,
    Agente(u8),
}

impl Origem {
    /// O `c` de um evento de ação que esta origem pede — ver
    /// `protocolo::usuario::evento::origem`.
    pub const fn codigo(self) -> i64 {
        use protocolo::usuario::evento::origem;
        match self {
            Origem::Pessoa => origem::PESSOA,
            Origem::Agente(sessao) => origem::agente(sessao),
        }
    }
}

/// `pessoa`, ou `agente N`: como o log diz quem foi.
impl core::fmt::Display for Origem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Origem::Pessoa => f.write_str("pessoa"),
            Origem::Agente(sessao) => write!(f, "agente {sessao}"),
        }
    }
}

/// Os identificadores dos elementos que existem hoje.
///
/// Fixos, e não gerados a cada leitura: um agente que leu a árvore e agiu
/// sobre o elemento 3 precisa que o 3 continue sendo a linha de comando na
/// chamada seguinte. As camadas do compositor nascem e morrem, e o
/// identificador delas vem de quem as cria: o do compositor, somado a
/// [`ID_DAS_CAMADAS`]. Ele não se repete enquanto o kernel vive, então um
/// agente que guardou o de uma janela que fechou recebe "não existe", e não
/// a janela que veio depois.
pub const ID_DA_TELA: u32 = 1;
pub const ID_DO_CONSOLE: u32 = 2;
pub const ID_DA_LINHA_DE_COMANDO: u32 = 3;
pub const ID_DA_BARRA: u32 = 4;
pub const ID_DO_BOTAO_LIMPAR: u32 = 5;
pub const ID_DO_NOME: u32 = 6;
pub const ID_DO_RELOGIO: u32 = 7;
pub const ID_DO_BOTAO_SOBRE: u32 = 8;
pub const ID_DO_BOTAO_TERMINAL: u32 = 9;
/// Quantos agentes estão conectados e quem agiu por último.
pub const ID_DO_INDICADOR: u32 = 10;
/// O dono da janela com o foco, como o kernel o conhece (a DT-1, a C1 (4)).
pub const ID_DO_DONO_DO_FOCO: u32 = 11;
pub const ID_DAS_CAMADAS: u32 = 1000;

/// O identificador na árvore de uma camada do compositor.
pub const fn id_da_camada(camada: u32) -> u32 {
    ID_DAS_CAMADAS.saturating_add(camada)
}

/// Onde começam os identificadores dos elementos **dentro** de uma janela —
/// os que o processo dono dela descreveu.
///
/// O identificador carrega a camada e a posição do elemento na descrição:
/// `BASE | camada << 5 | índice`. Derivado, e não guardado, pelo motivo dos
/// da camada: ele vale enquanto a janela vive, e o de uma janela que fechou
/// não aponta para a seguinte, porque a camada seguinte tem outro número.
/// Cabe enquanto a camada for menor que 2^26 — sessenta e sete milhões de
/// janelas abertas no mesmo boot.
pub const BASE_DOS_ELEMENTOS: u32 = 0x8000_0000;

/// Quantos elementos por janela os cinco bits do índice alcançam.
const ELEMENTOS_POR_JANELA: usize = 32;

const _: () = assert!(protocolo::usuario::descricao::MAIS_ELEMENTOS <= ELEMENTOS_POR_JANELA);

/// O identificador do elemento `indice` da janela da `camada`.
pub fn id_do_elemento(camada: u32, indice: usize) -> Option<u32> {
    if camada >= 1 << 26 || indice >= ELEMENTOS_POR_JANELA {
        return None;
    }
    Some(BASE_DOS_ELEMENTOS | camada << 5 | indice as u32)
}

/// A camada e o índice de um identificador de elemento.
pub fn elemento_de(id: u32) -> Option<(u32, usize)> {
    (id & BASE_DOS_ELEMENTOS != 0).then_some(((id & !BASE_DOS_ELEMENTOS) >> 5, (id & 31) as usize))
}

/// O elemento descrito com este identificador, entregue a `f`.
fn com_elemento<R>(id: u32, f: impl FnOnce(&crate::superficies::Elemento) -> R) -> Option<R> {
    let (camada, indice) = elemento_de(id)?;
    crate::superficies::com_descricao(camada, |d| d.elementos.get(indice).map(f)).flatten()
}

/// Um retângulo na tela, em pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moldura {
    pub x: u32,
    pub y: u32,
    pub largura: u32,
    pub altura: u32,
}

/// Quantas vezes o que a árvore descreve mudou desde o boot.
///
/// Um agente que queira saber se algo mudou compara dois números em vez de
/// duas árvores. É o que o compositor fará com o dano, dito no nível dos
/// elementos: não "que pixels", mas "a árvore que você leu está velha".
static REVISAO: AtomicU64 = AtomicU64::new(0);

/// Registra que o que a árvore descreve mudou.
///
/// Atômico e sem trava, porque quem chama inclui o console — alcançável do
/// caminho de falha fatal.
pub fn mudou() {
    REVISAO.fetch_add(1, Ordering::Relaxed);
}

pub fn revisao() -> u64 {
    REVISAO.load(Ordering::Relaxed)
}

/// A moldura da tela inteira, se houver tela.
pub fn moldura_da_tela() -> Option<Moldura> {
    let tela = crate::tela::tela()?;
    Some(Moldura {
        x: 0,
        y: 0,
        largura: tela.largura,
        altura: tela.altura,
    })
}

/// A moldura do console: a região que ele limpa e onde escreve.
pub fn moldura_do_console() -> Option<Moldura> {
    let tela = crate::tela::tela()?;
    let topo = crate::tela::ALTURA_DA_BARRA;
    Some(Moldura {
        x: 0,
        y: topo,
        largura: tela.largura,
        altura: tela.altura.saturating_sub(topo),
    })
}

/// A moldura da linha de comando: do começo do que se digita até o cursor,
/// estendida até a margem direita.
///
/// Uma linha que quebrou ocupa mais de uma linha de texto, e a moldura cobre
/// todas elas. `None` sem tela ou sem interpretador.
pub fn moldura_da_linha_de_comando() -> Option<Moldura> {
    let g = crate::tela::console::geometria()?;
    let (coluna, linha) = crate::interpretador::inicio_do_campo()?;
    let (_, linha_do_cursor) = crate::tela::console::cursor_em_celulas();
    let linhas = linha_do_cursor.saturating_sub(linha) + 1;
    let (x, largura) = if linhas == 1 {
        (
            g.margem_x + coluna * g.largura_da_celula,
            g.colunas.saturating_sub(coluna) * g.largura_da_celula,
        )
    } else {
        (g.margem_x, g.colunas * g.largura_da_celula)
    };
    Some(Moldura {
        x,
        y: g.margem_y + linha * g.altura_da_celula,
        largura,
        altura: linhas * g.altura_da_celula,
    })
}

/// As ações que um elemento aceita.
pub fn acoes_de(id: u32) -> &'static [Acao] {
    match id {
        ID_DA_LINHA_DE_COMANDO => &[Acao::Confirmar, Acao::Cancelar, Acao::DefinirValor],
        ID_DO_BOTAO_LIMPAR | ID_DO_BOTAO_SOBRE | ID_DO_BOTAO_TERMINAL => &[Acao::Pressionar],
        // Um elemento que um processo descreveu. O que ele faz é do
        // processo; o kernel só leva o pedido — o botão aceita o que um
        // botão aceita, e o campo o que a linha de comando aceita.
        id => match com_elemento(id, |e| e.tipo) {
            Some(crate::superficies::Tipo::Botao) => &[Acao::Pressionar],
            Some(crate::superficies::Tipo::Campo) => {
                &[Acao::Confirmar, Acao::Cancelar, Acao::DefinirValor]
            }
            _ => &[],
        },
    }
}

/// O elemento que aceita `press` no ponto `(x, y)` da tela, se houver um.
///
/// É o que um clique aciona. Hoje só o botão da barra superior aceita; a
/// pergunta é pela moldura que a árvore publica, para que o clique e o
/// agente concordem sobre onde o botão está.
pub fn acionavel_em(x: u32, y: u32) -> Option<u32> {
    let dentro = |m: Moldura| x >= m.x && x < m.x + m.largura && y >= m.y && y < m.y + m.altura;
    [
        (crate::barra::moldura_do_botao(), ID_DO_BOTAO_LIMPAR),
        (crate::barra::moldura_do_sobre(), ID_DO_BOTAO_SOBRE),
        (crate::barra::moldura_do_terminal(), ID_DO_BOTAO_TERMINAL),
    ]
    .into_iter()
    .find(|&(m, _)| m.is_some_and(dentro))
    .map(|(_, id)| id)
}

/// O elemento é um campo — um recurso que se edita e se arrenda: a linha
/// de comando, ou um campo de janela.
pub fn e_campo(id: u32) -> bool {
    id == ID_DA_LINHA_DE_COMANDO
        || com_elemento(id, |e| e.tipo) == Some(crate::superficies::Tipo::Campo)
}

/// O elemento existe agora?
pub fn existe(id: u32) -> bool {
    match id {
        ID_DA_TELA | ID_DO_CONSOLE => crate::tela::tela().is_some(),
        ID_DA_LINHA_DE_COMANDO => {
            crate::tela::tela().is_some() && crate::interpretador::inicio_do_campo().is_some()
        }
        ID_DA_BARRA | ID_DO_BOTAO_LIMPAR | ID_DO_BOTAO_SOBRE | ID_DO_BOTAO_TERMINAL
        | ID_DO_NOME | ID_DO_RELOGIO | ID_DO_INDICADOR | ID_DO_DONO_DO_FOCO => {
            crate::barra::ativa()
        }
        // Antes das camadas: os identificadores de elemento também são
        // maiores que o delas.
        // E só os de uma janela que está na árvore.
        id if elemento_de(id).is_some() => {
            com_elemento(id, |_| ()).is_some()
                && elemento_de(id).is_some_and(|(camada, _)| existe(id_da_camada(camada)))
        }
        id if id > ID_DAS_CAMADAS => {
            let mut achou = false;
            crate::grafico::camadas(|c| {
                achou |= id_da_camada(c.id) == id && e_janela(&c);
            });
            achou
        }
        _ => false,
    }
}

/// Esta camada do compositor aparece na árvore como janela?
///
/// Não a barra, que está na árvore com o papel dela, e não uma segunda vez;
/// não o cursor; e não uma camada **invisível**. A árvore descreve a tela, e
/// uma camada de opacidade zero não está nela. Mostrá-la foi o primeiro
/// arranjo, e a fumaça o pegou: o servidor descreve a janela antes de
/// posicioná-la e mostrá-la, e a árvore publicava a janela na origem — a
/// fumaça, lendo a moldura, levou o mouse à barra de título dela, e clicou
/// no botão da barra superior que estava ali de verdade.
pub fn e_janela(c: &crate::grafico::compositor::InfoCamada) -> bool {
    c.id != crate::grafico::compositor::CAMADA_DO_CONSOLE
        && Some(c.id) != crate::barra::camada()
        && Some(c.id) != crate::ponteiro::camada()
        && c.opacidade > 0
}

/// A recusa do `press` de um agente no "Sobre" ou no "Terminal" da barra com
/// uma janela protegida — ver [`agir`]. Gravada pela coordenação, com
/// `CONFLICT`.
pub const BARRA_COM_A_JANELA_PROTEGIDA: &str =
    "uma janela pede uma credencial da pessoa; so ela abre ou traz janelas pela barra agora";
const _: () = assert!(BARRA_COM_A_JANELA_PROTEGIDA.len() <= politica::auditoria::MAIOR_DETALHE);

/// Uma ação recusada: o motivo e, quando a recusa é da coordenação, o
/// código — `CONFLICT` ou `DENY_LEASE` —, que o agente precisa distinguir
/// de um pedido mal feito.
///
/// Conversível de e para `&'static str`: os chamadores que só querem o
/// motivo — a suíte, as teclas — continuam com ele.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recusada {
    pub motivo: &'static str,
    pub codigo: Option<politica::Codigo>,
}

impl From<&'static str> for Recusada {
    fn from(motivo: &'static str) -> Recusada {
        Recusada {
            motivo,
            codigo: None,
        }
    }
}

impl From<Recusada> for &'static str {
    fn from(r: Recusada) -> &'static str {
        r.motivo
    }
}

impl core::fmt::Display for Recusada {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.codigo {
            Some(c) => write!(f, "{} ({})", self.motivo, c.nome()),
            None => f.write_str(self.motivo),
        }
    }
}

/// A recusa da coordenação, com o código dela.
fn da_coordenacao(codigo: politica::Codigo) -> Recusada {
    Recusada {
        motivo: match codigo {
            politica::Codigo::Conflict => {
                "conflito: o recurso mudou, ou outro titular tem o arrendamento"
            }
            politica::Codigo::DenyLease => "a acao pede o arrendamento do recurso",
            _ => "recusada pela coordenacao",
        },
        codigo: Some(codigo),
    }
}

/// O que uma ação produziu.
#[derive(Debug, PartialEq, Eq)]
pub enum Efeito {
    /// O valor do elemento mudou.
    ValorDefinido,
    /// O campo foi esvaziado.
    Cancelado,
    /// A linha foi executada — com o nome do comando, ou vazia se não havia
    /// nada para executar.
    Executado(alloc::string::String),
    /// O botão foi acionado.
    Pressionado,
    /// O campo de uma janela foi confirmado: o dono dela foi avisado, e o
    /// que confirmar faz é dele.
    Confirmado,
}

/// Age sobre um elemento, pelo mesmo caminho de quem está na frente da
/// máquina.
///
/// # Mesmo caminho, e não um atalho
///
/// Confirmar a linha de comando executa o que está nela exatamente como o
/// Enter de uma pessoa: pelo interpretador, que despacha pelo registro do
/// canal, desenha a resposta na tela e registra no log — com a origem
/// dizendo que foi o agente. A pessoa vê o comando aparecer e a resposta ser
/// desenhada; nada acontece por trás da tela.
///
/// # O que é recusado
///
/// Elemento que não existe, ação que ele não aceita, valor que não caberia
/// na linha ou que uma pessoa não conseguiria digitar. Recusar antes de
/// mexer em qualquer coisa: uma ação recusada não deixa rastro na tela.
///
/// E a linha que pede o nome, uma senha ou um passo do pareamento: ela não
/// se edita nem se esvazia pela árvore, e um agente não a confirma — no
/// console físico, e no campo da janela de um Terminal, que é a linha do
/// console dele. Ver [`crate::interpretador::pode_editar_pela_arvore`]. No
/// Terminal, a regra vale quando a ação entra e de novo quando o console
/// consome o que o programa digitou, marcado: a edição que ele recusa ali
/// solta o arrendamento que tomou aqui — ver
/// [`crate::interpretador::reservar_edicao_da_arvore`].
pub fn agir(id: u32, acao: Acao, valor: Option<&str>, origem: Origem) -> Result<Efeito, Recusada> {
    // Sem comando por trás — a tecla de função, o clique na barra —, quem
    // age é a origem: o agente da sessão, ou a pessoa no console físico.
    let titular = crate::coordenacao::titular(origem, crate::pessoas::Console::Fisico);
    agir_com_versao(id, acao, valor, origem, titular, None)
}

/// [`agir`], pelo `ui.act`: com o titular que o gate decidiu — o de quem o
/// comando age por, e não o da origem —, e com a versão que quem pede leu,
/// o `expect_version`. Se a versão não é a de agora, `CONFLICT`, e nada
/// muda.
pub fn agir_com_versao(
    id: u32,
    acao: Acao,
    valor: Option<&str>,
    origem: Origem,
    titular: Option<politica::arrendamento::Titular>,
    esperada: Option<u64>,
) -> Result<Efeito, Recusada> {
    let desfecho = executar(id, acao, valor, origem, titular, esperada);
    // Registrado **depois**, com o desfecho. Antes da ação, uma recusa por
    // valor inválido ficava no log como ação feita — e isto é o começo de uma
    // trilha de auditoria, onde afirmar o que não aconteceu é pior que calar.
    match &desfecho {
        Ok(_) => crate::log_info!("ui", "{}: {} no elemento {}", origem, acao.nome(), id),
        Err(motivo) => crate::log_info!(
            "ui",
            "{}: {} no elemento {} recusado: {}",
            origem,
            acao.nome(),
            id,
            motivo
        ),
    }
    desfecho
}

fn executar(
    id: u32,
    acao: Acao,
    valor: Option<&str>,
    origem: Origem,
    titular: Option<politica::arrendamento::Titular>,
    esperada: Option<u64>,
) -> Result<Efeito, Recusada> {
    // No post-mortem a interface não age. Toda ação muda a tela — limpar o
    // console, redesenhar a barra, digitar no prompt —, e a tela é a de
    // falha, a única coisa que uma pessoa na frente da máquina vê. Medido:
    // antes desta recusa, um `press` do agente a apagava inteira.
    if crate::traps::em_post_mortem() {
        return Err(
            "o kernel esta em post-mortem; a interface nao age sobre a tela de falha".into(),
        );
    }
    if !existe(id) {
        return Err("nao ha elemento com este id".into());
    }
    if !acoes_de(id).contains(&acao) {
        return Err("o elemento nao aceita esta acao".into());
    }
    // Um campo — a linha de comando, ou um campo de janela — é um recurso
    // compartilhado: editar o arrenda para quem editou, confirmar pede o
    // arrendamento, e a versão esperada é conferida. Quem age é o titular
    // que quem chamou deu — ver [`agir`] e [`agir_com_versao`] — e
    // [`crate::coordenacao`].
    let recurso = crate::coordenacao::recurso(id);
    let editar = || {
        crate::coordenacao::editar_com_rastro(&recurso, titular, esperada, "ui.act")
            .map_err(da_coordenacao)
    };
    let confirmar = || {
        crate::coordenacao::confirmar(&recurso, titular, esperada, "ui.act").map_err(da_coordenacao)
    };
    // Um campo de uma janela de processo: o pedido vai ao dono dela.
    if id != ID_DA_LINHA_DE_COMANDO
        && let Some(do_processo) = com_elemento(id, |e| e.id)
        && acao != Acao::Pressionar
    {
        // A recusa por valor que não cabe — ou que não veio — vem antes da
        // conta: uma ação recusada não arrenda o campo nem faz a versão
        // crescer.
        match (acao, valor) {
            (Acao::DefinirValor, None) => return Err("set_value precisa de `value`".into()),
            (Acao::DefinirValor, Some(v))
                if v.len() > protocolo::usuario::descricao::MAIOR_TEXTO =>
            {
                return Err("o valor nao cabe no campo".into());
            }
            _ => {}
        }
        // A janela de um Terminal: o campo é a linha do console dele, e o
        // que se pede nele o programa digita no pseudo-terminal. As regras
        // da linha do físico valem aqui inteiras, as mesmas, do
        // interpretador: a da linha da pessoa, e a do que se digita — o
        // valor de um `set_value` só com o que uma pessoa digitaria, sem o
        // Enter dela nem o de outra sessão dentro. Conferidas quando a ação
        // entra, e antes da conta, pelo motivo de lá: a recusa não arrenda o
        // campo. E a da linha da pessoa, de novo quando o console consome o
        // que o programa digitou: ver a reserva da edição, abaixo.
        let console = console_do_campo(id);
        if let Some(console) = console {
            match (acao, valor) {
                (Acao::Confirmar, _) => {
                    crate::interpretador::pode_confirmar_pela_arvore(console, origem)?
                }
                (Acao::DefinirValor, Some(v)) => crate::interpretador::pode_definir_em(console, v)?,
                _ => crate::interpretador::pode_editar_pela_arvore(console)?,
            }
        }
        // A entrega, antes da conta, como as reservas: a janela ainda de pé,
        // a fila de valores dela com lugar para o texto de um `set_value`, e
        // a fila de eventos do dono com quem escute e com lugar para o
        // aviso. Sem isso, a conta arrendava o campo e fazia a versão
        // crescer, e a entrega falhava depois — "uma ação recusada não
        // arrenda o campo" (o achado 1 do adversário do passo 1). O que
        // ainda falhar depois da conta — a fila do dono que enche noutro
        // núcleo — não deixa o campo arrendado pela edição: ver abaixo.
        conferir_a_entrega(id, acao)?;
        // O Enter que o Terminal vai digitar por este `confirm` de um agente:
        // reservado no console, amarrado à conexão de quem pediu e à chave
        // que o gate decidiu — só ele vale, ver
        // `interpretador::pedir_enter_do_agente`. Antes da conta, como as
        // recusas de cima: o console ocupado, a sessão que já não é de quem
        // pediu e os pedidos cheios não arrendam o campo.
        // O Enter de um `confirm` da pessoa, que o Terminal digita sem
        // marca: reservado no console, que não o conta de novo na
        // coordenação quando o consome — ver
        // `interpretador::pedir_enter_da_pessoa`.
        let enter_da_pessoa = match (console, acao, origem) {
            (Some(console), Acao::Confirmar, Origem::Pessoa) => {
                crate::interpretador::pedir_enter_da_pessoa(console)?;
                Some(console)
            }
            _ => None,
        };
        let enter = match (console, acao, origem) {
            (Some(console), Acao::Confirmar, Origem::Agente(sessao)) => {
                let chave = match titular {
                    Some(politica::arrendamento::Titular::Agente { chave, .. }) => chave,
                    _ => None,
                };
                Some((
                    console,
                    crate::interpretador::pedir_enter_do_agente(console, sessao, chave)?,
                ))
            }
            _ => None,
        };
        // A edição que o Terminal vai digitar por este `set_value` ou
        // `cancel`: reservada no console, que a confere de novo quando a
        // consome — o Enter da Pessoa que já ia a caminho pode ter mudado a
        // linha no meio —, com o que a conta da coordenação fez no campo,
        // para soltar o arrendamento que ela tomou se o console a recusar.
        // Ver `interpretador::reservar_edicao_da_arvore`. Antes da conta,
        // como o Enter: as reservas cheias não arrendam o campo.
        let edicao = match (console, acao) {
            (Some(console), Acao::DefinirValor | Acao::Cancelar) => Some((
                console,
                crate::interpretador::reservar_edicao_da_arvore(
                    console, id, origem, acao, titular,
                )?,
            )),
            _ => None,
        };
        let contada = match acao {
            Acao::Confirmar => confirmar().map(|_| None),
            _ => editar().map(Some),
        };
        let rastro = match contada {
            Ok(rastro) => rastro,
            // A coordenação recusou: nada mudou no campo.
            Err(recusa) => {
                if let Some(console) = enter_da_pessoa {
                    crate::interpretador::desistir_do_enter_da_pessoa(console);
                }
                if let Some((console, amarrada)) = enter {
                    crate::interpretador::desistir_do_enter_do_agente(console, amarrada);
                }
                if let Some((console, numero)) = edicao {
                    crate::interpretador::desistir_da_edicao_da_arvore(console, numero);
                }
                return Err(recusa);
            }
        };
        if let (Some((console, numero)), Some(rastro)) = (edicao, rastro) {
            crate::interpretador::anotar_a_edicao_da_arvore(console, numero, rastro);
        }
        let r = agir_no_campo(id, do_processo, acao, valor, origem).map_err(Into::into);
        if r.is_err() {
            if let Some(console) = enter_da_pessoa {
                crate::interpretador::desistir_do_enter_da_pessoa(console);
            }
            if let Some((console, amarrada)) = enter {
                crate::interpretador::desistir_do_enter_do_agente(console, amarrada);
            }
            // Contada, a edição não chegou ao programa: o arrendamento que
            // ela tomou sai; o que só renovou, no Terminal, segue a
            // sequência das recusadas — ver
            // `interpretador::edicao_nao_entregue`.
            match (edicao, rastro) {
                (Some((console, numero)), _) => {
                    crate::interpretador::edicao_nao_entregue(console, numero);
                }
                (None, Some(rastro)) if rastro.tomou() => {
                    crate::coordenacao::soltar_o_da_edicao_recusada(
                        &recurso,
                        &rastro,
                        crate::coordenacao::PorQueSolta::NaoChegou,
                    );
                }
                _ => {}
            }
        }
        return r;
    }
    // A linha do físico: conferida, contada e editada. Se a edição não
    // chega à linha depois da conta — a regra da linha da pessoa, conferida
    // de novo na seção que edita —, o arrendamento que ela tomou sai.
    let definir_contado = |valor: &str| -> Result<(), Recusada> {
        crate::interpretador::pode_definir(valor)?;
        let rastro = editar()?;
        if let Err(motivo) = crate::interpretador::definir(valor) {
            if rastro.tomou() {
                crate::coordenacao::soltar_o_da_edicao_recusada(
                    &recurso,
                    &rastro,
                    if motivo == crate::interpretador::LINHA_DA_PESSOA
                        || motivo == crate::interpretador::LINHA_DO_CONSOLE_POR_CIMA
                    {
                        crate::coordenacao::PorQueSolta::LinhaDaPessoa
                    } else {
                        crate::coordenacao::PorQueSolta::NaoChegou
                    },
                );
            }
            return Err(motivo.into());
        }
        Ok(())
    };
    match acao {
        Acao::DefinirValor => {
            let valor = valor.ok_or("set_value precisa de `value`")?;
            definir_contado(valor)?;
            Ok(Efeito::ValorDefinido)
        }
        Acao::Cancelar => {
            definir_contado("")?;
            Ok(Efeito::Cancelado)
        }
        Acao::Confirmar => {
            crate::interpretador::pode_confirmar(origem)?;
            confirmar()?;
            Ok(Efeito::Executado(crate::interpretador::confirmar(origem)))
        }
        // O botão da barra, ou um que um processo descreveu: a conferência
        // acima já recusou os outros. A barra sabe quem a apertou: a Pessoa
        // chama o Terminal, ou o "Sobre" já aberto, com o foco; o agente,
        // sem ele (a DT-1, a 2(f)).
        Acao::Pressionar => {
            let pela_pessoa = origem == Origem::Pessoa;
            // Com uma janela protegida — a que tem o foco e pede uma
            // credencial (a DT-1, a C1 (2)) —, o agente não abre nem traz
            // para a frente uma janela pela barra: o servidor de janelas é do
            // mesmo principal que o Terminal, e a janela dele subiria por
            // cima da que pede a credencial (o A1 do adversário dos
            // residuais). Recusado e gravado pela coordenação, como as
            // ações na linha da Pessoa. A Pessoa — o clique, a F2, a F3 —
            // continua.
            if !pela_pessoa
                && (id == ID_DO_BOTAO_SOBRE || id == ID_DO_BOTAO_TERMINAL)
                && crate::superficies::ha_janela_protegida()
            {
                let codigo = crate::coordenacao::recusar_pela_linha_da_pessoa(
                    &recurso,
                    titular,
                    "ui.act",
                    BARRA_COM_A_JANELA_PROTEGIDA,
                );
                return Err(Recusada {
                    motivo: BARRA_COM_A_JANELA_PROTEGIDA,
                    codigo: Some(codigo),
                });
            }
            if id == ID_DO_BOTAO_SOBRE {
                crate::barra::pressionar_sobre_por(pela_pessoa)?;
            } else if id == ID_DO_BOTAO_TERMINAL {
                crate::barra::pressionar_terminal_por(pela_pessoa)?;
            } else if let Some(do_processo) = com_elemento(id, |e| e.id) {
                conferir_o_fechar(id, origem)?;
                pressionar_no_processo(id, do_processo, origem)?;
            } else {
                crate::barra::pressionar();
            }
            Ok(Efeito::Pressionado)
        }
    }
}

/// A entrega de `acao` no campo `id` de uma janela daria certo agora: a
/// janela de pé, a fila de valores dela com lugar — no `set_value` —, e a
/// fila de eventos do dono com quem escute e com lugar. Conferida antes da
/// conta da coordenação, com os motivos de [`agir_no_campo`].
fn conferir_a_entrega(id: u32, acao: Acao) -> Result<(), &'static str> {
    let (camada, _) = elemento_de(id).ok_or("o elemento nao e de uma janela")?;
    if acao == Acao::DefinirValor {
        crate::superficies::caberia_um_valor(camada)?;
    }
    let destino =
        crate::superficies::destino_da_camada(camada).ok_or("a janela do elemento fechou")?;
    crate::superficies::caberia_para(destino).map_err(|motivo| match motivo {
        crate::eventos::NaoPublicado::SemOuvinte => "o dono da janela nao escuta o canal dela",
        crate::eventos::NaoPublicado::Cheio => "a fila do dono da janela esta cheia",
    })
}

/// O console cuja linha o elemento `id` é: a linha de comando do físico, ou
/// o campo da janela de um Terminal ([`console_do_campo`]). Para o
/// `ui.claim`, que recusa a linha de credencial de um console (a DT-1, a
/// 3(a)).
pub fn console_da_linha(id: u32) -> Option<crate::pessoas::Console> {
    if id == ID_DA_LINHA_DE_COMANDO {
        return Some(crate::pessoas::Console::Fisico);
    }
    console_do_campo(id)
}

/// O console cuja linha o campo `id` edita, se ele é o campo da janela de
/// um Terminal: o dono da janela tem um pseudo-terminal aberto, e o que a
/// árvore pede no campo vira o que ele digita no console dele. O mesmo mapa
/// da tecla da janela com o foco — ver
/// [`crate::pseudoterminal::console_do_dono`].
fn console_do_campo(id: u32) -> Option<crate::pessoas::Console> {
    let (camada, _) = elemento_de(id)?;
    crate::pseudoterminal::console_do_dono(crate::superficies::dono_da_camada(camada)?)
}

/// O console do Terminal cuja caixa de fechar é o elemento `id`, se é uma:
/// o elemento 0 — a base dos identificadores da janela — de uma janela cujo
/// dono tem um pseudo-terminal.
fn caixa_de_fechar_do_terminal(id: u32) -> Option<crate::pessoas::Console> {
    match elemento_de(id) {
        Some((_, 0)) => console_do_campo(id),
        _ => None,
    }
}

/// O `press` de `origem` na caixa de fechar do Terminal `id` pode seguir:
/// o de um agente, com uma pessoa entrada no console dele ou a linha
/// pedindo uma credencial, é recusado — fechar encerraria a sessão dela, ou
/// o que ela digita (a DT-1, a 3(a); o X2 do adversário ξ). Antes de anotar
/// quem apertou e de publicar, com `CONFLICT`, e gravado como a execução do
/// `ui.act` que o pediu. Os outros elementos, e a caixa de outras janelas,
/// passam.
fn conferir_o_fechar(id: u32, origem: Origem) -> Result<(), Recusada> {
    let Some(console) = caixa_de_fechar_do_terminal(id) else {
        return Ok(());
    };
    let recusa = crate::interpretador::pode_fechar_pela_arvore(console, origem).and_then(|()| {
        if matches!(origem, Origem::Agente(_)) && teclas_a_caminho_da_janela(id) {
            Err(crate::interpretador::FECHAR_COM_A_PESSOA_DIGITANDO)
        } else {
            Ok(())
        }
    });
    if let Err(motivo) = recusa {
        crate::autorizacao::auditar_execucao(
            &crate::coordenacao::recurso(id),
            politica::Codigo::Conflict,
            motivo,
        );
        return Err(Recusada {
            motivo,
            codigo: Some(politica::Codigo::Conflict),
        });
    }
    Ok(())
}

/// A Pessoa digita na janela do elemento `id`, e o dono ainda não a
/// tratou: há teclas que ela digitou com o foco nela esperando a vez de ir
/// a ela ([`crate::teclado::teclas_para`]), ou uma tecla no canal de
/// entrada dela — na fila, ou na mão do dono, que a leu e ainda não voltou a
/// ler ([`crate::eventos::tecla_a_caminho`]). O que vem antes do `press` o
/// dono atende antes dele — ver [`conferir_o_fechar`].
fn teclas_a_caminho_da_janela(id: u32) -> bool {
    let Some((camada, _)) = elemento_de(id) else {
        return false;
    };
    let Some(destino) = crate::superficies::destino_da_camada(camada) else {
        return false;
    };
    crate::teclado::teclas_para(destino.geracao)
        || destino.entrada.is_some_and(crate::eventos::tecla_a_caminho)
}

/// Leva ao processo dono da janela uma ação num campo que ele descreveu:
/// confirmar, esvaziar, ou trocar o valor.
///
/// O texto de um `set_value` não cabe no evento: ele espera no kernel, na
/// fila da superfície, e o processo o tira com a chamada `valor` — ver
/// [`crate::superficies::enfileirar_valor`]. Se o aviso não chegar ao
/// processo, o texto sai da fila: sem aviso, ele ficaria na frente do texto
/// do próximo.
fn agir_no_campo(
    id: u32,
    id_do_processo: i64,
    acao: Acao,
    valor: Option<&str>,
    origem: Origem,
) -> Result<Efeito, &'static str> {
    use protocolo::usuario::evento::{Evento, acao as codigo, tipo};
    let (camada, _) = elemento_de(id).ok_or("o elemento nao e de uma janela")?;
    let (numero, efeito) = match acao {
        Acao::Confirmar => (codigo::CONFIRMAR, Efeito::Confirmado),
        Acao::Cancelar => (codigo::CANCELAR, Efeito::Cancelado),
        Acao::DefinirValor => (codigo::DEFINIR_VALOR, Efeito::ValorDefinido),
        Acao::Pressionar => return Err("o elemento nao aceita esta acao"),
    };
    let destino = if acao == Acao::DefinirValor {
        let valor = valor.ok_or("set_value precisa de `value`")?;
        crate::superficies::enfileirar_valor(camada, id_do_processo, valor)?
    } else {
        crate::superficies::destino_da_camada(camada).ok_or("a janela do elemento fechou")?
    };
    let evento = Evento {
        tipo: tipo::ACAO,
        a: id_do_processo,
        b: numero,
        c: origem.codigo(),
    };
    match crate::superficies::publicar_para(destino, evento) {
        Ok(()) => Ok(efeito),
        Err(motivo) => {
            if acao == Acao::DefinirValor {
                crate::superficies::desistir_do_valor(camada);
            }
            Err(match motivo {
                crate::eventos::NaoPublicado::SemOuvinte => {
                    "o dono da janela nao escuta o canal dela"
                }
                crate::eventos::NaoPublicado::Cheio => "a fila do dono da janela esta cheia",
            })
        }
    }
}

/// Leva ao processo dono da janela o `press` num elemento que ele descreveu,
/// com o identificador que ele deu.
///
/// Pelo canal de entrada da janela, como o clique da pessoa: quem decide o
/// que o botão faz é o dono dela, e ele o faz pelo mesmo caminho do clique —
/// o agente e a pessoa acionam a mesma coisa.
///
/// Na caixa de fechar da janela de um Terminal — o elemento 0, a base da
/// janela pela convenção do runtime (`programas::janela`) —, o kernel anota
/// no console dele quem a apertou, antes de publicar: o Terminal fecha o
/// pseudo-terminal, e o registro do `logout` diz quem fechou — ver
/// [`crate::interpretador::quem_fechou`]. Se o evento não chega, a anotação
/// se desfaz — se ainda for a dela: ver
/// [`crate::interpretador::desfazer_press_pela_arvore`]. Não recusa nada:
/// só registra quem foi.
fn pressionar_no_processo(
    id: u32,
    id_do_processo: i64,
    origem: Origem,
) -> Result<(), &'static str> {
    use protocolo::usuario::evento::{Evento, acao, tipo};
    let destino = elemento_de(id)
        .and_then(|(camada, _)| crate::superficies::destino_da_camada(camada))
        .ok_or("a janela do elemento fechou")?;
    let anotado = caixa_de_fechar_do_terminal(id)
        .map(|console| crate::interpretador::press_pela_arvore(console, origem));
    let publicado = crate::superficies::publicar_para(
        destino,
        Evento {
            tipo: tipo::ACAO,
            a: id_do_processo,
            b: acao::PRESSIONAR,
            c: origem.codigo(),
        },
    );
    if let (Err(_), Some(anotacao)) = (&publicado, anotado) {
        crate::interpretador::desfazer_press_pela_arvore(anotacao);
    }
    match publicado {
        Ok(()) => Ok(()),
        Err(crate::eventos::NaoPublicado::SemOuvinte) => {
            Err("o dono da janela nao escuta o canal dela")
        }
        Err(crate::eventos::NaoPublicado::Cheio) => Err("a fila do dono da janela esta cheia"),
    }
}
