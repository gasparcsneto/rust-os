//! As superfícies do compositor que pertencem a processos.
//!
//! # O que um processo recebe
//!
//! Uma camada do compositor, e os pixels dela mapeados no próprio espaço —
//! os **mesmos** frames que o compositor lê ao compor. O processo desenha
//! escrevendo na memória, e diz onde escreveu; o compositor recompõe esse
//! retângulo. Nada é copiado entre os dois lados. É o arranjo do Orbital,
//! o compositor do Redox, e é o que o servidor de janelas vai usar para
//! cada janela: a partir dele, desenhar uma janela não passa pelo kernel.
//!
//! A ABI está em [`protocolo::usuario::superficie`]; aqui mora o lado do
//! kernel: a tabela de quem é dono de qual camada.
//!
//! # A camada é de quem a criou
//!
//! Cada vaga guarda o fio que criou a superfície, e toda operação confere.
//! Um filho de `fork` herda o descritor — a tabela de descritores é copiada
//! inteira — e não herda nem a camada nem a memória: `controlar` pelo
//! descritor herdado é recusado, e as páginas nem chegam ao espaço dele
//! (ver `Espaco::clonar_o_ativo`). É a mesma regra do ouvinte de um canal
//! de eventos, pelo mesmo motivo.
//!
//! # Quando o dono some
//!
//! Um processo que morre não fecha os descritores. O coletor de fios passa
//! por aqui a cada volta e tira da tela as camadas de dono morto — ver
//! [`recolher_orfas`]. Esperar alguém procurar a vaga, como os canais
//! fazem, não serviria: uma camada órfã não é procurada por ninguém, e
//! ficaria na tela, por cima do que viesse depois, até a próxima criação.
//!
//! # Os frames, dos dois lados
//!
//! Cada frame da superfície tem dois donos contados: a memória da camada,
//! no kernel, e o espaço do processo. Cada lado solta o seu — o `Drop` da
//! memória num, a destruição do espaço no outro —, e o frame volta ao
//! alocador com o último, em qualquer ordem. Uma camada fechada pelo
//! processo tira também o mapeamento dele: uma janela aberta e fechada mil
//! vezes não pode custar mil superfícies de memória até o processo sair.
//!
//! # Para onde vai a entrada
//!
//! Cada superfície tem um canal de entrada: o ponteiro sobre ela, as teclas
//! com o foco nela e o aviso de foco perdido vão para lá — ver
//! [`Destino`]. O processo escolhe o canal com
//! [`ENTRADA`](protocolo::usuario::superficie::operacao::ENTRADA); sem
//! escolher, é o canal das janelas, onde o servidor escuta. É o que deixa
//! dois processos terem janelas ao mesmo tempo — o servidor e o Terminal —,
//! cada um recebendo o que acontece nas suas.
//!
//! # O foco
//!
//! De uma superfície de cada vez, e é o kernel quem o dá quando a pessoa
//! aperta o botão sobre ela — ver [`focar_pelo_clique`]. O processo que o
//! perde é avisado no canal dele. Dar o foco no aperto, e não esperar o
//! processo pedi-lo, é o que desfaz a corrida em que o pedido atrasado de um
//! processo retomava o foco depois de a pessoa já ter clicado em outro
//! lugar.
//!
//! O pedido de um processo — [`FOCO`](operacao::FOCO) — é o caminho seguro
//! da Pessoa (a DT-1, a 2(a), a 2(b) e a 2(f)); ver [`motivo_do_foco`] e
//! [`pedir_o_foco`]:
//!
//! - **um motivo, uma vez.** O pedido só vale para a superfície que acaba de
//!   abrir — o primeiro pedido dela, sem um clique da Pessoa desde que ela
//!   nasceu —, ou para o serviço que a barra chamou pela Pessoa — o botão
//!   ou a F3 ([`licenciar_pela_barra`]), o primeiro pedido dele, sem um
//!   clique desde o aperto. Fora disso, recusado: o foco muda pelo clique.
//! - **a permissão.** Com um motivo, quem decide é o gate: só quem tem
//!   `system.listen` — a permissão dos nomes do sistema, a 1(b) — ganha o
//!   foco pedido, e a decisão é gravada (`surface.focus`, com o motivo no
//!   recurso). A janela de outro principal só o ganha pelo clique.
//! - **a linha de credencial.** O foco não sai, por pedido de processo
//!   nenhum, do console que o tem enquanto a linha dele pede uma credencial
//!   — o nome, uma senha, um passo da cerimônia —, ou enquanto o que a
//!   Pessoa digitou nele ainda está a caminho
//!   ([`crate::interpretador::segura_o_foco`]). O clique da Pessoa o tira;
//!   a janela que fecha, ou cujo dono morre, também — o foco não fica preso
//!   numa janela morta.
//! - **o console por cima** (a 2(d)). Depois da sequência de atenção — ver
//!   [`crate::teclado`], o Ctrl+Alt+Del —, o console físico fica por cima de
//!   todas as janelas, com o foco: nenhuma escrita do foco numa janela vale
//!   — nem o pedido de um processo, nem o clique, que não acha janela
//!   nenhuma — até o `Esc` ([`trazer_o_console`], [`soltar_o_console`]).
//!
//! # A ordem das travas
//!
//! Superfícies, depois o compositor — é o que uma operação faz, com a vaga
//! na mão, para mexer na camada. O compositor nunca pergunta nada aqui. Os
//! canais de eventos vêm **depois** de soltar a vaga: publicar acorda um
//! fio, e isso não se faz com a tabela parada.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::trava::Mutex;

use crate::arch::TAMANHO_PAGINA;
use crate::grafico::compositor::{Camada, Mistura, NaoCriada};
use protocolo::usuario::superficie::{self, operacao};

/// Quantas superfícies de processo podem existir ao mesmo tempo, somando
/// todos os processos.
pub const MAX: usize = 16;

/// O nome das camadas de processo, no relatório das camadas.
pub const NOME_DA_CAMADA: &str = "superficie";

// A faixa que a ABI reserva à barra é a altura da barra, e não um número
// parecido: uma linha a menos deixaria uma janela cobrir o acento, e uma a
// mais, um vão onde ninguém desenha.
const _: () = assert!(superficie::PRIMEIRA_LINHA as u32 == crate::tela::ALTURA_DA_BARRA);

/// O que um descritor guarda para achar a sua superfície: a vaga, e qual
/// das superfícies que já passaram por ela.
///
/// # Por que a vaga não basta
///
/// Porque ela é reaproveitada, e um descritor pode sobreviver à superfície
/// para a qual apontava: o filho de um `fork` herda o descritor do pai, o
/// pai fecha a superfície, e a vaga fica livre. Se o filho criar uma
/// superfície própria que caia na mesma vaga, o descritor herdado — que
/// apontava para a do pai — passaria a alcançar a nova, porque ela é do
/// filho. Fechá-lo fecharia a janela nova sem ninguém ter pedido.
///
/// A geração é um número que nenhuma outra superfície recebe: o descritor
/// velho continua apontando para a vaga, e é recusado porque a geração não
/// confere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chave {
    pub vaga: usize,
    pub geracao: u64,
}

// O que um processo diz que a janela é, e o leitor dessa descrição, moram
// no `protocolo`, ao lado do escritor que os programas usam: o formato é um
// só, e o lugar dele é um só.
pub use protocolo::usuario::descricao::{Descricao, Elemento, Tipo};

struct Vaga {
    /// O fio que criou a superfície.
    dono: u64,
    /// A autoridade do processo que a criou: o principal dela, para a
    /// composição sobre a janela que pede uma credencial (a DT-1, a C1 (2)).
    autoridade: crate::autorizacao::Autoridade,
    /// O dono, como a barra o escreve — pelo registro, quando ela nasceu, e
    /// nunca pelo que a janela diz de si (a C1 (4)); ver
    /// [`crate::autorizacao::Autoridade::rotulo_do_principal`].
    rotulo: alloc::string::String,
    /// O console do pseudo-terminal do dono quando ela nasceu — a janela de
    /// um Terminal —, pelo índice: a queda dele no meio de uma credencial
    /// (a C3) se reconhece mesmo depois de o pseudo-terminal fechar.
    terminal: Option<u16>,
    geracao: u64,
    /// O canal de entrada, se o processo escolheu um — ver [`Destino`].
    entrada: Option<crate::eventos::Chave>,
    /// Os textos que um agente pediu para os campos desta janela, cada um
    /// com o identificador do campo, na ordem dos pedidos — ver
    /// [`enfileirar_valor`].
    valores: alloc::collections::VecDeque<(i64, alloc::string::String)>,
    /// O que o processo disse que a janela é, se disse.
    descricao: Option<Descricao>,
    /// O clique de quando a superfície nasceu, até o primeiro pedido de
    /// foco dela: é o que a faz "acabar de abrir" — ver [`motivo_do_foco`].
    estreia: Option<u64>,
    camada: Camada,
    largura: u32,
    altura: u32,
    /// Onde os pixels estão no espaço do dono, e quantas páginas.
    endereco: u64,
    paginas: u64,
}

// Tomada sempre por `sem_interrupcoes`, como toda tranca deste kernel, e
// solta no caminho fatal.
static VAGAS: Mutex<[Option<Vaga>; MAX]> = Mutex::new([const { None }; MAX]);

/// Quantas vagas estão ocupadas: o coletor passa por aqui a cada tique, e
/// sem superfície nenhuma ele não precisa tomar a tranca.
static OCUPADAS: AtomicU64 = AtomicU64::new(0);
/// Quantas superfícies já foram criadas, e quantas o coletor tirou de
/// donos mortos.
static CRIADAS: AtomicU64 = AtomicU64::new(0);
/// A geração da próxima superfície — ver [`Chave`].
static PROXIMA_GERACAO: AtomicU64 = AtomicU64::new(1);

/// A geração da superfície que tem o foco do teclado, ou zero.
///
/// A geração, e não a vaga: é o que nenhuma outra superfície recebe, então
/// uma que feche e dê lugar a outra na mesma vaga não herda o foco.
static FOCO: AtomicU64 = AtomicU64::new(0);
static RECOLHIDAS: AtomicU64 = AtomicU64::new(0);

/// Quantas vezes a Pessoa apertou o botão do ponteiro desde o boot — ver
/// [`clique_da_pessoa`] —, e o `Esc` que desfaz a sequência de atenção.
/// Uma superfície que nasceu antes do último clique não "acaba de abrir", e
/// a licença da barra dada antes dele não vale mais: a Pessoa escolheu
/// outra coisa depois. O `Esc` que desfaz a sequência conta pelo mesmo
/// motivo: a janela que nasceu com o console por cima, ou antes dele, não
/// ganha o foco ao abrir quando as janelas voltam.
static CLIQUES: AtomicU64 = AtomicU64::new(0);

/// O console físico está por cima de todas as janelas, com o foco — a
/// sequência de atenção segura (a DT-1, a 2(d)); ver [`trazer_o_console`].
///
/// Escrito só com a versão do foco na mão ([`TROCA`]), como o foco: quem
/// escreve o foco numa janela confere este, na mesma seção, e a troca de um
/// pedido que leu o foco antes da sequência não vale depois dela.
static CONSOLE_POR_CIMA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Quantos pedidos de foco foram recusados — sem motivo, pela linha de
/// credencial ou pelo gate. Para a suíte e o relatório.
static FOCOS_RECUSADOS: AtomicU64 = AtomicU64::new(0);

/// A geração da janela protegida (a DT-1, a C1 (2)): a que tem o foco
/// enquanto a linha do console dela pede uma credencial; zero sem nenhuma.
/// Nenhuma camada de outro principal fica acima dela: ela sobe quando a
/// proteção começa, e sobe de novo acima de cada janela que outro
/// principal cria; a `FRENTE` e o `MOVER` de outro principal são
/// `OCUPADO`. Escrita só com [`VAGAS`] na mão, e lida com ela pelo
/// `controlar` e pelo `criar`: a subida e a recusa não se cruzam. Ver
/// [`reavaliar_a_protecao`].
static PROTEGIDA: AtomicU64 = AtomicU64::new(0);

/// A vez de reavaliar a proteção — ver [`reavaliar_a_protecao`]: duas
/// reavaliações não se cruzam, e a última a escrever é a que leu por
/// último. Tomada sempre por `sem_interrupcoes`, e nunca com outra tranca
/// na mão: com ela, as das superfícies, dos pseudo-terminais, dos consoles
/// e do compositor.
static REAVALIACAO: Mutex<()> = Mutex::new(());

/// As gerações das últimas janelas de Terminal que fecharam, ou cujo dono
/// morreu (a DT-1, a C3 (b)): as teclas que a Pessoa digitou nelas e que
/// ainda estavam na fila das janelas somem, em vez de irem ao console
/// físico — ver [`era_de_um_terminal`]. Um anel: a tarefa do interpretador
/// esvazia a fila muito antes de oito Terminais fecharem. Tomada por
/// `sem_interrupcoes`, também com [`VAGAS`] na mão, e nunca antes de outra
/// tranca.
const TERMINAIS_LEMBRADOS: usize = 8;
static TERMINAIS_FECHADOS: Mutex<([u64; TERMINAIS_LEMBRADOS], usize)> =
    Mutex::new(([0; TERMINAIS_LEMBRADOS], 0));

/// A licença que a barra dá ao serviço que a Pessoa chamou: o fio que ouvia
/// o canal do pedido, e o clique de quando ela apertou — ver
/// [`licenciar_pela_barra`].
#[derive(Clone, Copy)]
struct Licenca {
    fio: u64,
    cliques: u64,
}

// Tomada sempre por `sem_interrupcoes`, e nunca com outra tranca deste
// módulo na mão.
static LICENCA: Mutex<Option<Licenca>> = Mutex::new(None);

/// A versão do foco: cresce a cada escrita de [`FOCO`] e de [`CLIQUES`], e
/// toda escrita deles é feita com ela na mão — ver [`com_a_troca`].
///
/// # Por que uma versão, e não só o `compare_exchange`
///
/// O pedido de um processo confere a linha de credencial (a 2(b)) e o
/// clique (a 2(a)) sobre o foco que leu, e troca depois — e a conferência
/// toma outras trancas, que não se tomam com esta na mão. Entre as duas, o
/// foco pode sair e **voltar** à mesma superfície: o fio do pedido parado
/// pelo tique depois de ler o foco no Terminal, a Pessoa clicando noutra
/// janela e de volta no Terminal, e o `compare_exchange` do pedido, que só
/// compara a geração, passaria — com o clique dela desfeito pelo pedido de
/// antes dele. A versão não volta: a troca só vale se nada escreveu o foco
/// nem contou um clique desde a leitura. Achado pelo caso
/// `caminho: o foco pedido em varios nucleos`, que falhava às vezes.
///
/// Tomada sempre por `sem_interrupcoes` — o ponteiro escreve o foco na
/// interrupção —, depois de [`VAGAS`] quando as duas (o coletor solta o
/// foco de uma órfã com a tabela na mão), e nunca antes de outra tranca:
/// com ela na mão, só se leem e escrevem os atômicos do foco.
static TROCA: Mutex<u64> = Mutex::new(0);

/// `f` com a versão do foco na mão — ver [`TROCA`].
fn com_a_troca<R>(f: impl FnOnce(&mut u64) -> R) -> R {
    crate::arch::sem_interrupcoes(|| f(&mut TROCA.lock()))
}

/// Escreve `geracao` no foco, com a versão na mão; devolve o foco de antes.
/// `None`, sem escrever, para uma janela com o console por cima — ver
/// [`CONSOLE_POR_CIMA`]: o foco fica com ele.
fn escrever_o_foco(geracao: u64) -> Option<u64> {
    com_a_troca(|versao| {
        if geracao != 0 && CONSOLE_POR_CIMA.load(Ordering::Relaxed) {
            return None;
        }
        *versao += 1;
        Some(FOCO.swap(geracao, Ordering::Relaxed))
    })
}

/// Para onde ia a entrada da superfície de geração `geracao`, se ela existe.
fn destino_da_geracao(geracao: u64) -> Option<Destino> {
    if geracao == 0 {
        return None;
    }
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.geracao == geracao)
            .map(Vaga::destino)
    })
}

fn com_vagas<R>(f: impl FnOnce(&mut [Option<Vaga>; MAX]) -> R) -> R {
    crate::arch::sem_interrupcoes(|| f(&mut VAGAS.lock()))
}

/// Por que uma superfície não foi criada, ou uma operação não foi feita.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recusa {
    /// Largura ou altura zero, ou grandes demais.
    Tamanho,
    /// Não há compositor.
    SemTela,
    /// Não há memória, ou vaga na tabela.
    SemMemoria,
    /// A vaga não é uma superfície deste dono.
    NaoEhSua,
    /// A operação não existe, ou o argumento não serve.
    Argumento,
    /// O foco pedido sem motivo: a superfície não acaba de abrir, e a barra
    /// não chamou o processo pela Pessoa (a 2(a)).
    SemMotivo,
    /// O foco está num console cuja linha pede uma credencial, ou com o que
    /// a Pessoa digitou a caminho dele: não sai por pedido (a 2(b)).
    Segurado,
}

/// Por que um processo pode pedir o foco — ver [`motivo_do_foco`]. É o
/// recurso que a decisão do gate grava.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motivo {
    /// A superfície acaba de abrir: o primeiro pedido dela, sem um clique
    /// da Pessoa desde que nasceu.
    Abertura,
    /// A barra chamou o processo pela Pessoa — o botão ou a F3 —, e este é o
    /// primeiro pedido dele desde então, sem um clique no meio.
    Barra,
}

impl Motivo {
    /// O recurso da decisão do gate.
    pub const fn recurso(self) -> &'static str {
        match self {
            Motivo::Abertura => "abertura",
            Motivo::Barra => "barra",
        }
    }
}

/// Um pedido de foco com motivo — ver [`motivo_do_foco`]: o motivo, e o
/// clique da Pessoa de quando ele valeu. A troca ([`pedir_o_foco`]) confere
/// que ela não clicou depois: o pedido que o gate decidiu enquanto ela
/// clicava noutro lugar não desfaz o clique.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PedidoDeFoco {
    pub motivo: Motivo,
    cliques: u64,
}

/// O tamanho em bytes de uma superfície de `largura` por `altura`, se ela
/// estiver dentro dos limites da ABI.
pub fn bytes_de(largura: u32, altura: u32) -> Option<u64> {
    if largura == 0
        || altura == 0
        || largura > superficie::MAIOR_LADO
        || altura > superficie::MAIOR_LADO
    {
        return None;
    }
    let bytes = largura as u64 * altura as u64 * 4;
    (bytes <= superficie::MAIOR_TAMANHO).then_some(bytes)
}

/// Cria uma superfície de `largura` por `altura` para `dono`, e a mapeia no
/// espaço **ativo** a partir de `endereco`. Devolve a chave dela.
///
/// Quem chama já conferiu que a faixa é do processo e está livre; aqui
/// mora o que só existe com a camada: os frames dela. Tudo ou nada — no
/// erro, nem camada nem página.
pub fn criar(
    dono: u64,
    autoridade: crate::autorizacao::Autoridade,
    largura: u32,
    altura: u32,
    endereco: u64,
) -> Result<Chave, Recusa> {
    bytes_de(largura, altura).ok_or(Recusa::Tamanho)?;
    let rotulo = autoridade.rotulo_do_principal();
    let terminal = match crate::pseudoterminal::console_do_dono(dono) {
        Some(crate::pessoas::Console::Terminal(i)) => Some(i),
        _ => None,
    };
    // Nasce abaixo da barra, e não na origem: invisível ou não, uma camada
    // de processo não fica, nem por um instante, na faixa da barra — a
    // opacidade é do processo, e ele a mostraria ali sem mover.
    let (x, y) = superficie::posicao_permitida(0, 0);
    let camada =
        Camada::nova_oculta(NOME_DA_CAMADA, x, y, largura, altura).map_err(|e| match e {
            NaoCriada::SemCompositor => Recusa::SemTela,
            NaoCriada::Recusada(_) => Recusa::SemMemoria,
        })?;
    let (origem, bytes) = camada.memoria().ok_or(Recusa::SemMemoria)?;
    let paginas = bytes / TAMANHO_PAGINA;
    crate::paginacao::espelhar_no_usuario(origem, endereco, paginas).map_err(|motivo| {
        crate::log_warn!(
            "superficies",
            "superficie nao mapeada no processo: {}",
            motivo
        );
        Recusa::SemMemoria
    })?;

    let geracao = PROXIMA_GERACAO.fetch_add(1, Ordering::Relaxed);
    let vaga = Vaga {
        dono,
        autoridade,
        rotulo,
        terminal,
        geracao,
        entrada: None,
        valores: alloc::collections::VecDeque::new(),
        descricao: None,
        estreia: Some(CLIQUES.load(Ordering::Relaxed)),
        camada,
        largura,
        altura,
        endereco,
        paginas,
    };
    let guardada = com_vagas(|vagas| {
        let i = vagas.iter().position(Option::is_none)?;
        // A camada nasceu no topo, invisível: com uma janela protegida de
        // outro principal (a C1 (2)), ela sobe acima da nova — na mesma
        // seção que guarda a vaga, e que a reavaliação usa para subir e o
        // `controlar` para recusar.
        subir_a_protegida_acima_de(vagas, &vaga.autoridade);
        vagas[i] = Some(vaga);
        Some(i)
    });
    match guardada {
        Some(i) => {
            OCUPADAS.fetch_add(1, Ordering::Relaxed);
            CRIADAS.fetch_add(1, Ordering::Relaxed);
            Ok(Chave { vaga: i, geracao })
        }
        // Sem vaga, desfaz na ordem inversa: o mapeamento do processo, e a
        // camada quando o valor sai de escopo.
        None => {
            crate::paginacao::desfazer_espelho(origem, endereco, paginas);
            Err(Recusa::SemMemoria)
        }
    }
}

/// A vaga guarda a superfície da `chave`, e ela é de `dono`?
fn confere(v: &Vaga, chave: Chave, dono: u64) -> bool {
    v.geracao == chave.geracao && v.dono == dono
}

/// Faz a operação `op` com `argumento` na superfície da `chave`, se ela for
/// de `dono`.
///
/// [`ENTRADA`](operacao::ENTRADA) não passa por aqui — o argumento dela é um
/// descritor, que só quem atende a chamada sabe resolver: ver
/// [`definir_entrada`].
///
/// Nem [`FOCO`](operacao::FOCO): o pedido passa pelo gate, e quem o atende
/// é a chamada de sistema — ver [`motivo_do_foco`], [`pedir_o_foco`] e
/// [`soltar_o_foco_pedido`].
pub fn controlar(chave: Chave, dono: u64, op: u64, argumento: u64) -> Result<(), Recusa> {
    com_vagas(|vagas| {
        let Some(v) = vagas.get(chave.vaga).and_then(Option::as_ref) else {
            return Err(Recusa::NaoEhSua);
        };
        if !confere(v, chave, dono) {
            return Err(Recusa::NaoEhSua);
        }
        // A janela protegida de outro principal (a DT-1, a C1 (2)): a
        // `FRENTE` e o `MOVER` desta não passam por cima dela — `OCUPADO`,
        // como o foco pedido na 2(b).
        if matches!(op, operacao::MOVER | operacao::FRENTE)
            && de_outro_principal_que_a_protegida(vagas, v)
        {
            PROTECOES_RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return Err(Recusa::Segurado);
        }
        let camada = &v.camada;
        // Uma camada que o compositor recusou mexer não é erro do processo:
        // a operação foi aceita, e o que não pôde ser composto agora fica
        // pendente no compositor.
        let _ = match op {
            operacao::MOVER => {
                // Para cima da barra, não: a superfície para nela, como numa
                // borda — ver `superficie::PRIMEIRA_LINHA`.
                let (x, y) = superficie::de_posicao(argumento);
                let (x, y) = superficie::posicao_permitida(x, y);
                camada.mover(x, y)
            }
            operacao::DANO => {
                let (x, y, largura, altura) = superficie::de_retangulo(argumento);
                let (x, y, largura, altura) = (x as u32, y as u32, largura as u32, altura as u32);
                // O retângulo precisa caber na superfície. Recortar em
                // silêncio esconderia do processo um erro de conta dele —
                // e o pedaço que ficou de fora nunca apareceria.
                if x + largura > v.largura || y + altura > v.altura {
                    return Err(Recusa::Argumento);
                }
                camada.recompor(x, y, largura, altura)
            }
            operacao::FRENTE => camada.trazer_para_frente(),
            operacao::OPACIDADE => {
                let opacidade = u8::try_from(argumento).map_err(|_| Recusa::Argumento)?;
                camada.definir_opacidade(opacidade)
            }
            // O foco pedido não passa por aqui: ele passa pelo gate, e
            // avisa quem o perde fora da tranca — ver `pedir_o_foco`.
            operacao::FOCO => return Err(Recusa::Argumento),
            operacao::MISTURA => camada.definir_mistura(match argumento {
                operacao::OPACA => Mistura::Opaca,
                operacao::ALFA => Mistura::Alfa,
                _ => return Err(Recusa::Argumento),
            }),
            _ => return Err(Recusa::Argumento),
        };
        Ok(())
    })
}

/// Quantas `FRENTE` e `MOVER` a proteção recusou (a C1 (2)). Para a suíte.
static PROTECOES_RECUSADAS: AtomicU64 = AtomicU64::new(0);

/// A vaga `v` é de outro principal que a janela protegida — ver
/// [`PROTEGIDA`] —, e não é ela. Com a tabela na mão.
fn de_outro_principal_que_a_protegida(vagas: &[Option<Vaga>; MAX], v: &Vaga) -> bool {
    let protegida = PROTEGIDA.load(Ordering::Relaxed);
    if protegida == 0 || v.geracao == protegida {
        return false;
    }
    vagas
        .iter()
        .flatten()
        .find(|p| p.geracao == protegida)
        .is_some_and(|p| !p.autoridade.mesmo_principal(&v.autoridade))
}

/// Sobe a janela protegida, se há uma e é de outro principal que
/// `autoridade`, ao topo das camadas de processo. Com a tabela na mão: as
/// superfícies, e então o compositor — a ordem das duas.
fn subir_a_protegida_acima_de(
    vagas: &[Option<Vaga>; MAX],
    autoridade: &crate::autorizacao::Autoridade,
) {
    let protegida = PROTEGIDA.load(Ordering::Relaxed);
    if protegida == 0 {
        return;
    }
    if let Some(p) = vagas.iter().flatten().find(|p| p.geracao == protegida)
        && !p.autoridade.mesmo_principal(autoridade)
    {
        let _ = p.camada.trazer_para_frente();
    }
}

/// A proteção da janela com o foco (a DT-1, a C1 (2)), conferida de novo:
/// a janela com o foco é de um Terminal cuja linha pede uma credencial — o
/// nome, uma senha, um passo da cerimônia, o resto de uma senha que ele
/// engole, ou a credencial digitada junto do comando
/// ([`crate::interpretador::linha_de_credencial`]) —, e o console não está
/// por cima (ali nenhuma janela se compõe, a 2(d)). A proteção que começa
/// sobe a janela ao topo das camadas de processo: o que outro principal pôs
/// por cima dela antes — quase invisível, ou imitando-a — fica embaixo, e
/// o clique da Pessoa no que ela vê do Terminal vai ao Terminal.
///
/// Chamada depois de toda mudança do foco e de toda tecla, Enter ou aviso
/// que muda a linha de um console; e redesenha o dono do foco na barra (a
/// C1 (4)). A linha que vira sem quem chame — nenhuma, hoje — é conferida
/// na seguinte. Só a linha: o que a Pessoa digitou a caminho não protege
/// (a 2(b) o confere no foco pedido), senão cada tecla subiria a janela.
pub fn reavaliar_a_protecao() {
    crate::arch::sem_interrupcoes(|| {
        let _vez = REAVALIACAO.lock();
        let foco = FOCO.load(Ordering::Relaxed);
        let alvo = if foco == 0 || CONSOLE_POR_CIMA.load(Ordering::Relaxed) {
            0
        } else {
            match console_do_foco(foco) {
                Some((console @ crate::pessoas::Console::Terminal(_), _))
                    if crate::interpretador::linha_de_credencial(console) =>
                {
                    foco
                }
                _ => 0,
            }
        };
        com_vagas(|vagas| {
            let antes = PROTEGIDA.swap(alvo, Ordering::Relaxed);
            if alvo != 0
                && antes != alvo
                && let Some(p) = vagas.iter().flatten().find(|p| p.geracao == alvo)
            {
                let _ = p.camada.trazer_para_frente();
            }
        });
    });
    crate::barra::atualizar_o_dono_do_foco();
}

/// A geração da janela protegida, ou zero — ver [`PROTEGIDA`]. Para a
/// suíte.
#[cfg(feature = "modo-teste")]
pub fn protegida_de_teste() -> u64 {
    PROTEGIDA.load(Ordering::Relaxed)
}

/// Há uma janela protegida agora — ver [`PROTEGIDA`]: o `press` de um
/// agente nos botões da barra que abrem ou trazem uma janela é recusado (o
/// A1 do adversário dos residuais; ver `ui::agir`).
pub fn ha_janela_protegida() -> bool {
    PROTEGIDA.load(Ordering::SeqCst) != 0
}

/// Só para a suíte: o que roda, uma vez, entre o foco cair da janela que
/// fechou e a conferência do console dela ([`depois_de_fechar`]) — como o
/// fio de outro núcleo o poria ali (o A2 do adversário dos residuais).
#[cfg(feature = "modo-teste")]
static NO_MEIO_DA_QUEDA: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda no meio da queda.
#[cfg(feature = "modo-teste")]
pub fn no_meio_da_queda_de_teste(gancho: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *NO_MEIO_DA_QUEDA.lock() = gancho);
}

/// Quantas `FRENTE` e `MOVER` a proteção recusou. Para a suíte.
#[cfg(feature = "modo-teste")]
pub fn protecoes_recusadas() -> u64 {
    PROTECOES_RECUSADAS.load(Ordering::Relaxed)
}

/// O dono da janela com o foco, como a barra o escreve (a DT-1, a C1 (4)):
/// `console` com o foco no kernel — o console físico —, ou o principal do
/// processo dono da janela, pelo registro de quando ela nasceu
/// ([`Vaga::rotulo`]). Nunca o título nem a descrição da janela: o que ela
/// diz de si não chega aqui.
pub fn dono_do_foco() -> alloc::string::String {
    let foco = FOCO.load(Ordering::Relaxed);
    if foco == 0 {
        return alloc::string::String::from("console");
    }
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.geracao == foco)
            .map(|v| v.rotulo.clone())
    })
    .unwrap_or_else(|| alloc::string::String::from("console"))
}

/// O foco está na janela de um Terminal do console de índice `i` — a de um
/// dono que tinha esse pseudo-terminal quando ela nasceu. Para o console
/// que fecha (a C3 (a)): ver `interpretador::fechar_console`.
pub fn foco_no_terminal(i: u16) -> bool {
    // `SeqCst`: a outra metade da queda (`soltar_o_foco`) — ver
    // `interpretador::QUEDA`.
    let foco = FOCO.load(Ordering::SeqCst);
    foco != 0
        && com_vagas(|vagas| {
            vagas
                .iter()
                .flatten()
                .any(|v| v.geracao == foco && v.terminal == Some(i))
        })
}

/// A janela de geração `geracao` era de um Terminal, e fechou — ou o dono
/// dela morreu — há pouco (a DT-1, a C3 (b)): as teclas que a Pessoa digitou
/// nela, e que ainda estavam na fila das janelas, somem.
pub fn era_de_um_terminal(geracao: u64) -> bool {
    geracao != 0 && crate::arch::sem_interrupcoes(|| TERMINAIS_FECHADOS.lock().0.contains(&geracao))
}

/// Lembra que a janela de Terminal de geração `geracao` fechou — ver
/// [`TERMINAIS_FECHADOS`].
fn lembrar_o_terminal_fechado(geracao: u64) {
    crate::arch::sem_interrupcoes(|| {
        let mut anel = TERMINAIS_FECHADOS.lock();
        let i = anel.1 % TERMINAIS_LEMBRADOS;
        anel.0[i] = geracao;
        anel.1 = anel.1.wrapping_add(1);
    });
}

/// Leva a camada `camada` de um processo a `(x, y)` **sem** o limite da
/// barra — para a suíte simular o que aconteceria se ele falhasse, e
/// conferir as defesas que não dependem dele. Falso se não há superfície
/// com essa camada.
#[cfg(feature = "modo-teste")]
pub fn mover_sem_limite(camada: u32, x: i32, y: i32) -> bool {
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.camada.id() == camada)
            .is_some_and(|v| v.camada.mover(x, y).is_ok())
    })
}

/// Faz de `canal` o canal de entrada da superfície da `chave`, se ela for de
/// `dono`. Quem chama já conferiu que `dono` escuta o canal.
pub fn definir_entrada(
    chave: Chave,
    dono: u64,
    canal: crate::eventos::Chave,
) -> Result<(), Recusa> {
    com_vagas(|vagas| {
        let Some(v) = vagas.get_mut(chave.vaga).and_then(Option::as_mut) else {
            return Err(Recusa::NaoEhSua);
        };
        if !confere(v, chave, dono) {
            return Err(Recusa::NaoEhSua);
        }
        v.entrada = Some(canal);
        Ok(())
    })
}

/// Quantos textos de campo esperam, no máximo, numa superfície.
///
/// Um processo que não os tira não faz o kernel guardar texto sem fim: o
/// quinto pedido é recusado ao agente, com o motivo.
pub const MAIS_VALORES: usize = 4;

/// Guarda `texto` para o campo `id` da janela da `camada`, e devolve para
/// quem vai o aviso.
///
/// # Por que uma fila, e não um lugar só
///
/// Porque o aviso — um evento de ação — e o texto andam separados: o texto
/// não cabe num evento. Com um lugar só, dois campos definidos um depois do
/// outro, antes de o processo rodar, deixariam no lugar o texto do segundo,
/// e o processo, atendendo o aviso do primeiro, o poria no primeiro campo.
/// Com a fila, cada aviso tira o texto dele, na ordem.
pub fn enfileirar_valor(camada: u32, id: i64, texto: &str) -> Result<Destino, &'static str> {
    com_vagas(|vagas| {
        let v = vagas
            .iter_mut()
            .flatten()
            .find(|v| v.camada.id() == camada)
            .ok_or("a janela do campo fechou")?;
        if v.valores.len() == MAIS_VALORES {
            return Err("o dono da janela nao tirou os valores anteriores");
        }
        v.valores
            .push_back((id, alloc::string::String::from(texto)));
        Ok(v.destino())
    })
}

/// Se um texto de campo para a janela da `camada` caberia agora na fila
/// dela: a janela de pé, e menos de [`MAIS_VALORES`] esperando. Não guarda
/// nada — para quem confere antes de mudar alguma coisa, como a interface
/// antes da conta da coordenação.
pub fn caberia_um_valor(camada: u32) -> Result<(), &'static str> {
    com_vagas(|vagas| {
        let v = vagas
            .iter()
            .flatten()
            .find(|v| v.camada.id() == camada)
            .ok_or("a janela do campo fechou")?;
        if v.valores.len() == MAIS_VALORES {
            return Err("o dono da janela nao tirou os valores anteriores");
        }
        Ok(())
    })
}

/// Desiste do último texto guardado para a janela da `camada`: o aviso dele
/// não chegou ao processo, e um texto sem aviso ficaria na frente do texto
/// do próximo.
pub fn desistir_do_valor(camada: u32) {
    com_vagas(|vagas| {
        if let Some(v) = vagas.iter_mut().flatten().find(|v| v.camada.id() == camada) {
            v.valores.pop_back();
        }
    });
}

/// Por que um texto de campo não foi entregue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemValor {
    /// A superfície não é de quem pediu.
    NaoEhSua,
    /// Não há texto esperando.
    Nenhum,
    /// O texto é maior que o buffer; ele fica na fila.
    NaoCabe,
}

/// Tira o texto mais antigo que espera na superfície da `chave`, se ela for
/// de `dono` e ele couber em `destino`. Devolve quantos bytes.
pub fn tirar_valor(chave: Chave, dono: u64, destino: &mut [u8]) -> Result<usize, SemValor> {
    com_vagas(|vagas| {
        let v = vagas
            .get_mut(chave.vaga)
            .and_then(Option::as_mut)
            .filter(|v| confere(v, chave, dono))
            .ok_or(SemValor::NaoEhSua)?;
        let (_, texto) = v.valores.front().ok_or(SemValor::Nenhum)?;
        let bytes = texto.as_bytes();
        if bytes.len() > destino.len() {
            return Err(SemValor::NaoCabe);
        }
        destino[..bytes.len()].copy_from_slice(bytes);
        let n = bytes.len();
        v.valores.pop_front();
        Ok(n)
    })
}

/// Para quem vai a entrada de uma superfície: qual ela é, e o canal.
///
/// Uma cópia, tirada sob a tranca e usada fora dela: a entrega publica num
/// canal, e publicar não se faz com a tabela parada. Se a superfície fechar
/// entre um e outro, o evento vai para um canal que ainda existe — e que o
/// processo, que acabou de fechar a janela, ignora —, ou para nenhum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destino {
    /// A geração da superfície — ver [`Chave`].
    pub geracao: u64,
    /// O canal de entrada; `None` é o canal das janelas.
    pub entrada: Option<crate::eventos::Chave>,
}

impl Destino {
    /// O mesmo canal que `outro`: o mesmo processo, para quem a troca de
    /// foco entre duas janelas suas não é perda.
    pub fn mesmo_canal(&self, outro: &Destino) -> bool {
        self.entrada == outro.entrada
    }
}

impl Vaga {
    fn destino(&self) -> Destino {
        Destino {
            geracao: self.geracao,
            entrada: self.entrada,
        }
    }
}

/// Publica `evento` no canal de entrada de `destino`.
pub fn publicar_para(
    destino: Destino,
    evento: protocolo::usuario::evento::Evento,
) -> Result<(), crate::eventos::NaoPublicado> {
    match destino.entrada {
        Some(canal) => crate::eventos::publicar_em(canal, evento),
        None => crate::eventos::publicar(protocolo::usuario::evento::CANAL_DAS_JANELAS, evento),
    }
}

/// Se um evento publicado agora para `destino` entraria — ver
/// [`crate::eventos::caberia_em`]. Não publica nada.
pub fn caberia_para(destino: Destino) -> Result<(), crate::eventos::NaoPublicado> {
    match destino.entrada {
        Some(canal) => crate::eventos::caberia_em(canal),
        None => crate::eventos::caberia(protocolo::usuario::evento::CANAL_DAS_JANELAS),
    }
}

/// O mesmo, dizendo só se havia quem escutasse. Uma fila cheia conta como
/// entregue: o processo existe, e o canal contou o que recusou.
pub fn entregar(destino: Destino, evento: protocolo::usuario::evento::Evento) -> bool {
    !matches!(
        publicar_para(destino, evento),
        Err(crate::eventos::NaoPublicado::SemOuvinte)
    )
}

/// Para quem vai a entrada da superfície cuja camada é `camada`, se ela for
/// de processo.
pub fn destino_da_camada(camada: u32) -> Option<Destino> {
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.camada.id() == camada)
            .map(Vaga::destino)
    })
}

/// O fio dono da superfície cuja camada é `camada`, se ela for de processo.
pub fn dono_da_camada(camada: u32) -> Option<u64> {
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.camada.id() == camada)
            .map(|v| v.dono)
    })
}

/// A janela com o foco, para quem decide uma tecla: para onde ela vai, de
/// quem é a janela, e o campo que a descrição declara que recebe as teclas
/// — o índice dele na descrição, o identificador do processo e o valor.
pub struct JanelaComFoco {
    pub destino: Destino,
    pub dono: u64,
    pub camada: u32,
    /// A janela é de um Terminal — ver [`Vaga::terminal`].
    pub terminal: bool,
    pub campo: Option<(usize, alloc::string::String)>,
}

/// A janela com o foco, se alguma tem. Para a suíte: a tecla vai à janela
/// em que a Pessoa a digitou ([`janela_da_geracao`]).
#[cfg(feature = "modo-teste")]
pub fn janela_com_foco() -> Option<JanelaComFoco> {
    janela_da_geracao(FOCO.load(Ordering::Relaxed))
}

/// A geração da superfície com o foco; zero com o foco no kernel. O
/// tratador do teclado a guarda com cada tecla para uma janela: a tecla é da
/// janela em que a Pessoa a digitou — ver `teclado::PARA_JANELAS`.
pub fn geracao_do_foco() -> u64 {
    FOCO.load(Ordering::Relaxed)
}

/// A janela de geração `geracao`, se ela ainda existe — a de uma tecla que
/// a Pessoa digitou com o foco nela, tenha ou não o foco agora.
pub fn janela_da_geracao(geracao: u64) -> Option<JanelaComFoco> {
    if geracao == 0 {
        return None;
    }
    com_vagas(|vagas| {
        let v = vagas.iter().flatten().find(|v| v.geracao == geracao)?;
        let campo = v.descricao.as_ref().and_then(|d| {
            let id = d.foco?;
            let i = d.elementos.iter().position(|e| e.id == id)?;
            Some((i, d.elementos[i].valor.clone().unwrap_or_default()))
        });
        Some(JanelaComFoco {
            destino: v.destino(),
            dono: v.dono,
            camada: v.camada.id(),
            terminal: v.terminal.is_some(),
            campo,
        })
    })
}

/// O campo que uma janela de `dono` declara na linha `foco` — a camada e
/// o índice dele na descrição —, se alguma declara: o campo da janela de um
/// Terminal, pelo dono do pseudo-terminal, para o console coordenar a tecla
/// onde a consome (`interpretador::tecla_coordenada`). A primeira, se o
/// dono tiver mais de uma: o Terminal tem uma só.
pub fn campo_do_dono(dono: u64) -> Option<(u32, usize)> {
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .filter(|v| v.dono == dono)
            .find_map(|v| {
                let d = v.descricao.as_ref()?;
                let id = d.foco?;
                let i = d.elementos.iter().position(|e| e.id == id)?;
                Some((v.camada.id(), i))
            })
    })
}

/// Para quem vão as teclas: a superfície com o foco, se alguma tem.
pub fn destino_do_foco() -> Option<Destino> {
    let foco = FOCO.load(Ordering::Relaxed);
    if foco == 0 {
        return None;
    }
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.geracao == foco)
            .map(Vaga::destino)
    })
}

/// Dá o foco a `destino`, e avisa quem o perdeu — se era de outro canal.
/// Devolve se o foco mudou de mãos.
fn focar(destino: Destino) -> bool {
    // Quem tinha é o que a troca tirou, e não o que se leu antes dela: um
    // aperto do ponteiro no meio de um pedido de foco avisaria o dono
    // errado.
    //
    // E a troca só vale com a superfície viva, conferida com a tabela na
    // mão — a ordem das duas: [`VAGAS`] e então [`TROCA`]. O ponteiro lê a
    // janela debaixo do clique e escreve o foco depois, e ela pode fechar no
    // meio: o `largar` tira a vaga e solta o foco que for dela — e o dela
    // ainda não era. Escrito assim mesmo, o foco ficava numa geração morta:
    // as teclas iam ao físico pela fila das janelas, e a 2(b) não achava
    // console nenhum para segurar.
    let anterior = com_vagas(|vagas| {
        let viva = vagas.iter().flatten().any(|v| v.geracao == destino.geracao);
        viva.then(|| escrever_o_foco(destino.geracao)).flatten()
    });
    let Some(anterior) = anterior else {
        return false;
    };
    let trocou = avisar_perda(destino_da_geracao(anterior), Some(destino));
    reavaliar_a_protecao();
    trocou
}

/// A Pessoa apertou o botão do ponteiro: o que nasceu antes deste clique
/// não acaba mais de abrir, e a licença da barra dada antes dele não vale
/// mais — ver [`motivo_do_foco`]. Chamada pelo ponteiro em todo aperto,
/// sobre uma janela, sobre a barra ou fora de tudo.
pub fn clique_da_pessoa() {
    com_a_troca(|versao| {
        *versao += 1;
        CLIQUES.fetch_add(1, Ordering::Relaxed);
    });
}

/// Dá o foco a `destino` pelo clique da Pessoa — o ponteiro, que já contou
/// o clique ([`clique_da_pessoa`]). O clique é dela: muda o foco também de
/// um console com a linha pedindo uma credencial (a 2(b) segura o foco
/// contra o pedido de um processo, e não contra a Pessoa). Devolve se o
/// foco mudou de mãos. A janela que fechou entre o ponteiro a ler e o foco
/// ser escrito não o ganha: o foco não fica numa janela morta. Com o
/// console por cima, nenhuma o ganha: o clique que leu a janela antes da
/// sequência não a desfaz.
pub fn focar_pelo_clique(destino: Destino) -> bool {
    focar(destino)
}

/// A barra chamou um serviço pela Pessoa — o botão ou a F3 (a 2(f)): o fio
/// `fio`, que ouvia o canal do pedido, pode pedir o foco uma vez, fora da
/// abertura, até a Pessoa clicar de novo. `None` — o `press` de um agente,
/// ou um pedido sem ouvinte — tira a licença que houvesse: o agente traz o
/// serviço para a frente, e não o teclado da Pessoa com ele.
pub fn licenciar_pela_barra(fio: Option<u64>) {
    let licenca = fio.map(|fio| Licenca {
        fio,
        cliques: CLIQUES.load(Ordering::Relaxed),
    });
    crate::arch::sem_interrupcoes(|| *LICENCA.lock() = licenca);
}

/// Tira a licença da barra se ela for de `fio` — o pedido que a deu não
/// chegou a ele.
pub fn revogar_a_licenca_de(fio: u64) {
    crate::arch::sem_interrupcoes(|| {
        let mut licenca = LICENCA.lock();
        if licenca.is_some_and(|l| l.fio == fio) {
            *licenca = None;
        }
    });
}

/// Por que o processo `dono` pode pedir o foco para a superfície da
/// `chave` — a 2(a) e a parte da barra da 2(f). `Ok(None)` se ela já tem o
/// foco: não há o que mudar, e nada se gasta.
///
/// Gasta o que usa, e uma vez: a estreia da superfície vale no primeiro
/// pedido dela — dado ou recusado —, e só se a Pessoa não clicou desde que
/// ela nasceu; a licença da barra vale no primeiro pedido do fio
/// licenciado — de qualquer superfície dele —, e só se a Pessoa não clicou
/// desde o aperto. Sem nenhum dos dois, [`Recusa::SemMotivo`]: o foco muda
/// pelo clique.
///
/// Quem decide se o motivo basta é o gate, depois — ver
/// `usuario::controlar`: só quem tem `system.listen` ganha o foco pedido.
pub fn motivo_do_foco(chave: Chave, dono: u64) -> Result<Option<PedidoDeFoco>, Recusa> {
    let cliques = CLIQUES.load(Ordering::Relaxed);
    let estreia = com_vagas(|vagas| {
        let v = vagas
            .get_mut(chave.vaga)
            .and_then(Option::as_mut)
            .filter(|v| confere(v, chave, dono))
            .ok_or(Recusa::NaoEhSua)?;
        if FOCO.load(Ordering::Relaxed) == v.geracao {
            return Ok(None);
        }
        Ok(Some(v.estreia.take()))
    })?;
    // A licença sai com o primeiro pedido do fio dela, use-o ou não — também
    // o da superfície que já tem o foco: uma vez.
    let licenca = crate::arch::sem_interrupcoes(|| {
        let mut licenca = LICENCA.lock();
        if licenca.is_some_and(|l| l.fio == dono) {
            licenca.take()
        } else {
            None
        }
    });
    let Some(estreia) = estreia else {
        return Ok(None);
    };
    let motivo = if estreia == Some(cliques) {
        Some(Motivo::Abertura)
    } else if licenca.is_some_and(|l| l.cliques == cliques) {
        Some(Motivo::Barra)
    } else {
        None
    };
    if let Some(motivo) = motivo {
        Ok(Some(PedidoDeFoco { motivo, cliques }))
    } else {
        FOCOS_RECUSADOS.fetch_add(1, Ordering::Relaxed);
        Err(Recusa::SemMotivo)
    }
}

/// O console de quem tem o foco `geracao`, e para onde vai a entrada dele:
/// o físico, com o foco no kernel; o console de um Terminal, com o foco na
/// janela dele; nenhum, com o foco numa janela que não é de Terminal.
fn console_do_foco(geracao: u64) -> Option<(crate::pessoas::Console, Option<Destino>)> {
    if geracao == 0 {
        return Some((crate::pessoas::Console::Fisico, None));
    }
    let (dono, destino) = com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.geracao == geracao)
            .map(|v| (v.dono, v.destino()))
    })?;
    let console = crate::pseudoterminal::console_do_dono(dono)?;
    Some((console, Some(destino)))
}

/// O foco `geracao` está segurado (a 2(b)): o console que o tem pede uma
/// credencial, ou tem o que a Pessoa digitou a caminho — ver
/// [`crate::interpretador::segura_o_foco`].
///
/// O que está a caminho conta porque a linha muda quando o console o
/// consome: o Enter do `login` na fila faz a linha pedir o nome depois — e
/// o foco tirado antes levaria o nome e a senha a outra janela. A caminho
/// do físico, a fila do teclado; de um Terminal, a fila do teclado para a
/// janela com o foco, uma tecla no canal da janela — na fila, ou na mão do
/// Terminal, que a leu e ainda não a escreveu
/// ([`crate::eventos::tecla_a_caminho`]) — e o pseudo-terminal, como no
/// `press` recusado na caixa de fechar (`ui::conferir_o_fechar`).
fn segurado(geracao: u64) -> bool {
    use crate::pessoas::Console;
    // O console por cima segura o foco, qualquer que seja a linha dele (a
    // 2(d)).
    if CONSOLE_POR_CIMA.load(Ordering::Relaxed) {
        return true;
    }
    let Some((console, destino)) = console_do_foco(geracao) else {
        return false;
    };
    let a_caminho = match console {
        Console::Fisico => crate::teclado::teclas_para_o_console(),
        Console::Terminal(i) => {
            crate::teclado::teclas_para_a_janela()
                || destino
                    .and_then(|d| d.entrada)
                    .is_some_and(crate::eventos::tecla_a_caminho)
                || crate::pseudoterminal::entrada_a_caminho(usize::from(i))
        }
    };
    crate::interpretador::segura_o_foco(console, a_caminho)
}

/// Se o foco pedido agora sairia de um console que o segura (a 2(b)) — ver
/// [`segurado`]. A conferência de antes do gate: um pedido que a linha de
/// credencial recusa não pede decisão. [`pedir_o_foco`] confere de novo,
/// junto com a troca.
pub fn foco_segurado() -> bool {
    segurado(FOCO.load(Ordering::Relaxed))
}

/// Dá o foco à superfície da `chave`, de `dono`, que o pediu com um motivo
/// que o gate aceitou — a menos que o console que o tem o segure (a 2(b)):
/// [`Recusa::Segurado`].
///
/// A conferência e a troca andam juntas, pela versão do foco ([`TROCA`]):
/// a troca só vale se nada escreveu o foco nem contou um clique desde a
/// leitura — senão, confere de novo, sobre o de agora. E o clique da
/// Pessoa depois do motivo — enquanto o gate decidia — gasta o pedido:
/// [`Recusa::SemMotivo`]. O que não anda junto é a linha do console: o
/// Enter que a faz pedir uma credencial entre a conferência e a troca — a
/// fila vazia, a tecla já tirada dela e ainda não tratada — passa; é a
/// borda que a 2(d) fecha para quem a aperta: a sequência sobe a versão, e
/// a troca lida antes dela confere de novo, e o console por cima a segura
/// ([`trazer_o_console`]).
pub fn pedir_o_foco(chave: Chave, dono: u64, pedido: PedidoDeFoco) -> Result<(), Recusa> {
    loop {
        let (atual, versao) = com_a_troca(|versao| (FOCO.load(Ordering::Relaxed), *versao));
        let destino = com_vagas(|vagas| {
            vagas
                .get(chave.vaga)
                .and_then(Option::as_ref)
                .filter(|v| confere(v, chave, dono))
                .map(Vaga::destino)
        })
        .ok_or(Recusa::NaoEhSua)?;
        if atual == destino.geracao {
            return Ok(());
        }
        if CLIQUES.load(Ordering::Relaxed) != pedido.cliques {
            FOCOS_RECUSADOS.fetch_add(1, Ordering::Relaxed);
            return Err(Recusa::SemMotivo);
        }
        if segurado(atual) {
            FOCOS_RECUSADOS.fetch_add(1, Ordering::Relaxed);
            return Err(Recusa::Segurado);
        }
        #[cfg(feature = "modo-teste")]
        no_meio_do_pedido();
        let anterior = destino_da_geracao(atual);
        let trocou = com_a_troca(|v| {
            if *v != versao {
                return false;
            }
            *v += 1;
            FOCO.store(destino.geracao, Ordering::Relaxed);
            true
        });
        if trocou {
            avisar_perda(anterior, Some(destino));
            reavaliar_a_protecao();
            return Ok(());
        }
    }
}

/// O processo `dono` devolve ao kernel o foco da superfície da `chave`, se
/// ela o tem. Menos de um console que o segura (a 2(b)) — a janela do
/// Terminal com a linha pedindo uma credencial —: [`Recusa::Segurado`].
pub fn soltar_o_foco_pedido(chave: Chave, dono: u64) -> Result<(), Recusa> {
    let geracao = com_vagas(|vagas| {
        vagas
            .get(chave.vaga)
            .and_then(Option::as_ref)
            .filter(|v| confere(v, chave, dono))
            .map(|v| v.geracao)
    })
    .ok_or(Recusa::NaoEhSua)?;
    loop {
        let (atual, versao) = com_a_troca(|versao| (FOCO.load(Ordering::Relaxed), *versao));
        if atual != geracao {
            return Ok(());
        }
        if segurado(geracao) {
            FOCOS_RECUSADOS.fetch_add(1, Ordering::Relaxed);
            return Err(Recusa::Segurado);
        }
        let soltou = com_a_troca(|v| {
            if *v != versao {
                return false;
            }
            *v += 1;
            FOCO.store(0, Ordering::Relaxed);
            true
        });
        if soltou {
            reavaliar_a_protecao();
            return Ok(());
        }
    }
}

/// Um pedido de foco que o gate recusou: contado com os outros.
pub fn foco_negado() {
    FOCOS_RECUSADOS.fetch_add(1, Ordering::Relaxed);
}

/// Quantos pedidos de foco foram recusados desde o boot — sem motivo, pela
/// linha de credencial ou pelo gate. Para a suíte.
#[cfg(feature = "modo-teste")]
pub fn focos_recusados() -> u64 {
    FOCOS_RECUSADOS.load(Ordering::Relaxed)
}

/// Devolve o foco ao kernel, e avisa quem o tinha. Devolve se alguma
/// superfície o tinha.
pub fn devolver_foco() -> bool {
    let anterior = escrever_o_foco(0).unwrap_or(0);
    let trocou = avisar_perda(destino_da_geracao(anterior), None);
    reavaliar_a_protecao();
    trocou
}

/// A sequência de atenção (a 2(d)): o console físico por cima das janelas,
/// com o foco — devolvido ao kernel, e quem o tinha avisado, como no clique
/// fora delas —, segurado até [`soltar_o_console`]: nenhum pedido de
/// processo o tira ([`segurado`]), e o clique não acha janela. A versão
/// sobe: o pedido que leu o foco antes dela confere de novo, já segurado.
/// Chamada pelo teclado, na interrupção.
pub fn trazer_o_console() {
    let anterior = com_a_troca(|versao| {
        *versao += 1;
        CONSOLE_POR_CIMA.store(true, Ordering::Relaxed);
        FOCO.swap(0, Ordering::Relaxed)
    });
    avisar_perda(destino_da_geracao(anterior), None);
    reavaliar_a_protecao();
}

/// O `Esc` depois da sequência: as janelas voltam, e o foco fica com o
/// console até a Pessoa clicar numa delas. Conta como uma escolha dela
/// ([`CLIQUES`]): a janela que nasceu antes, ou com o console por cima, não
/// ganha o foco ao abrir quando ele sai, e a licença da barra dada antes
/// também não vale. Chamada pelo teclado, na interrupção.
pub fn soltar_o_console() {
    com_a_troca(|versao| {
        *versao += 1;
        CONSOLE_POR_CIMA.store(false, Ordering::Relaxed);
        CLIQUES.fetch_add(1, Ordering::Relaxed);
    });
    reavaliar_a_protecao();
}

/// O console físico está por cima das janelas — ver [`trazer_o_console`].
pub fn console_por_cima() -> bool {
    CONSOLE_POR_CIMA.load(Ordering::Relaxed)
}

/// Avisa `anterior` de que perdeu o foco para `novo`, se ele existia e não é
/// do mesmo canal. Devolve se houve troca de mãos.
fn avisar_perda(anterior: Option<Destino>, novo: Option<Destino>) -> bool {
    let Some(anterior) = anterior else {
        return false;
    };
    if novo.is_some_and(|n| n.geracao == anterior.geracao) {
        return false;
    }
    if novo.is_none_or(|n| !n.mesmo_canal(&anterior)) {
        let _ = publicar_para(
            anterior,
            protocolo::usuario::evento::Evento {
                tipo: protocolo::usuario::evento::tipo::FOCO_PERDIDO,
                ..Default::default()
            },
        );
    }
    true
}

/// Troca a descrição da superfície da `chave`, se ela for de `dono`.
pub fn descrever(chave: Chave, dono: u64, texto: &str) -> Result<(), Recusa> {
    let nova = Descricao::ler(texto).map_err(|motivo| {
        crate::log_warn!("superficies", "descricao recusada: {}", motivo);
        Recusa::Argumento
    })?;
    com_vagas(|vagas| {
        let Some(v) = vagas.get_mut(chave.vaga).and_then(Option::as_mut) else {
            return Err(Recusa::NaoEhSua);
        };
        if !confere(v, chave, dono) {
            return Err(Recusa::NaoEhSua);
        }
        v.descricao = Some(nova);
        Ok(())
    })?;
    crate::ui::mudou();
    Ok(())
}

/// A descrição da superfície cuja camada é `camada`, se ela for de processo
/// e tiver sido descrita — entregue a `f` sob a tranca.
pub fn com_descricao<R>(camada: u32, f: impl FnOnce(&Descricao) -> R) -> Option<R> {
    com_vagas(|vagas| {
        vagas
            .iter()
            .flatten()
            .find(|v| v.camada.id() == camada)
            .and_then(|v| v.descricao.as_ref())
            .map(f)
    })
}

/// Fecha a superfície da `chave`, se ela for de `dono`: tira a camada da
/// tela, e os pixels do espaço **ativo** — que é o do dono, porque é ele
/// quem chama.
///
/// De outro fio — o filho que herdou o descritor —, não faz nada: a camada
/// não é dele.
pub fn largar(chave: Chave, dono: u64) {
    let Some(v) = com_vagas(|vagas| {
        let v = vagas.get_mut(chave.vaga)?;
        if v.as_ref().is_some_and(|v| confere(v, chave, dono)) {
            // Lembrada na seção que a tira: a tecla da fila que não acha
            // mais a janela já a acha no anel (a C3 (b)).
            if let Some(v) = v.as_ref().filter(|v| v.terminal.is_some()) {
                lembrar_o_terminal_fechado(v.geracao);
            }
            v.take()
        } else {
            None
        }
    }) else {
        return;
    };
    OCUPADAS.fetch_sub(1, Ordering::Relaxed);
    let (caiu, antes) = soltar_o_foco(v.geracao, v.terminal);
    depois_de_fechar(v.terminal, caiu, antes);
    // O mapeamento do processo sai antes da camada, e só onde ele ainda é
    // o da camada: depois de um `exec`, o mesmo endereço pode ser memória
    // do programa novo, e `desfazer_espelho` confere frame a frame.
    if let Some((origem, _)) = v.camada.memoria() {
        crate::paginacao::desfazer_espelho(origem, v.endereco, v.paginas);
    }
    drop(v);
}

/// Tira da tela as camadas cujo dono morreu. Devolve quantas.
///
/// Chamada pelo coletor de fios, depois de ele largar os mortos. A memória
/// do processo não é desfeita aqui — o espaço dele já foi, ou vai com ele —,
/// só a camada, e com ela a parte do compositor nos frames.
///
/// As camadas saem **fora** da tranca: tirar uma da tela recompõe o que ela
/// cobria, e isso não precisa acontecer com a tabela inteira parada.
pub fn recolher_orfas() -> usize {
    if OCUPADAS.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    let mut orfas: [Option<Vaga>; MAX] = [const { None }; MAX];
    let mut caidas = [(None::<u16>, false, 0u8); MAX];
    let quantas = com_vagas(|vagas| {
        let mut n = 0;
        for v in vagas.iter_mut() {
            if v.as_ref().is_some_and(|v| !crate::fios::vivo(v.dono)) {
                if let Some(v) = v.as_ref() {
                    if v.terminal.is_some() {
                        lembrar_o_terminal_fechado(v.geracao);
                    }
                    let (caiu, antes) = soltar_o_foco(v.geracao, v.terminal);
                    caidas[n] = (v.terminal, caiu, antes);
                }
                orfas[n] = v.take();
                n += 1;
            }
        }
        n
    });
    // Fora da tranca: o console do Terminal que caiu é do interpretador.
    for &(terminal, caiu, antes) in &caidas[..quantas] {
        depois_de_fechar(terminal, caiu, antes);
    }
    // As contas antes da tela, como em `largar`: quem vê a camada sair — a
    // suíte, o `process_surfaces` do agente — já vê a conta fechada. Na
    // ordem inversa, um fio em outro núcleo via a camada fora da tela e a
    // superfície ainda viva, até o coletor voltar a andar.
    if quantas > 0 {
        OCUPADAS.fetch_sub(quantas as u64, Ordering::Relaxed);
        RECOLHIDAS.fetch_add(quantas as u64, Ordering::Relaxed);
    }
    drop(orfas);
    quantas
}

/// Tira o foco da superfície `geracao`, se for dela. Devolve se era, e —
/// a janela de um Terminal (`terminal`) — o que a marca da queda achou no
/// console dele ([`crate::interpretador::marcar_a_queda`]).
///
/// Com a versão na mão, como toda escrita do foco ([`TROCA`]) — também
/// chamada com [`VAGAS`] na mão, pelo coletor: é a ordem das duas. A marca
/// vem **antes** de o foco ir a zero, e as duas em `SeqCst`: quem lê o foco
/// já fora da janela vê a marca — ver `interpretador::QUEDA` (o A2 do
/// adversário dos residuais). Toda escrita do foco é com a versão na mão,
/// então ler e escrever aqui não perde outra.
fn soltar_o_foco(geracao: u64, terminal: Option<u16>) -> (bool, u8) {
    com_a_troca(|versao| {
        if FOCO.load(Ordering::SeqCst) != geracao {
            return (false, 0);
        }
        let antes = terminal.map_or(0, crate::interpretador::marcar_a_queda);
        FOCO.store(0, Ordering::SeqCst);
        *versao += 1;
        (true, antes)
    })
}

/// O que segue a janela que fechou, ou cujo dono morreu, fora da tranca —
/// a de um Terminal já ficou lembrada ([`lembrar_o_terminal_fechado`]): se
/// o foco caiu dela (`caiu`) com a linha do console dela (`terminal`)
/// pedindo uma credencial, o físico engole até o Enter (a C3 (a)); e a
/// proteção e o dono do foco, conferidos de novo.
fn depois_de_fechar(terminal: Option<u16>, caiu: bool, antes: u8) {
    #[cfg(feature = "modo-teste")]
    if caiu && let Some(f) = crate::arch::sem_interrupcoes(|| NO_MEIO_DA_QUEDA.lock().take()) {
        f();
    }
    if let (Some(i), true) = (terminal, caiu) {
        crate::interpretador::o_foco_caiu_do_terminal(i, antes);
    }
    if caiu {
        reavaliar_a_protecao();
    }
}

/// Alguma superfície tem o foco do teclado? Para a suíte: o tratador do
/// teclado pergunta a geração ([`geracao_do_foco`]), que guarda com a tecla.
#[cfg(feature = "modo-teste")]
pub fn foco_ativo() -> bool {
    FOCO.load(Ordering::Relaxed) != 0
}

/// A chave e o dono da superfície cuja camada é `camada`. Só para a suíte,
/// que pede o foco por uma janela de verdade sem passar pela chamada de
/// sistema — a concorrência da troca, e o clique no meio do pedido.
#[cfg(feature = "modo-teste")]
pub fn chave_da_camada_de_teste(camada: u32) -> Option<(Chave, u64)> {
    com_vagas(|vagas| {
        vagas.iter().enumerate().find_map(|(i, v)| {
            let v = v.as_ref()?;
            (v.camada.id() == camada).then_some((
                Chave {
                    vaga: i,
                    geracao: v.geracao,
                },
                v.dono,
            ))
        })
    })
}

/// Um pedido de foco com `motivo`, valendo a partir do clique de agora. Só
/// para a suíte, que pede o foco direto pela troca ([`pedir_o_foco`]), sem
/// a chamada de sistema e sem o gate: a concorrência dela com o clique e com
/// a linha de credencial.
#[cfg(feature = "modo-teste")]
pub fn pedido_de_teste(motivo: Motivo, cliques: u64) -> PedidoDeFoco {
    PedidoDeFoco { motivo, cliques }
}

/// Só para a suíte: o que roda em [`pedir_o_foco`] depois das
/// conferências e antes da troca — uma vez —, como o fio de outro núcleo, ou
/// o tique que pára o do pedido, o poria ali.
#[cfg(feature = "modo-teste")]
static NO_MEIO_DO_PEDIDO: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda no meio do pedido de foco.
#[cfg(feature = "modo-teste")]
pub fn no_meio_do_pedido_de_teste(gancho: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *NO_MEIO_DO_PEDIDO.lock() = gancho);
}

/// Roda o gancho do meio do pedido, se há um — e o tira.
#[cfg(feature = "modo-teste")]
fn no_meio_do_pedido() {
    if let Some(f) = crate::arch::sem_interrupcoes(|| NO_MEIO_DO_PEDIDO.lock().take()) {
        f();
    }
}

/// Só para a suíte: dá o foco à superfície de geração `geracao`, como o
/// kernel o dá — sem contar um clique.
#[cfg(feature = "modo-teste")]
pub fn focar_a_geracao_de_teste(geracao: u64) {
    if let Some(destino) = destino_da_geracao(geracao) {
        focar(destino);
    }
}

/// Quantos cliques da Pessoa já contaram — ver [`clique_da_pessoa`]. Para a
/// suíte, que monta um pedido de antes de um clique.
#[cfg(feature = "modo-teste")]
pub fn cliques_de_teste() -> u64 {
    CLIQUES.load(Ordering::Relaxed)
}

/// `(vivas, criadas, recolhidas de donos mortos)`.
pub fn estatisticas() -> (u64, u64, u64) {
    (
        OCUPADAS.load(Ordering::Relaxed),
        CRIADAS.load(Ordering::Relaxed),
        RECOLHIDAS.load(Ordering::Relaxed),
    )
}

/// Destrava a tabela à força, para uso exclusivo do caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe {
        VAGAS.force_unlock();
        LICENCA.force_unlock();
        TROCA.force_unlock();
        REAVALIACAO.force_unlock();
        TERMINAIS_FECHADOS.force_unlock();
    }
}
