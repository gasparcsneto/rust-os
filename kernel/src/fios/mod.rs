//! Multitarefa **preemptiva**: fios de execução do kernel.
//!
//! # A diferença para [`crate::tarefas`]
//!
//! As duas convivem, e resolvem problemas diferentes.
//!
//! Uma [tarefa](crate::tarefas) é cooperativa: ela cede a CPU nos `.await`, e
//! só neles. É barata — não tem pilha própria, e o estado que sobrevive entre
//! duas suspensões é a struct que o compilador gera. O preço é confiança: uma
//! tarefa que entre num laço longo sem `.await` trava todas as outras.
//!
//! Um **fio** é preemptivo: o timer o interrompe em qualquer instrução e passa
//! a vez a outro. Não é preciso confiar em ninguém. O preço é uma pilha por
//! fio e uma troca de contexto mais cara.
//!
//! A divisão que este kernel adota é a usual: o executor cooperativo roda
//! dentro de **um** fio, e outros fios existem para trabalho que não dá para
//! escrever como máquina de estados — ou que não se pode confiar que ceda.
//!
//! # Como a troca acontece em cada arquitetura
//!
//! Aqui as duas divergem, e a divergência é deliberada: cada uma usa o
//! mecanismo natural do seu processador, como já acontece com IDT/vetores e
//! IST/`SP_ELx`.
//!
//! No **x86_64** o quadro de interrupção é empilhado na pilha do próprio fio.
//! Trocar de fio é trocar de pilha: a rotina em assembly empilha os
//! registradores que a convenção de chamada manda preservar, troca `rsp`, e
//! retorna — só que na pilha do outro fio, e portanto no ponto em que *ele*
//! tinha parado.
//!
//! No **aarch64** as exceções rodam numa pilha própria (`SP_EL1`), separada da
//! pilha do fio (`SP_EL0`) — é o que dá a detecção de estouro de graça. Trocar
//! a pilha de dentro do handler misturaria as duas. Então lá a troca é outra:
//! o contexto completo já está salvo no [quadro de exceção], e trocar de fio é
//! **trocar o quadro** — guardar o do fio que sai, escrever o do que entra, e
//! deixar o `eret` fazer o resto. A cessão voluntária passa por `svc`
//! justamente para cair nesse mesmo caminho.
//!
//! [quadro de exceção]: crate::arch
//!
//! # Travas e preempção
//!
//! Com preempção, toda trava compartilhada entre fios precisa ser tomada com
//! as interrupções mascaradas — não por elegância, mas porque um spinlock não
//! é reentrante e um fio preemptado segurando a trava faria o próximo girar
//! para sempre. Mascarar interrupções desliga a preempção junto, e é por isso
//! que [`crate::frames`], [`crate::machine`], [`crate::heap`] e companhia
//! fazem todos os seus acessos por dentro de `sem_interrupcoes`.
//!
//! # Vários núcleos
//!
//! Mascarar interrupções desliga a preempção **neste** núcleo, e mais nada.
//! Com vários, a exclusão mútua passa a ser só da trava — e foi por isso que
//! toda trava deste kernel já era um spinlock de verdade, e não um "desligar
//! interrupções e pronto". O escalonador é uma tabela só, sob uma trava só,
//! e cada núcleo tem nela o **seu** fio atual e o **seu** quantum.
//!
//! O que um núcleo único não precisava e vários precisam:
//!
//! - **Um fio não pode estar em dois núcleos.** O estado `Rodando` não basta
//!   para isso, porque um fio que acabou de perder a vez volta a `Pronto`
//!   antes de o contexto dele estar salvo: a troca acontece fora da trava, em
//!   assembly. Ver [`Fio::na_cpu`].
//! - **A vaga de quem roda em outro núcleo também não é livre.** A regra que
//!   protegia "o fio atual" passa a proteger "todo fio que um núcleo está
//!   usando" — o mesmo campo.
//! - **Cada núcleo tem um fio ocioso.** Um núcleo sem trabalho precisa de
//!   uma pilha onde dormir, e ela não pode ser a de um fio que outro núcleo
//!   queira retomar. O ocioso é fixo no seu núcleo e só é escolhido quando
//!   não há mais nada.

pub mod pilha;

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::trava::Mutex;

use crate::arch::Contexto;
use pilha::Pilha;

/// Quantos fios o kernel comporta.
///
/// Fixo para que o escalonador não aloque: ele roda dentro do handler do
/// timer, onde pedir memória seria tomar a trava do heap num ponto arbitrário
/// do programa.
///
/// As vagas de trabalho, mais uma para o fio ocioso de cada núcleo que pode
/// existir além do primeiro — o do primeiro é o fio do boot. Eram trinta e
/// duas no total, e cada núcleo ligado tirava uma do trabalho: o número de
/// núcleos e o de fios não estavam ligados, e com o teto de núcleos maior
/// os ociosos comeriam as vagas todas.
pub const VAGAS_DE_TRABALHO: usize = 32;
pub const MAX_FIOS: usize = VAGAS_DE_TRABALHO + crate::nucleos::MAX_NUCLEOS - 1;

/// Quantos núcleos o escalonador acompanha. É o teto de [`crate::nucleos`].
pub const MAX_NUCLEOS: usize = crate::nucleos::MAX_NUCLEOS;

/// Quantos tiques do timer um fio roda antes de ser preemptado.
///
/// A 100 Hz, 5 tiques são 50 ms. Curto o bastante para o sistema parecer
/// responsivo, longo o bastante para a troca de contexto não dominar o tempo
/// de CPU.
pub const QUANTUM_EM_TIQUES: u32 = 5;

/// O nome dos fios que hospedam um programa — os que `usuario` lança e os
/// que eles bifurcam. É por ele que o escalonador separa um processo de um
/// fio do kernel: só um processo é alvo de `process.isolate`, conta na cota
/// de processos de um papel e aparece em `process.list`.
pub const NOME_DO_PROCESSO: &str = "usuario";

/// As vagas da tabela que só um fio do kernel toma: a reserva do kernel da
/// decisão COTA-SOMA (30 de novembro de 2026).
///
/// # O que ela salva
///
/// O que a máquina faz nascer depois do boot sem que ninguém o lance como
/// processo: a cerimônia de pareamento (`pareamento`, uma), as sessões de
/// fluxo que chegam de outro Duke (`fluxo-par`, até
/// `politica::fluxo::SESSOES_QUE_CHEGAM`) e os fluxos que saem daqui
/// (`fluxo`, até `politica::fluxo::REMOTOS_QUE_SAEM`), e o fio de
/// diagnóstico que trava um núcleo — seis, com folga para os mortos deles
/// que esperam o coletor. O coletor, o `energia` e os serviços do kernel já
/// nascem no boot; o login, os comandos do canal e o `process.terminate`
/// correm nas tarefas do fio do boot e não pedem vaga.
///
/// # Como ela vale
///
/// Como uma linha d'água, na seção crítica que escolhe a vaga: um processo
/// nasce só se deixa vazias, depois dele, as vagas reservadas abaixo da
/// classe dele (ver [`Classe`]). A reserva é vaga, e não permissão: o fio
/// do kernel que a usa faz o que sempre fez, e o processo que um serviço
/// essencial bifurca passa pelo gate como qualquer outro.
///
/// # Separada da dos serviços
///
/// Cada fio do kernel por demanda que está na tabela — nascido depois do
/// boot por [`criar_por_demanda_como`] ou [`criar_no_nucleo_por_demanda`] —
/// já ocupa uma das seis: as linhas dos outros baixam por ele, até o
/// teto de seis (ver [`Classe`]). Sem isso, os seis fios do kernel comeriam
/// as vagas dos serviços antes das próprias. Os ociosos dos núcleos e os fios
/// do boot não entram na conta.
///
/// O tamanho saiu da medida — ver "A reserva das vagas", em Coordenação,
/// no README.
pub const RESERVA_DO_KERNEL: usize = 6;

/// As vagas, acima das do kernel, que só o filho de um serviço essencial do
/// sistema toma — a reserva dos serviços da decisão COTA-SOMA (ver
/// [`ServicoEssencial`]). Delimitada: um serviço essencial usa as vagas de
/// todos, e estas; as do kernel, nunca.
///
/// # O tamanho
///
/// Abrir um Terminal pela barra custa duas vagas ao mesmo tempo — a
/// bifurcação dupla do servidor de janelas: o filho que sai na hora e o
/// neto que troca de imagem —, e a do filho até o coletor o recolher. Com
/// quatro, a Pessoa abre um Terminal, ou dois em seguida, com a tabela
/// cheia de processos de outros titulares. Medido — ver "A reserva das
/// vagas", em Coordenação, no README.
pub const RESERVA_DOS_SERVICOS: usize = 4;

/// O motivo de um processo que não nasceu porque as vagas vazias que
/// restam são as reservadas abaixo da classe dele — ver [`Classe`]. Não é a
/// cota de ninguém, nem decisão do gate: é falta de vaga, como a tabela
/// cheia, e quem lança a grava como grava a falta de vaga.
pub const SO_AS_RESERVADAS: &str = "so restam as vagas reservadas da tabela de fios";

/// A reserva suspensa pela suíte — ver [`suspender_a_reserva_de_teste`].
#[cfg(feature = "modo-teste")]
static RESERVA_SUSPENSA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// A reserva vale. Fora da suíte, sempre.
#[cfg(not(feature = "modo-teste"))]
const fn reserva_em_vigor() -> bool {
    true
}

/// A reserva vale, a menos que a suíte a tenha suspendido.
#[cfg(feature = "modo-teste")]
fn reserva_em_vigor() -> bool {
    !RESERVA_SUSPENSA.load(Ordering::SeqCst)
}

/// Só para a suíte: suspende a reserva (`true`) ou a põe de volta
/// (`false`). Existe para o caso que confere outra coisa com a tabela cheia
/// até a última vaga — `recolhimento: a tabela cheia da a volta`, em que o
/// filho de um processo cai na única vaga vazia, a que o coletor acabou de
/// esvaziar —, e só nele; os casos `cota:` conferem a reserva em vigor.
#[cfg(feature = "modo-teste")]
pub fn suspender_a_reserva_de_teste(suspensa: bool) {
    RESERVA_SUSPENSA.store(suspensa, Ordering::SeqCst);
}

/// O menor de dois `usize`, numa função constante.
const fn min_usize(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// A classe de quem nasce, para a reserva da tabela — a decisão COTA-SOMA.
///
/// | Classe | Pode tomar |
/// |---|---|
/// | `Kernel` | qualquer vaga vazia |
/// | `Essencial` | as vazias acima do que resta da [`RESERVA_DO_KERNEL`] |
/// | `Comum` | as vazias acima do que resta da [`RESERVA_DO_KERNEL`], mais a [`RESERVA_DOS_SERVICOS`] |
///
/// O que resta da reserva do kernel é [`RESERVA_DO_KERNEL`] menos os fios do
/// kernel por demanda que estão na tabela, no máximo seis: com três deles
/// vivos, o Terminal abre com quatro vazias acima de três, e o comum pára em
/// sete. Passando de seis, o excedente come as vagas dos serviços — e só ele.
///
/// `Essencial` é só o filho que um serviço essencial reconhecido bifurca
/// (ver [`ServicoEssencial`]); todo outro processo — lançado, ou bifurcado
/// por outro programa, também do titular `sistema` — é `Comum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classe {
    Kernel,
    Essencial,
    Comum,
}

impl Classe {
    /// Quantas vagas vazias têm de sobrar depois de um fio desta classe
    /// nascer, com `por_demanda` fios do kernel por demanda na tabela: a
    /// reserva do kernel que ainda está vazia — as seis, menos as que esses
    /// fios já ocupam —, e, para o comum, mais a dos serviços, inteira.
    const fn reservadas_abaixo(self, por_demanda: usize) -> usize {
        let do_kernel_que_resta = RESERVA_DO_KERNEL - min_usize(por_demanda, RESERVA_DO_KERNEL);
        match self {
            Classe::Kernel => 0,
            Classe::Essencial => do_kernel_que_resta,
            Classe::Comum => do_kernel_que_resta + RESERVA_DOS_SERVICOS,
        }
    }
}

/// Os serviços essenciais do sistema que a reserva dos serviços atende — a
/// decisão COTA-SOMA: o servidor de janelas e o Terminal, e mais nenhum.
///
/// # Quem é
///
/// Pela identidade do programa que o kernel carregou: o nome do manifesto e
/// o resumo da imagem, sem editor de fora (ver `docs/MALHA.md`, "A
/// identidade de um programa"), com a autoridade do sistema. O kernel guarda
/// o resumo quando ele mesmo lança o programa — no boot, o servidor de
/// janelas e o Terminal —, na última palavra do nascimento; depois do boot,
/// a última palavra recusa o lançamento do kernel por conta própria
/// (`autorizacao::reconfirmar_o_lancamento`), e o `xtask` confere quem
/// nomeia [`reconhecer_servico_essencial`]. O filho que
/// um processo assim bifurca nasce com a reserva; o servidor de janelas o
/// faz para abrir o Terminal. Nenhuma permissão nova: a reserva é vaga, e o
/// `fork` e o `exec` passam pelo gate como sempre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicoEssencial {
    /// O servidor de janelas, `janelas`.
    Janelas = 0,
    /// O Terminal, `terminal`.
    Terminal = 1,
}

impl ServicoEssencial {
    /// Todos, na ordem do índice.
    pub const TODOS: [ServicoEssencial; 2] =
        [ServicoEssencial::Janelas, ServicoEssencial::Terminal];

    /// O nome do manifesto do programa.
    pub const fn nome(self) -> &'static str {
        match self {
            ServicoEssencial::Janelas => "janelas",
            ServicoEssencial::Terminal => "terminal",
        }
    }

    /// O serviço cujo programa declara este nome no manifesto.
    pub fn do_nome(nome: &str) -> Option<ServicoEssencial> {
        Self::TODOS.into_iter().find(|s| s.nome() == nome)
    }
}

/// Em cuja cota de processos um processo conta — a decisão COTA-SOMA (a):
/// a identidade, e não a sessão. Antes, cada sessão tinha a sua cota: a
/// mesma chave de agente nas oito sessões cifradas somava oito, e a pessoa
/// ganhava uma nova a cada login, com os processos do login anterior ainda
/// na tabela.
///
/// A divisão é a do dono no armazém (`autorizacao::dono_no_armazem`): o
/// agente pela chave, a pessoa pelo identificador dela; e o outro
/// dispositivo pela relação, sem a época do boot dele. Quem não tem outra
/// identidade que a autoridade — o sistema, a serial, um serviço, a porta
/// sem chave — conta por ela, como sempre contou.
///
/// `Copy`, sem nada no heap, como a autoridade: vai dentro de cada fio e é
/// comparada com a trava do escalonador na mão.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentidadeDaCota {
    /// Um agente, pela chave: todas as sessões dela.
    Agente([u8; 32]),
    /// Uma pessoa, pelo identificador: todos os logins dela.
    Pessoa(sigilo::pessoas::IdPessoa),
    /// Outro dispositivo, pela relação.
    Remoto {
        dispositivo: [u8; 32],
        relacao: [u8; 16],
    },
    /// A própria autoridade: quem não tem outra identidade — e a sessão de
    /// pessoa que já não se resolve.
    Autoridade(crate::autorizacao::Autoridade),
}

impl IdentidadeDaCota {
    /// A identidade de quem age com `autoridade`, agora.
    ///
    /// Pergunta ao registro das pessoas, com a trava dele: **nunca** com a
    /// do escalonador na mão. A sessão de pessoa que já acabou não se
    /// resolve, e conta pela autoridade — o gate já não lhe dá papel, e
    /// nada nasce dela; o processo dela que já existe guarda a identidade
    /// do nascimento.
    pub fn de(autoridade: crate::autorizacao::Autoridade) -> IdentidadeDaCota {
        use crate::autorizacao::Autoridade;
        match autoridade {
            Autoridade::Sessao { chave: Some(k), .. } => IdentidadeDaCota::Agente(k),
            Autoridade::Pessoa { sessao } => match crate::pessoas::dona_da_sessao(sessao) {
                Some(pessoa) => IdentidadeDaCota::Pessoa(pessoa),
                None => IdentidadeDaCota::Autoridade(autoridade),
            },
            Autoridade::Remoto {
                dispositivo,
                relacao,
                ..
            } => IdentidadeDaCota::Remoto {
                dispositivo,
                relacao,
            },
            Autoridade::Sistema
            | Autoridade::Sessao { chave: None, .. }
            | Autoridade::Servico(_) => IdentidadeDaCota::Autoridade(autoridade),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Estado {
    /// A vaga foi tomada, mas o fio ainda não tem pilha nem contexto.
    ///
    /// Existe por causa de uma corrida real: [`criar`] precisa escolher a vaga
    /// sob a trava do escalonador e mapear a pilha **fora** dela, porque
    /// mapear toma as travas da paginação e dos frames. Sem marcar a vaga
    /// nesse intervalo, duas criações concorrentes escolheriam a mesma — a
    /// segunda falharia ao tentar mapear por cima da primeira.
    Reservado,
    /// Pronto para rodar, esperando a vez.
    Pronto,
    /// É o fio que está executando agora.
    Rodando,
    /// Esperando um filho terminar, ou um evento chegar a um canal que o
    /// processo escuta.
    ///
    /// Um fio nesta lista não é escolhido por [`Escalonador::proximo_pronto`],
    /// que é o ponto: sem isso, um pai em `esperar` seria escolhido, voltaria
    /// a perguntar, não acharia nada e cederia — queimando um quantum inteiro
    /// por volta e impedindo a máquina de ficar ociosa.
    ///
    /// Quem tira daqui é [`marcar_terminado`], chamada pelo filho ao sair —
    /// e é por isso que ela é o lugar onde o código de saída é registrado:
    /// quem acorda o pai é o mesmo que tem o número que o pai foi esperar —,
    /// ou [`acordar`], chamada por quem publica um evento.
    ///
    /// E quem **põe** aqui são cinco funções, e nenhuma outra:
    /// [`colher_filho`] e [`estacionar_atual`], esta chamada só pela leitura
    /// de um canal de eventos vazio; [`enfileirar_pedido`] e
    /// [`retomar_pedido`], de `pedir`; e [`adormecer_e_reexecutar`], da
    /// contrapressão, antes de a chamada decidir — e é a única com prazo: o
    /// escalonador mesmo a devolve quando ele vence. Isso não é arrumação: o
    /// backend de arquitetura reexecuta a chamada de sistema quando encontra
    /// o fio neste estado, e reexecutar só é seguro para uma chamada cuja
    /// segunda vez não repete o efeito da primeira. As duas primeiras
    /// conferem que não havia o que colher antes de estacionar; `pedir`
    /// guarda no fio onde o pedido está, e a reexecução continua de lá em vez
    /// de pedir de novo; a contrapressão pede a vez antes de tudo o que a
    /// chamada muda. Com essas escritas, "quais chamadas podem parar aqui" tem uma
    /// resposta que se lê, em vez de uma que se procura.
    ///
    /// # Acordar a mais é inofensivo
    ///
    /// Um pai que também escuta um canal é acordado pela saída de um filho
    /// enquanto espera um evento, e o contrário. Não há o que separar: a
    /// chamada reexecutada confere de novo, e volta a estacionar se ainda
    /// não houver o que ela esperava.
    Esperando,
    /// Terminou. A vaga volta a ser escolhível só quando o coletor recolhe
    /// o fio, depois de soltar a morte dele — ver [`recolher_terminados`].
    Terminado,
}

/// Onde está a limpeza da morte de um fio — o que [`limpar_a_morte`]
/// solta fora dele.
///
/// Três estados, e não um "já limpo": entre a passada dos zumbis marcar um
/// zumbi e terminar de soltar a morte dele, fora da trava, o pai pode
/// colhê-lo — ou morrer —, e o fio deixa de ser zumbi. Outro coletor que o
/// recolhesse nesse intervalo, achando a limpeza feita, devolveria a vaga
/// com a morte ainda no meio. Com a limpeza em curso, o recolhimento passa
/// por ele, e ele sai numa passada seguinte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limpeza {
    /// Ninguém começou: quem recolher o fio a faz.
    Devida,
    /// A passada dos zumbis está soltando a morte, fora da trava: ninguém
    /// recolhe o fio até ela acabar.
    EmCurso,
    /// Feita: o recolhimento não a repete.
    Feita,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct IdFio(u64);

impl IdFio {
    pub fn numero(self) -> u64 {
        self.0
    }
}

/// Tudo que o kernel precisa saber sobre um fio de execução.
struct Fio {
    id: IdFio,
    nome: &'static str,
    estado: Estado,
    /// O estado do processador salvo enquanto este fio não roda.
    contexto: Contexto,
    /// A pilha, quando o fio tem uma própria.
    ///
    /// O fio inicial — aquele em que o kernel já estava rodando quando o
    /// escalonador ligou — não tem: a pilha dele veio do boot e não é nossa
    /// para liberar.
    _pilha: Option<Pilha>,
    /// O espaço de endereços próprio, quando o fio hospeda um processo.
    ///
    /// Fios do kernel não têm: eles rodam no espaço do kernel, que é o mesmo
    /// para todos. Guardar o espaço **aqui** é o que faz ele morrer junto com
    /// o fio — quando o coletor recolhe a vaga, o `Fio` antigo é largado e o
    /// `Drop` do espaço devolve as tabelas e as páginas do processo.
    ///
    /// # Quem recolhe, e por que não é o escalonador
    ///
    /// Por muito tempo "quando a vaga é reaproveitada" foi literal: um fio
    /// morto segurava o espaço dele até outra criação escolher aquela vaga.
    /// Num kernel que roda um processo de cada vez isso quase não aparece;
    /// num que bifurca, a vaga passa a segurar um espaço de endereços
    /// inteiro — raiz, tabelas e todas as páginas do processo — e o sistema
    /// fica com até dezesseis deles retidos sem nenhum dono vivo.
    ///
    /// Quem recolhe agora é [`recolher_terminados`], chamada por um fio
    /// próprio. O escalonador **não** pode fazê-lo: largar um espaço
    /// desmapeia páginas, ou seja, toma as travas da paginação e do alocador
    /// de frames — e ele trocaria de fio com a trava dele na mão, que é
    /// justamente o aninhamento que este módulo se recusa a criar.
    ///
    /// O `Drop` continua sendo o mecanismo. O coletor só decide **quando**.
    espaco: Option<crate::paginacao::Espaco>,
    /// Os descritores abertos do processo que este fio hospeda.
    ///
    /// # Por que ela mora aqui, e não numa tabela global indexada por id
    ///
    /// Porque assim as duas propriedades que ela precisa ter saem de graça,
    /// sem uma linha para mantê-las: ela **morre junto com o processo**,
    /// porque o `Fio` é largado quando o coletor recolhe a vaga; e
    /// `bifurcar` a **herda**, porque bifurcar copia o fio.
    ///
    /// Uma tabela à parte precisaria de uma remoção no caminho de saída — e
    /// de outra no caminho em que o processo morre por falha de página, que
    /// é justamente o que ninguém lembra de escrever.
    ///
    /// Fios do kernel também têm a sua. Eles não fazem chamada de sistema,
    /// então ela fica intocada; o custo é o de três `Option` por vaga, e a
    /// alternativa — um `Option<Tabela>` — trocaria isso por um desembrulho
    /// em todo acesso e por uma pergunta ("este fio é processo?") que o
    /// escalonador não tem por que responder.
    descritores: crate::usuario::descritores::Tabela,
    /// Quantas vezes este fio já foi escalonado.
    escalonamentos: u64,
    /// Quem bifurcou para criar este fio, quando alguém bifurcou.
    ///
    /// `None` em todo fio criado por [`criar`]: um fio do kernel não é filho
    /// de ninguém, e ninguém vai esperar por ele.
    ///
    /// É o que transforma a tabela plana num parentesco, e é o que `esperar`
    /// consulta para não deixar um processo colher o filho de outro.
    pai: Option<IdFio>,
    /// A vaga do [`Self::pai`] na tabela, guardada quando ele bifurcou.
    ///
    /// Um fio não muda de vaga enquanto vive, e a vaga dele só volta a
    /// outro fio depois do recolhimento — o marcador do coletor, e depois o
    /// fio novo, com outro `id`. Então, com o pai vivo, ele está nela, e
    /// [`Escalonador::e_zumbi`] olha uma vaga só, e não a tabela inteira.
    vaga_do_pai: Option<usize>,
    /// Com que código este fio saiu, quando ele saiu por `sair`.
    ///
    /// `None` cobre dois casos que não precisam ser distinguidos: o fio ainda
    /// roda, ou terminou sem passar por `sair` — um fio do kernel que
    /// retornou, ou um processo morto por falha de página.
    saida: Option<i64>,
    /// O pai já colheu este fio?
    ///
    /// Um fio terminado que **ainda não** foi colhido é um zumbi: a vaga
    /// continua ocupada, com o código de saída guardado para uma pergunta
    /// que ainda não foi feita — e com o espaço de endereços e a pilha, que
    /// vão embora com a vaga. O que a morte solta fora do fio já saiu: ver
    /// [`limpeza`](Fio::limpeza) e [`recolher_terminados`].
    colhido: bool,
    /// Onde está a limpeza da morte: a malha — os endpoints, o que
    /// esperava neles, as entregas, as designações e as janelas —, os
    /// fluxos, os pedidos ao enlace e a janela das mensagens (ver
    /// [`limpar_a_morte`]). Mudada só pelo coletor, sob a trava: a passada
    /// dos zumbis a põe em curso e, depois de soltar, feita — a morte, e não
    /// a colheita, é o fim do processo (a DF-1) —; o recolhimento faz a
    /// devida, e não repete a feita.
    limpeza: Limpeza,
    /// Com que autoridade este fio age: a de quem o lançou.
    ///
    /// Mora aqui pelo mesmo motivo dos descritores: morre com o processo, e
    /// a bifurcação a herda sem uma linha a mais — um filho de um processo
    /// que um agente lançou é tão desse agente quanto o pai. É `Copy`, sem
    /// nada no heap, porque é copiada com a trava do escalonador na mão.
    autoridade: crate::autorizacao::Autoridade,
    /// A identidade em cuja cota o fio conta, se é um processo — a decisão
    /// COTA-SOMA: a chave do agente, a pessoa, e não a sessão (ver
    /// [`IdentidadeDaCota`]). Resolvida uma vez, quando o processo nasce de
    /// um lançamento, fora da trava, e herdada numa bifurcação, como a
    /// autoridade: o processo de uma sessão que acabou continua contando na
    /// cota da pessoa dela, e a sessão já não se resolveria. Num fio do
    /// kernel não conta, como a autoridade dele.
    identidade: IdentidadeDaCota,
    /// O núcleo que está usando este fio, se algum está.
    ///
    /// # Por que o estado não basta
    ///
    /// Porque a troca de contexto acontece **fora** da trava. O escalonador
    /// escolhe o próximo, marca o que sai como `Pronto` e solta a trava; só
    /// depois o assembly guarda os registradores do que sai. Nesse
    /// intervalo o fio está `Pronto` com um contexto que ainda não foi
    /// escrito. Com um núcleo só ninguém olhava a tabela nesse intervalo;
    /// com vários, outro núcleo podia escolhê-lo e retomar um contexto
    /// velho — ou o mesmo fio rodaria em dois núcleos ao mesmo tempo, sobre
    /// a mesma pilha.
    ///
    /// Então a posse vai além do estado: é posta quando o núcleo escolhe o
    /// fio, e só sai quando o **próximo** fio daquele núcleo já está de pé —
    /// ver [`troca_concluida`]. Enquanto houver dono, nenhum outro núcleo o
    /// escolhe, e o coletor não recolhe a vaga dele.
    na_cpu: Option<usize>,
    /// O único núcleo em que este fio pode rodar, quando há um.
    ///
    /// Os ociosos são fixos no seu núcleo, e o fio do kernel — o do canal do
    /// agente — no primeiro: é lá que as interrupções de dispositivo chegam
    /// e o relógio anda, e é esse núcleo que o canal precisa ter.
    fixo: Option<usize>,
    /// É o fio ocioso de algum núcleo: só roda quando não há mais nada.
    ocioso: bool,
    /// Fio do kernel nascido por demanda, depois do boot — a cerimônia de
    /// pareamento, as sessões e os fluxos do enlace, o travamento de
    /// diagnóstico: conta como ocupante da reserva do kernel, e baixa as
    /// linhas dos outros por ele (ver [`Classe`]). Falso nos ociosos, nos
    /// fios do boot e em todo processo.
    por_demanda: bool,
    /// A chamada de sistema em curso pediu para ser reexecutada — ver
    /// [`tirar_reexecucao`]. Posto junto com [`Estado::Esperando`], na mesma
    /// seção crítica, e só por quem põe o fio nesse estado — ou, sem
    /// estacionar, por [`ceder_e_reexecutar`], junto com o pedido de vez: a
    /// chamada que não pôde seguir agora e ainda não mudou nada.
    reexecutar: bool,
    /// O prazo de quem dorme pela contrapressão das chamadas de sistema —
    /// ver [`adormecer_e_reexecutar`] e [`crate::contrapressao`]: o instante,
    /// em milissegundos desde o boot, a partir do qual o fio em
    /// [`Estado::Esperando`] volta a ser escolhível sem que ninguém o
    /// acorde. Zero é nenhum prazo: só o [`acordar`] o devolve. Apagado
    /// quando o fio é escolhido.
    despertar_ms: u64,
    /// A chamada de sistema em curso pediu a vez para outro fio ao voltar —
    /// ver [`pedir_cessao`]. Posto e tirado pelo próprio fio, dentro da
    /// mesma chamada.
    ceder_ao_voltar: bool,
    /// O pedido do processo pela interface nativa — ver [`crate::nativo`].
    pedido: EstadoDoPedido,
    /// O programa que o fio executa — ver [`crate::autorizacao::Programa`].
    /// Trocado junto com o espaço de endereços, em [`adotar_imagem`]: a
    /// imagem nova nunca roda com o manifesto da anterior.
    programa: crate::autorizacao::Programa,
    /// `process.terminate` pediu o fim deste processo, e ele ainda não
    /// chegou a um ponto seguro — ver [`pedir_termino`].
    ///
    /// # Por que um pedido, e não a morte na hora
    ///
    /// Porque quem pede está em outro fio, talvez em outro núcleo, e o
    /// processo pode estar no meio de uma chamada de sistema — com a trava
    /// do disco, da pilha ou do registro na mão. Marcá-lo como terminado
    /// ali largaria a trava com um dono morto. Os pontos seguros são os de
    /// [`terminar_se_pedido`]: a entrada e a volta de uma chamada de
    /// sistema, e uma interrupção que o pega no anel do usuário — onde ele
    /// não segura nada do kernel. Um processo que só gira, sem chamada
    /// nenhuma, morre no tique seguinte do núcleo dele.
    terminar: bool,
    /// A morte por uma falha que a auditoria registra (a AUD-FALHA): a
    /// categoria e o pc, postos pelo tratador da exceção — que não grava
    /// nada — em [`marcar_morto_por_falha`]. O coletor a tira uma vez só,
    /// com a autoridade e o programa do fio, e a grava fora de toda trava —
    /// na passada dos zumbis ou no recolhimento, junto com a limpeza da
    /// morte (ver [`limpar_os_zumbis`] e [`recolher_um`]). `None` em todo
    /// fio vivo, e em quem morreu de outro jeito.
    morte: Option<crate::traps::MorteSelecionada>,
}

/// Onde está o pedido que um processo fez pela interface nativa.
///
/// Mora no fio, e não numa tabela à parte, por dois motivos. O primeiro é
/// a corrida de acordar: o processo estaciona e o executor o acorda, e as
/// duas coisas acontecem sob a trava do escalonador — o executor não acha
/// o fio "ainda não esperando" e desiste. O segundo é a vida: o pedido e a
/// resposta morrem com o fio, sem uma tabela que alguém esqueça de limpar.
/// Os textos são `sigiloso::Texto`, que se apaga ao sair: um pedido pode
/// levar o corpo de uma mensagem, e uma resposta também.
#[derive(Default)]
pub enum EstadoDoPedido {
    #[default]
    Livre,
    /// Na fila do executor, com o texto do pedido.
    Enfileirado(politica::sigiloso::Texto),
    /// O executor tomou o pedido e está executando o comando.
    EmCurso,
    /// A resposta pronta, e o processo ainda não voltou para vê-la.
    Pronto(politica::sigiloso::Texto),
    /// O processo viu o tamanho — `pedir` o devolveu —, e a resposta espera
    /// `resposta` a buscar.
    Pendente(politica::sigiloso::Texto),
}

impl Fio {
    /// A raiz de tradução em que este fio precisa rodar.
    ///
    /// Sem espaço próprio, o do kernel: é o caso de todo fio que não hospeda
    /// processo, e também o caminho de volta quando um processo sai de cena.
    fn raiz(&self) -> u64 {
        match &self.espaco {
            Some(espaco) => espaco.raiz(),
            None => crate::arch::espaco_do_kernel(),
        }
    }

    /// O fio dorme pela contrapressão e o prazo dele venceu em `agora_ms`:
    /// escolhível como um pronto — ver [`adormecer_e_reexecutar`].
    fn prazo_vencido(&self, agora_ms: u64) -> bool {
        self.estado == Estado::Esperando && self.despertar_ms != 0 && agora_ms >= self.despertar_ms
    }
}

struct Escalonador {
    fios: [Option<Fio>; MAX_FIOS],
    /// Índice do fio que está executando em cada núcleo.
    ///
    /// `None` num núcleo que ainda não ligou: ele não tem fio, e nada pode
    /// ser escolhido em nome dele.
    atual: [Option<usize>; MAX_NUCLEOS],
    /// O fio que cada núcleo acabou de largar, enquanto a troca não termina.
    ///
    /// Ver [`Fio::na_cpu`]: é por aqui que o núcleo, já no fio novo, sabe de
    /// quem soltar a posse.
    anterior: [Option<usize>; MAX_NUCLEOS],
    /// O fio ocioso de cada núcleo, quando ele tem um.
    ociosos: [Option<usize>; MAX_NUCLEOS],
    ligado: bool,
    /// Onde começa a busca do próximo morto a recolher: a vaga seguinte à
    /// do último que o recolhimento tirou da tabela. Ver "A ordem do
    /// recolhimento" em [`recolher_terminados`].
    cursor_do_recolhimento: usize,
    /// O resumo da imagem de cada serviço essencial do sistema que o kernel
    /// carregou — ver [`reconhecer_servico_essencial`]: o índice é o
    /// [`ServicoEssencial`]. Sob a trava do escalonador, porque é nela que o
    /// nascimento pergunta.
    essenciais: [Option<[u8; 32]>; ServicoEssencial::TODOS.len()],
}

static ESCALONADOR: Mutex<Escalonador> = Mutex::new(Escalonador {
    fios: [const { None }; MAX_FIOS],
    essenciais: [None; ServicoEssencial::TODOS.len()],
    atual: [None; MAX_NUCLEOS],
    anterior: [None; MAX_NUCLEOS],
    ociosos: [None; MAX_NUCLEOS],
    ligado: false,
    cursor_do_recolhimento: 0,
});

static PROXIMO_ID: AtomicU64 = AtomicU64::new(1);

/// Só para a suíte: o id do próximo fio — o de um processo lançado agora,
/// se nenhum outro fio nascer antes.
#[cfg(feature = "modo-teste")]
pub fn proximo_id_de_teste() -> u64 {
    PROXIMO_ID.load(Ordering::Relaxed)
}

/// Só para a suíte: o próximo fio nasce com id `minimo`, pelo menos — o
/// número de um processo de produção, com os dígitos que ele tem depois
/// de o sistema rodar um tempo, para o caso que depende do tamanho do
/// número rodar igual numa rodada filtrada. Os ids só crescem: pular
/// adiante não repete nenhum.
#[cfg(feature = "modo-teste")]
pub fn saltar_ids_de_teste(minimo: u64) {
    PROXIMO_ID.fetch_max(minimo, Ordering::Relaxed);
}

/// Tiques restantes antes de preemptar o fio atual de cada núcleo.
///
/// # Por que fora da trava do escalonador
///
/// Morava na tabela, e o timer o descontava com um `try_lock` da trava: um
/// handler de interrupção não pode esperar por ela. Com um núcleo só a trava
/// quase nunca estava tomada na hora do tique. Com vários, um fio que cede
/// em laço num núcleo a toma e solta sem parar, o `try_lock` dos outros
/// núcleos perde quase sempre, e o quantum deles para de andar: o fio que
/// estivesse num deles nunca mais era preemptado. Medido na suíte: um
/// lançador fixo num núcleo ficou **pronto** por segundos, com o núcleo
/// vivo, até o fio que cedia em laço no outro sair.
///
/// O quantum de um núcleo só é tocado por ele mesmo — pelo timer dele e
/// pela troca de contexto dele, as duas com as interrupções mascaradas —,
/// então um atômico por núcleo basta, sem trava nenhuma. A troca, quando o
/// quantum vence, continua sob a trava, que é justa, e espera a vez.
static QUANTUM: [AtomicU32; MAX_NUCLEOS] =
    [const { AtomicU32::new(QUANTUM_EM_TIQUES) }; MAX_NUCLEOS];

/// O escalonador está ligado — o espelho de `Escalonador::ligado` que o
/// timer lê sem a trava.
static LIGADO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Congela o escalonamento. Uma via só: quem congela não descongela.
///
/// Serve ao modo post-mortem. Depois de uma falha fatal o sistema está morto
/// para qualquer trabalho útil, mas o timer continua disparando — e sem isto
/// ele continuaria trocando de fio, deixando os outros rodarem por cima de um
/// estado que já se sabe corrompido, e disputando com o próprio relatório da
/// falha o canal do agente.
///
/// É um atômico, e não um campo do escalonador, justamente porque precisa
/// funcionar quando a trava do escalonador é o que está quebrado.
static CONGELADO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Para o escalonamento de vez. Chamado pelo caminho de falha fatal.
pub fn congelar() {
    CONGELADO.store(true, Ordering::SeqCst);
}

/// O escalonamento está congelado — ver [`congelar`]: depois de uma falha
/// fatal, nenhum fio roda mais. É a pergunta de quem só tem a fazer o que
/// um fio já nascido faria, e recusa em vez de prometer — a energia
/// ([`crate::energia::preparar`]).
pub fn congelado() -> bool {
    CONGELADO.load(Ordering::SeqCst)
}

/// Segura em [`recolher_terminados`] o primeiro fio morto tirado da tabela,
/// antes de largá-lo — com a pilha dele ainda mapeada.
///
/// Existe só para a suíte, pelo mesmo motivo de [`CEDER_AO_ESCOLHER_VAGA`]:
/// a janela entre o coletor tirar o morto e terminar de desmontá-lo é a de
/// desmapear uma pilha, e uma criação em outro núcleo só cai nela por
/// acaso. Armada ([`PAUSA_ARMADA`]), o primeiro coletor que passa a toma
/// ([`PAUSA_SEGURANDO`]) e gira até a suíte a devolver a zero.
#[cfg(feature = "modo-teste")]
pub static PAUSAR_NA_DESMONTAGEM: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);
#[cfg(feature = "modo-teste")]
pub const PAUSA_ARMADA: u8 = 1;
#[cfg(feature = "modo-teste")]
pub const PAUSA_SEGURANDO: u8 = 2;

/// Faz [`criar`] ceder a vez logo depois de escolher a vaga.
///
/// Existe só para a suíte de testes, e testa algo que de outra forma não teria
/// como ser testado de forma determinística: a corrida entre duas criações
/// concorrentes pela mesma vaga. A janela real dura algumas centenas de
/// instruções, e o timer praticamente nunca a acerta.
#[cfg(feature = "modo-teste")]
pub static CEDER_AO_ESCOLHER_VAGA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Faz quem criou um processo esperar esse tanto de tiques logo depois de
/// pô-lo para rodar.
///
/// Existe só para a suíte, pelo mesmo motivo de [`CEDER_AO_ESCOLHER_VAGA`]:
/// o nascimento vai para a auditoria antes de o filho poder rodar — ver
/// `nasce` em [`criar_processo`] —, e um nascimento gravado depois seria
/// passado pelo primeiro pedido do filho só se o filho corresse antes de
/// quem o criou terminar a chamada, o que quase nunca acontece sozinho.
/// Com a espera, o filho corre noutro núcleo — e a ordem certa tem quem a
/// confira.
///
/// Uma espera ocupada, e não uma cessão: quem cria pode estar numa chamada
/// de sistema — o `fork` —, e no ARM uma chamada de sistema é um handler de
/// exceção, de onde não se cede (ver `arch::aarch64::contexto::ceder_cpu`).
#[cfg(feature = "modo-teste")]
pub static ESPERAR_DEPOIS_DE_NASCER: AtomicU64 = AtomicU64::new(0);
static TROCAS: AtomicU64 = AtomicU64::new(0);

/// Quantas vezes o quantum de um fio se esgotou.
///
/// É diferente do número de trocas, e a diferença informa: um quantum que
/// vence sem que haja outro fio pronto não gera troca nenhuma. Comparar os
/// dois números diz se o sistema tem concorrência de verdade ou um fio só.
static QUANTUNS_VENCIDOS: AtomicU64 = AtomicU64::new(0);

fn com_escalonador<R>(f: impl FnOnce(&mut Escalonador) -> R) -> R {
    crate::arch::sem_interrupcoes(|| f(&mut ESCALONADOR.lock()))
}

/// Em que núcleo estamos.
///
/// Só tem sentido com as interrupções mascaradas: com elas ligadas o fio pode
/// ser preemptado logo depois da leitura e retomado em outro núcleo, e o
/// número lido descreveria onde ele **estava**. Todo uso neste módulo
/// acontece dentro de [`com_escalonador`] ou de um handler.
fn nucleo() -> usize {
    crate::arch::nucleo_atual().min(MAX_NUCLEOS - 1)
}

impl Escalonador {
    /// O índice do fio que roda neste núcleo.
    fn atual_aqui(&self) -> Option<usize> {
        self.atual[nucleo()]
    }

    /// O fio que roda neste núcleo.
    fn fio_atual(&self) -> Option<&Fio> {
        self.fios[self.atual_aqui()?].as_ref()
    }

    /// O fio que roda neste núcleo, para escrever.
    fn fio_atual_mut(&mut self) -> Option<&mut Fio> {
        let i = self.atual_aqui()?;
        self.fios[i].as_mut()
    }

    /// Os núcleos que estão rodando o próprio ocioso agora — ou seja,
    /// dormindo sem nada para fazer.
    ///
    /// É a quem vale cutucar quando um fio fica pronto: os outros já estão
    /// trabalhando, e o timer deles os leva ao escalonador no próximo tique.
    fn nucleos_ociosos(&self) -> crate::nucleos::Mascara {
        let mut mascara: crate::nucleos::Mascara = 0;
        for cpu in 0..MAX_NUCLEOS {
            if self.ociosos[cpu].is_some() && self.atual[cpu] == self.ociosos[cpu] {
                mascara |= 1 << cpu;
            }
        }
        mascara
    }

    /// Solta a posse do fio que este núcleo largou na última troca.
    ///
    /// Qualquer código que rode neste núcleo depois da troca prova que ela
    /// terminou — o contexto do que saiu já foi escrito, porque é ele que o
    /// assembly escreve antes de adotar o novo. Por isso esta função pode
    /// ser chamada de dois lugares: logo depois da troca, que é o caminho
    /// normal, e no começo da próxima escolha, como rede de segurança.
    fn concluir_troca(&mut self, cpu: usize) {
        if let Some(anterior) = self.anterior[cpu].take()
            && let Some(fio) = self.fios[anterior].as_mut()
            && fio.na_cpu == Some(cpu)
        {
            fio.na_cpu = None;
        }
    }
}

/// Adota o contexto de execução atual como o primeiro fio.
///
/// Precisa rodar antes de qualquer [`criar`]. O fio inicial é especial por um
/// motivo simples: ele já está rodando, então não há contexto para preparar —
/// o contexto dele será escrito na primeira vez que ele ceder a vez.
pub fn init() {
    com_escalonador(|e| {
        if e.ligado {
            return;
        }
        let cpu = nucleo();
        e.fios[0] = Some(Fio {
            id: IdFio(PROXIMO_ID.fetch_add(1, Ordering::Relaxed)),
            nome: "kernel",
            estado: Estado::Rodando,
            contexto: Contexto::vazio(),
            _pilha: None,
            espaco: None,
            descritores: crate::usuario::descritores::Tabela::nova(),
            escalonamentos: 1,
            pai: None,
            vaga_do_pai: None,
            saida: None,
            colhido: false,
            limpeza: Limpeza::Devida,
            autoridade: crate::autorizacao::Autoridade::Sistema,
            identidade: IdentidadeDaCota::Autoridade(crate::autorizacao::Autoridade::Sistema),
            na_cpu: Some(cpu),
            // O fio do canal do agente fica no núcleo que recebe as
            // interrupções dos dispositivos e anda o relógio. Solto, ele
            // poderia dormir num núcleo enquanto a interrupção que o
            // acordaria chega em outro — e o canal ganharia a latência de um
            // tique do timer a cada pedido.
            fixo: Some(cpu),
            ocioso: false,
            por_demanda: false,
            reexecutar: false,
            despertar_ms: 0,
            ceder_ao_voltar: false,
            pedido: EstadoDoPedido::Livre,
            programa: crate::autorizacao::Programa::Kernel,
            terminar: false,
            morte: None,
        });
        e.por_atual(cpu, 0);
        QUANTUM[cpu].store(QUANTUM_EM_TIQUES, Ordering::Relaxed);
        e.ligado = true;
        LIGADO.store(true, Ordering::Release);
    });

    crate::log_info!(
        "fios",
        "escalonador preemptivo ativo, quantum de {} tiques",
        QUANTUM_EM_TIQUES
    );

    // O coletor nasce junto com o escalonador, e não num passo à parte do
    // boot, porque "há escalonador" e "há quem recolha o que ele deixa para
    // trás" são o mesmo fato. Separá-los deixaria um caminho de inicialização
    // capaz de ter o primeiro sem o segundo — e o sintoma disso não é uma
    // falha, é memória que some devagar.
    match criar("coletor", coletor, 0) {
        Ok(id) => {
            ID_DO_COLETOR.store(id.numero(), Ordering::Release);
            crate::log_info!("fios", "coletor de fios mortos no ar, id {}", id.numero())
        }
        // Não é fatal: sem coletor, a vaga de cada morto fica com ele — o
        // espaço, a pilha e a morte que ele não soltou —, porque só o
        // coletor devolve vaga de morto (ver `vaga_livre`). A máquina sobe,
        // e os fios novos vão sendo recusados conforme a tabela enche de
        // mortos, com o motivo de sempre: não há vaga. Recusar o boot
        // trocaria esse esgotamento lento, e dito no log, por uma máquina
        // que não sobe. No boot a tabela está vazia, e o que faria a criação
        // falhar aqui é a memória da pilha do coletor.
        Err(motivo) => crate::log_error!("fios", "o coletor nao subiu: {}", motivo),
    }
}

/// Quantos fios já foram recolhidos.
static RECOLHIDOS: AtomicU64 = AtomicU64::new(0);

/// O fio que desmonta o que os outros deixaram.
///
/// # Por que um fio, e não uma tarefa do executor
///
/// Porque o executor cooperativo não existe em modo de teste — lá o kernel
/// roda a suíte e encerra. Um coletor que só existisse em produção seria um
/// coletor que nunca é exercitado, e a primeira evidência de que ele está
/// errado viria de uma máquina em uso.
///
/// # Por que dormir, e não ceder em laço
///
/// Ceder devolveria a CPU imediatamente sempre que não houvesse mais
/// ninguém pronto, e o núcleo nunca chegaria a parar: um coletor que impede
/// a máquina de ficar ociosa custa mais do que a memória que ele recupera.
///
/// Esperar a interrupção põe o processador para dormir até o próximo tique
/// do timer, que já ia acontecer de qualquer forma. A latência entre um fio
/// morrer e o espaço dele voltar ao alocador passa a ser um tique, com o
/// núcleo livre — mais, com os núcleos ocupados.
///
/// Mas dormir **só** quando não há mais ninguém — ver
/// [`descansar_ate_a_interrupcao_se`]. Um coletor que dormia de vez com outros
/// fios prontos no mesmo núcleo continuava dono dele: cada tique o acordava
/// sem vencer o quantum, e ele voltava a dormir até o quinto. Com um núcleo
/// só, eram cinquenta milissegundos parados a cada volta do rodízio.
///
/// E uma passada por tique, no máximo: cedendo, ele volta a cada volta do
/// rodízio, e com fios que cedem muito isso seria muitas passadas por tique
/// — mais do que dormindo, que é o ritmo para o qual elas foram escritas.
///
/// # O chamado
///
/// Fora do tique, ele recolhe quando é chamado ([`COLETOR_CHAMADO`]): um
/// nascimento não achou vaga, ou a cota de um titular recusou, com um
/// morto por recolher na tabela — a mitigação (3) da decisão sobre o achado
/// A1. Só o recolhimento: o resto da passada — os prazos, a auditoria ao
/// journal, a compactação — continua no ritmo do tique. Um chamado por
/// volta, no máximo: os que chegam enquanto ele recolhe somam-se num só, e
/// valem a volta seguinte.
extern "C" fn coletor(_argumento: u64) -> ! {
    let mut ultima_passada = None;
    loop {
        let agora = crate::tempo::ticks();
        // O chamado sai antes do recolhimento: o que chegar durante ele —
        // um morto que o recolhimento ainda não viu — fica para a volta
        // seguinte, e não se perde.
        let chamado = COLETOR_CHAMADO.swap(false, Ordering::AcqRel);
        let do_tique = ultima_passada != Some(agora);
        let quantos = if chamado {
            #[cfg(feature = "modo-teste")]
            chamado_de_teste::no_atendimento();
            recolher_pelo_chamado()
        } else if do_tique {
            recolher_terminados()
        } else {
            0
        };
        if quantos > 0 {
            crate::log_debug!("fios", "coletor recolheu {} fio(s)", quantos);
        }
        if do_tique {
            ultima_passada = Some(agora);
            passada_do_coletor();
            #[cfg(feature = "modo-teste")]
            chamado_de_teste::no_fim_da_passada();
        }
        // O chamado que chegou durante a volta — o recolhimento ou a
        // passada — não espera o tique: a marca é olhada antes de dormir, e
        // a volta seguinte a atende já. Só um atômico: nenhuma trava nova,
        // e a ordem das travas não muda.
        if COLETOR_CHAMADO.load(Ordering::Acquire) {
            continue;
        }
        #[cfg(feature = "modo-teste")]
        chamado_de_teste::antes_de_dormir();
        // E de novo, já dentro da janela mascarada do sono: o chamado que
        // chega entre esta pergunta e o sono deixa o cutucão pendente, e o
        // cutucão acorda o sono na hora, em vez de ser atendido antes dele
        // e deixar o coletor dormir até o tique (o item 7 do adversário do
        // lote B2 do #448). Ver [`descansar_ate_a_interrupcao_se`].
        descansar_ate_a_interrupcao_se(|| {
            let sem_chamado = !COLETOR_CHAMADO.load(Ordering::Acquire);
            #[cfg(feature = "modo-teste")]
            chamado_de_teste::na_janela();
            sem_chamado
        });
    }
}

/// Só para a suíte: o chamado que chega no fim da passada do [`coletor`] —
/// ver [`marcar_o_chamado_no_fim_da_passada_de_teste`].
#[cfg(feature = "modo-teste")]
mod chamado_de_teste {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// A próxima passada do coletor termina com o chamado marcado.
    pub(super) static MARCAR: AtomicBool = AtomicBool::new(false);
    /// Quantas vezes o coletor foi dormir.
    pub(super) static SONOS: AtomicU64 = AtomicU64::new(0);
    /// Os sonos quando a marca foi posta no fim da passada, mais um; zero,
    /// nenhuma.
    pub(super) static NA_MARCA: AtomicU64 = AtomicU64::new(0);
    /// Os sonos quando o coletor atendeu o chamado, mais um; zero, nenhum.
    pub(super) static NO_ATENDIMENTO: AtomicU64 = AtomicU64::new(0);

    /// No fim da passada: o chamado, se a suíte o pediu — como o de um
    /// nascimento recusado que chega enquanto o coletor passa.
    pub(super) fn no_fim_da_passada() {
        if MARCAR.swap(false, Ordering::SeqCst) {
            NO_ATENDIMENTO.store(0, Ordering::SeqCst);
            NA_MARCA.store(SONOS.load(Ordering::SeqCst) + 1, Ordering::SeqCst);
            super::COLETOR_CHAMADO.store(true, Ordering::SeqCst);
        }
    }

    /// O coletor atende o chamado.
    pub(super) fn no_atendimento() {
        if NA_MARCA.load(Ordering::SeqCst) != 0 && NO_ATENDIMENTO.load(Ordering::SeqCst) == 0 {
            NO_ATENDIMENTO.store(SONOS.load(Ordering::SeqCst) + 1, Ordering::SeqCst);
        }
        let nucleo = NUCLEO_DA_JANELA.load(Ordering::SeqCst);
        if nucleo != 0 && TIQUES_NO_ATENDIMENTO.load(Ordering::SeqCst) == 0 {
            TIQUES_NO_ATENDIMENTO.store(
                crate::nucleos::tiques_de_teste(nucleo as usize - 1) + 1,
                Ordering::SeqCst,
            );
        }
    }

    /// A próxima janela do coletor — entre a última pergunta pelo chamado e
    /// o sono — põe o chamado e cutuca o próprio núcleo, como o nascimento
    /// recusado que chegasse ali.
    pub(super) static NA_JANELA: AtomicBool = AtomicBool::new(false);
    /// O núcleo da janela, mais um; zero, nenhuma ainda.
    pub(super) static NUCLEO_DA_JANELA: AtomicU64 = AtomicU64::new(0);
    /// Quantos cutucões o núcleo atendeu **durante** a janela, mais um.
    pub(super) static ATENDIDOS_NA_JANELA: AtomicU64 = AtomicU64::new(0);
    /// Os tiques do núcleo no fim da janela e no atendimento do chamado,
    /// mais um.
    pub(super) static TIQUES_NA_JANELA: AtomicU64 = AtomicU64::new(0);
    pub(super) static TIQUES_NO_ATENDIMENTO: AtomicU64 = AtomicU64::new(0);

    /// Quantas voltas a janela espera o cutucão chegar: se as interrupções
    /// estivessem ligadas, ele seria atendido aqui dentro — no x86, já na
    /// volta do `apic::comandar`, que o manda mascarado e devolve a máscara
    /// de antes. Poucas, para a janela mascarada segurar o menos possível:
    /// em release, nenhum tique cai nela; em depuração, mais lenta, ela
    /// costuma segurar um, que chega pendente com o cutucão, e o log o
    /// conta entre ela e o atendimento.
    const ESPERA_NA_JANELA: u32 = 2_000;

    /// Na janela do coletor, se a suíte a pediu: o chamado e o cutucão ao
    /// próprio núcleo, e uma espera pelo cutucão. Com a janela mascarada, ele
    /// fica pendente e acorda o sono; com as interrupções ligadas, seria
    /// atendido aqui, e o sono iria até o tique.
    pub(super) fn na_janela() {
        if !NA_JANELA.swap(false, Ordering::SeqCst) {
            return;
        }
        let eu = crate::arch::nucleo_atual();
        let Some(atendidos) = crate::nucleos::cutucoes_atendidos_de_teste(eu) else {
            return;
        };
        let antes = atendidos.load(Ordering::SeqCst);
        super::COLETOR_CHAMADO.store(true, Ordering::SeqCst);
        crate::arch::cutucar(crate::nucleos::bit(eu));
        for _ in 0..ESPERA_NA_JANELA {
            if atendidos.load(Ordering::SeqCst) != antes {
                break;
            }
            core::hint::spin_loop();
        }
        ATENDIDOS_NA_JANELA.store(
            atendidos.load(Ordering::SeqCst) - antes + 1,
            Ordering::SeqCst,
        );
        TIQUES_NO_ATENDIMENTO.store(0, Ordering::SeqCst);
        TIQUES_NA_JANELA.store(crate::nucleos::tiques_de_teste(eu) + 1, Ordering::SeqCst);
        NUCLEO_DA_JANELA.store(eu as u64 + 1, Ordering::SeqCst);
    }

    /// O coletor vai dormir.
    pub(super) fn antes_de_dormir() {
        SONOS.fetch_add(1, Ordering::SeqCst);
    }
}

/// Só para a suíte: a próxima passada do [`coletor`] termina com o chamado
/// marcado, como o de um nascimento recusado que chegasse durante ela.
#[cfg(feature = "modo-teste")]
pub fn marcar_o_chamado_no_fim_da_passada_de_teste() {
    chamado_de_teste::NA_MARCA.store(0, Ordering::SeqCst);
    chamado_de_teste::NO_ATENDIMENTO.store(0, Ordering::SeqCst);
    chamado_de_teste::MARCAR.store(true, Ordering::SeqCst);
}

/// Só para a suíte: a próxima janela do [`coletor`] — entre a última
/// pergunta pelo chamado, mascarada, e o sono — põe o chamado e cutuca o
/// próprio núcleo, como um nascimento recusado que chegasse ali. Ver
/// [`a_janela_do_coletor_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn chamar_na_janela_do_coletor_de_teste() {
    chamado_de_teste::NUCLEO_DA_JANELA.store(0, Ordering::SeqCst);
    chamado_de_teste::ATENDIDOS_NA_JANELA.store(0, Ordering::SeqCst);
    chamado_de_teste::TIQUES_NA_JANELA.store(0, Ordering::SeqCst);
    chamado_de_teste::TIQUES_NO_ATENDIMENTO.store(0, Ordering::SeqCst);
    chamado_de_teste::NA_JANELA.store(true, Ordering::SeqCst);
}

/// Só para a suíte: o que a janela de
/// [`chamar_na_janela_do_coletor_de_teste`] viu — o núcleo, os cutucões
/// atendidos dentro dela e os tiques do núcleo entre o fim dela e o
/// atendimento do chamado —, ou `None`, se a janela, ou o atendimento,
/// ainda não aconteceu.
#[cfg(feature = "modo-teste")]
pub fn a_janela_do_coletor_de_teste() -> Option<(usize, u64, u64)> {
    let nucleo = chamado_de_teste::NUCLEO_DA_JANELA.load(Ordering::SeqCst);
    let atendidos = chamado_de_teste::ATENDIDOS_NA_JANELA.load(Ordering::SeqCst);
    let na_janela = chamado_de_teste::TIQUES_NA_JANELA.load(Ordering::SeqCst);
    let no_atendimento = chamado_de_teste::TIQUES_NO_ATENDIMENTO.load(Ordering::SeqCst);
    (nucleo != 0 && no_atendimento != 0).then(|| {
        (
            nucleo as usize - 1,
            atendidos - 1,
            no_atendimento.saturating_sub(na_janela),
        )
    })
}

/// Só para a suíte: o chamado de [`marcar_o_chamado_no_fim_da_passada_de_teste`]
/// foi atendido? `Some(dormiu)` — se o coletor dormiu entre a marca e o
/// atendimento —, ou `None`, ainda não.
#[cfg(feature = "modo-teste")]
pub fn o_chamado_da_passada_de_teste() -> Option<bool> {
    let marca = chamado_de_teste::NA_MARCA.load(Ordering::SeqCst);
    let atendimento = chamado_de_teste::NO_ATENDIMENTO.load(Ordering::SeqCst);
    (marca != 0 && atendimento != 0).then_some(atendimento != marca)
}

/// O coletor foi chamado: um nascimento não achou vaga, ou a cota do
/// titular recusou, com um morto por recolher na tabela — ver
/// [`Escalonador::chamar_o_coletor`]. O [`coletor`] o tira na volta
/// seguinte, e recolhe sem esperar o tique.
///
/// # A mitigação, e o que ela não é
///
/// É a mitigação (3) da decisão sobre o achado A1 (8 de novembro de 2026):
/// a vaga de um morto só volta pelo coletor, e quem não acha vaga — ou
/// ouve a cota cheia de mortos dele — esperava a passada seguinte, um tique
/// quando o coletor ganha a vez. Chamado, ele recolhe agora. Não ajuda com
/// o coletor sem a vez: quem decide quando ele roda é o rodízio, em que ele
/// não tem prioridade.
///
/// Quem não nasceu **não espera** o coletor: ele só acorda o coletor e
/// devolve a recusa, como antes. Esperar dentro da chamada de sistema — o
/// `fork` nasce no handler dela — era o defeito do AE-1; e recolher ali
/// mesmo, a alternativa (4) da decisão, traria o mesmo defeito, pela ordem
/// das gravações que a limpeza da morte toma. Quem recolhe continua sendo
/// só o coletor.
///
/// # O cutucão que se perdia
///
/// O chamado é a marca, e o cutucão só tira o coletor do sono antes do
/// tique. O coletor olha a marca antes de dormir: o chamado que chega
/// enquanto ele recolhe ou passa é atendido na volta seguinte, sem dormir (o
/// item 10 do adversário do lote B do #448, no lote B2). E a olha de novo
/// dentro da janela mascarada do sono ([`descansar_ate_a_interrupcao_se`]):
/// o cutucão que chega entre essa última pergunta e o sono fica pendente, e
/// acorda o sono na hora. Antes, ele era atendido antes do sono, e o coletor
/// dormia até o tique (o item 7 do adversário do lote B2, no lote B3).
static COLETOR_CHAMADO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// O id do coletor, que [`init`] criou — zero se ele não nasceu. É por ele
/// que o chamado acha o núcleo em que o coletor dorme.
static ID_DO_COLETOR: AtomicU64 = AtomicU64::new(0);

/// Quantas vezes um nascimento sem vaga, ou uma recusa da cota, chamou o
/// coletor com um morto por recolher na tabela — chamado de novo antes de
/// ele atender também conta.
static CHAMADAS_DO_COLETOR: AtomicU64 = AtomicU64::new(0);

/// O recolhimento do [`coletor`] chamado ([`COLETOR_CHAMADO`]): o mesmo
/// corpo de [`recolher_terminados`], que a suíte segura do mesmo jeito
/// (`segurar_o_coletor_de_teste`) — mas não se cala com o coletor
/// adormecido (`adormecer_o_coletor_de_teste`), que só cala o do tique.
/// Contado em `RECOLHENDO` antes de olhar a guarda, como o outro: quem
/// segura sabe que nenhum começado antes ainda corre.
fn recolher_pelo_chamado() -> usize {
    #[cfg(feature = "modo-teste")]
    let _recolhendo = Recolhendo::entrar();
    #[cfg(feature = "modo-teste")]
    if SEGURAR_O_COLETOR.load(Ordering::SeqCst) {
        return 0;
    }
    passada_do_recolhimento()
}

/// O que o coletor faz a cada tique, além de recolher — ver [`coletor`].
fn passada_do_coletor() {
    // O aviso de saída do pseudo-terminal é dado daqui, sem tranca na
    // mão — ver `pseudoterminal`, sobre por que o `_print` não o dá.
    crate::pseudoterminal::passada_do_coletor();
    // E os arrendamentos vencidos saem daqui, e vão para a auditoria:
    // um prazo vence sem ninguém pedir nada.
    crate::coordenacao::vencer_todos();
    // E as mensagens vencidas, também sem ninguém pedir — e as entregas da
    // malha.
    crate::mensagens::vencer_todos();
    crate::malha::vencer_todos();
    crate::enlace::vencer_todos();
    // E os fluxos: o prazo do aceite, a inatividade, o desligamento.
    crate::fluxo::passada_do_coletor();
    // E os avisos da malha que o canal cheio deixou devidos, e os que uma
    // operação recusada espaçou.
    crate::aviso::passada_do_coletor();
    // E os temporizadores dos processos que venceram: o evento no canal
    // deles, no tique — a resolução é a do `system.uptime`.
    crate::temporizador::passada_do_coletor();
    // E a cerimônia de pareamento: os prazos dela, a sessão que acabou e
    // o desligamento — e a acabada que ninguém precisa mais sai.
    crate::pareamento::passada_do_coletor();
    // E o resumo das mortes por falha que o limite de frequência suprimiu,
    // de quem tem a vez de novo (a AUD-FALHA): o excedente não some, e
    // chega à auditoria antes de ela ir ao journal.
    crate::autorizacao::resumir_mortes_suprimidas();
    // E a auditoria que nenhum registro levou ainda vai ao journal, de
    // tempos em tempos: as leituras e as recusas não mudam estado, e
    // não têm registro próprio.
    crate::persistencia::gravar_auditoria_se_preciso();
    // E a região do journal que encheu é compactada aqui: o coletor
    // não está no meio de operação nenhuma.
    crate::persistencia::compactar_se_preciso();
    // E as conexões de rede de quem acabou — o processo, a sessão —, como
    // as camadas de um processo morto.
    crate::rede::conexoes::recolher_orfas();
    // E o que o canal do agente por TCP deixou: a sessão de uma conexão
    // que acabou, a recusa de um aperto que venceu o prazo. A pilha não
    // pode esperar um disco, e o coletor pode — ver `rede::canal`.
    crate::rede::canal::atender_pendencias();
}

/// Há outro fio que este núcleo poderia rodar agora?
///
/// A mesma escolha de [`selecionar`], sem trocar: é a pergunta de quem não
/// tem o que fazer até a próxima interrupção — ver
/// [`descansar_ate_a_interrupcao`].
pub fn ha_outro_pronto() -> bool {
    com_escalonador(|e| {
        e.ligado && e.atual[nucleo()].is_some() && e.proximo_pronto(nucleo()).is_some()
    })
}

/// Para um fio sem o que fazer até a próxima interrupção: dá a vez a quem
/// estiver pronto neste núcleo, e só dorme se não houver ninguém.
///
/// # Por que não basta dormir
///
/// Porque quem dorme com `esperar_interrupcao` continua sendo o fio atual.
/// O tique o acorda, desconta um do quantum e devolve a ele — e ele dorme de
/// novo, até o quantum vencer. Um fio ocioso no rodízio segurava o núcleo
/// por uma fatia inteira com outros esperando; com um núcleo só, o caso
/// "usuario: varios processos cedem em varios nucleos" levava cinquenta
/// milissegundos por volta, e o executor e o coletor faziam o mesmo a
/// qualquer processo de usuário. Com vários núcleos os outros escondiam.
///
/// # A janela entre a pergunta e o sono
///
/// Um fio que fica pronto depois da pergunta espera o próximo tique — a
/// mesma latência que dormir sempre tinha. O [`acordar`] só cutuca núcleos
/// no ocioso, e este não está.
pub fn descansar_ate_a_interrupcao() {
    if ha_outro_pronto() {
        ceder();
    } else {
        crate::arch::esperar_interrupcao();
    }
}

/// [`descansar_ate_a_interrupcao`] para quem espera um aviso que vem com um
/// cutucão — o [`coletor`], o chamado dele: dá a vez a quem estiver pronto
/// neste núcleo, e senão só dorme se `ocioso` confirmar, perguntado já com
/// as interrupções mascaradas e com o despertar atômico de
/// `arch::dormir_se_ocioso` — no x86, o `sti; hlt`; no ARM, o `wfi`, que
/// acorda com a IRQ pendente mesmo mascarada.
///
/// # O cutucão que se perdia
///
/// Perguntado antes, com as interrupções ligadas, o aviso que chegasse entre
/// a pergunta e o sono tinha o cutucão atendido **antes** do sono — que
/// então ia até o tique seguinte. Perguntado dentro da janela, o cutucão
/// fica pendente, e acorda o sono na hora. Sem trava nova, e sem mudar a
/// ordem das travas: `ocioso` é um atômico.
pub fn descansar_ate_a_interrupcao_se(ocioso: impl FnOnce() -> bool) {
    if ha_outro_pronto() {
        ceder();
    } else {
        crate::arch::dormir_se_ocioso(ocioso);
    }
}

/// Roda `futuro` até o fim neste fio, fora do rodízio entre um passo e
/// outro: o fio fica esperando, como o que lê um canal de eventos vazio, e
/// quem o devolve à circulação é o waker do futuro — o tique de um prazo, o
/// evento de uma conexão —, que o [`acordar`]ia.
///
/// # Por que não descansar
///
/// Quem descansa ([`descansar_ate_a_interrupcao`]) continua pronto: o
/// núcleo dele não vai para o ocioso, e o [`acordar`] não o cutuca. Com mais
/// fios descansando que núcleos, sempre há um pronto, e eles se revezam sem
/// parar: nenhum núcleo dorme, o emulador gira os processadores inteiros, e
/// quem tem trabalho de verdade espera na volta do rodízio. Medido na
/// fumaça do ARM, com quatro núcleos: o fio do serviço de hora descansando
/// era o quinto, e cada `video.sample` passou de 210 ms a 500 ms.
///
/// # O aviso que chega antes do sono
///
/// O evento pode chegar entre o `Pending` e o fio sair de circulação, e o
/// [`acordar`] dele acharia o fio ainda rodando. O waker marca o
/// [`Sinal`] antes de acordar, e o fio só sai de circulação, com a trava do
/// escalonador na mão, se a marca não estiver lá — e então o [`acordar`],
/// que toma a mesma trava, o acha esperando.
///
/// # Quem volta da cessão, volta rodando
///
/// O primeiro núcleo não tem ocioso — o fio do boot faz as vezes dele —, e
/// quem estaciona ali sem mais ninguém pronto não sai do núcleo: a escolha o
/// deixa correr, ainda esperando, e o laço confere o futuro de novo. Ele
/// pode ficar pronto nessa conferência sem que o waker tenha passado: o
/// prazo que o tique de outro núcleo venceu antes de o tique deste acordar
/// os dormentes — e o `Dormir` pronto já devolveu a vaga dele na tabela;
/// ninguém mais o acorda. Marcado esperando, ele saía de circulação para
/// sempre na primeira troca: a de saída, que o primeiro conserto fechou (a
/// suíte parou assim no CI do ARM, no fio dela, que é o do boot, na rodada
/// de hora com as três fontes mudas), e a do quantum que vencia entre a
/// conferência e a volta a `Rodando`, com outro fio pronto no núcleo (o fio
/// da bancada de hora sumiu assim no CI do ARM, em release).
///
/// Então o fio só fica marcado esperando entre estacionar — com a trava na
/// mão, e o waker do `Pending` registrado — e a troca: quem volta da cessão,
/// trocado ou não, volta rodando antes de conferir o futuro de novo. Uma
/// troca no meio do caminho o tira esperando com o waker no lugar, e o waker
/// o devolve.
///
/// Não se chama com trava na mão nem com as interrupções mascaradas: o fio
/// sai do núcleo. Antes de o escalonador ligar, o futuro é conferido a cada
/// interrupção.
pub fn bloquear_em<F: core::future::Future>(futuro: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let sinal = alloc::sync::Arc::new(Sinal {
        fio: id_atual(),
        acordado: core::sync::atomic::AtomicBool::new(false),
    });
    let waker = Waker::from(alloc::sync::Arc::clone(&sinal));
    let mut contexto = Context::from_waker(&waker);
    let mut futuro = core::pin::pin!(futuro);
    loop {
        if let Poll::Ready(valor) = futuro.as_mut().poll(&mut contexto) {
            return valor;
        }
        let estacionou = com_escalonador(|e| {
            if !e.ligado || sinal.acordado.swap(false, Ordering::AcqRel) {
                return false;
            }
            e.fio_atual_mut()
                .map(|f| f.estado = Estado::Esperando)
                .is_some()
        });
        if estacionou {
            ceder();
            // Ver "Quem volta da cessão, volta rodando": esperando, se não
            // saiu do núcleo; pronto, se o waker passou com ele ainda nele.
            com_escalonador(|e| {
                if let Some(f) = e
                    .fio_atual_mut()
                    .filter(|f| matches!(f.estado, Estado::Esperando | Estado::Pronto))
                {
                    f.estado = Estado::Rodando;
                }
            });
        } else if !LIGADO.load(Ordering::Acquire) {
            descansar_ate_a_interrupcao();
        }
    }
}

/// O waker de [`bloquear_em`]: marca, e devolve o fio à circulação.
struct Sinal {
    fio: u64,
    acordado: core::sync::atomic::AtomicBool,
}

impl alloc::task::Wake for Sinal {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    /// Por referência: o tique acorda os dormentes de dentro do handler, e
    /// ali nenhum `Arc` deve chegar a zero.
    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        self.acordado.store(true, Ordering::Release);
        acordar(self.fio);
    }
}

/// Tira da tabela os fios que já terminaram e devolve o que eles ocupavam:
/// a pilha de kernel, e o espaço de endereços quando havia um. Antes, solta
/// o que a morte dos zumbis solta fora do fio — ver abaixo.
///
/// Devolve quantos foram recolhidos.
///
/// # O que um zumbi tem que um morto não tem
///
/// Um filho de `fork` que terminou e cujo pai ainda pode perguntar por ele
/// **não** é recolhido aqui. O que resta dele é um número — o código de
/// saída —, e recolhê-lo antes da pergunta destruiria a única resposta que
/// existe.
///
/// A regra está em [`Escalonador::e_zumbi`], e ela é deliberadamente curta:
/// só é zumbi quem tem pai vivo que ainda não colheu. Um fio sem pai, um
/// cujo pai já morreu, e um já colhido vão embora na mesma volta em que
/// iriam antes — que é o que mantém o coletor recolhendo os fios da suíte
/// como ele sempre recolheu.
///
/// # O zumbi já morreu
///
/// O que fica do zumbi é o código de saída — e a vaga, a pilha e o espaço
/// de endereços, que saem com ela. O resto da morte não espera a colheita:
/// a malha, os fluxos, o enlace e as mensagens dele ([`limpar_a_morte`])
/// saem na primeira passada depois de ele largar o núcleo, como os de um
/// morto sem pai — a DF-1 diz que a morte encerra o fluxo, e a outra ponta
/// não pode ficar esperando um pai que talvez nunca pergunte. Uma vez só:
/// a passada põe a limpeza do zumbi em curso ([`Fio::limpeza`]) sob a
/// trava, solta fora dela, e a dá por feita sob a trava de novo; o
/// recolhimento, quando o pai colher, não solta outra vez. As superfícies,
/// o pseudo-terminal, os canais de eventos, as conexões de rede e a
/// contenção já saíam na morte: perguntam por [`vivo`], que dá o zumbi por
/// morto.
///
/// # A vaga só volta depois da limpeza
///
/// Só este recolhimento tira um morto da tabela, e ele devolve a vaga
/// depois de soltar a morte: até lá a vaga fica com o morto, ou com o
/// marcador que a reserva durante a desmontagem. Um fio que nasce escolhe
/// só vaga vazia ([`Escalonador::vaga_livre`]). Quando um fio que nasce
/// podia ficar com a vaga de um morto ainda não limpo — o filho que o pai
/// acabou de colher, antes da passada —, largava o morto sem a limpeza, e
/// o que a morte dele devia soltar ficava para sempre: a designação do
/// endpoint sobrou assim no caso `sdk: o programa de fora do repositorio,
/// selado, instalado e rodado` (CI 445 e 447).
///
/// E a limpeza em curso numa passada dos zumbis segura a vaga mesmo que o
/// fio deixe de ser zumbi no meio — o pai colheu, ou morreu: o recolhimento
/// de outro coletor passa por ele (ver [`Limpeza`]). Só a suíte chama esta
/// função de fora do coletor, mas chama ao mesmo tempo que ele.
///
/// A parte que **não** é opcional é o pai morto liberar o filho. Sem ela, um
/// processo que bifurca e sai sem esperar deixa o filho ocupando uma vaga
/// da tabela para sempre, com o espaço de endereços dele junto. É o
/// vazamento que o coletor existe para impedir, de volta por outra porta.
///
/// # A vaga do fio atual nunca entra
///
/// Um fio que chamou [`terminar`] **segue executando** até ceder a vez,
/// sobre a própria pilha de kernel. Recolhê-lo ali seria desmapear o chão
/// de quem está de pé nele — e, devolvida a vaga, a próxima troca salvaria
/// o contexto do moribundo por cima do de quem a ocupasse.
///
/// Um fio encerrado que já não é o atual, por outro lado, nunca mais roda:
/// [`Escalonador::proximo_pronto`] só escolhe quem está `Pronto`. A pilha
/// dele está parada, ainda que o último quadro nela seja o de uma função
/// que "não retornou" — ela não vai retornar.
///
/// # Por que um de cada vez, e largado fora da trava
///
/// Porque largar um fio desmapeia páginas, e isso toma as travas da
/// paginação e do alocador de frames. Cada volta do laço tira **um** fio sob
/// a trava do escalonador e o larga fora dela — a mesma coreografia de todo
/// fio deste módulo, e pelos mesmos dois motivos.
///
/// O primeiro é ordem de travas: fazê-lo por dentro aninharia três numa
/// ordem que nenhum outro ponto do kernel usa, e aninhar é como nascem os
/// travamentos que ninguém reproduz. O segundo é latência: `com_escalonador`
/// roda com as interrupções mascaradas, e desmontar um espaço de endereços
/// ali dentro estenderia a seção crítica pelo tempo de desmapear o processo
/// inteiro.
///
/// # Nenhum caso derruba esta escolha, e não há como escrever um
///
/// Medido, largando o fio por dentro da trava: a suíte inteira passa. Não é
/// falha dos casos — hoje nada abaixo da paginação ou do alocador de frames
/// volta a pedir a trava do escalonador, então a inversão que travaria a
/// máquina não existe ainda. O que se estende de verdade é a seção crítica,
/// e isso um caso não vê.
///
/// A escolha fica porque ela é sobre o kernel de amanhã: o dia em que
/// qualquer coisa nesse caminho precisar perguntar algo ao escalonador — um
/// contador por fio, uma notificação de morte — a versão aninhada trava, e
/// trava num ponto arbitrário do programa.
///
/// # O teto de cada passada
///
/// Uma chamada recolhe no máximo [`MAX_FIOS`] mortos, e limpa no máximo
/// outros tantos zumbis; o resto fica para a passada seguinte. Todo morto
/// passa por aqui — só este recolhimento devolve a vaga de um morto —, e um
/// fio que faz nascer e morrer outros sem parar, em outro núcleo, mantinha
/// o laço com um morto novo a cada volta: medido na suíte, com um fio do
/// kernel criando fios que saem na hora, uma passada só durou os 300 tiques
/// da medida e recolheu 1324 mortos, e nesse tempo o resto da passada do
/// coletor — a auditoria ao journal, a compactação, os prazos — esperou. O
/// teto é a tabela inteira, mais do que os mortos que cabem nela.
///
/// # A ordem do recolhimento
///
/// A busca do próximo morto começa num cursor — a vaga seguinte à do último
/// recolhido — e dá a volta pela tabela ([`Escalonador::proximo_a_recolher`]).
/// Começava sempre na vaga 0, e o nascimento toma a primeira vaga vazia
/// ([`Escalonador::vaga_livre`]): um titular que bifurca, sai e colhe em
/// laço repunha os mortos dele nas vagas de baixo que o recolhimento acabava
/// de esvaziar, e, se os repusesse tão depressa quanto o coletor os
/// recolhia, os mortos de outro titular, em vagas mais altas, esperavam
/// enquanto o laço durasse — e, com a cota contando os mortos até o
/// recolhimento (a 14.1, alternativa 1), a cota desse outro ficava cheia. Era
/// o achado A1-1.
///
/// Com o cursor, um morto que pode sair espera no máximo uma volta da
/// tabela — menos de [`MAX_FIOS`] recolhimentos —, faça o laço o que fizer:
/// o cursor só anda para a frente, e passa por uma vaga sem recolher só se o
/// morto dela ainda não pode sair (no núcleo, zumbi, ou com a limpeza em
/// curso noutro coletor). Antes de chegar à vaga dele, cada recolhimento
/// tira um morto de uma vaga entre o cursor e a dele, e cada vaga uma vez
/// só: a vaga recolhida fica atrás do cursor, e a busca só volta a ela
/// depois de passar pela dele — o fio que nascer ali, como o do laço que
/// repõe o morto na vaga que o recolhimento acabou de esvaziar, espera a
/// volta. Na passada do coletor, que recolhe até a tabela inteira,
/// isso quer dizer: o morto que já pode sair quando o recolhimento da
/// passada começa sai nela; o que fica pronto no meio dela, com o cursor já
/// depois da vaga dele, sai no máximo na seguinte. Quando a passada roda
/// depende do rodízio, em que o coletor não tem prioridade — como antes.
///
/// O cursor mora na tabela, sob a mesma trava: é lido e avançado na mesma
/// seção crítica que tira o morto, e dois coletores ao mesmo tempo — a suíte
/// e o do kernel — o dividem sem trava nova. Qualquer vaga em que ele pare é
/// segura — ele é guardado sempre módulo [`MAX_FIOS`] —: ele só escolhe por
/// onde a busca começa, e a regra de quem pode sair é a de sempre.
///
/// A passada dos zumbis ([`limpar_os_zumbis`]) segue pela ordem das vagas,
/// sem cursor: ela não esvazia vaga nenhuma — o zumbi fica na dele, com o
/// código de saída —, e cada zumbi é limpo uma vez só. Com um coletor só,
/// como em produção, nenhuma vaga se esvazia enquanto ela corre: os zumbis
/// que nascem durante ela só tomam vagas que já estavam vazias, e ela
/// limpa, antes de acabar, todos os zumbis da tabela que já largaram o
/// núcleo, os de todo titular.
pub fn recolher_terminados() -> usize {
    #[cfg(feature = "modo-teste")]
    let _recolhendo = Recolhendo::entrar();
    #[cfg(feature = "modo-teste")]
    if SEGURAR_O_COLETOR.load(Ordering::SeqCst) || ADORMECIDO.load(Ordering::SeqCst) {
        return 0;
    }
    passada_do_recolhimento()
}

/// O corpo de [`recolher_terminados`], sem a guarda da suíte: a morte dos
/// zumbis, os mortos a partir do cursor — até a tabela inteira — e as
/// camadas órfãs. Devolve quantos mortos saíram.
fn passada_do_recolhimento() -> usize {
    // A morte dos zumbis primeiro: o que eles soltam fora do fio sai já, e
    // o código de saída fica até a colheita.
    limpar_os_zumbis();

    let mut quantos = 0;
    while quantos < MAX_FIOS && recolher_um().is_some() {
        quantos += 1;
    }

    // As camadas de quem morreu saem da tela na mesma volta: um processo
    // morto não fecha os descritores, e ninguém mais procuraria a camada
    // dele — ver `superficies::recolher_orfas`. Fora do laço e de qualquer
    // tranca, pela mesma razão de largar o fio fora dela.
    crate::superficies::recolher_orfas();

    if quantos > 0 {
        RECOLHIDOS.fetch_add(quantos as u64, Ordering::Relaxed);
    }
    quantos
}

/// Um recolhimento: tira da tabela o próximo morto — a partir do cursor, ver
/// "A ordem do recolhimento" em [`recolher_terminados`] —, o desmonta fora
/// da trava, solta a morte dele se ainda é devida, e só então devolve a
/// vaga. A vaga e o id do morto, ou `None` se nenhum podia sair.
fn recolher_um() -> Option<(usize, u64)> {
    let (vaga, id, morto) = com_escalonador(|e| {
        let vaga = e.proximo_a_recolher()?;
        let morto = e.fios[vaga].take()?;
        // O cursor passa para depois da vaga recolhida, na mesma seção
        // crítica: o próximo recolhimento — deste coletor ou de outro —
        // começa ali.
        e.cursor_do_recolhimento = (vaga + 1) % MAX_FIOS;
        // A vaga fica reservada enquanto o morto é desmontado lá fora.
        // A pilha de kernel de uma vaga mora num endereço fixo dela, e
        // largar o morto é o que a desmapeia: com a vaga vazia nesse
        // intervalo, uma criação em outro núcleo a escolhia e ia mapear a
        // pilha nova por cima da velha — "endereço virtual já mapeado".
        // Medido: uma criação recusada assim no caso da criação
        // concorrente, e o mesmo erro no da cópia na escrita em dois
        // núcleos, que bifurca. Com um núcleo só, a janela existia só se
        // o timer caísse dentro dela.
        //
        // O marcador tem um id próprio, que nenhum fio teve: com o do
        // morto, ele pareceria vivo a quem procura por id — `vivo`, e o
        // pai de um zumbi — durante a desmontagem.
        e.fios[vaga] = Some(Fio {
            id: IdFio(PROXIMO_ID.fetch_add(1, Ordering::Relaxed)),
            nome: NOME_DO_MARCADOR,
            estado: Estado::Reservado,
            contexto: Contexto::vazio(),
            _pilha: None,
            espaco: None,
            descritores: crate::usuario::descritores::Tabela::nova(),
            escalonamentos: 0,
            pai: None,
            vaga_do_pai: None,
            saida: None,
            colhido: true,
            limpeza: Limpeza::Feita,
            autoridade: crate::autorizacao::Autoridade::NENHUMA,
            identidade: IdentidadeDaCota::Autoridade(crate::autorizacao::Autoridade::NENHUMA),
            na_cpu: None,
            fixo: None,
            ocioso: false,
            por_demanda: false,
            reexecutar: false,
            despertar_ms: 0,
            ceder_ao_voltar: false,
            pedido: EstadoDoPedido::Livre,
            programa: crate::autorizacao::Programa::Kernel,
            terminar: false,
            morte: None,
        });
        let id = e.fios[vaga].as_ref().map(|f| f.id)?;
        Some((vaga, id, morto))
    })?;

    #[cfg(feature = "modo-teste")]
    if PAUSAR_NA_DESMONTAGEM
        .compare_exchange(
            PAUSA_ARMADA,
            PAUSA_SEGURANDO,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
        .is_ok()
    {
        while PAUSAR_NA_DESMONTAGEM.load(Ordering::SeqCst) == PAUSA_SEGURANDO {
            core::hint::spin_loop();
        }
    }
    let do_morto = morto.id.numero();
    // O zumbi que o pai colheu já soltou a morte dele: uma vez só. A em
    // curso não chega aqui — a busca passa por ela.
    let devida = morto.limpeza == Limpeza::Devida;
    // A morte que a auditoria registra, se ninguém a tirou ainda — a
    // passada dos zumbis a tira junto com a limpeza —, com quem respondia
    // pelo processo e o programa dele.
    let morte = morto.morte.map(|m| (m, morto.autoridade, morto.programa));
    drop(morto);
    if devida {
        limpar_a_morte(politica::mensagens::Canal::Processo(do_morto));
    }
    if let Some((m, autoridade, programa)) = morte {
        crate::autorizacao::auditar_morte_por_falha(autoridade, do_morto, programa, m);
    }
    // Só agora a vaga volta a ser escolhível: com a morte solta. O
    // marcador sai sob a trava e é largado fora dela, como todo fio
    // deste módulo.
    let marcador = com_escalonador(|e| match &e.fios[vaga] {
        Some(f) if f.id == id && f.estado == Estado::Reservado => e.fios[vaga].take(),
        _ => None,
    });
    drop(marcador);
    Some((vaga, do_morto))
}

/// O nome do marcador que guarda a vaga de um morto enquanto o
/// recolhimento o desmonta e solta a morte dele ([`recolher_terminados`]).
const NOME_DO_MARCADOR: &str = "recolhendo";

/// O que a morte de um processo solta fora do fio, fora da trava do
/// escalonador: a janela de nonces dele, se mandou mensagens pela interface
/// nativa — o id não se repete, e a janela não serviria a mais ninguém —; e
/// a malha: os endpoints dele fecham, com o que esperava neles, os fluxos
/// de que ele é ponta acabam (`o processo acabou`), os pedidos dele a
/// outros dispositivos saem, e as designações e as janelas também (ver
/// `malha::canal_acabou`). Chamada uma vez por fio: pela passada dos
/// zumbis ([`limpar_os_zumbis`]) ou pelo recolhimento — e, nos dois, antes
/// de a vaga dele voltar a ser escolhível.
fn limpar_a_morte(canal: politica::mensagens::Canal) {
    #[cfg(feature = "modo-teste")]
    if let politica::mensagens::Canal::Processo(id) = canal {
        antes_da_limpeza(id);
    }
    crate::mensagens::canal_acabou(canal);
    crate::malha::canal_acabou(canal);
    #[cfg(feature = "modo-teste")]
    if let politica::mensagens::Canal::Processo(id) = canal {
        depois_da_limpeza(id);
    }
}

/// A morte dos zumbis: cada fio terminado, fora de todo núcleo, que o pai
/// ainda pode colher e cuja morte ainda é devida tem a limpeza posta em
/// curso ([`Fio::limpeza`]) sob a trava — um de cada vez, como o
/// recolhimento —, a morte dele sai fora dela ([`limpar_a_morte`]), e a
/// limpeza é dada por feita sob a trava de novo. O fio fica na tabela, com
/// o código de saída. Devolve quantos.
///
/// Fora de todo núcleo pela regra do recolhimento: um fio que acabou de se
/// marcar terminado ainda roda, no kernel, até ceder a vez — e só depois
/// disso nada mais dele pede coisa alguma.
///
/// Entre pôr em curso e dar por feita, o fio fica na vaga mesmo que deixe
/// de ser zumbi: nenhum fio que nasce a escolhe — ela não está vazia —, e o
/// recolhimento de outro coletor passa por ele (ver [`Limpeza`]).
fn limpar_os_zumbis() -> usize {
    let mut quantos = 0;
    // O teto: ver o de `recolher_terminados`.
    while quantos < MAX_FIOS {
        let achado = com_escalonador(|e| {
            let vaga = (0..MAX_FIOS).find(|&i| {
                matches!(&e.fios[i], Some(fio)
                        if fio.estado == Estado::Terminado
                            && fio.na_cpu.is_none()
                            && fio.limpeza == Limpeza::Devida
                            && e.e_zumbi(i))
            })?;
            let fio = e.fios[vaga].as_mut()?;
            fio.limpeza = Limpeza::EmCurso;
            // A morte que a auditoria registra sai com a limpeza: uma vez
            // só — o recolhimento, depois, não a acha mais.
            let morte = fio.morte.take().map(|m| (m, fio.autoridade, fio.programa));
            Some((vaga, fio.id, morte))
        });
        let Some((vaga, id, morte)) = achado else {
            break;
        };
        limpar_a_morte(politica::mensagens::Canal::Processo(id.numero()));
        if let Some((m, autoridade, programa)) = morte {
            crate::autorizacao::auditar_morte_por_falha(autoridade, id.numero(), programa, m);
        }
        com_escalonador(|e| {
            if let Some(fio) = e.fios[vaga].as_mut().filter(|f| f.id == id) {
                fio.limpeza = Limpeza::Feita;
            }
        });
        quantos += 1;
    }
    quantos
}

/// Segura o coletor: com ela ligada, [`recolher_terminados`] — o
/// recolhimento do tique — e o do chamado ([`recolher_pelo_chamado`]) voltam
/// sem fazer nada — nem a passada dos zumbis, nem o recolhimento; o resto
/// da passada do coletor segue. Ver [`segurar_o_coletor_de_teste`].
///
/// Existe só para a suíte, pelo motivo de [`CEDER_AO_ESCOLHER_VAGA`]: a
/// janela entre a morte de um processo — ou a colheita dele — e a passada
/// seguinte do coletor dura um tique quando ele ganha a vez — mais, com os
/// núcleos ocupados —, e um nascimento só cai nela por acaso. Na CI 445,
/// caiu.
#[cfg(feature = "modo-teste")]
static SEGURAR_O_COLETOR: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Quantos recolhimentos estão em curso — contados antes de olhar
/// [`SEGURAR_O_COLETOR`], para quem segura saber que nenhum começado antes
/// ainda corre.
#[cfg(feature = "modo-teste")]
static RECOLHENDO: AtomicUsize = AtomicUsize::new(0);

/// Um recolhimento em curso, contado em [`RECOLHENDO`] até sair.
#[cfg(feature = "modo-teste")]
struct Recolhendo;

#[cfg(feature = "modo-teste")]
impl Recolhendo {
    fn entrar() -> Self {
        RECOLHENDO.fetch_add(1, Ordering::SeqCst);
        Recolhendo
    }
}

#[cfg(feature = "modo-teste")]
impl Drop for Recolhendo {
    fn drop(&mut self) {
        RECOLHENDO.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Segura o coletor e espera o recolhimento em curso, se há um, acabar: daí
/// em diante nenhum morto sai da tabela, nem tem a morte solta, até
/// [`soltar_o_coletor_de_teste`]. Não se chama com a limpeza pausada
/// ([`PAUSAR_NA_LIMPEZA`]): o recolhimento pausado não acabaria.
#[cfg(feature = "modo-teste")]
pub fn segurar_o_coletor_de_teste() {
    SEGURAR_O_COLETOR.store(true, Ordering::SeqCst);
    while RECOLHENDO.load(Ordering::SeqCst) != 0 {
        ceder();
    }
}

/// Solta o coletor de [`segurar_o_coletor_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn soltar_o_coletor_de_teste() {
    SEGURAR_O_COLETOR.store(false, Ordering::SeqCst);
}

/// Só para a suíte: o coletor do kernel dorme — o tique não o faz recolher:
/// [`recolher_terminados`] volta sem fazer nada, como com
/// [`SEGURAR_O_COLETOR`], e só o chamado de um nascimento sem vaga, ou da
/// recusa da cota com mortos por recolher ([`COLETOR_CHAMADO`]), recolhe
/// ([`recolher_pelo_chamado`]). O resto da passada segue no tique. Existe
/// para o caso que confere o chamado: com o coletor recolhendo a cada
/// tique, o morto sairia sem ele, e o caso não veria a diferença.
#[cfg(feature = "modo-teste")]
static ADORMECIDO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Adormece o coletor do kernel ([`ADORMECIDO`]) e espera o recolhimento em
/// curso, se há um, acabar: daí em diante, até
/// [`acordar_o_coletor_de_teste`], ele só recolhe chamado. Não se chama com
/// a limpeza pausada, pelo motivo de [`segurar_o_coletor_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn adormecer_o_coletor_de_teste() {
    ADORMECIDO.store(true, Ordering::SeqCst);
    while RECOLHENDO.load(Ordering::SeqCst) != 0 {
        ceder();
    }
}

/// Acorda o coletor de [`adormecer_o_coletor_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn acordar_o_coletor_de_teste() {
    ADORMECIDO.store(false, Ordering::SeqCst);
}

/// Só para a suíte: esquece o chamado que o coletor ainda não atendeu — o
/// dos nascimentos que um caso recusou enchendo a tabela, para o chamado
/// que ele confere ser o seguinte.
#[cfg(feature = "modo-teste")]
pub fn esquecer_o_chamado_de_teste() {
    COLETOR_CHAMADO.store(false, Ordering::SeqCst);
    CHAMADO_ANOTADO.store(NENHUM_CHAMADO_ANOTADO, Ordering::SeqCst);
    CHAMADO_OCIOSOS.store(0, Ordering::SeqCst);
}

/// Só na suíte: o último chamado que saiu para cutucar o [`coletor`] — o
/// fio que chamou, nos bits de cima, e o núcleo em que o coletor estava,
/// mais um, no byte de baixo (zero: esperando a vez) —, anotado pelo
/// próprio chamado (`Escalonador::chamar_o_coletor`), com a trava do
/// escalonador na mão. [`NENHUM_CHAMADO_ANOTADO`] desde
/// [`esquecer_o_chamado_de_teste`].
#[cfg(feature = "modo-teste")]
static CHAMADO_ANOTADO: AtomicU64 = AtomicU64::new(NENHUM_CHAMADO_ANOTADO);

#[cfg(feature = "modo-teste")]
const NENHUM_CHAMADO_ANOTADO: u64 = u64::MAX;

/// Só na suíte: os núcleos ociosos que o último chamado anotado viu — os
/// ligados, menos o de quem chamou, que o cutucão não alcança —, lidos pelo
/// próprio chamado, com a trava na mão. É o alvo do cutucão quando o
/// coletor espera a vez; vazio, ninguém é cutucado, e o coletor roda quando
/// um dos núcleos ocupados escolher de novo — o que a CI 569 viu no ARM.
#[cfg(feature = "modo-teste")]
static CHAMADO_OCIOSOS: AtomicU64 = AtomicU64::new(0);

/// Só para a suíte: [`CHAMADO_OCIOSOS`].
#[cfg(feature = "modo-teste")]
pub fn ociosos_do_chamado_de_teste() -> crate::nucleos::Mascara {
    CHAMADO_OCIOSOS.load(Ordering::SeqCst)
}

/// Só para a suíte: o último chamado que saiu para cutucar o [`coletor`]:
/// o fio que chamou, e o núcleo em que o coletor estava — `Some(n)`,
/// dormindo à espera do tique ou rodando em `n`; `None`, esperando a vez,
/// e então o cutucão vai aos núcleos ociosos. `None` por fora: nenhum
/// chamado cutucou desde [`esquecer_o_chamado_de_teste`].
///
/// É o que o chamado leu na tabela, com a trava na mão. Lido de fora,
/// antes do pedido, como a suíte lia, o coletor podia ceder a vez e mudar
/// de núcleo entre a leitura e o chamado — e o cutucão, certo, ia ao núcleo
/// em que ele estava no chamado: o caso do cutucão reprovou assim no ARM,
/// na CI 528.
#[cfg(feature = "modo-teste")]
pub fn chamado_anotado_de_teste() -> Option<(u64, Option<usize>)> {
    match CHAMADO_ANOTADO.load(Ordering::SeqCst) {
        NENHUM_CHAMADO_ANOTADO => None,
        v => Some((v >> 8, (v & 0xff).checked_sub(1).map(|n| n as usize))),
    }
}

/// Só para a suíte: quantas vezes um nascimento sem vaga, ou uma recusa da
/// cota, chamou o coletor ([`CHAMADAS_DO_COLETOR`]).
#[cfg(feature = "modo-teste")]
pub fn chamadas_do_coletor_de_teste() -> u64 {
    CHAMADAS_DO_COLETOR.load(Ordering::SeqCst)
}

/// Um recolhimento só, mesmo com o coletor segurado: a vaga e o id do morto
/// que saiu, ou `None`. É o passo com que os casos `recolhimento:` alternam
/// o coletor e o laço de outro titular, um de cada vez — sem o tique, que
/// decide sozinho quem anda primeiro. Contado em `RECOLHENDO`, como o do
/// coletor: quem segura o coletor espera também por ele. Não se chama com
/// uma pausa armada ([`PAUSAR_NA_DESMONTAGEM`], [`PAUSAR_NA_LIMPEZA`]): quem
/// chama a tomaria e giraria nela.
#[cfg(feature = "modo-teste")]
pub fn recolher_um_de_teste() -> Option<(usize, u64)> {
    let _recolhendo = Recolhendo::entrar();
    recolher_um()
}

/// Uma passada inteira do recolhimento, a de produção, mesmo com o coletor
/// segurado: o caso `recolhimento: a passada recolhe a partir do cursor`
/// confere nela, e não só no passo, a ordem do cursor e que ela recolhe
/// todos os mortos que podem sair. Contada em `RECOLHENDO`, e sem pausa
/// armada, como [`recolher_um_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn recolher_terminados_de_teste() -> usize {
    let _recolhendo = Recolhendo::entrar();
    passada_do_recolhimento()
}

/// O cursor do recolhimento: a vaga em que a próxima busca começa.
#[cfg(feature = "modo-teste")]
pub fn cursor_do_recolhimento_de_teste() -> usize {
    com_escalonador(|e| e.cursor_do_recolhimento)
}

/// Põe o cursor do recolhimento em `vaga`: o caso começa a busca de onde
/// quer. Qualquer valor é seguro — o cursor só escolhe por onde a busca
/// começa.
#[cfg(feature = "modo-teste")]
pub fn por_o_cursor_de_teste(vaga: usize) {
    com_escalonador(|e| e.cursor_do_recolhimento = vaga % MAX_FIOS);
}

/// Segura a limpeza da morte do primeiro vigiado ([`vigiar_a_limpeza`]) no
/// começo, antes de soltar qualquer coisa: armada ([`PAUSA_ARMADA`]), o
/// coletor que chega à limpeza dele a toma ([`PAUSA_SEGURANDO`]) e gira até
/// a suíte a devolver a zero. É a janela em que a vaga não pode voltar.
#[cfg(feature = "modo-teste")]
pub static PAUSAR_NA_LIMPEZA: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Quantos processos a suíte vigia de uma vez — mais que a tabela inteira,
/// para o caso que faz nascer e morrer muitos ao mesmo tempo.
#[cfg(feature = "modo-teste")]
const VIGIAS: usize = 512;

/// Os processos cujas limpezas da morte a suíte conta — ver
/// [`vigiar_a_limpeza`] e [`vigiar_tambem`] —, cada um como o id mais um:
/// zero é a posição vazia, e o vetor começa no `.bss`, fora do arquivo do
/// kernel.
#[cfg(feature = "modo-teste")]
static VIGIADOS: [AtomicU64; VIGIAS] = [const { AtomicU64::new(0) }; VIGIAS];

/// Quantas vezes a morte de cada vigiado foi solta.
#[cfg(feature = "modo-teste")]
static LIMPEZAS: [AtomicU64; VIGIAS] = [const { AtomicU64::new(0) }; VIGIAS];

/// Quantas posições de [`VIGIADOS`] já foram dadas.
#[cfg(feature = "modo-teste")]
static VIGIAS_DADAS: AtomicUsize = AtomicUsize::new(0);

/// A limpeza do processo `id` começa: segura, se ele é o primeiro vigiado e
/// a pausa está armada.
#[cfg(feature = "modo-teste")]
fn antes_da_limpeza(id: u64) {
    if VIGIADOS[0].load(Ordering::SeqCst) == id.wrapping_add(1)
        && PAUSAR_NA_LIMPEZA
            .compare_exchange(
                PAUSA_ARMADA,
                PAUSA_SEGURANDO,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    {
        while PAUSAR_NA_LIMPEZA.load(Ordering::SeqCst) == PAUSA_SEGURANDO {
            core::hint::spin_loop();
        }
    }
}

/// A limpeza do processo `id` acabou: conta, se ele é vigiado.
#[cfg(feature = "modo-teste")]
fn depois_da_limpeza(id: u64) {
    let dadas = VIGIAS_DADAS.load(Ordering::SeqCst).min(VIGIAS);
    for i in 0..dadas {
        if VIGIADOS[i].load(Ordering::SeqCst) == id.wrapping_add(1) {
            LIMPEZAS[i].fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// A suíte passa a contar quantas vezes a morte do processo `id` é solta
/// pelo coletor — a passada dos zumbis ou o recolhimento: uma vez só. Os
/// vigiados de antes saem; `u64::MAX` só os tira.
#[cfg(feature = "modo-teste")]
pub fn vigiar_a_limpeza(id: u64) {
    VIGIAS_DADAS.store(0, Ordering::SeqCst);
    for i in 0..VIGIAS {
        VIGIADOS[i].store(0, Ordering::SeqCst);
        LIMPEZAS[i].store(0, Ordering::SeqCst);
    }
    if id != u64::MAX {
        vigiar_tambem(id);
    }
}

/// Mais um vigiado, sem tirar os outros. Falso se não cabe.
#[cfg(feature = "modo-teste")]
pub fn vigiar_tambem(id: u64) -> bool {
    let i = VIGIAS_DADAS.fetch_add(1, Ordering::SeqCst);
    if i >= VIGIAS {
        return false;
    }
    LIMPEZAS[i].store(0, Ordering::SeqCst);
    VIGIADOS[i].store(id.wrapping_add(1), Ordering::SeqCst);
    true
}

/// Quantas vezes a morte do primeiro vigiado foi solta desde
/// [`vigiar_a_limpeza`].
#[cfg(feature = "modo-teste")]
pub fn limpezas_vigiadas() -> u64 {
    LIMPEZAS[0].load(Ordering::SeqCst)
}

/// O vigiado da posição `i` e quantas vezes a morte dele foi solta; `None`
/// passado do último dado.
#[cfg(feature = "modo-teste")]
pub fn vigiado_de_teste(i: usize) -> Option<(u64, u64)> {
    if i >= VIGIAS_DADAS.load(Ordering::SeqCst).min(VIGIAS) {
        return None;
    }
    let id = VIGIADOS[i].load(Ordering::SeqCst).checked_sub(1)?;
    Some((id, LIMPEZAS[i].load(Ordering::SeqCst)))
}

/// Quantas vezes a morte do vigiado `id` foi solta; `None` se ele não é
/// vigiado.
#[cfg(feature = "modo-teste")]
pub fn limpezas_de(id: u64) -> Option<u64> {
    let mut i = 0;
    while let Some((vigiado, limpezas)) = vigiado_de_teste(i) {
        if vigiado == id {
            return Some(limpezas);
        }
        i += 1;
    }
    None
}

/// Quantos marcadores do recolhimento há na tabela: a vaga de um morto que
/// o coletor tirou e ainda desmonta, ou cuja morte ainda solta. Achados
/// pelo nome ([`NOME_DO_MARCADOR`]), que nenhum outro fio tem.
#[cfg(feature = "modo-teste")]
pub fn marcadores_de_teste() -> usize {
    com_escalonador(|e| {
        let mut n = 0;
        for fio in e.fios.iter().flatten() {
            if fio.estado == Estado::Reservado && fio.nome == NOME_DO_MARCADOR {
                n += 1;
            }
        }
        n
    })
}

/// O processo `id` é um zumbi agora: terminou, e o pai — vivo — ainda não
/// o colheu.
#[cfg(feature = "modo-teste")]
pub fn zumbi_de_teste(id: u64) -> bool {
    com_escalonador(|e| {
        (0..MAX_FIOS)
            .any(|i| e.fios[i].as_ref().is_some_and(|f| f.id.numero() == id) && e.e_zumbi(i))
    })
}

/// O fio `id` ainda ocupa uma vaga — vivo, zumbi, ou terminado à espera do
/// coletor.
#[cfg(feature = "modo-teste")]
pub fn na_tabela_de_teste(id: u64) -> bool {
    com_escalonador(|e| e.fios.iter().flatten().any(|f| f.id.numero() == id))
}

/// Algum recolhimento está no meio: um morto saiu da tabela, e a vaga dele
/// ainda guarda o marcador, enquanto o coletor o desmonta e solta a morte
/// dele — o registro da morte por falha incluído (a AUD-FALHA). Quem viu um
/// fio sair da tabela e depois isto falso sabe que o recolhimento dele
/// acabou ([`recolher_um`]).
#[cfg(feature = "modo-teste")]
pub fn recolhendo_de_teste() -> bool {
    com_escalonador(|e| {
        e.fios
            .iter()
            .flatten()
            .any(|f| f.nome == NOME_DO_MARCADOR && f.estado == Estado::Reservado)
    })
}

/// As vagas que os processos de um titular ocupam, por categoria — a régua
/// dos casos `zumbis:`. Ver `Escalonador::ocupadas_por_categoria`.
#[cfg(feature = "modo-teste")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Categorias {
    /// Os que não terminaram: os vivos e os que estão nascendo.
    pub vivos: usize,
    /// Os terminados que o pai, vivo, ainda pode colher.
    pub zumbis: usize,
    /// Os terminados que não são zumbis — o filho colhido, o órfão, o do
    /// `user.run` —, à espera do coletor.
    pub mortos: usize,
}

/// Quantas vagas os processos com a `autoridade` ocupam agora — os vivos, os
/// que nascem, os zumbis e os mortos ainda não recolhidos —, contadas pela
/// definição, categoria por categoria, e não pela conta da cota. É a régua
/// dos casos `zumbis:`.
#[cfg(feature = "modo-teste")]
pub fn ocupadas_de_teste(autoridade: crate::autorizacao::Autoridade) -> usize {
    let identidade = IdentidadeDaCota::de(autoridade);
    com_escalonador(|e| e.ocupadas_pela_definicao(identidade))
}

/// As vagas do titular por categoria, sob a trava do escalonador.
#[cfg(feature = "modo-teste")]
pub fn ocupadas_por_categoria_de_teste(autoridade: crate::autorizacao::Autoridade) -> Categorias {
    let identidade = IdentidadeDaCota::de(autoridade);
    com_escalonador(|e| e.ocupadas_por_categoria(identidade))
}

/// As duas contas sob a mesma trava: a da cota — a que o gate e o
/// nascimento fazem — e a da definição. Têm de ser sempre iguais; os casos
/// `zumbis:` as comparam.
#[cfg(feature = "modo-teste")]
pub fn contas_da_cota_de_teste(autoridade: crate::autorizacao::Autoridade) -> (usize, usize) {
    let identidade = IdentidadeDaCota::de(autoridade);
    com_escalonador(|e| {
        (
            e.processos_de(identidade),
            e.ocupadas_pela_definicao(identidade),
        )
    })
}

/// O kernel carregou o serviço essencial `servico` com a imagem de resumo
/// `resumo`: daqui em diante, o processo do sistema que executa essa imagem
/// — sem editor de fora — é o serviço, e o filho que ele bifurca nasce com a
/// reserva dos serviços (ver [`ServicoEssencial`]). Quem chama é o
/// lançamento do próprio kernel, na última palavra do nascimento — os do
/// boot; na suíte, os dela —, e mais ninguém: `usuario::lancar_por`. Um
/// resumo novo para o mesmo serviço toma o lugar do anterior.
pub fn reconhecer_servico_essencial(servico: ServicoEssencial, resumo: [u8; 32]) {
    com_escalonador(|e| e.essenciais[servico as usize] = Some(resumo));
}

/// Quantos fios do kernel por demanda já nasceram — a conta de cada nascimento
/// que a reserva do kernel contou. Só a suíte pergunta: confere que cada lugar
/// que faz nascer um fio por demanda o faz como tal.
#[cfg(feature = "modo-teste")]
pub fn nascidos_por_demanda_de_teste() -> u64 {
    NASCIDOS_POR_DEMANDA.load(Ordering::SeqCst)
}

/// Os nascimentos de fios do kernel por demanda — ver
/// [`nascidos_por_demanda_de_teste`].
#[cfg(feature = "modo-teste")]
static NASCIDOS_POR_DEMANDA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// As vagas vazias e os fios do kernel por demanda que estão na tabela, lidos
/// na mesma seção crítica que a reserva os lê — o retrato que o nascimento
/// vê. Só a suíte pergunta.
#[cfg(feature = "modo-teste")]
pub fn vazias_e_por_demanda_de_teste() -> (usize, usize) {
    com_escalonador(|e| e.vazias_e_do_kernel_por_demanda())
}

/// O tamanho de uma vaga da tabela de fios e o do escalonador inteiro, em
/// bytes — a medida da investigação de uma tabela escalável (a COTA-SOMA).
/// Só a suíte pergunta.
#[cfg(feature = "modo-teste")]
pub fn tamanhos_de_teste() -> (usize, usize) {
    (
        core::mem::size_of::<Option<Fio>>(),
        core::mem::size_of::<Escalonador>(),
    )
}

/// Só para a suíte: esquece o resumo guardado do serviço essencial — o
/// caso que o reconheceu para conferir quem não espera o devolve como
/// achou.
#[cfg(feature = "modo-teste")]
pub fn esquecer_servico_essencial_de_teste(servico: ServicoEssencial) {
    com_escalonador(|e| e.essenciais[servico as usize] = None);
}

/// O resumo que o kernel guardou para o serviço essencial, se guardou um.
/// Só a suíte pergunta.
#[cfg(feature = "modo-teste")]
pub fn servico_essencial_de_teste(servico: ServicoEssencial) -> Option<[u8; 32]> {
    com_escalonador(|e| e.essenciais[servico as usize])
}

/// Quantas vagas um fio novo ainda acharia — as que `vaga_livre` daria: as
/// vazias. Só a suíte pergunta.
#[cfg(feature = "modo-teste")]
pub fn vagas_livres_de_teste() -> usize {
    com_escalonador(|e| {
        let mut n = 0;
        for f in &e.fios {
            n += f.is_none() as usize;
        }
        n
    })
}

/// A primeira vaga vazia — a que o próximo fio que nasce escolhe.
#[cfg(feature = "modo-teste")]
pub fn primeira_vaga_vazia_de_teste() -> Option<usize> {
    com_escalonador(|e| e.vaga_livre().ok())
}

/// O que a suíte olha de um fio na tabela — ver [`retrato_de_teste`].
#[cfg(feature = "modo-teste")]
#[derive(Clone, Copy)]
pub struct RetratoDeTeste {
    /// A vaga dele.
    pub vaga: usize,
    /// Terminou e largou o núcleo: o que o coletor espera para soltar a
    /// morte dele.
    pub parado: bool,
    /// A limpeza da morte dele está em curso numa passada dos zumbis.
    pub limpeza_em_curso: bool,
}

/// O fio `id`, se ele ainda ocupa uma vaga.
#[cfg(feature = "modo-teste")]
pub fn retrato_de_teste(id: u64) -> Option<RetratoDeTeste> {
    com_escalonador(|e| {
        for (vaga, f) in e.fios.iter().enumerate() {
            if let Some(f) = f
                && f.id.numero() == id
            {
                return Some(RetratoDeTeste {
                    vaga,
                    parado: f.estado == Estado::Terminado && f.na_cpu.is_none(),
                    limpeza_em_curso: f.limpeza == Limpeza::EmCurso,
                });
            }
        }
        None
    })
}

/// O primeiro filho de `pai` que terminou e largou o núcleo — colhido ou
/// não —, se há um na tabela.
#[cfg(feature = "modo-teste")]
pub fn filho_parado_de_teste(pai: u64) -> Option<u64> {
    com_escalonador(|e| {
        for f in e.fios.iter().flatten() {
            if f.pai == Some(IdFio(pai)) && f.estado == Estado::Terminado && f.na_cpu.is_none() {
                return Some(f.id.numero());
            }
        }
        None
    })
}

/// Quantos fios o coletor já desmontou.
pub fn recolhidos() -> u64 {
    RECOLHIDOS.load(Ordering::Relaxed)
}

/// Cria um fio novo, pronto para rodar.
///
/// `entrada` recebe `argumento` e não deve retornar; se retornar, o fio é
/// encerrado como se tivesse chamado [`terminar`].
pub fn criar(
    nome: &'static str,
    entrada: extern "C" fn(u64) -> !,
    argumento: u64,
) -> Result<IdFio, &'static str> {
    criar_como(
        nome,
        entrada,
        argumento,
        crate::autorizacao::Autoridade::Sistema,
    )
}

/// Cria um fio que age com a autoridade de outro: um processo que um agente
/// lançou age como o agente — ver [`crate::autorizacao::autorizar_processo`].
pub fn criar_como(
    nome: &'static str,
    entrada: extern "C" fn(u64) -> !,
    argumento: u64,
    autoridade: crate::autorizacao::Autoridade,
) -> Result<IdFio, &'static str> {
    nascer(
        nome,
        Nascimento::Funcao {
            entrada,
            argumento,
            autoridade,
            fixo: None,
            por_demanda: false,
        },
        None,
        &|_| Ok(()),
    )
    .map_err(NaoNasceu::motivo)
}

/// Como [`criar_como`], para um fio do kernel que a máquina faz nascer
/// por demanda, depois do boot — a cerimônia de pareamento, a sessão de um
/// fluxo que chega, um fluxo que sai —: ele ocupa a reserva do kernel, e as
/// linhas dos outros baixam por ele (ver [`RESERVA_DO_KERNEL`]). Um fio de
/// serviço do boot usa [`criar_como`], e fica fora da conta.
pub fn criar_por_demanda_como(
    nome: &'static str,
    entrada: extern "C" fn(u64) -> !,
    argumento: u64,
    autoridade: crate::autorizacao::Autoridade,
) -> Result<IdFio, &'static str> {
    nascer(
        nome,
        Nascimento::Funcao {
            entrada,
            argumento,
            autoridade,
            fixo: None,
            por_demanda: true,
        },
        None,
        &|_| Ok(()),
    )
    .map_err(NaoNasceu::motivo)
}

/// O motivo de um processo que não nasceu pela cota de processos do
/// titular — ver [`NaoNasceu::Cota`]. Uma constante, e não um texto
/// qualquer, porque quem lança precisa distinguir esta recusa — que é da
/// política, e vai para a auditoria — de uma falta de vaga ou de memória.
pub const COTA_ESGOTADA: &str = "a cota de processos do papel de quem lanca esta esgotada";

/// O que um titular ocupa da tabela de fios quando a cota dele recusa um
/// processo: as vagas que contam na cota — ver [`processos_de`] — e
/// quantas delas são de mortos que esperam o coletor, numa fotografia só,
/// tirada sob a trava do escalonador.
///
/// # Por que os mortos à parte
///
/// Porque a recusa os conta e o `process.list` não os mostra: ele mostra os
/// vivos, os que nascem e os zumbis, e o morto que não é zumbi — o filho
/// colhido, o órfão, o do `user.run` — sai da lista quando morre, e da
/// tabela só quando o coletor o recolhe. Quem ouvia "N de M" podia ver na
/// lista menos processos do titular que N — o achado A1-4. A recusa diz
/// quantos dos N são esses mortos: `ocupados − mortos_por_recolher` é o que
/// a lista mostra do titular no mesmo instante.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ocupacao {
    /// As vagas que contam na cota: os vivos, os que nascem, os zumbis e os
    /// mortos ainda não recolhidos.
    pub ocupados: usize,
    /// Quantas delas são de mortos que não são zumbis: os que esperam o
    /// coletor, e não a colheita.
    pub mortos_por_recolher: usize,
}

/// Por que um fio não nasceu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NaoNasceu {
    /// A cota de processos do titular, contada de novo na mesma seção
    /// crítica que reservaria a vaga — ver [`criar_processo`] —, com o que
    /// ele ocupava nela.
    Cota(Ocupacao),
    /// Quem cria recusou no nascimento — a última palavra dele, antes de o
    /// fio poder rodar (ver [`bifurcar`] e [`criar_processo`]) —, e já
    /// gravou o porquê.
    Recusado(&'static str),
    /// Não houve vaga, nem memória para a pilha, ou o escalonador está
    /// congelado depois de uma falha fatal.
    Falha(&'static str),
}

impl NaoNasceu {
    /// O motivo em texto, para o log e para quem só guarda texto estático:
    /// [`COTA_ESGOTADA`] na recusa da cota.
    pub fn motivo(self) -> &'static str {
        match self {
            NaoNasceu::Cota(_) => COTA_ESGOTADA,
            NaoNasceu::Recusado(motivo) | NaoNasceu::Falha(motivo) => motivo,
        }
    }
}

impl From<NaoNasceu> for &'static str {
    fn from(n: NaoNasceu) -> &'static str {
        n.motivo()
    }
}

/// [`criar_como`] um processo, contado na cota do titular da `autoridade`:
/// nasce só se o titular ocupar menos de `cota` vagas da tabela — com os
/// processos vivos, os que estão nascendo, os zumbis e os mortos que o
/// coletor ainda não recolheu (ver [`processos_de`]).
///
/// # Por que a cota é conferida aqui, e não só no gate
///
/// O gate ([`crate::autorizacao::permitir_processo`]) decide pela política
/// e faz a mesma conta; a vaga do fio novo é reservada depois, aqui. Com um
/// núcleo só, uma chamada de sistema rodava inteira com as interrupções
/// mascaradas, e nada acontecia entre contar e reservar. Com vários, dois
/// processos do mesmo titular bifurcam juntos, em núcleos diferentes, os
/// dois contam um a menos que a cota, e os dois nascem: a cota passa a ser
/// um teto que se ultrapassa por um a cada núcleo. Contar de novo **na
/// mesma seção crítica que reserva a vaga** fecha a janela: o fio reservado
/// já é contado, e quem conta depois o vê. A recusa devolve o que o titular
/// ocupava nessa conta ([`NaoNasceu::Cota`]), para quem lança gravá-la.
///
/// `nasce` é a última palavra de quem lança, como a de [`bifurcar`]: é
/// chamada com a vaga, a pilha e o resto prontos e antes de o fio poder
/// rodar, fora de qualquer trava — o lugar de conferir de novo o que o
/// gate decidiu e pode ter mudado no meio, e de gravar o nascimento na
/// auditoria: o primeiro pedido do processo nunca chega antes do registro
/// que diz quem o lançou. Recusado, o processo não nasce, e a vaga e a
/// pilha voltam ([`NaoNasceu::Recusado`]).
pub fn criar_processo(
    nome: &'static str,
    entrada: extern "C" fn(u64) -> !,
    argumento: u64,
    autoridade: crate::autorizacao::Autoridade,
    cota: usize,
    nasce: &dyn Fn(IdFio) -> Result<(), &'static str>,
) -> Result<IdFio, NaoNasceu> {
    nascer(
        nome,
        Nascimento::Funcao {
            entrada,
            argumento,
            autoridade,
            fixo: None,
            por_demanda: false,
        },
        Some(cota),
        nasce,
    )
}

/// Cria um fio do kernel que só roda no núcleo `cpu`.
///
/// Existe para quem precisa de um núcleo **determinado**: a suíte, que põe
/// fios em núcleos diferentes para disputarem a mesma trava de verdade. Um núcleo que
/// ainda não ligou aceita o fio, que fica pronto até ele ligar. O pedido de
/// diagnóstico, que é por demanda, usa [`criar_no_nucleo_por_demanda`].
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
pub fn criar_no_nucleo(
    nome: &'static str,
    entrada: extern "C" fn(u64) -> !,
    argumento: u64,
    cpu: usize,
) -> Result<IdFio, &'static str> {
    if cpu >= MAX_NUCLEOS {
        return Err("nucleo alem do teto do escalonador");
    }
    nascer(
        nome,
        Nascimento::Funcao {
            entrada,
            argumento,
            autoridade: crate::autorizacao::Autoridade::Sistema,
            fixo: Some(cpu),
            por_demanda: false,
        },
        None,
        &|_| Ok(()),
    )
    .map_err(NaoNasceu::motivo)
}

/// Só para a suíte: [`criar_no_nucleo`] com a autoridade de outro — os
/// casos `morte:`, que põem processos de vários principais em cada núcleo,
/// fora da cota de cada um, como os do sistema.
#[cfg(feature = "modo-teste")]
pub fn criar_no_nucleo_como_de_teste(
    nome: &'static str,
    entrada: extern "C" fn(u64) -> !,
    argumento: u64,
    cpu: usize,
    autoridade: crate::autorizacao::Autoridade,
) -> Result<IdFio, &'static str> {
    if cpu >= MAX_NUCLEOS {
        return Err("nucleo alem do teto do escalonador");
    }
    nascer(
        nome,
        Nascimento::Funcao {
            entrada,
            argumento,
            autoridade,
            fixo: Some(cpu),
            por_demanda: false,
        },
        None,
        &|_| Ok(()),
    )
    .map_err(NaoNasceu::motivo)
}

/// Como [`criar_no_nucleo`], para um fio do kernel por demanda — o
/// travamento de diagnóstico de um núcleo: ver [`criar_por_demanda_como`].
pub fn criar_no_nucleo_por_demanda(
    nome: &'static str,
    entrada: extern "C" fn(u64) -> !,
    argumento: u64,
    cpu: usize,
) -> Result<IdFio, &'static str> {
    if cpu >= MAX_NUCLEOS {
        return Err("nucleo alem do teto do escalonador");
    }
    nascer(
        nome,
        Nascimento::Funcao {
            entrada,
            argumento,
            autoridade: crate::autorizacao::Autoridade::Sistema,
            fixo: Some(cpu),
            por_demanda: true,
        },
        None,
        &|_| Ok(()),
    )
    .map_err(NaoNasceu::motivo)
}

/// Como um fio novo recebe o primeiro contexto.
///
/// As duas formas diferem só no que é escrito na pilha nova; todo o resto —
/// escolher a vaga, mapear a pilha, instalar — é idêntico, e é por isso que
/// elas compartilham [`nascer`] em vez de duplicá-lo.
enum Nascimento {
    /// Um fio do kernel, que começa entrando numa função Rust, com a
    /// autoridade que quem o criou lhe deu.
    Funcao {
        entrada: extern "C" fn(u64) -> !,
        argumento: u64,
        autoridade: crate::autorizacao::Autoridade,
        /// O núcleo ao qual o fio fica preso, se algum.
        fixo: Option<usize>,
        /// Um fio do kernel por demanda: ocupa a reserva do kernel (ver
        /// [`Classe`]). Só vale sem cota — um processo nunca é por demanda.
        por_demanda: bool,
    },
    /// Um filho de `fork`, que começa **retornando** da chamada de sistema que
    /// o pai fez, com o espaço de endereços que o pai lhe deu.
    Bifurcacao {
        quadro: *const core::ffi::c_void,
        espaco: crate::paginacao::Espaco,
    },
}

/// Cria um fio a partir de um quadro de usuário: o filho de um `fork`,
/// contado na cota do titular da autoridade que ele herda — ver
/// [`criar_processo`].
///
/// `nasce` é a última palavra de quem bifurca, como o `nasce` de
/// [`criar_processo`] — com o fio pronto, antes de ele poder rodar, fora de
/// qualquer trava —, e pode recusar: é onde a chamada confere de novo o
/// que o gate decidiu antes de copiar o espaço e que pode ter mudado no
/// meio — a contenção, o editor e o papel de quem bifurca —, e grava o
/// nascimento, ou a recusa. Recusado, o filho não nasce: a vaga volta, e a
/// pilha e o espaço são largados ([`NaoNasceu::Recusado`]).
///
/// # Safety
///
/// `quadro` precisa apontar para o quadro de usuário da chamada de sistema em
/// curso, e `espaco` precisa ser uma cópia do espaço do fio que chamou.
pub unsafe fn bifurcar(
    nome: &'static str,
    quadro: *const core::ffi::c_void,
    espaco: crate::paginacao::Espaco,
    cota: usize,
    nasce: &dyn Fn(IdFio) -> Result<(), &'static str>,
) -> Result<IdFio, NaoNasceu> {
    nascer(
        nome,
        Nascimento::Bifurcacao { quadro, espaco },
        Some(cota),
        nasce,
    )
}

/// Faz nascer um fio. Com `cota`, ele é um processo, e nasce só se o
/// titular da autoridade dele ocupar menos que isso da tabela — os vivos,
/// os que estão nascendo, os zumbis e os mortos ainda não recolhidos; ver
/// [`criar_processo`]. `nasce` é a última palavra de quem cria, e pode
/// recusar — ver [`criar_processo`] e [`bifurcar`].
fn nascer(
    nome: &'static str,
    nascimento: Nascimento,
    cota: Option<usize>,
    nasce: &dyn Fn(IdFio) -> Result<(), &'static str>,
) -> Result<IdFio, NaoNasceu> {
    // Depois de uma falha fatal o escalonador está congelado, e um fio criado
    // aqui **nunca** roda: [`selecionar`] desiste antes de olhar a tabela.
    //
    // Recusar é o único desfecho honesto. Medido pelo canal do agente, com o
    // kernel em post-mortem: `user.run` respondia `launched: true` a cada
    // chamada, e os fios ficavam todos em `ready` com `scheduled: 0`,
    // `syscalls: 0`, `context_switches: 0`. Um agente investigando um kernel
    // morto pedia para rodar um programa, ouvia que sim, e esperava por uma
    // saída que não podia existir.
    //
    // Cada chamada ainda custava uma vaga da tabela de fios e um espaço de
    // endereços que ninguém iria liberar.
    if CONGELADO.load(Ordering::SeqCst) {
        return Err(NaoNasceu::Falha(
            "o escalonador esta congelado apos uma falha fatal",
        ));
    }

    // Mapear a pilha nova acontece **fora** da trava do escalonador, por
    // ordem de travas: mapear toma as da paginação e do alocador de frames,
    // e fazê-lo com a do escalonador na mão, e com as interrupções
    // mascaradas, as aninharia. Aninhar travas é o começo de todo deadlock;
    // manter a ordem trivial é mais barato que provar que a ordem é segura.
    //
    // A vaga é sempre uma vazia ([`Escalonador::vaga_livre`]): o fio morto
    // que a ocupava já foi recolhido pelo coletor — desmontado fora da
    // trava, e com a morte solta. Nascer não tira morto nenhum da tabela.
    let id = IdFio(PROXIMO_ID.fetch_add(1, Ordering::Relaxed));

    // A identidade da cota de um processo que um lançamento cria, resolvida
    // aqui, **fora** da trava do escalonador: a de uma pessoa pergunta ao
    // registro das pessoas, que tem a trava dele (ver `IdentidadeDaCota::de`).
    // A de uma bifurcação é a do pai, lida sob a trava, como a autoridade.
    let identidade_dada = match nascimento {
        Nascimento::Funcao { autoridade, .. } if cota.is_some() => IdentidadeDaCota::de(autoridade),
        Nascimento::Funcao { autoridade, .. } => IdentidadeDaCota::Autoridade(autoridade),
        Nascimento::Bifurcacao { .. } => {
            IdentidadeDaCota::Autoridade(crate::autorizacao::Autoridade::NENHUMA)
        }
    };

    // Escolhemos a vaga e a **marcamos** na mesma seção crítica. Marcar é o
    // que impede que outra criação concorrente escolha a mesma vaga no
    // intervalo em que estamos mapeando a pilha lá fora.
    // A tabela de descritores do filho é copiada do fio que está chamando, na
    // mesma seção crítica que escolhe a vaga. Um `fork` que não herdasse os
    // descritores abertos não seria um `fork`: o filho acordaria sem a saída
    // padrão, e a primeira coisa que ele escrevesse sumiria.
    //
    // Um fio do kernel não herda de ninguém — ele começa com a tabela
    // padrão, que é o que `criar` quer dizer.
    let (vaga, herdada, pai, vaga_do_pai, quem, fixo, programa) = com_escalonador(|e| {
        // O parentesco sai da mesma seção crítica que a tabela de
        // descritores, e pelo mesmo motivo: as duas descrevem a relação com
        // quem está chamando, e lê-las em momentos diferentes seria lê-las
        // de dois fios diferentes se a preempção caísse no meio.
        //
        // Só a bifurcação cria filho. `criar` faz um fio do kernel, que não
        // é de ninguém — e é isso que mantém o coletor recolhendo os fios da
        // suíte como sempre recolheu.
        // A autoridade também: a do pai numa bifurcação, a dada numa
        // criação. Um filho sem pai legível fica com a de sistema só se
        // nasceu de `criar`; de uma bifurcação, sem pai não há o que herdar,
        // e a de sessão nenhuma — a serial sem chave — é a menor que há.
        let (herdada, pai, vaga_do_pai, autoridade, identidade) = match nascimento {
            Nascimento::Bifurcacao { .. } => match e.fio_atual() {
                Some(pai) => (
                    pai.descritores.clone(),
                    Some(pai.id),
                    e.atual_aqui(),
                    pai.autoridade,
                    pai.identidade,
                ),
                None => (
                    Default::default(),
                    None,
                    None,
                    crate::autorizacao::Autoridade::NENHUMA,
                    identidade_dada,
                ),
            },
            Nascimento::Funcao { autoridade, .. } => (
                crate::usuario::descritores::Tabela::nova(),
                None,
                None,
                autoridade,
                identidade_dada,
            ),
        };
        // A classe do nascimento, para a reserva: um fio do kernel; o filho
        // de um serviço essencial do sistema reconhecido — o servidor de
        // janelas que bifurca para abrir o Terminal —; ou um processo comum,
        // também o de outro programa do sistema (ver `Classe`).
        let classe = match (cota, &nascimento) {
            (None, _) => Classe::Kernel,
            (Some(_), Nascimento::Bifurcacao { .. })
                if e.fio_atual().is_some_and(|pai| e.e_servico_essencial(pai)) =>
            {
                Classe::Essencial
            }
            (Some(_), _) => Classe::Comum,
        };
        // O programa: o do pai numa bifurcação — o filho executa a mesma
        // imagem —; nenhum num processo que ainda vai carregar a dele; e o
        // kernel num fio do kernel. Um filho sem pai legível não exerce nada.
        let programa = match nascimento {
            Nascimento::Bifurcacao { .. } => e
                .fio_atual()
                .map_or(crate::autorizacao::Programa::SemImagem, |pai| pai.programa),
            Nascimento::Funcao { .. } if cota.is_some() => crate::autorizacao::Programa::SemImagem,
            Nascimento::Funcao { .. } => crate::autorizacao::Programa::Kernel,
        };
        let fixo = match nascimento {
            Nascimento::Funcao { fixo, .. } => fixo,
            Nascimento::Bifurcacao { .. } => None,
        };
        // A cota, com a vaga ainda por reservar e a trava na mão: quem
        // conferir depois de nós já nos conta — ver `criar_processo`. A
        // recusa leva o que o titular ocupa nesta mesma conta. Com mortos
        // dele por recolher, ou sem vaga com um morto qualquer na tabela, o
        // coletor é chamado — a mitigação (3) da decisão sobre o achado A1
        // —, e quem não nasceu não o espera (ver `COLETOR_CHAMADO`).
        if let Some(cota) = cota
            && let Some(ocupacao) = e.cota_cheia(identidade, cota)
        {
            let cutucar = if ocupacao.mortos_por_recolher > 0 {
                e.chamar_o_coletor()
            } else {
                0
            };
            return Err((NaoNasceu::Cota(ocupacao), cutucar));
        }
        let vaga = match e.vaga_livre() {
            Ok(vaga) => vaga,
            Err(motivo) => return Err((NaoNasceu::Falha(motivo), e.chamar_o_coletor())),
        };
        let por_demanda = matches!(
            nascimento,
            Nascimento::Funcao {
                por_demanda: true,
                ..
            }
        );
        // A reserva, na mesma seção crítica que escolhe a vaga: quem nasce
        // deixa vazias as vagas reservadas abaixo da classe dele — as da
        // reserva do kernel que os fios do kernel por demanda ainda não
        // ocuparam, e, para o comum, as dos serviços. As vazias e esses fios
        // são contados aqui, com a trava na mão, no mesmo laço: a conta vale
        // também com nascimentos em todos os núcleos ao mesmo tempo, e um
        // fio do kernel por demanda que nasce ou sai noutro núcleo muda as
        // duas juntas. A recusa é falta de vaga, e não
        // uma decisão: chama o coletor, como a tabela cheia, e o gate já
        // decidiu o que tinha a decidir.
        if reserva_em_vigor() {
            let (vazias, do_kernel) = e.vazias_e_do_kernel_por_demanda();
            if vazias <= classe.reservadas_abaixo(do_kernel) {
                return Err((NaoNasceu::Falha(SO_AS_RESERVADAS), e.chamar_o_coletor()));
            }
        }
        #[cfg(feature = "modo-teste")]
        if classe == Classe::Kernel && por_demanda {
            NASCIDOS_POR_DEMANDA.fetch_add(1, Ordering::SeqCst);
        }
        e.fios[vaga] = Some(Fio {
            id,
            nome,
            estado: Estado::Reservado,
            contexto: Contexto::vazio(),
            _pilha: None,
            espaco: None,
            descritores: herdada.clone(),
            escalonamentos: 0,
            pai,
            vaga_do_pai,
            saida: None,
            colhido: false,
            limpeza: Limpeza::Devida,
            autoridade,
            identidade,
            na_cpu: None,
            fixo,
            ocioso: false,
            por_demanda: classe == Classe::Kernel && por_demanda,
            reexecutar: false,
            despertar_ms: 0,
            ceder_ao_voltar: false,
            pedido: EstadoDoPedido::Livre,
            programa,
            terminar: false,
            morte: None,
        });
        Ok((
            vaga,
            herdada,
            pai,
            vaga_do_pai,
            (autoridade, identidade),
            fixo,
            programa,
        ))
    })
    .map_err(|(nao, cutucar): (NaoNasceu, crate::nucleos::Mascara)| {
        // Fora da trava, como todo despertar deste módulo: o cutucão não
        // toma trava nenhuma, e só tira do sono o núcleo do coletor.
        crate::nucleos::cutucar(cutucar);
        nao
    })?;
    let (autoridade, identidade) = quem;

    // Ponto de cessão só para testes: é exatamente aqui que a janela entre
    // escolher a vaga e mapear a pilha fica aberta. Sem forçar a troca, a
    // janela dura algumas centenas de instruções e o timer praticamente nunca
    // a acerta — a corrida existiria, mas nenhum teste a provocaria.
    #[cfg(feature = "modo-teste")]
    if CEDER_AO_ESCOLHER_VAGA.load(Ordering::Relaxed) {
        ceder();
    }

    let pilha = match pilha::reservar(vaga) {
        Ok(pilha) => pilha,
        Err(motivo) => {
            // Devolver a vaga é obrigatório: deixá-la reservada a perderia
            // para sempre, e um erro de mapeamento não deve custar uma vaga.
            devolver_a_reserva(vaga);
            return Err(NaoNasceu::Falha(motivo));
        }
    };

    let mut contexto = Contexto::vazio();
    let espaco = match nascimento {
        Nascimento::Funcao {
            entrada, argumento, ..
        } => {
            // SAFETY: a pilha foi mapeada agora e pertence exclusivamente a
            // este fio; `topo` é o endereço logo acima dela, alinhado em
            // página.
            unsafe {
                crate::arch::preparar_contexto(&mut contexto, pilha.topo(), entrada, argumento)
            };
            None
        }
        Nascimento::Bifurcacao { quadro, espaco } => {
            // SAFETY: o quadro é o da chamada em curso, garantido por quem
            // chamou `bifurcar`; a pilha é nova e exclusiva deste fio.
            unsafe { crate::arch::preparar_contexto_de_fork(&mut contexto, pilha.topo(), quadro) };
            Some(espaco)
        }
    };

    // Só para a suíte: o que muda no meio do nascimento — a contenção de
    // quem bifurca, o término do processo que ainda nasce —, no ponto exato,
    // em vez de por acaso. Ver `no_meio_do_nascimento_de_teste`.
    #[cfg(feature = "modo-teste")]
    if cota.is_some() {
        no_meio_do_nascimento(id.numero());
    }

    // Daqui em diante nada mais falha, e o fio ainda não pode rodar: a vaga
    // está reservada. É o momento da última palavra de quem o cria, fora de
    // qualquer trava: conferir de novo o que mudou desde o gate e dizer que
    // ele nasceu — ou recusar, e o fio não nasce.
    if let Err(motivo) = nasce(id) {
        // A pilha mora no endereço da vaga: ela é desmapeada antes de a vaga
        // voltar, para uma criação em outro núcleo não mapear a dela por
        // cima — a regra do recolhimento. E o espaço da bifurcação sai junto,
        // também fora da trava.
        drop(pilha);
        drop(espaco);
        devolver_a_reserva(vaga);
        return Err(NaoNasceu::Recusado(motivo));
    }

    // Mesma regra da devolução acima: o marcador sai sob a trava e é largado
    // fora dela.
    let (marcador, ociosos) = com_escalonador(|e| {
        // O término pedido enquanto o fio nascia — o `process.terminate` de
        // um processo `spawning` marcou a vaga reservada e respondeu
        // `terminating` — vem para o fio definitivo, sob a mesma trava em
        // que o pedido marcou: sem isso, o processo seguia até sair sozinho,
        // e o pedido ficava contado como pendente para sempre. Ele morre no
        // primeiro ponto seguro, como qualquer outro.
        let terminar = e.fios[vaga].as_ref().is_some_and(|f| f.terminar);
        let por_demanda = e.fios[vaga].as_ref().is_some_and(|f| f.por_demanda);
        let marcador = e.fios[vaga].replace(Fio {
            id,
            nome,
            estado: Estado::Pronto,
            contexto,
            _pilha: Some(pilha),
            espaco,
            descritores: herdada,
            escalonamentos: 0,
            pai,
            vaga_do_pai,
            saida: None,
            colhido: false,
            limpeza: Limpeza::Devida,
            autoridade,
            identidade,
            na_cpu: None,
            fixo,
            ocioso: false,
            por_demanda,
            reexecutar: false,
            despertar_ms: 0,
            ceder_ao_voltar: false,
            pedido: EstadoDoPedido::Livre,
            programa,
            terminar,
            morte: None,
        });
        (marcador, e.nucleos_ociosos())
    });
    drop(marcador);
    // Um fio novo está pronto: um núcleo dormindo pode pegá-lo agora, em vez
    // de no próximo tique dele.
    crate::nucleos::cutucar(ociosos);

    // Ponto de espera só para testes: o filho corre noutro núcleo antes de
    // quem o criou voltar — ver `ESPERAR_DEPOIS_DE_NASCER`. O teto de voltas
    // é para um núcleo só, em que o relógio pode não andar.
    #[cfg(feature = "modo-teste")]
    if cota.is_some() {
        let tiques = ESPERAR_DEPOIS_DE_NASCER.load(Ordering::Relaxed);
        if tiques > 0 {
            let ate = crate::tempo::ticks().saturating_add(tiques);
            let mut voltas = 0u64;
            while crate::tempo::ticks() < ate && voltas < 20_000_000 {
                core::hint::spin_loop();
                voltas += 1;
            }
        }
    }

    Ok(id)
}

/// Devolve a vaga reservada de um fio que não chegou a nascer — a pilha não
/// se mapeou, ou quem o criava recusou no nascimento. A pilha, se havia,
/// já foi largada: ela mora no endereço da vaga.
///
/// O término pedido enquanto ele nascia sai com a vaga: o contador dos
/// pendentes volta a dizer só o que falta, como na morte de quem tinha o
/// pedido ([`marcar_terminado`]).
///
/// `take` e não `= None` pelo mesmo motivo que o resto do módulo evita:
/// atribuir larga o valor antigo ali mesmo, com a trava na mão. O marcador
/// que está na vaga não tem recursos hoje, então dá na mesma — mas isso é
/// um invariante que ninguém enuncia, e no dia em que o `Fio` ganhar mais
/// um campo com `Drop` a diferença entre as duas formas vira um deadlock.
fn devolver_a_reserva(vaga: usize) {
    let marcador = com_escalonador(|e| {
        let marcador = e.fios[vaga].take();
        if marcador.as_ref().is_some_and(|f| f.terminar) {
            TERMINOS_PENDENTES.fetch_sub(1, Ordering::Relaxed);
        }
        marcador
    });
    drop(marcador);
}

/// Só para a suíte: o que roda no meio do nascimento de um processo — com
/// a vaga reservada, a pilha e o contexto prontos, antes da última palavra
/// de quem o cria —, com o id do fio que nasce. Uma vez: quem passa a toma.
#[cfg(feature = "modo-teste")]
static NO_MEIO_DO_NASCIMENTO: Mutex<Option<fn(u64)>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda no meio do próximo nascimento
/// de um processo — ver [`NO_MEIO_DO_NASCIMENTO`]. É onde um caso isola
/// quem bifurca, ou encerra o processo que ainda nasce, no ponto exato da
/// janela: a janela de verdade é a de copiar o espaço e mapear uma pilha,
/// e um pedido de outro fio só cai nela por acaso.
#[cfg(feature = "modo-teste")]
pub fn no_meio_do_nascimento_de_teste(f: Option<fn(u64)>) {
    crate::arch::sem_interrupcoes(|| *NO_MEIO_DO_NASCIMENTO.lock() = f);
}

/// Só para a suíte: roda, uma vez, o que [`no_meio_do_nascimento_de_teste`]
/// pôs.
#[cfg(feature = "modo-teste")]
fn no_meio_do_nascimento(id: u64) {
    if let Some(f) = crate::arch::sem_interrupcoes(|| NO_MEIO_DO_NASCIMENTO.lock().take()) {
        f(id);
    }
}

/// Prepara o fio ocioso do núcleo `cpu`: a vaga, a pilha, e o fio marcado
/// como reservado até o núcleo o adotar.
///
/// Devolve a vaga e o topo da pilha, que é onde o núcleo vai acordar.
///
/// # Por que o ocioso nasce aqui, e não no próprio núcleo
///
/// Porque mapear a pilha toma as travas da paginação e dos frames, e o núcleo
/// que acorda ainda não tem pilha nenhuma para chamar quem quer que seja. É
/// a mesma razão do fio inicial: quem já está de pé prepara, e quem chega
/// adota — ver [`adotar_ocioso`].
pub fn preparar_ocioso(cpu: usize) -> Result<(usize, u64), &'static str> {
    if cpu >= MAX_NUCLEOS {
        return Err("nucleo alem do teto do escalonador");
    }
    let id = IdFio(PROXIMO_ID.fetch_add(1, Ordering::Relaxed));
    // Uma vaga vazia, como a de todo fio que nasce: ver `nascer`.
    let vaga = com_escalonador(|e| {
        let vaga = e.vaga_livre()?;
        e.fios[vaga] = Some(Fio {
            id,
            nome: "ocioso",
            estado: Estado::Reservado,
            contexto: Contexto::vazio(),
            _pilha: None,
            espaco: None,
            descritores: crate::usuario::descritores::Tabela::nova(),
            escalonamentos: 0,
            pai: None,
            vaga_do_pai: None,
            saida: None,
            colhido: false,
            limpeza: Limpeza::Devida,
            autoridade: crate::autorizacao::Autoridade::Sistema,
            identidade: IdentidadeDaCota::Autoridade(crate::autorizacao::Autoridade::Sistema),
            na_cpu: None,
            fixo: Some(cpu),
            ocioso: true,
            por_demanda: false,
            reexecutar: false,
            despertar_ms: 0,
            ceder_ao_voltar: false,
            pedido: EstadoDoPedido::Livre,
            programa: crate::autorizacao::Programa::Kernel,
            terminar: false,
            morte: None,
        });
        Ok::<_, &'static str>(vaga)
    })?;

    let pilha = match pilha::reservar(vaga) {
        Ok(pilha) => pilha,
        Err(motivo) => {
            let marcador = com_escalonador(|e| e.fios[vaga].take());
            drop(marcador);
            return Err(motivo);
        }
    };
    let topo = pilha.topo();
    let mut contexto = Contexto::vazio();
    contexto.pilha_de_kernel = topo & !0xF;
    com_escalonador(|e| {
        if let Some(fio) = e.fios[vaga].as_mut() {
            fio._pilha = Some(pilha);
            fio.contexto = contexto;
        }
    });
    Ok((vaga, topo))
}

/// O núcleo que acabou de acordar adota o fio ocioso preparado para ele.
///
/// Chamada **no** núcleo novo, já sobre a pilha do ocioso, com as
/// interrupções mascaradas: a partir daqui ele tem um fio atual, e o
/// escalonador pode tirá-lo dali.
pub fn adotar_ocioso(vaga: usize) {
    com_escalonador(|e| {
        let cpu = nucleo();
        if let Some(fio) = e.fios[vaga].as_mut() {
            fio.estado = Estado::Rodando;
            fio.na_cpu = Some(cpu);
            fio.escalonamentos = 1;
        }
        e.por_atual(cpu, vaga);
        e.ociosos[cpu] = Some(vaga);
        QUANTUM[cpu].store(QUANTUM_EM_TIQUES, Ordering::Relaxed);
    });
}

/// Devolve a vaga de um ocioso que não chegou a ser adotado.
///
/// O núcleo pode não acordar — o hardware recusou a partida, ou ele não
/// respondeu no prazo. A vaga e a pilha voltam.
///
/// # Safety
///
/// Quem chama garante que o núcleo **nunca** vai acordar sobre esta pilha:
/// ou a partida não foi enviada, ou o núcleo foi dado como perdido e
/// [`crate::nucleos`] o impede de adotar qualquer coisa. Devolver a pilha de
/// um núcleo que ainda pode acordar seria entregar a ele memória de outro.
pub unsafe fn desistir_do_ocioso(vaga: usize) {
    let marcador = com_escalonador(|e| match &e.fios[vaga] {
        Some(fio) if fio.ocioso && fio.estado == Estado::Reservado => e.fios[vaga].take(),
        _ => None,
    });
    drop(marcador);
}

impl Escalonador {
    /// Os processos com a `autoridade` que contam na cota de processos do
    /// papel: toda vaga que um processo do titular ocupa na tabela — o vivo,
    /// o que está nascendo (um fio reservado já conta), o zumbi e o morto
    /// que não é zumbi: o filho colhido, o órfão, o do `user.run` —, até o
    /// coletor recolher o morto. Ver [`processos_de`].
    ///
    /// # Por que todo morto conta
    ///
    /// A cota limita o que o titular ocupa da tabela, e não só o que ainda
    /// roda — a decisão 14.1. O zumbi guarda a vaga até a colheita (ver
    /// [`Self::e_zumbi`]), e contar só os vivos deixava um programa que
    /// bifurca e não colhe ocupar a tabela inteira. Mas a vaga de um morto só
    /// volta pelo coletor, depois de soltar a morte dele
    /// ([`Self::vaga_livre`]), e o morto que não é zumbi também a guarda até
    /// a passada. Contando só os vivos, os que nascem e os zumbis, um
    /// programa que bifurca, sai e colhe em laço passava pela cota a cada
    /// filho colhido e, fazendo morrer mais depressa do que o coletor
    /// recolhe, enchia a tabela: daí em diante não nascia fio de ninguém,
    /// nem o do `system.reboot` (o achado A1 do adversário da correção da
    /// vaga do morto). Por isso a conta é de vagas — a alternativa 1 da
    /// decisão sobre o A1, de 8 de novembro de 2026. O preço é de quem
    /// bifurca e colhe depressa: o filho colhido conta até o coletor o
    /// recolher, e a cota recusa até lá.
    ///
    /// # Sem perguntar pelo pai
    ///
    /// O zumbi e o morto que não é zumbi contam do mesmo jeito, e a conta
    /// não pergunta a [`Self::e_zumbi`]: uma volta pela tabela, sem pedir
    /// memória, no caminho de todo `bifurcar` e de todo lançamento. A suíte
    /// confere a conta contra a definição, categoria por categoria (a régua
    /// `ocupadas_por_categoria`, que só existe no modo de teste).
    ///
    /// # O marcador do coletor
    ///
    /// Enquanto o coletor solta a morte de um morto, o morto já saiu da
    /// tabela, e a vaga dele guarda um marcador de ninguém
    /// ([`recolher_terminados`]), que não conta: durante uma limpeza, o
    /// titular pode ocupar uma vaga a mais que a cota — uma por recolhedor.
    ///
    /// # Pela identidade
    ///
    /// A conta é da identidade — a chave do agente em todas as sessões
    /// dela, a pessoa em todos os logins —, e não da autoridade de cada
    /// sessão: a decisão COTA-SOMA (ver [`IdentidadeDaCota`]).
    fn processos_de(&self, identidade: IdentidadeDaCota) -> usize {
        self.fios
            .iter()
            .flatten()
            .filter(|f| f.nome == NOME_DO_PROCESSO && f.identidade == identidade)
            .count()
    }

    /// [`Self::processos_de`] contra a `cota`: `None` se o titular cabe
    /// nela; se não cabe, o que ele ocupa e, na mesma seção crítica,
    /// quantas dessas vagas são de mortos que esperam o coletor — os que a
    /// recusa conta e o `process.list` não mostra (ver [`Ocupacao`]).
    ///
    /// # A pergunta pelo pai, só na recusa
    ///
    /// Separar os mortos dos zumbis pergunta a [`Self::e_zumbi`] por cada
    /// terminado do titular — uma vaga por terminado, a do pai —, e a conta
    /// de todo `bifurcar` e de todo lançamento não paga nem isso: quem cabe
    /// na cota faz a volta de sempre ("Sem perguntar pelo pai", acima). A
    /// recusa, que não faz nascer nada, faz uma volta só pela tabela.
    fn cota_cheia(&self, identidade: IdentidadeDaCota, cota: usize) -> Option<Ocupacao> {
        let ocupados = self.processos_de(identidade);
        if ocupados < cota {
            return None;
        }
        // Um laço, e não um iterador encadeado — ver `proximo_a_recolher`.
        let mut mortos_por_recolher = 0;
        for i in 0..MAX_FIOS {
            let do_titular_e_morto = matches!(&self.fios[i], Some(f)
                if f.nome == NOME_DO_PROCESSO
                    && f.identidade == identidade
                    && f.estado == Estado::Terminado);
            if do_titular_e_morto && !self.e_zumbi(i) {
                mortos_por_recolher += 1;
            }
        }
        Some(Ocupacao {
            ocupados,
            mortos_por_recolher,
        })
    }

    /// Há um morto por recolher na tabela: um fio terminado que não é
    /// zumbi — o que só o coletor devolve, e que conta na cota do titular
    /// dele até lá. O zumbi espera a colheita, e não o coletor. Um laço, e
    /// não um iterador encadeado — ver [`Self::proximo_a_recolher`].
    fn ha_morto_por_recolher(&self) -> bool {
        for i in 0..MAX_FIOS {
            let terminado = matches!(&self.fios[i], Some(f) if f.estado == Estado::Terminado);
            if terminado && !self.e_zumbi(i) {
                return true;
            }
        }
        false
    }

    /// Chama o coletor, se há um morto por recolher na tabela
    /// ([`Self::ha_morto_por_recolher`]): marca o chamado
    /// ([`COLETOR_CHAMADO`]) e devolve a quem cutucar — o núcleo em que o
    /// coletor está, dormindo à espera do tique ou recolhendo; ou, se ele
    /// espera a vez, os núcleos ociosos, que podem tomá-lo. Quem chama
    /// cutuca depois de soltar a trava, como em todo despertar deste
    /// módulo. Só atômicos e a tabela, que a trava já guarda: nenhuma trava
    /// nova, nenhuma espera. O chamado de novo, antes de o coletor atender
    /// o anterior, não cutuca de novo: o cutucão já saiu, e o tique o
    /// substitui se ele se perdeu.
    fn chamar_o_coletor(&self) -> crate::nucleos::Mascara {
        if !self.ha_morto_por_recolher() {
            return 0;
        }
        CHAMADAS_DO_COLETOR.fetch_add(1, Ordering::Relaxed);
        if COLETOR_CHAMADO.swap(true, Ordering::AcqRel) {
            return 0;
        }
        let id = ID_DO_COLETOR.load(Ordering::Acquire);
        for fio in self.fios.iter().flatten() {
            if fio.id.numero() == id {
                #[cfg(feature = "modo-teste")]
                {
                    CHAMADO_ANOTADO.store(
                        (id_atual_sem_trava() << 8) | fio.na_cpu.map_or(0, |n| n as u64 + 1),
                        Ordering::SeqCst,
                    );
                    // Os ociosos lidos à parte da volta abaixo, para que uma
                    // mutação nela não mude também o que a suíte confere.
                    CHAMADO_OCIOSOS.store(
                        self.nucleos_ociosos()
                            & crate::nucleos::mascara_dos_ligados()
                            & !crate::nucleos::bit(crate::nucleos::atual()),
                        Ordering::SeqCst,
                    );
                }
                return match fio.na_cpu {
                    Some(cpu) => crate::nucleos::bit(cpu),
                    None => self.nucleos_ociosos(),
                };
            }
        }
        0
    }

    /// A conta de [`Self::processos_de`] pela definição, categoria por
    /// categoria: os vivos e os que nascem; os zumbis, perguntando a
    /// [`Self::e_zumbi`] por cada terminado; e os mortos que não são zumbis,
    /// até o coletor recolhê-los. Só da suíte — é a régua com que ela
    /// confere a conta da cota.
    #[cfg(feature = "modo-teste")]
    fn ocupadas_por_categoria(&self, identidade: IdentidadeDaCota) -> Categorias {
        let mut c = Categorias::default();
        for i in 0..MAX_FIOS {
            let Some(f) = &self.fios[i] else {
                continue;
            };
            if f.nome != NOME_DO_PROCESSO || f.identidade != identidade {
                continue;
            }
            if f.estado != Estado::Terminado {
                c.vivos += 1;
            } else if self.e_zumbi(i) {
                c.zumbis += 1;
            } else {
                c.mortos += 1;
            }
        }
        c
    }

    /// A soma de [`Self::ocupadas_por_categoria`].
    #[cfg(feature = "modo-teste")]
    fn ocupadas_pela_definicao(&self, identidade: IdentidadeDaCota) -> usize {
        let c = self.ocupadas_por_categoria(identidade);
        c.vivos + c.zumbis + c.mortos
    }

    /// Uma vaga vazia — a primeira.
    ///
    /// # Por que a de um morto não serve
    ///
    /// Porque a vaga de um morto volta a ser vazia só pelo coletor, e ele a
    /// devolve depois de soltar a morte ([`limpar_a_morte`]): a malha, os
    /// fluxos, os pedidos ao enlace, as designações e a janela de nonces. Um
    /// fio que nascesse na vaga de um morto ainda não limpo largaria o
    /// morto sem essa limpeza, e o que ela solta ficaria para sempre — e
    /// numa corrida comum: o pai colhe o filho e bifurca o seguinte antes da
    /// passada do coletor. Medido assim na CI 445 e na 447, no caso `sdk: o
    /// programa de fora do repositorio, selado, instalado e rodado`: a
    /// variante seguinte ficou com a vaga do cliente do modelo colhido, e a
    /// designação do endpoint dele sobrou.
    ///
    /// Esta regra já cobre as duas que a conta tinha antes, quando a vaga
    /// de um morto servia: a do fio que um núcleo ainda usa — um fio que
    /// chamou [`terminar`] segue executando até ceder a vez, e a próxima
    /// troca salvaria o contexto dele por cima do de quem ocupasse a vaga —
    /// e a do zumbi, que guarda nela o código de saída para a colheita (ver
    /// [`Self::e_zumbi`]). O coletor respeita as duas antes de recolher.
    ///
    /// # O custo
    ///
    /// A vaga de um morto fica fora da conta até o coletor recolhê-lo, na
    /// passada seguinte dele: uma por tique em que ele ganha a vez — mais
    /// tarde, com os núcleos ocupados. Uma tabela cheia de mortos ainda não
    /// recolhidos recusa um fio novo, com o motivo de sempre, até o coletor
    /// passar. O morto que segura a vaga conta na cota do titular dele até
    /// a passada — o zumbi, e também o que não é zumbi: o colhido, o órfão,
    /// o do `user.run` (ver [`Self::processos_de`]) —, e um programa que
    /// bifurca, sai e colhe em laço ouve a recusa da cota antes de passar
    /// dela. E a conta perde a pergunta a `e_zumbi` por vaga, que era
    /// quadrática no tamanho da tabela.
    fn vaga_livre(&self) -> Result<usize, &'static str> {
        self.fios
            .iter()
            .position(|f| f.is_none())
            .ok_or("nao ha vaga livre para outro fio")
    }

    /// As vagas vazias — as que [`Self::vaga_livre`] acharia — e os fios do
    /// kernel por demanda que estão na tabela, vivos, zumbis ou mortos por
    /// recolher (enquanto ocupam a vaga, são reserva do kernel gasta), num
    /// laço só, sem pedir memória: o nascimento a conta sob a trava, para a
    /// reserva (ver [`Classe`]).
    fn vazias_e_do_kernel_por_demanda(&self) -> (usize, usize) {
        let (mut vazias, mut do_kernel) = (0, 0);
        for f in &self.fios {
            match f {
                None => vazias += 1,
                Some(f) => do_kernel += f.por_demanda as usize,
            }
        }
        (vazias, do_kernel)
    }

    /// O fio é um serviço essencial do sistema reconhecido — ver
    /// [`ServicoEssencial`]: um processo com a autoridade do sistema que
    /// executa, sem editor de fora, a imagem que o kernel carregou com o
    /// nome dela — o nome do manifesto e o resumo que
    /// [`reconhecer_servico_essencial`] guardou. Outro processo do sistema,
    /// o mesmo nome com outro resumo, a imagem selada por um editor, ou a
    /// imagem certa com outra autoridade não são: a reserva não fica com
    /// qualquer processo do titular `sistema`.
    fn e_servico_essencial(&self, fio: &Fio) -> bool {
        if fio.nome != NOME_DO_PROCESSO || fio.autoridade != crate::autorizacao::Autoridade::Sistema
        {
            return false;
        }
        let crate::autorizacao::Programa::Imagem {
            manifesto: Some(manifesto),
            resumo,
            editor: None,
            ..
        } = &fio.programa
        else {
            return false;
        };
        ServicoEssencial::do_nome(manifesto.nome())
            .is_some_and(|s| self.essenciais[s as usize] == Some(*resumo))
    }

    /// O fio da vaga `i` está esperando ser colhido pelo pai?
    ///
    /// Só é zumbi quem terminou, ainda não foi colhido, e tem um pai que
    /// **ainda pode perguntar**. As três condições importam:
    ///
    /// - terminado, porque um fio vivo não tem código de saída a guardar;
    /// - não colhido, porque depois da pergunta não há mais o que guardar;
    /// - pai vivo, porque um pai que já morreu nunca mais vai perguntar, e
    ///   esperar por ele seria reter a vaga para sempre.
    ///
    /// "Pai vivo" é: existe na tabela, com aquele id, e não terminou. O id
    /// entra na comparação porque a vaga é reaproveitada — sem ele, um fio
    /// novo que caísse na vaga do pai morto herdaria os zumbis dele.
    ///
    /// # Uma vaga só
    ///
    /// O pai vivo está na vaga em que bifurcou ([`Fio::vaga_do_pai`]): a
    /// pergunta olha só ela. Procurava o pai pela tabela inteira, e quem
    /// pergunta por cada terminado — a recusa da cota
    /// ([`Self::cota_cheia`]), o recolhimento, a passada dos zumbis — fazia
    /// uma volta pela tabela por terminado, com a trava do escalonador na
    /// mão e as interrupções mascaradas: até 95 × 95 comparações, que um
    /// processo no teto da cota provocava a cada `fork` recusado.
    fn e_zumbi(&self, i: usize) -> bool {
        let Some(fio) = self.fios[i].as_ref() else {
            return false;
        };
        if fio.estado != Estado::Terminado || fio.colhido {
            return false;
        }
        let (Some(pai), Some(vaga)) = (fio.pai, fio.vaga_do_pai) else {
            return false;
        };
        matches!(&self.fios[vaga], Some(candidato)
            if candidato.id == pai && candidato.estado != Estado::Terminado)
    }

    /// A vaga `i` tem um morto que o recolhimento pode tirar da tabela: um
    /// fio terminado, fora de todo núcleo, que não é zumbi e cuja limpeza não
    /// está em curso noutro coletor (ver [`Limpeza`]).
    ///
    /// `na_cpu`, e não "diferente do atual": com vários núcleos há vários
    /// atuais, e há também o fio que um núcleo acabou de largar e ainda não
    /// terminou de sair de cima da pilha dele.
    fn recolhivel(&self, i: usize) -> bool {
        matches!(&self.fios[i], Some(fio)
                if fio.estado == Estado::Terminado
                    && fio.na_cpu.is_none()
                    && fio.limpeza != Limpeza::EmCurso
                    && !self.e_zumbi(i))
    }

    /// O próximo morto que o recolhimento tira da tabela: o primeiro que
    /// pode sair a partir do cursor, dando a volta. Ver "A ordem do
    /// recolhimento" em [`recolher_terminados`].
    ///
    /// Um laço, e não um iterador encadeado: no kernel de teste de
    /// depuração do x86_64, que mora perto do teto do iniciador, cada
    /// adaptador genérico vira código e um nome comprido na tabela de
    /// símbolos.
    fn proximo_a_recolher(&self) -> Option<usize> {
        for passo in 0..MAX_FIOS {
            let i = (self.cursor_do_recolhimento + passo) % MAX_FIOS;
            if self.recolhivel(i) {
                return Some(i);
            }
        }
        None
    }

    /// O próximo fio que o núcleo `cpu` pode rodar, em rodízio a partir do
    /// atual dele.
    ///
    /// Rodízio simples: varremos a tabela a partir da posição seguinte à
    /// atual, dando a volta. É O(MAX_FIOS) no pior caso, o que com 95 vagas é
    /// barato o bastante para rodar dentro de um handler.
    ///
    /// Pode rodar aqui quem está `Pronto`, não está nas mãos de outro núcleo
    /// e não é fixo em outro. O ocioso fica de fora da volta: ele só entra se
    /// o fio atual não puder continuar e não houver mais ninguém — senão um
    /// núcleo com trabalho gastaria fatias inteiras dormindo.
    fn proximo_pronto(&self, cpu: usize) -> Option<usize> {
        let de = self.atual[cpu].unwrap_or(0);
        // O relógio, uma vez por escolha: quem dorme pela contrapressão com o
        // prazo vencido é escolhível como quem está pronto — ver
        // [`adormecer_e_reexecutar`]. Um contador lido sem trava.
        let agora = crate::tempo::uptime_ms();
        let elegivel = |f: &Fio| {
            (f.estado == Estado::Pronto || f.prazo_vencido(agora))
                && f.na_cpu.is_none()
                && f.fixo.is_none_or(|c| c == cpu)
                && !f.ocioso
        };
        if let Some(i) = (1..=MAX_FIOS)
            .map(|passo| (de + passo) % MAX_FIOS)
            .find(|&i| matches!(&self.fios[i], Some(f) if elegivel(f)))
        {
            return Some(i);
        }

        // Ninguém mais. Se o atual ainda pode correr, ele continua; se não
        // pode — terminou ou espera —, o ocioso deste núcleo o substitui.
        let atual_segue = self.atual[cpu]
            .and_then(|i| self.fios[i].as_ref())
            .is_some_and(|f| f.estado == Estado::Rodando);
        if atual_segue {
            return None;
        }
        let ocioso = self.ociosos[cpu]?;
        matches!(&self.fios[ocioso], Some(f) if f.estado == Estado::Pronto && f.na_cpu.is_none())
            .then_some(ocioso)
    }
}

/// O que a troca de contexto precisa saber: de onde sair e para onde ir.
pub struct Troca {
    /// Onde guardar o contexto do fio que está saindo.
    pub de: *mut Contexto,
    /// De onde ler o contexto do fio que está entrando.
    pub para: *const Contexto,
    /// A raiz de tradução em que o fio que entra precisa rodar.
    ///
    /// Vem resolvida daqui, e não do backend, porque a resposta depende da
    /// tabela do escalonador — que só pode ser lida com a trava na mão. O
    /// backend recebe um número e o instala se for diferente do atual.
    pub espaco: u64,
}

/// Escolhe o próximo fio e prepara a troca, ou devolve `None` se não há para
/// quem trocar.
///
/// Só a *escolha* acontece aqui. Executar a troca é trabalho do backend de
/// arquitetura, porque o mecanismo difere entre os dois — ver o cabeçalho
/// deste módulo.
///
/// # Safety
///
/// Precisa ser chamada com as interrupções mascaradas, e os ponteiros
/// devolvidos só valem enquanto elas continuarem mascaradas: eles apontam para
/// dentro da tabela do escalonador.
pub unsafe fn selecionar() -> Option<Troca> {
    // Conferido antes de tocar na trava: depois de uma falha fatal, ela pode
    // ser justamente o que está na mão de código que nunca mais vai rodar.
    if CONGELADO.load(Ordering::SeqCst) {
        return None;
    }

    let mut escalonador = ESCALONADOR.lock();
    let e = &mut *escalonador;

    if !e.ligado {
        return None;
    }

    let cpu = nucleo();
    // Rede de segurança: se a troca anterior deste núcleo ainda não soltou a
    // posse do fio que ele largou, solta agora — estarmos aqui, neste núcleo,
    // prova que ela terminou. Sem isto, sobrescrever `anterior` abaixo
    // deixaria aquele fio preso a este núcleo para sempre.
    e.concluir_troca(cpu);

    let atual = e.atual[cpu]?;
    let proximo = e.proximo_pronto(cpu)?;
    if proximo == atual {
        return None;
    }

    // A vaga do fio atual é sempre ocupada enquanto o escalonador está ligado:
    // `init` preenche a zero e `vaga_livre` nunca entrega uma vaga com dono.
    // Se ainda assim estiver vazia, é bug nosso, e trocar sem ter onde salvar
    // o contexto perderia o fio para sempre — recusar a troca é o desfecho
    // seguro.
    let fio_atual = e.fios[atual].as_mut()?;
    // O fio que sai volta para a fila, a menos que já tenha se encerrado.
    if fio_atual.estado == Estado::Rodando {
        fio_atual.estado = Estado::Pronto;
    }
    #[cfg(feature = "modo-teste")]
    let sai = fio_atual.id.numero();
    let de: *mut Contexto = &mut fio_atual.contexto;

    let (para, espaco): (*const Contexto, u64) = {
        let fio = e.fios[proximo].as_mut().expect("vaga conferida acima");
        fio.estado = Estado::Rodando;
        // O prazo da contrapressão, se ele dormia por um, venceu ou foi
        // acordado antes: não vale para a espera seguinte.
        fio.despertar_ms = 0;
        fio.escalonamentos += 1;
        #[cfg(feature = "modo-teste")]
        contar_a_troca_do_par(sai, fio.id.numero());
        // A posse do que entra começa agora, sob a trava: nenhum outro
        // núcleo o escolhe daqui em diante. A do que sai **continua** — ela
        // só cai em `troca_concluida`, quando o contexto dele estiver
        // escrito.
        fio.na_cpu = Some(cpu);
        (&fio.contexto, fio.raiz())
    };

    e.por_atual(cpu, proximo);
    e.anterior[cpu] = Some(atual);
    // Quem entra recebe uma fatia inteira, mesmo que a troca tenha vindo de
    // uma cessão voluntária do anterior. Herdar o resto da fatia alheia faria
    // um fio que cede muito punir o seguinte.
    QUANTUM[cpu].store(QUANTUM_EM_TIQUES, Ordering::Relaxed);
    TROCAS.fetch_add(1, Ordering::Relaxed);

    Some(Troca { de, para, espaco })
}

/// Avisa que a troca deste núcleo terminou: o fio que ele largou já tem o
/// contexto salvo e pode ser escolhido por qualquer um.
///
/// Chamada pelo fio que **entra**, no primeiro instante em que ele roda —
/// depois do `trocar_contexto` no x86, no fim da troca de quadro no ARM, e
/// nos trampolins dos fios que nunca rodaram. Ver [`Fio::na_cpu`].
pub fn troca_concluida() {
    com_escalonador(|e| {
        let cpu = nucleo();
        e.concluir_troca(cpu);
    });
}

/// Entrega ao fio atual o espaço de endereços em que ele vai rodar.
///
/// Devolve o espaço que estava no lugar, se havia — largá-lo aqui dentro faria
/// o `Drop` dele desmapear páginas com a trava do escalonador na mão, e o
/// módulo inteiro evita aninhar travas por princípio. Quem chama larga o
/// resultado quando quiser.
///
/// O programa troca na mesma seção crítica: daqui em diante o fio executa a
/// imagem nova, e é com o manifesto dela que o gate o decide. E a resposta
/// de um pedido que a imagem anterior não buscou sai junto: era dela, com o
/// manifesto dela — buscada pela nova, seria a imagem nova lendo o que só a
/// anterior podia pedir. Devolvida, com o espaço, para largar fora da trava.
#[must_use = "o espaco anterior e a resposta precisam ser largados fora da trava"]
pub fn adotar_imagem(
    espaco: crate::paginacao::Espaco,
    programa: crate::autorizacao::Programa,
) -> (Option<crate::paginacao::Espaco>, EstadoDoPedido) {
    com_escalonador(|e| match e.fio_atual_mut() {
        Some(fio) => {
            fio.programa = programa;
            let pedido = core::mem::take(&mut fio.pedido);
            (fio.espaco.replace(espaco), pedido)
        }
        None => (Some(espaco), EstadoDoPedido::Livre),
    })
}

/// Só para a suíte: roda `f` com o programa do fio que executa trocado por
/// `programa`, e põe o de antes de volta. É o fio da suíte pedindo como
/// pediria um processo daquele programa — pela mesma `autorizar_processo`
/// de uma chamada de sistema —, sem precisar de um processo que peça no
/// instante exato em que o caso muda a política.
#[cfg(feature = "modo-teste")]
pub fn com_programa_de_teste<R>(
    programa: crate::autorizacao::Programa,
    f: impl FnOnce() -> R,
) -> R {
    let antes = com_escalonador(|e| {
        e.fio_atual_mut()
            .map(|fio| core::mem::replace(&mut fio.programa, programa))
    });
    let r = f();
    if let Some(antes) = antes {
        com_escalonador(|e| {
            if let Some(fio) = e.fio_atual_mut() {
                fio.programa = antes;
            }
        });
    }
    r
}

/// O identificador do fio que está executando e o programa dele — ver
/// [`crate::autorizacao::Programa`]. Fora de um fio, o kernel.
/// Só para a suíte: os núcleos parados no fio ocioso agora — os que um
/// fio novo precisa cutucar. Ver o caso "smp: o fio novo acorda o ocioso".
#[cfg(feature = "modo-teste")]
pub fn ociosos_de_teste() -> crate::nucleos::Mascara {
    com_escalonador(|e| e.nucleos_ociosos())
}

/// Só para a suíte: uma pausa no ponto exato em que o backend pergunta se a
/// chamada pede para ser reexecutada — depois de a chamada voltar, antes da
/// pergunta. É a janela em que outro núcleo pode acordar o fio, e o caso
/// "fios: a reexecucao e da chamada" a abre de propósito, uma vez, para um
/// programa só. Fora da suíte não existe.
#[cfg(feature = "modo-teste")]
pub mod pausa_de_teste {
    use core::sync::atomic::{AtomicBool, Ordering};

    static ARMADA: AtomicBool = AtomicBool::new(false);
    static PARADA: AtomicBool = AtomicBool::new(false);
    static SOLTA: AtomicBool = AtomicBool::new(false);
    static PROGRAMA: crate::trava::Mutex<&'static str> = crate::trava::Mutex::new("");

    /// A próxima chamada que pedir reexecução, de um processo do programa
    /// `nome`, para antes da pergunta.
    pub fn armar(nome: &'static str) {
        crate::arch::sem_interrupcoes(|| *PROGRAMA.lock() = nome);
        SOLTA.store(false, Ordering::Release);
        PARADA.store(false, Ordering::Release);
        ARMADA.store(true, Ordering::Release);
    }

    /// O fio chegou à pausa.
    pub fn parada() -> bool {
        PARADA.load(Ordering::Acquire)
    }

    /// Solta o fio parado, e desarma.
    pub fn soltar() {
        ARMADA.store(false, Ordering::Release);
        SOLTA.store(true, Ordering::Release);
    }

    /// Chamada pelos dois backends logo antes de `tirar_reexecucao`. Gira,
    /// e não dorme: as interrupções podem estar mascaradas aqui. Um teto de
    /// voltas, para um caso que não soltasse não travar o núcleo para
    /// sempre.
    pub fn talvez_pausar() {
        if !ARMADA.load(Ordering::Acquire) {
            return;
        }
        let pede = super::com_escalonador(|e| e.fio_atual().is_some_and(|f| f.reexecutar));
        let nome = crate::arch::sem_interrupcoes(|| *PROGRAMA.lock());
        let deste = match super::programa_atual().1 {
            crate::autorizacao::Programa::Imagem {
                manifesto: Some(m), ..
            } => m.nome() == nome,
            _ => false,
        };
        if !pede || !deste || !ARMADA.swap(false, Ordering::AcqRel) {
            return;
        }
        PARADA.store(true, Ordering::Release);
        let mut voltas = 0u64;
        while !SOLTA.load(Ordering::Acquire) && voltas < 4_000_000_000 {
            core::hint::spin_loop();
            voltas += 1;
        }
    }
}

pub fn programa_atual() -> (u64, crate::autorizacao::Programa) {
    com_escalonador(|e| {
        e.fio_atual()
            .map_or((0, crate::autorizacao::Programa::Kernel), |f| {
                (f.id.numero(), f.programa)
            })
    })
}

/// Cede a CPU voluntariamente. Quem espera a ordem das gravações da
/// persistência cede em vez de girar: quem a tem pode estar preemptado.
#[track_caller]
pub fn ceder() {
    crate::arch::ceder_cpu();
}

/// A autoridade do fio que está executando — ver [`Fio::autoridade`].
pub fn autoridade_atual() -> crate::autorizacao::Autoridade {
    com_escalonador(|e| {
        e.fio_atual()
            .map(|f| f.autoridade)
            .unwrap_or(crate::autorizacao::Autoridade::NENHUMA)
    })
}

/// O identificador do fio que está executando.
pub fn id_atual() -> u64 {
    com_escalonador(|e| e.fio_atual().map(|f| f.id.numero()).unwrap_or(0))
}

/// O identificador do fio atual deste núcleo, como [`id_atual`], sem a
/// trava do escalonador: para quem não pode tomá-la — a conferência da
/// ordem das travas, que roda dentro de cada `lock` — ou não quer pagá-la a
/// cada registro da auditoria — a pergunta pela fotografia na execução
/// (`persistencia::fotografia_pedida`).
///
/// O valor é escrito com a trava na mão, nos mesmos pontos em que o
/// escalonador troca o fio atual do núcleo: lido do próprio núcleo, é o
/// mesmo que [`id_atual`] daria.
pub fn id_atual_sem_trava() -> u64 {
    ID_NO_NUCLEO[nucleo()].load(Ordering::Acquire)
}

/// O identificador do fio atual de cada núcleo — ver [`id_atual_sem_trava`].
static ID_NO_NUCLEO: [AtomicU64; MAX_NUCLEOS] = [const { AtomicU64::new(0) }; MAX_NUCLEOS];

impl Escalonador {
    /// Põe `vaga` como o fio atual de `cpu`, e o identificador dela onde se
    /// lê sem a trava.
    fn por_atual(&mut self, cpu: usize, vaga: usize) {
        self.atual[cpu] = Some(vaga);
        let id = self.fios[vaga].as_ref().map_or(0, |f| f.id.numero());
        ID_NO_NUCLEO[cpu].store(id, Ordering::Release);
    }
}

/// Dá acesso à tabela de descritores do fio que está executando.
///
/// # A regra de quem chama, e por que ela não é opcional
///
/// `f` roda com a trava do escalonador na mão e as interrupções desligadas.
/// **Nada que vá ao disco, ao heap ou a outra trava pode acontecer lá
/// dentro** — uma leitura de arquivo dali travaria o sistema inteiro pelo
/// tempo do disco, com o escalonador parado.
///
/// É por isso que uma leitura por descritor acontece em três tempos: pega o
/// alvo aqui dentro, lê lá fora, e volta aqui para avançar a posição. O
/// [`Alvo`](crate::usuario::descritores::Alvo) é `Copy` exatamente para que o
/// primeiro tempo possa sair com uma cópia e largar a trava.
///
/// Devolve `None` se não houver fio atual, o que só acontece antes de
/// [`init`].
pub fn com_descritores<R>(
    f: impl FnOnce(&mut crate::usuario::descritores::Tabela) -> R,
) -> Option<R> {
    com_escalonador(|e| e.fio_atual_mut().map(|fio| f(&mut fio.descritores)))
}

/// Como [`com_descritores`], com a tabela do processo `id` — vivo — em vez
/// da do fio que executa: para o executor, que roda o comando de um processo
/// em nome dele e precisa resolver um descritor dele (o `notify` do aviso da
/// malha). As mesmas regras: `f` roda com a trava do escalonador na mão.
pub fn com_descritores_de<R>(
    id: u64,
    f: impl FnOnce(&mut crate::usuario::descritores::Tabela) -> R,
) -> Option<R> {
    com_escalonador(|e| {
        e.fios
            .iter_mut()
            .flatten()
            .find(|fio| fio.id.numero() == id && fio.estado != Estado::Terminado)
            .map(|fio| f(&mut fio.descritores))
    })
}

/// A pilha de kernel do fio que está executando.
///
/// Usada ao entrar em userspace: é o endereço que o processador precisa
/// adotar quando uma interrupção chegar com o código do usuário rodando.
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
pub fn pilha_de_kernel_atual() -> u64 {
    com_escalonador(|e| {
        e.fio_atual()
            .map(|f| f.contexto.pilha_de_kernel())
            .unwrap_or(0)
    })
}

/// O que [`colher_filho`] encontrou.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Colheita {
    /// Um filho terminado foi colhido: o id dele, e com que código saiu.
    ///
    /// A saída é `Option` porque nem todo fio sai por `sair` — um processo
    /// morto por falha de página termina sem código nenhum, e inventar zero
    /// ali seria dizer ao pai que o filho terminou bem.
    Colhido(u64, Option<i64>),
    /// Há filhos, mas nenhum terminou ainda.
    Aguardando,
    /// Não há filho que satisfaça o pedido — nenhum, ou nenhum com aquele id.
    SemFilhos,
}

/// Colhe um filho terminado do fio atual, se houver um.
///
/// `alvo` restringe a um id; `None` colhe qualquer filho.
///
/// # Por que a colheita é uma operação do escalonador
///
/// Porque ela precisa ser atômica em relação à tabela: encontrar o filho,
/// ler o código de saída e marcá-lo como colhido são três passos que, se
/// separados, deixam uma janela em que o coletor recolhe a vaga entre o
/// segundo e o terceiro — e o pai recebe um código de um fio que já não
/// existe, ou duas colheitas devolvem o mesmo filho duas vezes.
///
/// # Por que ela também põe o pai para dormir
///
/// Porque decidir "não há o que colher" e "então durma" em duas seções
/// críticas é o despertar perdido clássico, e aqui ele trava a máquina.
///
/// A janela é esta: o pai pergunta, ouve que o filho ainda roda, e **antes**
/// de se marcar como esperando o timer o preempta. O filho roda, sai, e
/// [`marcar_terminado`] procura um pai `Esperando` para acordar — não acha,
/// porque o pai ainda está `Rodando`. O pai volta, marca-se `Esperando`, e
/// dorme para sempre por um filho que já morreu. O escalonador nunca mais o
/// escolhe, e o zumbi nunca é colhido.
///
/// Uma seção crítica só fecha a janela por construção: ou a colheita acha o
/// filho, ou o pai já está `Esperando` quando a trava sai da mão — e o filho
/// que sair depois disso vai achá-lo.
///
/// Medido, não deduzido. Separando os dois passos e forçando uma cessão
/// entre eles — que é escancarar a janela que o timer acertaria sozinho de
/// vez em quando —, o caso do paciente reprova com `a condicao nao se
/// cumpriu dentro do teto de tempo`: o pai dorme e não acorda mais.
pub fn colher_filho(alvo: Option<u64>) -> Colheita {
    com_escalonador(|e| {
        let Some(eu) = e.fio_atual().map(|f| f.id) else {
            return Colheita::SemFilhos;
        };

        let meus = |fio: &Fio| fio.pai == Some(eu) && alvo.is_none_or(|a| fio.id.numero() == a);

        // O terminado primeiro: se há um pronto para colher, a resposta é
        // ele, mesmo que existam outros filhos ainda rodando.
        if let Some(vaga) = (0..MAX_FIOS).find(|&i| {
            matches!(&e.fios[i], Some(fio)
                if meus(fio) && fio.estado == Estado::Terminado && !fio.colhido)
        }) {
            let fio = e.fios[vaga].as_mut().expect("a vaga acabou de casar");
            fio.colhido = true;
            COLHIDOS.fetch_add(1, Ordering::Relaxed);
            return Colheita::Colhido(fio.id.numero(), fio.saida);
        }

        // Nenhum terminado. Ainda há filho vivo pelo qual esperar?
        //
        // Um filho já colhido não conta: ele existe na tabela só até o
        // coletor passar, e contá-lo faria o pai esperar por uma segunda
        // saída que nunca vem.
        if e.fios.iter().flatten().any(|f| meus(f) && !f.colhido) {
            // Na mesma seção crítica: ver o cabeçalho.
            if let Some(fio) = e.fio_atual_mut() {
                fio.estado = Estado::Esperando;
                fio.reexecutar = true;
            }
            Colheita::Aguardando
        } else {
            Colheita::SemFilhos
        }
    })
}

/// Quantos filhos já foram colhidos.
static COLHIDOS: AtomicU64 = AtomicU64::new(0);

/// `(colhidos, zumbis agora)`.
pub fn colheita() -> (u64, usize) {
    let zumbis = com_escalonador(|e| (0..MAX_FIOS).filter(|&i| e.e_zumbi(i)).count());
    (COLHIDOS.load(Ordering::Relaxed), zumbis)
}

/// A chamada de sistema que acabou de rodar pediu para ser reexecutada?
/// Responde uma vez: a pergunta apaga o pedido.
///
/// # Por que perguntar à chamada, e não ao estado do fio
///
/// O backend de arquitetura perguntava se o fio estava esperando — e, se
/// estava, reexecutava a chamada em vez de devolver o resultado, que nesse
/// caminho é um zero sem sentido. Com um núcleo só, entre a chamada pôr o
/// fio em espera e o backend perguntar, nada o acordava: a chamada roda com
/// as interrupções mascaradas. Com vários, o filho sai em outro núcleo
/// exatamente nessa janela e acorda o pai; o backend o encontrava pronto,
/// concluía que a chamada tinha acabado, e o zero chegava ao processo como
/// resposta — `esperar` dizendo que colheu o filho 0, sem código. Medido na
/// suíte do ARM em release: o programa `ponteiros` recebeu `Ok((0, None))`.
///
/// O pedido é posto pela própria chamada, junto com o estado de espera e
/// sob a mesma trava, e ninguém mais o mexe: quem acorda muda o estado, não
/// o pedido. Acordado antes ou depois, o fio reexecuta a chamada — e acordar
/// a mais é inofensivo, ver [`Estado::Esperando`].
pub fn tirar_reexecucao() -> bool {
    com_escalonador(|e| {
        e.fio_atual_mut()
            .is_some_and(|f| core::mem::take(&mut f.reexecutar))
    })
}

/// A chamada de sistema `ceder`: o fio dá a vez **ao voltar** da chamada,
/// e não de dentro dela.
///
/// # Por que não ceder aqui mesmo
///
/// No x86 daria certo: a chamada roda numa cadeia comum sobre a pilha de
/// kernel do fio, e o fio voltaria aqui. No ARM não: a chamada roda dentro
/// do handler de exceção, na pilha de exceção **do núcleo**, e ceder daqui
/// é um `svc` aninhado que salva o fio no meio do handler, com os quadros
/// dele naquela pilha. Retomado noutro núcleo, ele voltava pela pilha de
/// exceção deste — o CI viu a leitura logo acima do topo da do núcleo 1 —,
/// e no mesmo núcleo, depois de outro fio ter feito igual, pelos quadros do
/// outro, devolvendo ao processo o quadro de usuário alheio.
///
/// Então a chamada só pede, e quem atende é o backend, onde ele já troca de
/// fio: no ARM sobre o quadro de fora — o do usuário —, como a preempção;
/// no x86 cedendo de `despachar_chamada`, que roda na pilha do fio. Ver
/// [`tirar_cessao`], e `arch::aarch64::contexto::ceder_cpu`, que recusa ser
/// chamada de dentro de um handler.
pub fn pedir_cessao() {
    com_escalonador(|e| {
        if let Some(fio) = e.fio_atual_mut() {
            fio.ceder_ao_voltar = true;
        }
    });
}

/// A chamada de sistema que acabou de rodar pediu para dar a vez? Responde
/// uma vez: a pergunta apaga o pedido. Ver [`pedir_cessao`].
pub fn tirar_cessao() -> bool {
    com_escalonador(|e| {
        e.fio_atual_mut()
            .is_some_and(|f| core::mem::take(&mut f.ceder_ao_voltar))
    })
}

/// A chamada de sistema em curso não pode seguir agora, e ainda não mudou
/// nada: o fio dá a vez ao voltar, como em [`pedir_cessao`], e a chamada
/// roda de novo quando ele voltar a ser escolhido — ver
/// [`tirar_reexecucao`]. Sem estacionar: ninguém precisa acordá-lo, ele
/// continua pronto.
///
/// É a espera de quem não pode esperar dentro do handler: a ordem das
/// gravações nas mãos de outro fio, na troca de imagem de um processo que é
/// ponta de fluxo — ver `usuario::executar` e
/// [`crate::persistencia::em_ordem_sem_esperar`]. De fora, é o laço de
/// [`crate::persistencia::em_ordem`] — ceder e tentar de novo —, e quem o
/// dá é o backend, onde ele já troca de fio: no x86, `estacionar` cede uma
/// vez e abre uma janela para as interrupções — o despacho roda mascarado —,
/// e o laço do despacho repete a chamada; no ARM, o `svc` recua e o handler
/// troca de fio sobre o quadro de fora, como na cessão, e a volta ao `svc`
/// passa por EL0 com as IRQs ligadas.
///
/// Só para a chamada que, até aqui, não mudou nada que a segunda vez refaça
/// — a regra de [`Estado::Esperando`]. O que ela já gravou na auditoria
/// fica, e diz o que houve: a troca de imagem que decidiu antes de ouvir
/// que a ordem foi para outro fio grava a execução dessa decisão — adiada
/// —, e a segunda vez decide de novo, pela política de então, numa decisão
/// sua.
pub fn ceder_e_reexecutar() {
    com_escalonador(|e| {
        if let Some(fio) = e.fio_atual_mut() {
            fio.reexecutar = true;
            fio.ceder_ao_voltar = true;
        }
    });
}

/// Tira o fio atual de circulação até [`acordar`] o devolver.
///
/// Para uma chamada de sistema que conferiu, sem efeito nenhum, que não há
/// o que entregar — ver [`Estado::Esperando`] sobre por que isso importa: o
/// backend de arquitetura vai reexecutá-la quando o fio voltar.
pub fn estacionar_atual() {
    com_escalonador(|e| {
        if let Some(fio) = e.fio_atual_mut() {
            fio.estado = Estado::Esperando;
            fio.reexecutar = true;
        }
    });
}

/// Tira o fio atual de circulação até o instante `ate_ms` — em
/// milissegundos desde o boot —, e a chamada de sistema em curso roda de
/// novo quando ele voltar: a espera da contrapressão das chamadas de sistema
/// ([`crate::contrapressao`]), para a chamada que ainda não decidiu nem
/// mudou nada.
///
/// # Quem o devolve
///
/// O próprio escalonador: com o prazo vencido, o fio em
/// [`Estado::Esperando`] é escolhível como um pronto (`proximo_pronto`), sem
/// ninguém o acordar — o tique de qualquer núcleo, que pergunta de novo a
/// cada cem avos de segundo, o acha. Um [`acordar`] antes do prazo — o
/// término pedido, a saída de um filho — o devolve mais cedo, e a chamada
/// reexecutada pergunta a vez de novo: acordar a mais é inofensivo, como
/// em toda espera.
///
/// # Sem trava nenhuma
///
/// Quem dorme aqui não segura nada: a chamada pede a vez antes de decidir,
/// e a volta da chamada de sistema — onde o backend o tira de circulação —
/// não tem trava do kernel na mão (ver [`terminar_se_pedido`], os pontos
/// seguros). Na suíte, [`crate::contrapressao`] o confere a cada espera.
pub fn adormecer_e_reexecutar(ate_ms: u64) {
    com_escalonador(|e| {
        if let Some(fio) = e.fio_atual_mut() {
            fio.estado = Estado::Esperando;
            fio.reexecutar = true;
            // Zero é nenhum prazo; o instante zero já venceu.
            fio.despertar_ms = ate_ms.max(1);
        }
    });
}

/// Quem chama, para a contrapressão das chamadas de sistema
/// ([`crate::contrapressao`]): o fio, a autoridade, o programa, se ele é
/// um serviço essencial do sistema reconhecido — ver [`ServicoEssencial`] —,
/// e a identidade da cota do processo. Uma tomada só da trava do
/// escalonador.
#[derive(Clone, Copy)]
pub struct QuemChama {
    pub id: u64,
    pub autoridade: crate::autorizacao::Autoridade,
    pub programa: crate::autorizacao::Programa,
    pub essencial: bool,
    /// A identidade da cota de um processo, a do nascimento — a da
    /// COTA-SOMA, guardada no fio e herdada na bifurcação: a sessão de
    /// pessoa que acaba não a muda, e os processos dela continuam no mesmo
    /// titular. `None` num fio do kernel, que não tem cota.
    pub identidade: Option<IdentidadeDaCota>,
}

/// [`QuemChama`] do fio que executa. Fora de um fio, o kernel.
pub fn quem_chama() -> QuemChama {
    com_escalonador(|e| match e.fio_atual() {
        Some(f) => QuemChama {
            id: f.id.numero(),
            autoridade: f.autoridade,
            programa: f.programa,
            essencial: e.e_servico_essencial(f),
            identidade: (f.nome == NOME_DO_PROCESSO).then_some(f.identidade),
        },
        None => QuemChama {
            id: 0,
            autoridade: crate::autorizacao::Autoridade::Sistema,
            programa: crate::autorizacao::Programa::Kernel,
            essencial: false,
            identidade: None,
        },
    })
}

/// O que `pedir` encontra no fio atual — ver [`crate::nativo`].
pub enum Retomada {
    /// Nada em andamento: o pedido é novo.
    Novo,
    /// O pedido ainda não tem resposta: o fio volta a esperar.
    Esperando,
    /// A resposta está pronta, com este tamanho; ela passa a esperar
    /// `resposta` a buscar.
    Pronto(usize),
}

/// O primeiro passo de `pedir`: um pedido em andamento continua — o fio
/// volta a esperar se a resposta não chegou, ou recebe o tamanho dela se
/// chegou.
///
/// É o que torna `pedir` segura de reexecutar: ela é chamada de novo depois
/// de acordar, com os mesmos argumentos, e aqui a chamada reexecutada não é
/// um pedido novo. Um pedido novo só começa com o fio sem nada em andamento
/// — e o processo tem um fio só: enquanto ele espera, não há outro para
/// pedir.
pub fn retomar_pedido() -> Retomada {
    com_escalonador(|e| {
        let Some(fio) = e.fio_atual_mut() else {
            return Retomada::Novo;
        };
        match core::mem::take(&mut fio.pedido) {
            EstadoDoPedido::Pronto(t) => {
                let n = t.len();
                fio.pedido = EstadoDoPedido::Pendente(t);
                Retomada::Pronto(n)
            }
            andamento @ (EstadoDoPedido::Enfileirado(_) | EstadoDoPedido::EmCurso) => {
                fio.pedido = andamento;
                fio.estado = Estado::Esperando;
                fio.reexecutar = true;
                Retomada::Esperando
            }
            // A resposta que não foi buscada fica onde estava: só um pedido
            // novo a descarta, e ele começa em [`enfileirar_pedido`].
            parado => {
                fio.pedido = parado;
                Retomada::Novo
            }
        }
    })
}

/// Põe o pedido `texto` no fio atual e o fio a esperar a resposta. Devolve
/// o que havia — a resposta anterior que não foi buscada —, para quem chama
/// largar fora da trava.
pub fn enfileirar_pedido(texto: politica::sigiloso::Texto) -> EstadoDoPedido {
    com_escalonador(|e| match e.fio_atual_mut() {
        Some(fio) => {
            fio.estado = Estado::Esperando;
            fio.reexecutar = true;
            core::mem::replace(&mut fio.pedido, EstadoDoPedido::Enfileirado(texto))
        }
        None => EstadoDoPedido::Enfileirado(texto),
    })
}

/// Desfaz [`enfileirar_pedido`] quando o pedido não chegou à fila: o fio
/// volta a rodar sem nada em andamento. Devolve o texto para largar fora.
pub fn desfazer_pedido() -> EstadoDoPedido {
    com_escalonador(|e| match e.fio_atual_mut() {
        Some(fio) => {
            fio.estado = Estado::Rodando;
            fio.reexecutar = false;
            core::mem::take(&mut fio.pedido)
        }
        None => EstadoDoPedido::Livre,
    })
}

/// O executor toma o pedido do fio `id`: o texto, a autoridade do fio e o
/// programa dele — com que o comando será decidido. `None` se o fio não existe mais, já
/// terminou, ou não tem pedido na fila.
pub fn tomar_pedido(
    id: u64,
) -> Option<(
    politica::sigiloso::Texto,
    crate::autorizacao::Autoridade,
    crate::autorizacao::Programa,
)> {
    com_escalonador(|e| {
        let fio = e
            .fios
            .iter_mut()
            .flatten()
            .find(|f| f.id.numero() == id && f.estado != Estado::Terminado)?;
        match core::mem::replace(&mut fio.pedido, EstadoDoPedido::EmCurso) {
            EstadoDoPedido::Enfileirado(t) => Some((t, fio.autoridade, fio.programa)),
            outro => {
                fio.pedido = outro;
                None
            }
        }
    })
}

/// A autoridade e o programa do fio `id`, se ele ainda espera a resposta
/// do pedido que o executor tomou — o pedido suspenso, que vai ser
/// executado de novo com o que o fio tem agora. `None` se o fio acabou, ou
/// não tem pedido em curso.
pub fn pedido_em_curso(
    id: u64,
) -> Option<(crate::autorizacao::Autoridade, crate::autorizacao::Programa)> {
    com_escalonador(|e| {
        let fio = e
            .fios
            .iter()
            .flatten()
            .find(|f| f.id.numero() == id && f.estado != Estado::Terminado)?;
        matches!(fio.pedido, EstadoDoPedido::EmCurso).then_some((fio.autoridade, fio.programa))
    })
}

/// O executor entrega a resposta ao fio `id`, e o acorda se ele espera.
/// Devolve a resposta se o fio não está mais lá para recebê-la — morreu
/// enquanto o comando executava —, para quem chama largar fora da trava.
pub fn responder_pedido(
    id: u64,
    resposta: politica::sigiloso::Texto,
) -> Option<politica::sigiloso::Texto> {
    let (sobra, ociosos) = com_escalonador(|e| {
        let Some(fio) = e
            .fios
            .iter_mut()
            .flatten()
            .find(|f| f.id.numero() == id && f.estado != Estado::Terminado)
        else {
            return (Some(resposta), 0);
        };
        if !matches!(fio.pedido, EstadoDoPedido::EmCurso) {
            return (Some(resposta), 0);
        }
        fio.pedido = EstadoDoPedido::Pronto(resposta);
        if fio.estado == Estado::Esperando {
            fio.estado = Estado::Pronto;
            (None, e.nucleos_ociosos())
        } else {
            (None, 0)
        }
    });
    crate::nucleos::cutucar(ociosos);
    sobra
}

/// `resposta`: tira do fio atual a resposta que espera ser buscada.
pub fn tirar_resposta() -> Option<politica::sigiloso::Texto> {
    com_escalonador(|e| {
        let fio = e.fio_atual_mut()?;
        match core::mem::take(&mut fio.pedido) {
            EstadoDoPedido::Pendente(t) => Some(t),
            outro => {
                fio.pedido = outro;
                None
            }
        }
    })
}

/// Devolve ao fio atual a resposta que não coube onde o processo pediu.
pub fn devolver_resposta(t: politica::sigiloso::Texto) {
    com_escalonador(|e| {
        if let Some(fio) = e.fio_atual_mut() {
            fio.pedido = EstadoDoPedido::Pendente(t);
        }
    });
}

/// Devolve à circulação o fio `id`, se ele estiver esperando.
///
/// Quem chama é quem publica num canal de eventos — ver [`crate::eventos`],
/// que ainda só a suíte faz.
///
/// Devolve se ele ainda existe e não terminou — esperando ou não.
pub fn acordar(id: u64) -> bool {
    let (vivo, ociosos) = com_escalonador(|e| {
        let mut acordou = false;
        let mut vivo = false;
        for fio in e.fios.iter_mut().flatten() {
            if fio.id.numero() == id {
                if fio.estado == Estado::Esperando {
                    fio.estado = Estado::Pronto;
                    acordou = true;
                }
                vivo = fio.estado != Estado::Terminado;
                break;
            }
        }
        (vivo, if acordou { e.nucleos_ociosos() } else { 0 })
    });
    crate::nucleos::cutucar(ociosos);
    vivo
}

/// Só para a suíte: se o fio `id` está esperando.
#[cfg(feature = "modo-teste")]
pub fn esperando_de_teste(id: u64) -> bool {
    com_escalonador(|e| {
        e.fios
            .iter()
            .flatten()
            .any(|f| f.id.numero() == id && f.estado == Estado::Esperando)
    })
}

/// Só para a suíte: quantas vezes o fio que executa já foi escolhido para
/// rodar — sem o retrato da tabela inteira de [`com_inscricoes`], que não
/// cabe na pilha de um fio no perfil de depuração.
#[cfg(feature = "modo-teste")]
pub fn escalonamentos_de_teste() -> u64 {
    com_escalonador(|e| e.fio_atual().map_or(0, |f| f.escalonamentos))
}

/// Só para a suíte: os dois fios do par que [`vigiar_o_par_de_teste`] vigia
/// — zero, nenhum.
#[cfg(feature = "modo-teste")]
static PAR_VIGIADO: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Só para a suíte: quantas vezes um núcleo passou de um fio do par vigiado
/// direto ao outro, desde a última chamada de [`vigiar_o_par_de_teste`].
#[cfg(feature = "modo-teste")]
static TROCAS_DO_PAR: AtomicU64 = AtomicU64::new(0);

/// Só para a suíte, na escolha de [`selecionar`]: conta a troca de um fio do
/// par vigiado direto ao outro.
#[cfg(feature = "modo-teste")]
fn contar_a_troca_do_par(sai: u64, entra: u64) {
    let (a, b) = (
        PAR_VIGIADO[0].load(Ordering::Relaxed),
        PAR_VIGIADO[1].load(Ordering::Relaxed),
    );
    if a != 0 && b != 0 && ((sai, entra) == (a, b) || (sai, entra) == (b, a)) {
        TROCAS_DO_PAR.fetch_add(1, Ordering::Relaxed);
    }
}

/// Só para a suíte: passa a vigiar o par de fios `a` e `b` — a conta das
/// trocas em que um núcleo passa de um deles direto ao outro, sem outro fio
/// no meio —, ou para de vigiar, com zero; devolve a conta desde a chamada
/// anterior, e a recomeça. É como o caso do par prova que o receptor e o
/// emissor se revezaram, e não só que fizeram as chamadas todas (um
/// informativo do adversário do lote B4 do #448). Duas leituras relaxadas
/// por troca, e só com o `modo-teste`.
#[cfg(feature = "modo-teste")]
pub fn vigiar_o_par_de_teste(a: u64, b: u64) -> u64 {
    PAR_VIGIADO[0].store(a, Ordering::Relaxed);
    PAR_VIGIADO[1].store(b, Ordering::Relaxed);
    TROCAS_DO_PAR.swap(0, Ordering::Relaxed)
}

/// Só para a suíte: prende o fio `id` ao núcleo `cpu`, ou o solta com
/// `None`. Devolve se o fio existe.
///
/// # Para que a suíte precisa
///
/// Alguns casos precisam de um processo **parado** por um instante — para
/// encher uma fila que ele esvaziaria, e provar que ela tem teto. Com um
/// núcleo só, mascarar as interrupções bastava: o processo não tinha onde
/// rodar. Com vários, ele roda em outro núcleo enquanto a suíte mascara o
/// seu. Prendê-lo ao núcleo da suíte devolve a propriedade sem fingir que
/// ela existe: mascarado ali, ele não tem onde rodar de novo.
#[cfg(feature = "modo-teste")]
pub fn fixar(id: u64, cpu: Option<usize>) -> bool {
    com_escalonador(|e| {
        for fio in e.fios.iter_mut().flatten() {
            if fio.id.numero() == id && !fio.ocioso {
                fio.fixo = cpu;
                return true;
            }
        }
        false
    })
}

/// Só para a suíte: em que núcleo o fio `id` está agora, se em algum.
#[cfg(feature = "modo-teste")]
pub fn nucleo_de(id: u64) -> Option<usize> {
    com_escalonador(|e| {
        e.fios
            .iter()
            .flatten()
            .find(|f| f.id.numero() == id)
            .and_then(|f| f.na_cpu)
    })
}

/// Quantos processos com esta autoridade contam na cota: toda vaga que um
/// fio que hospeda um programa — lançado por `user.run` ou pelo sistema, ou
/// bifurcado — ocupa na tabela, termine ele ou não, até o coletor recolher
/// o morto. É a conta da cota de processos do papel — ver
/// [`crate::autorizacao::permitir_processo`] e, aqui, o porquê de todo morto
/// contar, em `Escalonador::processos_de`.
///
/// O gate a faz por [`cota_cheia`], que a confronta com a cota na mesma
/// tomada da trava; esta, sozinha, é a pergunta da suíte.
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
pub fn processos_de(autoridade: crate::autorizacao::Autoridade) -> usize {
    let identidade = IdentidadeDaCota::de(autoridade);
    com_escalonador(|e| e.processos_de(identidade))
}

/// A conta de [`processos_de`] contra a `cota`, numa tomada só da trava:
/// `None` se o titular cabe nela; se não cabe, o que ele ocupa e quantas
/// dessas vagas são de mortos que esperam o coletor ([`Ocupacao`]). Só a
/// conta, sem efeito nenhum: a pergunta de quem quer saber — a suíte. A do
/// gate é [`cota_cheia`], que chama o coletor.
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
pub fn ocupacao_na_cota(
    autoridade: crate::autorizacao::Autoridade,
    cota: usize,
) -> Option<Ocupacao> {
    let identidade = IdentidadeDaCota::de(autoridade);
    com_escalonador(|e| e.cota_cheia(identidade, cota))
}

/// A conta de [`ocupacao_na_cota`], a do gate em
/// [`crate::autorizacao::permitir_processo`]; a do nascimento, a que vale, é
/// a mesma, na seção crítica que reserva a vaga.
///
/// A cota cheia com mortos do titular por recolher chama o coletor, como o
/// nascimento sem vaga ([`COLETOR_CHAMADO`]): é aqui, no gate, que quase
/// toda recusa da cota acontece, e a vaga desses mortos — e a cota — só
/// volta com ele. A decisão não muda: a recusa é a mesma, e quem pediu não
/// espera o coletor. Por isso ela não é uma pergunta: quem só quer saber
/// pergunta a [`ocupacao_na_cota`].
pub fn cota_cheia(autoridade: crate::autorizacao::Autoridade, cota: usize) -> Option<Ocupacao> {
    let identidade = IdentidadeDaCota::de(autoridade);
    let (ocupacao, cutucar) = com_escalonador(|e| {
        let ocupacao = e.cota_cheia(identidade, cota);
        let cutucar = match ocupacao {
            Some(o) if o.mortos_por_recolher > 0 => e.chamar_o_coletor(),
            _ => 0,
        };
        (ocupacao, cutucar)
    });
    crate::nucleos::cutucar(cutucar);
    ocupacao
}

/// A autoridade de um processo vivo — um fio que hospeda um programa,
/// lançado ou bifurcado. `None` para um fio do kernel, ou um que acabou:
/// só um processo é alvo de `process.isolate`.
pub fn autoridade_do_processo(id: u64) -> Option<crate::autorizacao::Autoridade> {
    com_escalonador(|e| {
        e.fios
            .iter()
            .flatten()
            .find(|f| {
                f.id.numero() == id && f.nome == NOME_DO_PROCESSO && f.estado != Estado::Terminado
            })
            .map(|f| f.autoridade)
    })
}

/// A identidade da cota de um processo vivo — a do nascimento, a da
/// COTA-SOMA (ver [`QuemChama::identidade`]): o titular do pedido nativo
/// dele no teto de quem não tem papel (`contrapressao::teto_sem_papel`).
/// `None` para um fio do kernel, ou um que acabou.
pub fn identidade_do_processo(id: u64) -> Option<IdentidadeDaCota> {
    com_escalonador(|e| {
        e.fios
            .iter()
            .flatten()
            .find(|f| {
                f.id.numero() == id && f.nome == NOME_DO_PROCESSO && f.estado != Estado::Terminado
            })
            .map(|f| f.identidade)
    })
}

/// A autoridade e o programa de um processo vivo — ver
/// [`autoridade_do_processo`]. `None` para um fio do kernel, ou um que
/// acabou.
pub fn processo(id: u64) -> Option<(crate::autorizacao::Autoridade, crate::autorizacao::Programa)> {
    com_escalonador(|e| {
        e.fios
            .iter()
            .flatten()
            .find(|f| {
                f.id.numero() == id && f.nome == NOME_DO_PROCESSO && f.estado != Estado::Terminado
            })
            .map(|f| (f.autoridade, f.programa))
    })
}

/// O fio `id` existe e não terminou?
pub fn vivo(id: u64) -> bool {
    com_escalonador(|e| {
        e.fios
            .iter()
            .flatten()
            .any(|f| f.id.numero() == id && f.estado != Estado::Terminado)
    })
}

/// O fio `id` acabou, ou vai acabar: saiu, morreu ou já foi recolhido —
/// não está [`vivo`] —, ou tem o fim pedido e ainda não chegou a um ponto
/// seguro (ver [`pedir_termino`]).
///
/// É a pergunta de quem decide de novo o pedido de um processo — a
/// reconfirmação de um comando que um processo pediu, as perguntas sobre
/// quem pede outro processo, no gate e na última palavra do `fork` e do
/// `user.run`, e a decisão de novo do `exec` no ponto sem volta (ver
/// `autorizacao::reconfirmar`, `autorizacao::permitir_processo` e
/// `autorizacao::DecisaoDoProcesso::reconfirmar_com_o_codigo`): o pedido de
/// quem foi encerrado não conclui, e a recusa diz que ele foi encerrado
/// (`contencao::PROCESSO_ENCERRADO`). O `process.terminate` isola antes de
/// pedir o fim, e o gate
/// recusa o isolado; mas o isolamento de quem morreu sai na poda, e o teto
/// de isolados pode nem tê-lo deixado entrar (ver
/// `contencao::encerrar_processo`) — esta pergunta não depende dele. Um fio
/// que não hospeda processo — o executor, a suíte — responde pela vida
/// dele: quem pergunta só pergunta por quem pede.
///
/// # Um número que o escalonador nunca deu
///
/// Fora da suíte, quem pergunta tem o número de um fio que existiu: o
/// pedido de um processo vem do fio dele (`tomar_pedido`,
/// [`pedido_em_curso`]), e quem bifurca é o fio de agora. Um número que
/// nunca foi dado não é de ninguém vivo, e a resposta é a de quem acabou:
/// a recusa. Na suíte, é o processo de mentira — ela pede como um processo
/// pelo número de um fio que não existe, acima de todos os que o
/// escalonador deu, para conferir uma decisão sem lançar um programa —, e
/// só ali a resposta é a de um processo vivo: o resto da decisão é o de
/// sempre. Os números só crescem, e um dado nunca volta a outro fio.
pub fn encerrado(id: u64) -> bool {
    #[cfg(feature = "modo-teste")]
    if id >= PROXIMO_ID.load(Ordering::Relaxed) {
        return false;
    }
    com_escalonador(|e| {
        !e.fios
            .iter()
            .flatten()
            .any(|f| f.id.numero() == id && f.estado != Estado::Terminado && !f.terminar)
    })
}

/// Os ids dos fios que existem e não terminaram — os que [`vivo`] diria
/// vivos —, escritos em `destino`; devolve quantos. Uma tomada da trava do
/// escalonador para todos: é a fotografia com que [`crate::eventos`]
/// confere os ouvintes de uma varredura inteira, em vez de uma pergunta — e
/// uma tomada — por canal.
pub fn ids_vivos(destino: &mut [u64; MAX_FIOS]) -> usize {
    com_escalonador(|e| {
        let mut quantos = 0;
        for fio in e.fios.iter().flatten() {
            if fio.estado != Estado::Terminado {
                destino[quantos] = fio.id.numero();
                quantos += 1;
            }
        }
        quantos
    })
}

/// O fio atual não pode continuar de onde estava?
///
/// Vale para os dois motivos que existem hoje — ele terminou, ou está
/// esperando um filho — e é a pergunta que o backend de arquitetura faz
/// depois de cada chamada de sistema. Uma pergunta só porque a resposta leva
/// ao mesmo lugar: parar de rodar. O que difere é se ele volta.
pub fn atual_parado() -> bool {
    com_escalonador(|e| {
        e.fio_atual()
            .is_some_and(|f| f.estado == Estado::Terminado || f.estado == Estado::Esperando)
    })
}

/// Marca o fio atual como encerrado, sem trocar de contexto.
///
/// Separado de [`terminar`] por causa do ARM. Lá, encerrar de dentro de um
/// handler de exceção — que é onde uma chamada de sistema roda — não pode
/// passar por `ceder`: `ceder` emite um `svc`, e um `svc` de dentro de um
/// handler aninha uma exceção sobre a outra. O quadro aninhado fica numa
/// profundidade da pilha de exceção que não sobrevive a uma troca de fio.
///
/// Então quem roda num handler marca aqui e deixa o próprio handler fazer a
/// troca, sobre o quadro que ele já tem em mãos.
pub fn marcar_terminado(saida: Option<i64>) {
    marcar_terminado_com(saida, None);
}

/// [`marcar_terminado`] de um processo morto por uma falha — sem código de
/// saída —, com a morte que a auditoria registra, se é uma selecionada
/// ([`crate::traps::MorteSelecionada`], a AUD-FALHA). Chamada do tratador
/// da exceção: só guarda a morte no fio, na mesma seção crítica que o
/// marca; o registro, o coletor o grava ([`Fio::morte`]).
pub fn marcar_morto_por_falha(morte: Option<crate::traps::MorteSelecionada>) {
    marcar_terminado_com(None, morte);
}

/// O corpo de [`marcar_terminado`] e de [`marcar_morto_por_falha`].
fn marcar_terminado_com(saida: Option<i64>, morte: Option<crate::traps::MorteSelecionada>) {
    let ociosos = com_escalonador(|e| {
        let pai = match e.fio_atual_mut() {
            Some(fio) => {
                fio.estado = Estado::Terminado;
                fio.saida = saida;
                fio.morte = morte;
                // Um pedido de término que não chegou a um ponto seguro —
                // o processo saiu, ou morreu de falha, antes — acaba aqui:
                // morto não espera mais nada, e o contador dos pendentes
                // volta a dizer só o que falta.
                if core::mem::take(&mut fio.terminar) {
                    TERMINOS_PENDENTES.fetch_sub(1, Ordering::Relaxed);
                }
                fio.pai
            }
            None => return 0,
        };

        // Acordar o pai é a outra metade de terminar, e ela mora aqui pela
        // mesma razão que o código de saída: quem acaba de morrer é o único
        // que sabe, no mesmo instante, que há o que colher.
        //
        // Feito fora daqui — por exemplo no coletor, uma volta depois — a
        // espera ganharia a latência de um tique do timer sem precisar, e
        // ganharia também uma janela: entre o filho sair e o pai acordar,
        // uma segunda saída poderia sobrescrever o que o pai ia ler.
        //
        // Acordamos **sem** conferir por qual filho ele espera. O pai volta,
        // pergunta de novo, e se o filho que saiu não era o dele ele volta a
        // esperar. Uma volta perdida é mais barata que guardar em cada fio o
        // id que ele aguarda — um campo que só poderia divergir do que a
        // chamada de sistema realmente pediu.
        let Some(pai) = pai else { return 0 };
        for fio in e.fios.iter_mut().flatten() {
            if fio.id == pai && fio.estado == Estado::Esperando {
                fio.estado = Estado::Pronto;
                return e.nucleos_ociosos();
            }
        }
        0
    });
    crate::nucleos::cutucar(ociosos);
}

/// Quantos processos têm um término pedido e ainda não chegaram a um ponto
/// seguro. É a pergunta barata de [`terminar_se_pedido`]: com zero — o caso
/// de quase todo tique —, nem a trava do escalonador é tomada.
static TERMINOS_PENDENTES: AtomicUsize = AtomicUsize::new(0);

/// Quantos processos morreram por um término pedido, desde o boot.
static TERMINADOS: AtomicU64 = AtomicU64::new(0);

/// Pede o fim do processo `id`: ele morre no próximo ponto seguro — ver
/// [`Fio::terminar`] e [`terminar_se_pedido`]. Devolve o estado em que ele
/// estava; `Err` se `id` não é um processo vivo.
///
/// Um processo que espera — um filho, um evento, a resposta de um pedido —
/// volta a circular agora: é na volta da chamada que ele encontra o pedido.
/// Um que ainda nasce (`spawning`) tem a marca na vaga reservada, e o
/// nascimento a leva ao fio definitivo, sob a mesma trava — ou a desconta,
/// se a vaga volta sem ele nascer (ver [`nascer`]). Pedir de novo não muda
/// nada. Os filhos dele seguem: o término é de um processo, e não da árvore.
///
/// Só pela contenção, que isola antes — o `xtask` confere.
pub fn pedir_termino(id: u64) -> Result<&'static str, &'static str> {
    let (estado, ociosos) = com_escalonador(|e| -> Result<_, &'static str> {
        let fio = e
            .fios
            .iter_mut()
            .flatten()
            .find(|f| {
                f.id.numero() == id && f.nome == NOME_DO_PROCESSO && f.estado != Estado::Terminado
            })
            .ok_or("processo inexistente")?;
        let estado = match fio.estado {
            Estado::Reservado => "spawning",
            Estado::Pronto => "ready",
            Estado::Rodando => "running",
            Estado::Esperando => "waiting",
            Estado::Terminado => "zombie",
        };
        if !fio.terminar {
            fio.terminar = true;
            TERMINOS_PENDENTES.fetch_add(1, Ordering::Relaxed);
        }
        if fio.estado == Estado::Esperando {
            fio.estado = Estado::Pronto;
            return Ok((estado, e.nucleos_ociosos()));
        }
        Ok((estado, 0))
    })?;
    crate::nucleos::cutucar(ociosos);
    Ok(estado)
}

/// Se o fio atual tem um término pedido, ele termina aqui: marcado como
/// encerrado, sem código de saída — o pai colhe um morto, como o de uma
/// falha —, e quem chama tira-o de circulação como tira um que saiu.
/// Devolve se terminou.
///
/// Só nos pontos seguros: a entrada e a volta de uma chamada de sistema, e
/// uma interrupção vinda do anel do usuário. Em qualquer um deles o fio não
/// segura trava nenhuma do kernel.
pub fn terminar_se_pedido() -> bool {
    if TERMINOS_PENDENTES.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let pedido = com_escalonador(|e| {
        e.fio_atual()
            .filter(|f| f.terminar && f.estado != Estado::Terminado)
            .map(|f| f.id.numero())
    });
    let Some(id) = pedido else {
        return false;
    };
    marcar_terminado(None);
    TERMINADOS.fetch_add(1, Ordering::Relaxed);
    crate::log_info!("usuario", "processo {} encerrado pelo termino pedido", id);
    true
}

/// `(pedidos ainda pendentes, processos terminados por pedido)`.
pub fn terminos() -> (usize, u64) {
    (
        TERMINOS_PENDENTES.load(Ordering::Relaxed),
        TERMINADOS.load(Ordering::Relaxed),
    )
}

/// Encerra o fio atual. Nunca retorna.
///
/// A pilha do fio **não** é liberada aqui, e não poderia ser: estamos
/// executando em cima dela. Ela sobrevive até o coletor recolher o fio
/// ([`recolher_terminados`]), que é quando o `Drop` finalmente roda — e só
/// então a vaga volta a ser escolhível.
///
/// Sem consumidor de produção hoje pelo mesmo motivo de [`criar`]: o único fio
/// que existe é o do próprio kernel, e ele não termina.
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
pub fn terminar() -> ! {
    // Sem código de saída: um fio do kernel que chega ao fim não saiu por
    // `sair`, e não há número a guardar. Inventar zero diria a quem
    // perguntasse que ele terminou bem — e ninguém pergunta, porque um fio
    // do kernel não tem pai.
    marcar_terminado(None);
    descansar()
}

/// Cede a CPU para sempre. Nunca retorna.
///
/// É a cauda de [`terminar`], separada porque o caminho da chamada de sistema
/// `sair` precisa dela sem a marcação — o handler já marcou.
pub fn descansar() -> ! {
    loop {
        crate::arch::ceder_cpu();
        // Se voltarmos aqui é porque não havia outro fio pronto. Dormir em vez
        // de girar: a próxima interrupção pode trazer alguém.
        //
        // `dormir_parado`, e não `esperar_interrupcao`: este caminho é
        // alcançado de dentro de uma chamada de sistema, e no x86 o
        // `syscall` chega com as interrupções mascaradas. A outra função se
        // recusa a dormir mascarada e gira — e girar aqui é girar para
        // sempre, porque não há outro fio para religá-las.
        crate::arch::dormir_parado();
    }
}

/// Contabiliza um tique do timer e decide se é hora de preemptar.
///
/// Chamada de dentro do handler do timer, antes de ele retornar.
pub fn tique() -> bool {
    if CONGELADO.load(Ordering::SeqCst) {
        return false;
    }

    if !LIGADO.load(Ordering::Acquire) {
        return false;
    }

    // Sem a trava do escalonador — ver `QUANTUM`. Estamos no handler do timer
    // deste núcleo, com as interrupções mascaradas: ninguém mais toca neste
    // quantum agora.
    let quantum = &QUANTUM[nucleo()];
    let restante = quantum.load(Ordering::Relaxed).saturating_sub(1);
    // Recarregamos aqui, e não só quando a troca acontece. Se deixássemos
    // para lá, um quantum vencido sem outro fio pronto ficaria em zero para
    // sempre: o timer pediria uma troca a cada tique, e o contador de
    // vencimentos passaria a medir tiques, não fatias.
    let venceu = restante == 0;
    quantum.store(
        if venceu { QUANTUM_EM_TIQUES } else { restante },
        Ordering::Relaxed,
    );

    if venceu {
        QUANTUNS_VENCIDOS.fetch_add(1, Ordering::Relaxed);
    }
    venceu
}

// ---------------------------------------------------------------------------
// Visibilidade para o agente
// ---------------------------------------------------------------------------

/// Uma linha de `threads.list`.
#[derive(Clone, Copy)]
pub struct Inscricao {
    pub id: u64,
    pub nome: &'static str,
    pub estado: &'static str,
    pub escalonamentos: u64,
    /// O núcleo em que ele está agora, se algum.
    pub nucleo: Option<usize>,
    /// O único núcleo em que ele pode rodar, se é fixo.
    pub fixo: Option<usize>,
}

pub fn com_inscricoes<F: FnMut(Inscricao)>(mut f: F) {
    let instantaneo = com_escalonador(|e| {
        let mut saida = [None; MAX_FIOS];
        for i in 0..MAX_FIOS {
            // O zumbi é conferido aqui, e não deduzido do estado, porque ele
            // não é um estado: é um terminado que ainda tem quem pergunte por
            // ele. Para um agente a diferença é toda — `done` some na próxima
            // volta do coletor, `zombie` fica até alguém colher, e uma lista
            // cheia de `zombie` é um processo que bifurca e não espera.
            let zumbi = e.e_zumbi(i);
            let Some(fio) = e.fios[i].as_ref() else {
                continue;
            };
            saida[i] = Some(Inscricao {
                id: fio.id.numero(),
                nome: fio.nome,
                estado: match fio.estado {
                    Estado::Reservado => "spawning",
                    Estado::Pronto => "ready",
                    Estado::Rodando => "running",
                    Estado::Esperando => "waiting",
                    Estado::Terminado if zumbi => "zombie",
                    Estado::Terminado => "done",
                },
                escalonamentos: fio.escalonamentos,
                nucleo: fio.na_cpu,
                fixo: fio.fixo,
            });
        }
        saida
    });

    for inscricao in instantaneo.into_iter().flatten() {
        f(inscricao);
    }
}

/// Uma linha de `process.list`: um fio que hospeda um programa.
#[derive(Clone, Copy)]
pub struct Processo {
    pub id: u64,
    /// Quem bifurcou para criá-lo, se alguém bifurcou.
    pub pai: Option<u64>,
    pub estado: &'static str,
    /// Com que autoridade ele age: a de quem o lançou.
    pub autoridade: crate::autorizacao::Autoridade,
    /// O que ele executa — o manifesto, o resumo, o editor.
    pub programa: crate::autorizacao::Programa,
    pub escalonamentos: u64,
    pub nucleo: Option<usize>,
    /// Quantos descritores ele tem abertos.
    pub descritores: usize,
}

/// Chama `f` com cada processo, vivo ou zumbi, de um retrato tirado de uma
/// vez sob a trava do escalonador. O papel de cada um, e se está contido,
/// quem chama pergunta depois, fora da trava: as duas perguntas tomam as
/// travas do registro e da política.
///
/// # Por que um vetor reservado antes, e não um arranjo na pilha
///
/// Porque um [`Processo`] leva o programa inteiro — o manifesto, o resumo,
/// o editor —, e um arranjo de [`MAX_FIOS`] deles passa de 20 KiB: mais que
/// a pilha de um fio do kernel. Medido: a primeira versão deste retrato
/// estourou a pilha do fio da suíte, com a trava do escalonador na mão, e
/// a máquina caiu numa falha dupla. O vetor é reservado fora da trava, do
/// tamanho da tabela, e sob ela só recebe — nada se aloca lá dentro.
pub fn com_processos<F: FnMut(Processo)>(mut f: F) {
    let mut instantaneo = alloc::vec::Vec::with_capacity(MAX_FIOS);
    com_escalonador(|e| {
        for i in 0..MAX_FIOS {
            let zumbi = e.e_zumbi(i);
            let Some(fio) = e.fios[i].as_ref() else {
                continue;
            };
            // Só quem hospeda um programa, e só o vivo e o zumbi: o
            // terminado que ninguém espera some na passada do coletor. Até
            // lá ele conta na cota do titular (a alternativa 1 da 14.1), sem
            // aparecer aqui.
            if fio.nome != NOME_DO_PROCESSO || (fio.estado == Estado::Terminado && !zumbi) {
                continue;
            }
            instantaneo.push(Processo {
                id: fio.id.numero(),
                pai: fio.pai.map(IdFio::numero),
                estado: match fio.estado {
                    Estado::Reservado => "spawning",
                    Estado::Pronto => "ready",
                    Estado::Rodando => "running",
                    Estado::Esperando => "waiting",
                    Estado::Terminado => "zombie",
                },
                autoridade: fio.autoridade,
                programa: fio.programa,
                escalonamentos: fio.escalonamentos,
                nucleo: fio.na_cpu,
                descritores: fio.descritores.abertos(),
            });
        }
    });

    for processo in instantaneo {
        f(processo);
    }
}

/// Quantos quanta já venceram, sem a trava do escalonador: é o que a suíte
/// lê enquanto ela mesma segura a trava — ver
/// [`com_a_trava_do_escalonador_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn quantuns_vencidos() -> u64 {
    QUANTUNS_VENCIDOS.load(Ordering::Relaxed)
}

/// Roda `f` segurando a trava do escalonador, com as interrupções
/// mascaradas. Só para a suíte: é como ela prova que o tique não depende
/// dessa trava.
#[cfg(feature = "modo-teste")]
pub fn com_a_trava_do_escalonador_de_teste<R>(f: impl FnOnce() -> R) -> R {
    com_escalonador(|_| f())
}

/// `(fios vivos, trocas de contexto, quanta vencidos)`.
pub fn estatisticas() -> (usize, u64, u64) {
    let vivos = com_escalonador(|e| {
        e.fios
            .iter()
            .filter(|f| matches!(f, Some(fio) if fio.estado != Estado::Terminado))
            .count()
    });
    (
        vivos,
        TROCAS.load(Ordering::Relaxed),
        QUANTUNS_VENCIDOS.load(Ordering::Relaxed),
    )
}

/// Destrava o escalonador à força, para uso exclusivo do caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe { ESCALONADOR.force_unlock() };
}
