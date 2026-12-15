//! O ponto único de decisão.
//!
//! # A cadeia
//!
//! ```text
//! identidade → sessão → papel → permissão → operação
//! ```
//!
//! Cada pedido que chega a uma operação protegida passa por aqui, e só por
//! aqui:
//!
//! - os comandos do canal do agente, pela serial e pelas portas
//!   ([`crate::agent`]), e os do interpretador, digitados pela pessoa ou
//!   confirmados por um agente no Terminal ([`crate::interpretador`]): os
//!   dois pedem [`autorizar`], e só o [`Autorizado`] que ela devolve chama o
//!   handler. Não há outro caminho até um handler — o `xtask` confere que a
//!   chamada `(…handler)(` só existe neste arquivo;
//! - as chamadas de sistema de um processo lançado por um agente — abrir um
//!   arquivo, executar um programa —, por [`autorizar_processo`], com a
//!   autoridade de quem o lançou;
//! - o aperto de mão das portas, pelo limite de [`permitir_aperto`];
//! - as operações administrativas, que conferem a prova e então pedem
//!   [`decidir_administracao`] com o papel do administrador.
//!
//! # Tudo vai para a auditoria
//!
//! Permitido ou não. Cada decisão vira um registro na cadeia: quem (sessão,
//! agente, chave, papel), o quê (método e recurso), o código, o BLAKE2s dos
//! parâmetros e um detalhe. Ver [`politica::auditoria`].
//!
//! # O sistema decide como os outros
//!
//! A autoridade local — os processos do sistema: o servidor de janelas, o
//! Terminal — é a máxima, e passa pela mesma conta: o papel dela é o da linha `local` da
//! política, o `sistema`, que enumera cada permissão e o alcance de cada uma.
//! Não há `ALLOW` por ser sistema. A única exceção é o boot do próprio
//! kernel, que carrega a chave, o registro e a política antes de haver o que
//! decidir — ver [`crate::identidade::carregar`] e [`carregar`] —, e esse
//! caminho não é alcançável por processo, agente, console, serial ou
//! pseudo-terminal: o `xtask` confere quem chama cada um.
//!
//! # Sem política no disco
//!
//! Se falta, ou não se lê, vale a de emergência, embutida
//! ([`politica::Politica::emergencia`]): o mesmo `sistema`, com as mesmas
//! permissões enumeradas, para a serial e a autoridade local, e o mesmo
//! `administrador`. Os outros papéis não estão nela: um agente de papel
//! `operador` ou `observador` é recusado; um de papel `sistema` continua o
//! que era — ninguém ganha nem perde papel na emergência.

use alloc::borrow::Cow;
use alloc::string::{String, ToString};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::trava::Mutex;
use politica::auditoria::{Cadeia, Evento, Titular, resumo_dos_parametros};
use politica::taxa::{Balde, Janela};
use politica::{Codigo, Permissao, Politica};

use crate::agent::json::{Json, JsonWriter};
use alloc::vec::Vec;

use crate::agent::registry::{Acesso, Command, Mais, Plano};

// Onde a política mora no disco: na configuração medida (R13-I4); os
// bytes vêm da instantânea do boot — ver [`crate::configuracao`].
// O caminho sai pelo `Arquivo::caminho` (R13-I4, o B5 (c) do lote 1).

/// Quantos registros a auditoria guarda na memória. Os que saem pela ponta
/// deixam o elo como âncora — ver [`politica::auditoria`].
pub const CAPACIDADE_DA_AUDITORIA: usize = 1024;

/// A sessão que a auditoria atribui à autoridade local — a pessoa na frente
/// da máquina e os processos do sistema: ela não é uma sessão do canal.
pub const SESSAO_DA_PESSOA: u8 = u8::MAX;

static POLITICA: Mutex<Option<Politica>> = Mutex::new(None);
/// Se a política em vigor veio do disco, ou é a de emergência.
static DO_DISCO: AtomicBool = AtomicBool::new(false);
static AUDITORIA: Mutex<Option<Cadeia>> = Mutex::new(None);

/// O número do último registro da cadeia — ver [`ultimo_registro`].
static ULTIMO_REGISTRO: AtomicU64 = AtomicU64::new(0);

/// O número do último registro da cadeia, para quem só precisa saber se
/// ela cresceu: o despertador do tecido de segurança, que só lê — pelo
/// gate, com `audit.tail` — quando a cabeça passou da última leitura dele.
/// Um número, sem conteúdo nenhum, e que não decide nada.
pub fn ultimo_registro() -> u64 {
    ULTIMO_REGISTRO.load(Ordering::Acquire)
}

/// Quantos principais têm balde ao mesmo tempo. Os agentes do registro e a
/// serial cabem com folga; passando disso, sai o balde usado há mais tempo.
const BALDES: usize = 16;

/// O balde de um principal.
///
/// # Por que do principal, e não da vaga de sessão
///
/// Era um por vaga de sessão, com a chave de quem o ocupava: uma chave nova
/// na porta ganhava um balde novo, cheio. Com programas pedindo pela
/// interface nativa, isso virava uma bomba de encher baldes: o processo de
/// um agente que já desconectou pede com a chave dele, pela vaga onde agora
/// está outro agente, e cada pedido trocava o dono — e enchia o balde — dos
/// dois. Do principal, um agente e os processos que ele lançou gastam do
/// mesmo balde, onde quer que estejam; e a mesma chave que reconecta, em
/// qualquer porta, continua com o que tinha.
#[derive(Clone, Copy)]
struct BaldeDe {
    dono: Principal,
    balde: Balde,
    /// Pedidos recusados por taxa desde o último registro de taxa: a
    /// auditoria grava o primeiro e soma os seguintes, para uma enxurrada
    /// não empurrar para fora do anel o que importa.
    suprimidos: u64,
    /// Quando foi usado pela última vez — para saber quem sai.
    uso_ms: u64,
}

/// O principal que pede: de quem é um balde da taxa, e de quem é a conta
/// no caminho da auditoria — ver [`crate::oleoduto`].
///
/// Uma pessoa e o sistema não têm taxa no que pedem por si — ninguém digita
/// na velocidade de uma máquina, e o sistema não pede pelo canal. Mas um
/// **programa** por eles pede na velocidade de uma máquina, e cada decisão
/// vai para a auditoria e para o journal: o processo de uma pessoa gasta o
/// balde da sessão dela, e o do sistema, o do sistema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Principal {
    /// A chave do agente, ou `None` para a serial.
    Chave(Option<[u8; 32]>),
    /// Os processos lançados na sessão desta pessoa.
    Pessoa([u8; 8]),
    /// Os processos lançados pelo sistema.
    Sistema,
    /// Um serviço — o tecido de segurança, o serviço de hora: o balde é de
    /// cada um, e não o do sistema, nem um só para os dois. Um serviço que
    /// pede demais não gasta a ficha do outro.
    Servico(Servico),
    /// Outro dispositivo, pela relação: o balde é da relação, com a taxa do
    /// papel dela — duas relações do mesmo par não gastam a ficha uma da
    /// outra.
    Relacao([u8; 16]),
}

impl Principal {
    /// Como `security.metrics` o escreve: o agente e a pessoa pelos
    /// primeiros bytes da chave e da sessão, como o firewall os escreve.
    pub fn texto(&self) -> String {
        match self {
            Principal::Chave(None) => String::from("serial"),
            Principal::Chave(Some(k)) => {
                alloc::format!("agent:{:02x}{:02x}{:02x}{:02x}", k[0], k[1], k[2], k[3])
            }
            Principal::Pessoa(s) => {
                alloc::format!("person:{:02x}{:02x}{:02x}{:02x}", s[0], s[1], s[2], s[3])
            }
            Principal::Sistema => String::from("system"),
            Principal::Servico(s) => alloc::format!("service:{}", s.nome()),
            Principal::Relacao(r) => {
                alloc::format!("relation:{:02x}{:02x}{:02x}{:02x}", r[0], r[1], r[2], r[3])
            }
        }
    }
}

struct Taxas {
    baldes: [Option<BaldeDe>; BALDES],
    /// A janela de apertos de cada sessão cifrada — as portas e as vagas
    /// do canal TCP —, e quantos ela recusou desde o último que passou.
    janelas: [Janela; crate::sessoes::CIFRADAS],
    apertos_suprimidos: [u64; crate::sessoes::CIFRADAS],
    /// A janela de apertos de cada vaga do enlace — o mesmo limite da
    /// política, outra conta: os apertos de outro Duke não gastam os do
    /// agente.
    janelas_do_enlace: [Janela; crate::rede::canal::VAGAS_DO_ENLACE as usize],
    apertos_do_enlace_suprimidos: [u64; crate::rede::canal::VAGAS_DO_ENLACE as usize],
}

static TAXAS: Mutex<Taxas> = Mutex::new(Taxas {
    baldes: [None; BALDES],
    janelas: [Janela::NOVA; crate::sessoes::CIFRADAS],
    apertos_suprimidos: [0; crate::sessoes::CIFRADAS],
    janelas_do_enlace: [Janela::NOVA; crate::rede::canal::VAGAS_DO_ENLACE as usize],
    apertos_do_enlace_suprimidos: [0; crate::rede::canal::VAGAS_DO_ENLACE as usize],
});

/// O que roda num fio, para o gate: código do kernel, ou a imagem de um
/// programa com o manifesto dela — ver `politica::manifesto`.
///
/// A autoridade diz **por quem** um processo age; o programa diz **o que**
/// ele pode exercer dessa autoridade. A permissão efetiva de um processo é a
/// interseção do papel de quem o lançou com o manifesto: as duas perguntas
/// são feitas no mesmo ponto de decisão, e uma recusa de qualquer uma é
/// recusa.
///
/// `Copy`, como a autoridade, e pelo mesmo motivo: vai dentro de cada fio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Programa {
    /// Um fio do kernel: não há imagem a atenuar, e quem decide é só a
    /// autoridade.
    Kernel,
    /// Um processo que ainda não carregou a imagem — o fio que o
    /// lançamento (`usuario::lancar_por`) cria, antes de carregar o
    /// executável. Não exerce nada.
    SemImagem,
    /// A imagem que o processo executa: o manifesto dela, se tem um — sem
    /// manifesto, não exerce nada —, o resumo BLAKE2s do executável, e,
    /// para o código de fora da imagem, a chave do editor que o selou —
    /// ver [`crate::usuario::codigo`]. Com editor, cada pedido do processo
    /// pergunta de novo se o papel de quem o lançou confia nele.
    Imagem {
        manifesto: Option<politica::manifesto::Manifesto>,
        resumo: [u8; 32],
        editor: Option<[u8; 32]>,
    },
}

/// Como a auditoria diz que foi um processo: o fio e o programa.
fn pelo_processo(fio: u64, programa: &Programa) -> String {
    alloc::format!("pelo processo {fio} ({})", programa.descricao())
}

impl Programa {
    /// Se o programa declara `p`. Para um fio do kernel, sempre: o que o
    /// limita é a autoridade.
    pub fn permite(&self, p: Permissao) -> bool {
        match self {
            Programa::Kernel => true,
            Programa::SemImagem => false,
            Programa::Imagem { manifesto, .. } => manifesto.is_some_and(|m| m.permite.contem(p)),
        }
    }

    /// Como a auditoria o nomeia: o nome declarado e o começo do resumo da
    /// imagem — o nome é o que o programa diz ser, e o resumo é o que ele é
    /// —, e, se veio de fora da imagem, quem o selou.
    ///
    /// O começo do resumo tem 16 dígitos hexadecimais, 64 bits
    /// ([`politica::auditoria::DIGITOS_DO_RESUMO`]): com 8, dois executáveis
    /// com o mesmo nome, o mesmo editor e os mesmos quatro primeiros bytes
    /// do resumo tinham a mesma descrição — o A9-RESUMO. As de 8 que o
    /// journal guarda continuam legíveis: quem lê uma descrição reconhece as
    /// duas larguras.
    pub fn descricao(&self) -> String {
        match self {
            Programa::Kernel => String::from("kernel"),
            Programa::SemImagem => String::from("sem imagem"),
            Programa::Imagem {
                manifesto,
                resumo,
                editor,
            } => {
                let nome = manifesto.as_ref().map_or("sem manifesto", |m| m.nome());
                let mut d =
                    alloc::format!("{nome} {}", politica::auditoria::comeco_do_resumo(resumo));
                // A chave que o registro não tem: o nome reservado, que
                // nenhum editor do registro usa — ver
                // `sigilo::registro::EDITOR_DESCONHECIDO`.
                if let Some(chave) = editor {
                    let quem = crate::identidade::editor(chave)
                        .unwrap_or_else(|| String::from(sigilo::registro::EDITOR_DESCONHECIDO));
                    d.push_str(" de ");
                    d.push_str(&quem);
                }
                d
            }
        }
    }
}

/// Se o papel `papel` confia no editor de código de chave `chave`: o nome
/// do editor, ou o que falta — o editor fora do registro, ou o papel que
/// não confia nele —, com o motivo da auditoria.
///
/// A pergunta que o kernel faz antes de carregar código de fora da imagem
/// e, de novo, a cada pedido do processo que ele virou: o papel é o de
/// agora, procurado por quem chama, e a política também — a confiança
/// tirada vale na hora, também para quem já está rodando.
pub fn confianca_no_editor(
    papel: Option<&str>,
    chave: &[u8; 32],
) -> Result<String, (politica::procedencia::Falta, String)> {
    use politica::procedencia::{Falta, nao_confiado};
    let Some(nome) = crate::identidade::editor(chave) else {
        let f = Falta::EditorDesconhecido;
        return Err((f, String::from(f.motivo())));
    };
    if com_politica(|p| p.confia(papel, &nome)) {
        Ok(nome)
    } else {
        Err((Falta::NaoConfiado, nao_confiado(&nome)))
    }
}

/// O motivo de recusar um pedido de `programa` com o papel `papel`, se o
/// programa veio de fora da imagem e o papel não confia mais no editor
/// dele. `None` para o código da imagem: a imagem não tem editor a
/// perguntar.
fn editor_sem_confianca(programa: &Programa, papel: Option<&str>) -> Option<String> {
    sem_confianca_no_editor(programa, papel).map(|(_, motivo)| motivo)
}

/// [`editor_sem_confianca`], com a falta: a mesma pergunta, para quem só
/// guarda o motivo sem o nome do editor — o [`politica::procedencia::Falta::motivo`]
/// —, como a reconfirmação ([`reconfirmar`]) e a resposta a quem pede outro
/// processo ([`permitir_processo`]).
fn sem_confianca_no_editor(
    programa: &Programa,
    papel: Option<&str>,
) -> Option<(politica::procedencia::Falta, String)> {
    let Programa::Imagem {
        editor: Some(chave),
        ..
    } = programa
    else {
        return None;
    };
    confianca_no_editor(papel, chave).err()
}

/// Com que autoridade algo roda.
///
/// `Copy`, sem nada no heap: ela vai dentro de cada fio, e é copiada com a
/// trava do escalonador na mão — ver `crate::fios`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Autoridade {
    /// A autoridade local: um processo lançado pelo sistema — o servidor de
    /// janelas, o Terminal. É a máxima, e **não** é um passe livre: decide
    /// pela política como as outras, com o papel da linha `local` — o
    /// `sistema`, que enumera o que pode —, e vai para a auditoria.
    Sistema,
    /// Uma sessão do canal, e o que ela lançou: a serial (`chave` vazia) ou
    /// uma porta, com a chave de quem provou o aperto. O papel não é
    /// guardado, nem o nome: são procurados a cada decisão, para que uma
    /// revogação ou uma troca de papel valham na hora — também para o
    /// processo já lançado.
    Sessao { sessao: u8, chave: Option<[u8; 32]> },
    /// Uma pessoa, pela sessão que ela abriu num console, e o que ela
    /// lançou. Como a de um agente, o papel é procurado a cada decisão: a
    /// sessão que acaba — a pessoa sai, é revogada, o console fecha — leva
    /// junto a autoridade dos processos que ela lançou.
    Pessoa { sessao: crate::pessoas::IdSessao },
    /// Um serviço do sistema com identidade própria — o tecido de segurança
    /// (ver `docs/SEGURANCA.md`). Decide pelo papel que a linha `servico`
    /// da política lhe dá, procurado a cada decisão, e por nada mais: não é
    /// o `sistema`, não tem credencial, não tem prova, e sem a linha não
    /// tem papel. Só o fio do serviço age com ela — o `xtask` confere quem
    /// a escreve.
    Servico(Servico),
    /// Outro dispositivo, pela relação — o que chega pelo enlace e a malha
    /// executa por ele. Decide pelo papel da relação, pelo da pessoa dela e
    /// pelo teto `remoto`, todos procurados a cada decisão: a relação
    /// revogada, a pessoa que saiu do registro ou a linha `remoto` tirada
    /// valem na hora. A época é a do boot da origem — a janela de nonces
    /// é dela. Não é um agente, não é a pessoa: nasce só da decisão sobre
    /// um `Chamador::Remoto`, que só o respondedor do enlace monta — o
    /// `xtask` confere.
    Remoto {
        dispositivo: [u8; 32],
        relacao: [u8; 16],
        epoca: [u8; 8],
    },
}

/// Um serviço do sistema com identidade própria: um nome do vocabulário
/// fechado da política — ver `politica::arquivo::SERVICOS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Servico {
    /// O tecido nativo de segurança.
    Nsf,
    /// O serviço de hora: apresenta ao kernel a evidência das fontes de
    /// hora do registro — `time.request` e `time.sync` —, com o papel que a
    /// linha `servico hora` lhe dá. Não escolhe a hora, e não é o sistema.
    Hora,
    /// O serviço de enlace: leva ao par os pedidos que o gate já decidiu —
    /// `net.connect`, `net.send`, `net.recv` —, com o papel que a linha
    /// `servico enlace` lhe dá. Não decide entrega nenhuma.
    Enlace,
}

impl Servico {
    /// O nome, como a linha `servico` e a auditoria o escrevem.
    pub const fn nome(self) -> &'static str {
        match self {
            Servico::Nsf => "nsf",
            Servico::Hora => "hora",
            Servico::Enlace => "enlace",
        }
    }
}

impl Autoridade {
    /// A menor que há: uma porta sem chave, que papel nenhum tem. Para um
    /// fio cuja origem não se lê — o que não deveria acontecer, e se
    /// acontecer, recusa tudo.
    pub const NENHUMA: Autoridade = Autoridade::Sessao {
        sessao: u8::MAX,
        chave: None,
    };

    /// O mesmo principal que `outra`, para a composição das janelas (a
    /// DT-1, a C1 (2)): dois agentes pela mesma chave — em portas
    /// diferentes —, a mesma sessão de pessoa, ou a mesma autoridade. Do
    /// lado seguro: o que não se iguala por isso é outro principal. Não
    /// decide nada que o gate decide: só quem pode mover uma janela por
    /// cima da que pede uma credencial.
    pub fn mesmo_principal(&self, outra: &Autoridade) -> bool {
        match (self, outra) {
            (
                Autoridade::Sessao { chave: Some(a), .. },
                Autoridade::Sessao { chave: Some(b), .. },
            ) => a == b,
            (a, b) => a == b,
        }
    }

    /// Como a barra escreve o dono de uma janela (a DT-1, a C1 (4)): o
    /// principal, pelo registro de agora — `sistema`, o nome do agente,
    /// `pessoa:<nome>`, `servico:<nome>`, `serial`, `remoto` —, e nunca um
    /// texto que a janela fornece. O de um agente vai com `agente:` na
    /// frente: o nome dele não tem `:` (a regra do registro), mas o registro
    /// aceita um agente chamado `sistema`, e a barra não o confunde com o
    /// sistema.
    pub fn rotulo_do_principal(&self) -> String {
        match *self {
            Autoridade::Sistema => "sistema".to_string(),
            Autoridade::Sessao {
                sessao: crate::agent::sessao::SERIAL,
                chave: None,
            } => "serial".to_string(),
            Autoridade::Sessao { chave: Some(k), .. } => alloc::format!(
                "agente:{}",
                crate::identidade::agente(&k).unwrap_or_else(|| "(revogado)".to_string())
            ),
            Autoridade::Sessao { chave: None, .. } => "anonimo".to_string(),
            Autoridade::Pessoa { sessao } => match crate::pessoas::sessao(sessao) {
                crate::pessoas::EstadoDaSessao::Ativa { nome, .. } => {
                    alloc::format!("pessoa:{nome}")
                }
                _ => "pessoa:(saiu)".to_string(),
            },
            Autoridade::Servico(s) => alloc::format!("servico:{}", s.nome()),
            Autoridade::Remoto { .. } => "remoto".to_string(),
        }
    }
}

/// O comando em execução num fio: com que autoridade, por que canal foi
/// pedido, e — num `message.send` — para quem a decisão resolveu o
/// destino.
///
/// # Por que o fio faz parte
///
/// Porque a pergunta que isto responde — "com que autoridade o comando
/// **deste** código está rodando?" — é de um fio só. Com todo comando
/// executado pelo fio do executor, a diferença não aparecia: só havia um
/// comando de cada vez, e só quem o executava perguntava. Com vários
/// núcleos, qualquer outro fio que perguntasse durante um comando — um
/// processo, um fio do kernel em outro núcleo — receberia a autoridade de
/// **outro** principal. A resposta só vale para quem executa; os outros
/// recebem [`Autoridade::NENHUMA`], que papel nenhum tem — o lado seguro de
/// uma pergunta feita no lugar errado.
///
/// # Por que uma vaga por fio, e não uma só
///
/// Era uma só, trocada e reposta por [`como_comando`], e funcionava porque
/// todo comando rodava no fio do executor. Um processo que pede um comando
/// pelo próprio fio — a interface nativa, `docs/INTERFACE.md` — roda em
/// qualquer núcleo, ao mesmo tempo que o executor: com uma vaga só, um
/// tomaria a do outro, e o primeiro perderia a autoridade no meio do
/// comando. Cada fio tem a sua, e um fio que executa um comando dentro de
/// outro guarda a anterior e a devolve no fim.
struct EmExecucao {
    fio: u64,
    autoridade: Autoridade,
    /// Quem pediu o comando — ver [`Pedinte`].
    pedinte: Pedinte,
    destino: Option<crate::mensagens::Destino>,
    /// A decisão do gate que autorizou o comando — ver [`Decidido`]. `None`
    /// para o kernel chamando um handler direto, na suíte.
    decidido: Option<Decidido>,
    /// O anexo do pedido: bytes que vieram fora do JSON — ver
    /// [`MAIOR_ANEXO`]. O handler que o usa o tira daqui.
    anexo: Vec<u8>,
    /// Se o comando pode suspender em vez de responder, e a espera que ele
    /// armou se suspendeu — ver [`suspender`].
    suspensao: Suspensao,
}

/// O que o comando em execução neste fio pode fazer em vez de responder.
///
/// Um comando suspenso não responde agora: quem despachou o pedido espera o
/// desfecho e o executa de novo, inteiro, pelo gate — ver
/// [`crate::rede::espera`]. Só o despachante sabe esperar sem prender os
/// outros, e por isso é ele quem permite: na primeira execução de um
/// pedido, e nunca na reexecução — a espera acabou, e o pedido responde com
/// o que houver. Um comando dentro de outro também não suspende.
enum Suspensao {
    /// O comando responde.
    Proibida,
    /// O comando pode suspender.
    Permitida,
    /// O comando suspendeu, com esta espera armada.
    Pedida(crate::rede::espera::Espera),
}

/// Quantas operações um lote do armazém leva, no máximo.
pub const MAIS_OPS_POR_LOTE: usize = 32;

/// O maior anexo de um pedido: o conteúdo binário que vai junto do JSON,
/// fora dele — de um processo pela chamada de sistema, de um agente pelo
/// canal. O que passa disso vai em pedaços, por um rascunho do armazém. O
/// mesmo número que os programas veem: um só, no protocolo.
pub const MAIOR_ANEXO: usize = protocolo::usuario::nativo::MAIOR_ANEXO;

/// A decisão que o gate tomou para o comando em execução: quem, como a
/// auditoria o gravou, o método e o número da decisão na cadeia.
///
/// Com ela o handler registra o que **fez** em nome do mesmo principal que
/// foi autorizado — ver [`auditar_execucao`] —, sem montar de novo quem
/// pediu: a autoridade não muda entre a decisão e a execução.
struct Decidido {
    quem: Quem,
    metodo: &'static str,
    decisao: u64,
    /// A permissão decidida — `None` numa operação por prova.
    permissao: Option<Permissao>,
    /// Os recursos decididos, crus, como o pedido os trouxe: o handler só
    /// muda o que está aqui — ver [`recurso_decidido`] —, e a reconfirmação
    /// decide de novo sobre eles — ver [`reconfirmar`].
    recursos: Vec<String>,
    /// O programa de quem pediu, se é um processo: o manifesto dele limita
    /// a reconfirmação como limitou a decisão.
    programa: Option<Programa>,
    /// O dispositivo de um pedido da malha a outro dispositivo, como a
    /// decisão de `fabric.remote` — ou de `fabric.accepted`, no fluxo que o
    /// par abriu — o resolveu — ver [`dispositivo_decidido`].
    remoto: Option<DispositivoDecidido>,
}

/// O dispositivo que a segunda decisão de um pedido a outro Duke resolveu,
/// no espaço da pessoa de quem pede: o handler leva o pedido a este, e não
/// resolve de novo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispositivoDecidido {
    /// `dispositivo:<nome>`, como o pedido o trouxe e a decisão o viu.
    pub recurso: String,
    pub chave: [u8; 32],
    pub relacao: [u8; 16],
    /// A permissão decidida sobre ele: `fabric.remote` — o enlace, o
    /// `stream.open` com `device` e o fluxo que a ponta daqui abriu — ou
    /// `fabric.accepted` — o fluxo que o par abriu e a ponta daqui aceitou
    /// (a HO-I1). A reconfirmação decide de novo a mesma; quem abre ou leva
    /// ao par confere que é `fabric.remote`.
    pub permissao: Permissao,
}

/// Quem pediu o comando em execução: a autoridade diz **por quem** ele
/// age; isto diz **por onde** o pedido veio.
///
/// Os dois não se confundem. Um processo lançado por um agente age com a
/// autoridade do agente — mas não é o agente: não fala pelo canal dele, não
/// guarda desafio administrativo na sessão dele, não gasta os nonces dele, e
/// não aperta o Enter no Terminal como ele.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pedinte {
    /// Uma sessão do canal: a serial ou uma porta.
    Canal(u8),
    /// Uma pessoa, no interpretador.
    Pessoa,
    /// Um processo, pela interface nativa — o identificador do fio.
    Processo(u64),
    /// Outro dispositivo, pelo enlace: o canal dos nonces é o da
    /// autoridade remota — o dispositivo, a relação, a época da origem.
    Enlace,
    /// O próprio kernel, chamando um handler com uma autoridade dita —
    /// só a suíte faz isso.
    #[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
    Kernel,
}

/// Uma vaga por fio que está executando um comando agora — no máximo um
/// comando por fio de cada vez, porque o aninhado guarda o anterior.
static EM_EXECUCAO: Mutex<[Option<EmExecucao>; crate::fios::MAX_FIOS]> =
    Mutex::new([const { None }; crate::fios::MAX_FIOS]);

/// Lê, da vaga deste fio, o que `f` tira dela. Fora de um comando, `None`.
fn do_comando_deste_fio<R>(f: impl FnOnce(&EmExecucao) -> R) -> Option<R> {
    let eu = crate::fios::id_atual();
    crate::arch::sem_interrupcoes(|| {
        EM_EXECUCAO
            .lock()
            .iter()
            .flatten()
            .find(|c| c.fio == eu)
            .map(f)
    })
}

/// A autoridade do comando que **este fio** está executando. Fora de um
/// comando, ou em outro fio, [`Autoridade::NENHUMA`].
pub fn autoridade_atual() -> Autoridade {
    do_comando_deste_fio(|c| c.autoridade).unwrap_or(Autoridade::NENHUMA)
}

/// A sessão do canal que pediu o comando que este fio executa — a serial
/// ou uma porta. `None` para o pedido de uma pessoa, de um processo, e fora
/// de um comando: nenhum deles fala por um canal.
pub fn sessao_do_canal() -> Option<u8> {
    match pedinte() {
        Some(Pedinte::Canal(s)) => Some(s),
        _ => None,
    }
}

/// Quem pediu o comando que este fio executa. `None` fora de um comando.
pub fn pedinte() -> Option<Pedinte> {
    do_comando_deste_fio(|c| c.pedinte)
}

/// O destinatário que a decisão de `message.send` resolveu e decidiu, para
/// o handler do comando em execução neste fio — ver
/// [`Autorizado::executar_com_anexo`]. O handler não resolve o destinatário de novo:
/// usa este, que é o que a política viu. `None` fora de um `message.send`
/// autorizado, e em outro fio.
pub fn destino_decidido() -> Option<crate::mensagens::Destino> {
    do_comando_deste_fio(|c| c.destino.clone()).flatten()
}

/// O programa de quem pediu o comando em execução neste fio, se foi um
/// processo — o que o kernel carregou, e não o que o programa diz. `None`
/// fora de um comando autorizado, e para quem não é processo.
pub fn programa_decidido() -> Option<Programa> {
    do_comando_deste_fio(|c| c.decidido.as_ref().and_then(|d| d.programa)).flatten()
}

/// O programa que outro dispositivo atesta, no pedido que a decisão do
/// comando em execução neste fio autorizou — atestado, e não conferido.
/// `None` fora de um pedido do par.
pub fn programa_atestado() -> Option<[u8; 32]> {
    do_comando_deste_fio(|c| {
        c.decidido
            .as_ref()
            .and_then(|d| d.quem.remoto.as_ref().map(|r| r.programa))
    })
    .flatten()
}

/// O dispositivo que a segunda decisão — `fabric.remote` ou
/// `fabric.accepted` — resolveu para o comando em execução neste fio — ver
/// [`DispositivoDecidido`]. `None` fora de um pedido da malha a outro
/// dispositivo, e em outro fio.
pub fn dispositivo_decidido() -> Option<DispositivoDecidido> {
    do_comando_deste_fio(|c| c.decidido.as_ref().and_then(|d| d.remoto.clone())).flatten()
}

/// Roda `f` como o comando de `autoridade`, pedido por `pedinte`, neste
/// fio.
///
/// Reentrante: o que este fio estava executando é guardado e volta no fim,
/// para o caso de um comando executar outro.
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
fn como_comando<R>(
    autoridade: Autoridade,
    pedinte: Pedinte,
    destino: Option<crate::mensagens::Destino>,
    decidido: Option<Decidido>,
    f: impl FnOnce() -> R,
) -> R {
    como_comando_suspensivel(autoridade, pedinte, destino, decidido, false, f).0
}

/// [`como_comando`], com o comando podendo suspender se `permitir` — e a
/// espera que ele armou, se suspendeu. Ver [`Suspensao`].
fn como_comando_suspensivel<R>(
    autoridade: Autoridade,
    pedinte: Pedinte,
    destino: Option<crate::mensagens::Destino>,
    decidido: Option<Decidido>,
    permitir: bool,
    f: impl FnOnce() -> R,
) -> (R, Option<crate::rede::espera::Espera>) {
    let fio = crate::fios::id_atual();
    let novo = EmExecucao {
        fio,
        autoridade,
        pedinte,
        destino,
        decidido,
        anexo: Vec::new(),
        suspensao: if permitir {
            Suspensao::Permitida
        } else {
            Suspensao::Proibida
        },
    };
    // A vaga deste fio, se ele já executava um comando; senão, uma livre.
    // Não falta vaga: há uma por fio, e um fio ocupa no máximo uma.
    let (vaga, anterior) = crate::arch::sem_interrupcoes(|| {
        let mut vagas = EM_EXECUCAO.lock();
        let vaga = vagas
            .iter()
            .position(|c| c.as_ref().is_some_and(|c| c.fio == fio))
            .or_else(|| vagas.iter().position(Option::is_none));
        match vaga {
            Some(v) => (Some(v), vagas[v].replace(novo)),
            None => (None, None),
        }
    });
    let Some(vaga) = vaga else {
        // Não acontece — ver acima. Se acontecesse, o comando rodaria sem
        // vaga, e toda pergunta dele ouviria `NENHUMA`: recusa, e não a
        // autoridade de outro.
        crate::log_error!("autorizacao", "sem vaga para o comando do fio {}", fio);
        return (f(), None);
    };
    let r = f();
    let deste = crate::arch::sem_interrupcoes(|| {
        core::mem::replace(&mut EM_EXECUCAO.lock()[vaga], anterior)
    });
    // O que sai é largado fora da trava: o destino pode ter memória no heap,
    // e a espera, se não for de quem chamou, desarma na pilha.
    let espera = deste.and_then(|c| match c.suspensao {
        Suspensao::Pedida(e) => Some(e),
        _ => None,
    });
    (r, espera)
}

/// O comando em execução neste fio pode suspender? Ver [`suspender`].
pub fn pode_suspender() -> bool {
    do_comando_deste_fio(|c| matches!(c.suspensao, Suspensao::Permitida)).unwrap_or(false)
}

/// Suspende o comando em execução neste fio, com a espera que ele armou: o
/// comando não responde agora, e quem despachou o pedido o executa de novo
/// quando a espera acabar — ver [`crate::rede::espera`].
///
/// O handler chama antes de escrever qualquer coisa, e volta sem escrever:
/// o despachante joga fora o envelope começado. `Err` com a espera de volta
/// se o comando não pode suspender — fora de um comando, numa reexecução,
/// num despachante que não espera —, para quem chamou a largar e
/// responder.
pub fn suspender(espera: crate::rede::espera::Espera) -> Result<(), crate::rede::espera::Espera> {
    let eu = crate::fios::id_atual();
    crate::arch::sem_interrupcoes(|| {
        let mut vagas = EM_EXECUCAO.lock();
        match vagas.iter_mut().flatten().find(|c| c.fio == eu) {
            Some(c) if matches!(c.suspensao, Suspensao::Permitida) => {
                c.suspensao = Suspensao::Pedida(espera);
                Ok(())
            }
            _ => Err(espera),
        }
    })
}

/// Só para a suíte: roda `f` como se fosse o comando de `autoridade`, fora
/// de qualquer canal.
#[cfg(feature = "modo-teste")]
pub fn como_comando_de_teste<R>(autoridade: Autoridade, f: impl FnOnce() -> R) -> R {
    // A autoridade de uma pessoa chega a um comando pelo interpretador; as
    // outras, sem canal, são o kernel chamando o handler.
    let pedinte = match autoridade {
        Autoridade::Pessoa { .. } => Pedinte::Pessoa,
        _ => Pedinte::Kernel,
    };
    como_comando(autoridade, pedinte, None, None, f)
}

/// Só para a suíte: roda `f` como o comando de `autoridade` pedido pela
/// sessão `canal` — o que o despachante do canal faz.
#[cfg(feature = "modo-teste")]
pub fn como_canal_de_teste<R>(canal: u8, autoridade: Autoridade, f: impl FnOnce() -> R) -> R {
    como_comando(autoridade, Pedinte::Canal(canal), None, None, f)
}

/// Só para a suíte: roda `f` como o comando de `autoridade` pedido pelo
/// processo `fio` pela interface nativa, sem a decisão do gate — o pedido
/// de um processo cujo programa não se sabe, que quem pergunta por quem
/// pede outro processo recusa (ver [`quem_pede_um_processo`]).
#[cfg(feature = "modo-teste")]
pub fn como_processo_de_teste<R>(fio: u64, autoridade: Autoridade, f: impl FnOnce() -> R) -> R {
    como_comando(autoridade, Pedinte::Processo(fio), None, None, f)
}

/// Quem está numa decisão, como a auditoria o grava.
#[derive(Clone)]
struct Quem {
    titular: Titular,
    sessao: u8,
    sessao_de_pessoa: Option<[u8; 8]>,
    agente: String,
    chave: Option<[u8; 32]>,
    papel: Option<String>,
    /// O processo que pediu, quando foi um processo — o fio e o programa
    /// que ele executa, como a auditoria os escreve (ver [`pelo_processo`]):
    /// quem responde por ele é o titular acima — quem o lançou —, e a
    /// auditoria diz também qual programa pediu.
    processo: Option<String>,
    /// O serviço, quando quem pede é um: de quem é o balde da taxa e a
    /// conta no caminho da auditoria — cada serviço o seu.
    servico: Option<Servico>,
    /// Outro dispositivo, quando quem pede é um: a relação — de quem é o
    /// balde da taxa — e os tetos que a decisão compõe com o papel dela. Numa
    /// caixa: quem não é outro dispositivo não paga o tamanho.
    remoto: Option<alloc::boxed::Box<QuemRemoto>>,
}

/// O que a decisão de um pedido que chegou pelo enlace compõe com o papel
/// da relação: o papel da pessoa dela e o teto `remoto`. A permissão
/// efetiva é a interseção dos três — ver [`decidir_de`]. Sem um deles, a
/// decisão recusa.
#[derive(Clone)]
struct QuemRemoto {
    relacao: [u8; 16],
    tetos: [Option<String>; 2],
    /// O programa que a origem atesta — atestado, e não conferido: vai à
    /// auditoria e à outra ponta de um fluxo, e não é critério de nada.
    programa: [u8; 32],
}

/// Quem está numa decisão, como a barra o mostra — ver [`crate::atividade`].
/// `None` para quem não aparece: um processo do sistema, que age por quem o
/// lançou, ou ninguém autenticado.
fn ator(quem: &Quem) -> Option<crate::atividade::Ator> {
    use crate::atividade::Ator;
    match quem.titular {
        Titular::Agente => Some(Ator::Agente {
            sessao: quem.sessao,
            chave: quem.chave?,
            nome: quem.agente.clone(),
        }),
        Titular::Serial => Some(Ator::Serial),
        // O nome, e não o identificador da auditoria: é o que a pessoa
        // reconhece na barra.
        Titular::Pessoa => {
            match crate::pessoas::sessao(crate::pessoas::IdSessao(quem.sessao_de_pessoa?)) {
                crate::pessoas::EstadoDaSessao::Ativa { nome, .. } => Some(Ator::Pessoa { nome }),
                _ => None,
            }
        }
        Titular::Administrador => Some(Ator::Administrador {
            nome: quem.agente.clone(),
        }),
        // Outro dispositivo não aparece na barra como quem age aqui: o que
        // ele pede vai à auditoria, e a entrega chega ao programa da pessoa.
        Titular::Kernel
        | Titular::Sistema
        | Titular::Anonimo
        | Titular::Servico
        | Titular::Dispositivo => None,
    }
}

/// Conta, na atividade, o que acabou de ser permitido: `metodo`, por
/// `quem`, exercendo `permissao` — ou nenhuma, num comando por prova, cuja
/// operação conta por si quando executa.
fn contar(quem: &Quem, metodo: &'static str, permissao: Option<Permissao>) {
    let Some(ator) = ator(quem) else {
        return;
    };
    let muda = permissao.is_some_and(Permissao::muda_estado);
    crate::atividade::registrar(ator, quem.papel.as_deref().unwrap_or(""), metodo, muda);
}

/// Roda `f` com a política em vigor.
pub fn com_politica<R>(f: impl FnOnce(&Politica) -> R) -> R {
    crate::arch::sem_interrupcoes(|| match POLITICA.lock().as_ref() {
        Some(p) => f(p),
        None => f(&Politica::emergencia()),
    })
}

/// A versão da política em vigor: cresce a cada troca e a cada mudança.
///
/// Entra no conteúdo que as credenciais de um quórum provam — ver
/// [`sigilo::quorum`]: uma prova feita sob uma política não vale sob outra,
/// e uma mudança no meio de uma operação de quórum a derruba.
static VERSAO_DA_POLITICA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// A versão da política em vigor.
pub fn versao_da_politica() -> u64 {
    VERSAO_DA_POLITICA.load(Ordering::SeqCst)
}

/// Fixa a versão da política na que o journal gravou por último: ela
/// continua de onde parou, e o mesmo número nunca descreve duas políticas
/// em boots diferentes. Só o boot chama, ao reaplicar o journal.
pub fn fixar_versao_da_politica(versao: u64) {
    VERSAO_DA_POLITICA.store(versao, Ordering::SeqCst);
}

/// Põe em vigor uma política que o journal gravou — ou a de antes de uma
/// operação cuja gravação falhou. A versão não muda aqui: no boot quem a
/// fixa é [`fixar_versao_da_politica`], e num desfazer ela já mudou e
/// continua mudada, o que só derruba desafios.
pub fn restaurar_politica(p: Politica) {
    let velha = crate::arch::sem_interrupcoes(|| POLITICA.lock().replace(p));
    drop(velha);
}

/// Troca a política em vigor por outra, já validada. A troca é inteira: a
/// decisão seguinte vê a nova, e a que estava em curso já tinha decidido.
pub fn trocar_politica(nova: Politica) {
    let velha = crate::arch::sem_interrupcoes(|| {
        VERSAO_DA_POLITICA.fetch_add(1, Ordering::SeqCst);
        POLITICA.lock().replace(nova)
    });
    drop(velha);
}

/// Se a política em vigor veio do disco.
pub fn politica_do_disco() -> bool {
    DO_DISCO.load(Ordering::Relaxed)
}

/// Lê a política do disco. No boot, depois do registro de identidades.
pub fn carregar() {
    // A cadeia nasce fora da trava: ela reserva o lugar do anel cheio. Se
    // já havia uma, a nova é solta fora também.
    let nova = Cadeia::nova(CAPACIDADE_DA_AUDITORIA);
    let sobrou = crate::arch::sem_interrupcoes(|| {
        let mut a = AUDITORIA.lock();
        if a.is_none() {
            *a = Some(nova);
            None
        } else {
            Some(nova)
        }
    });
    drop(sobrou);
    let sistema = Quem {
        titular: Titular::Kernel,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: "kernel".to_string(),
        chave: None,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    };
    let (politica, codigo, detalhe, resumo) =
        match crate::configuracao::bytes(crate::configuracao::Arquivo::Politica) {
            Ok(bytes) => {
                let resumo = bytes.clone();
                match politica_que_vigora(&bytes) {
                    Ok(p) => (p, Codigo::Allow, String::new(), resumo),
                    Err(motivo) => (Politica::emergencia(), Codigo::DenyPolicy, motivo, resumo),
                }
            }
            Err(e) => (
                Politica::emergencia(),
                Codigo::DenyPolicy,
                e.motivo().to_string(),
                alloc::vec::Vec::new(),
            ),
        };
    let do_disco = codigo.permite();
    if do_disco {
        crate::log_info!(
            "politica",
            "{} papeis, serial como `{}`",
            politica.papeis().len(),
            politica.serial()
        );
    } else {
        crate::log_error!(
            "politica",
            "{}: {}; vale a de emergencia",
            crate::configuracao::Arquivo::Politica.caminho(),
            detalhe
        );
    }
    // O registro de fontes de hora diante desta política: o que o serviço de
    // hora não alcança, o boot diz — e o gate recusa a cada pedido. Não tira
    // fonte nenhuma: a política muda em tempo de execução, e o gate decide
    // com a de agora. Ver `hora::registro`.
    if let Some(fontes) = crate::identidade::fontes_de_hora() {
        relatar_fontes_de_hora(&fontes, &politica);
    }
    DO_DISCO.store(do_disco, Ordering::Relaxed);
    trocar_politica(politica);
    auditar(
        &sistema,
        "policy.load",
        crate::configuracao::Arquivo::Politica.caminho(),
        codigo,
        &resumo,
        &detalhe,
    );
}

/// O registro de fontes de hora diante da política: coerentes, ou o aviso
/// de cada incoerência — o serviço sem papel, o papel sem `time.sync`, cada
/// fonte cujo destino o papel não alcança. Só diz: ver [`carregar`].
fn relatar_fontes_de_hora(fontes: &hora::registro::Registro, politica: &Politica) {
    use hora::registro::{CAMINHO, Incoerencia};
    match fontes.conferir_com(politica) {
        Ok(()) => crate::log_info!(
            "politica",
            "{} fontes de hora, todas no alcance do servico de hora",
            fontes.fontes().len()
        ),
        Err(e @ Incoerencia::SemServico) => crate::log_warn!("politica", "{}: {}", CAMINHO, e),
        Err(e) => {
            if let Incoerencia::SemPermissao { .. } = e {
                crate::log_warn!("politica", "{}: {}", CAMINHO, e);
            }
            for (fonte, codigo) in fontes.fontes_sem_destino(politica) {
                crate::log_warn!(
                    "politica",
                    "{}: a fonte `{}` fala em `{}`, que o servico de hora nao alcanca ({}): o gate a recusa",
                    CAMINHO,
                    fonte.nome(),
                    fonte.destino(),
                    codigo.nome()
                );
            }
        }
    }
}

/// A política que os bytes do disco descrevem, se ela pode vigorar: texto,
/// bem formada, e cumprindo os invariantes que nenhuma imagem desliga.
///
/// # O alcance ao administrador
///
/// Só o sistema e o próprio administrador o alcançam — ver
/// [`Politica::conferir_alcance_aos_administradores`]. Uma imagem cuja
/// política o dê a outro papel não sobe com ela: vale a de emergência, como
/// para uma política malformada, e a auditoria grava o motivo. Os papéis
/// protegidos são o `administrador` — o de quem tem esse papel numa sessão
/// — e os das chaves do registro de administradores, que o boot já leu.
pub(crate) fn politica_que_vigora(bytes: &[u8]) -> Result<Politica, String> {
    politica_que_vigora_com(bytes, &crate::identidade::papeis_dos_administradores())
}

/// [`politica_que_vigora`] com os papéis `papeis_dos_administradores` no
/// lugar dos do registro de agora: o mesmo interpretador, para a
/// conferência de uma configuração nova que troca os administradores
/// (R13-I4, I5.2).
pub(crate) fn politica_que_vigora_com(
    bytes: &[u8],
    papeis_dos_administradores: &[String],
) -> Result<Politica, String> {
    let texto = core::str::from_utf8(bytes).map_err(|_| "a politica nao e texto".to_string())?;
    let politica = Politica::ler(texto).map_err(|e| e.motivo())?;
    conferir_diante_dos_administradores(&politica, papeis_dos_administradores)?;
    Ok(politica)
}

/// As invariantes que nenhuma imagem desliga, de `politica` diante dos
/// papéis `papeis_dos_administradores` — e do `administrador`: o alcance a
/// eles, e os tetos. O boot as confere na política do arquivo
/// ([`politica_que_vigora`]); a conferência de uma configuração nova
/// (R13-I4, I5.2), na que vai vigorar — também na do journal, que o boot
/// repõe por cima da do arquivo sem conferir nada, e que um grupo de
/// administradores novo pode pôr fora delas (a revisão adversarial da I5.2).
pub(crate) fn conferir_diante_dos_administradores(
    politica: &Politica,
    papeis_dos_administradores: &[String],
) -> Result<(), String> {
    let mut protegidos = papeis_dos_administradores.to_vec();
    if !protegidos.iter().any(|p| p == PAPEL_DE_ADMINISTRADOR) {
        protegidos.push(PAPEL_DE_ADMINISTRADOR.to_string());
    }
    let nomes: alloc::vec::Vec<&str> = protegidos.iter().map(String::as_str).collect();
    politica.conferir_alcance_aos_administradores(&nomes)?;
    // A serial e a autoridade local exercem o papel delas: nenhum dos dois
    // pode ser um teto — ver [`e_papel_de_teto`].
    politica.conferir_tetos(&nomes)
}

/// O papel de administrador que todo boot protege, mesmo sem chave de
/// administrador no registro.
const PAPEL_DE_ADMINISTRADOR: &str = "administrador";

/// Se `papel` é um **teto**: o `administrador`, ou o papel de uma chave de
/// administrador do registro.
///
/// # O teto não é posse
///
/// O papel de um administrador diz o que ele pode **delegar** — o que
/// `cabe_em` confere numa atribuição — e as operações administrativas que
/// ele pode provar. Ele não é um papel que se exerce: nenhuma sessão, de
/// agente ou de pessoa, nem a serial nem a autoridade local, decide por
/// ele. A cadeia é sempre
///
/// ```text
/// teto → permissões possíveis → política → gate → operação
/// ```
///
/// — o teto contém `fs.write` em `/armazem/compartilhado` para que o
/// operador o possa receber; quem recebe é o papel do operador, por uma
/// linha da política, e é a decisão do gate sobre aquele papel que deixa
/// a operação acontecer. Um titular que tivesse o próprio teto como papel
/// exerceria tudo o que ele representa sem linha nenhuma o conceder.
///
/// Por isso: o gate recusa a sessão cujo papel é um teto (`DENY_ROLE`), as
/// operações de atribuição recusam dar um teto a alguém, e uma política em
/// que a serial ou a autoridade local tenham um teto não vigora.
pub fn e_papel_de_teto(papel: &str) -> bool {
    papel == PAPEL_DE_ADMINISTRADOR
        || crate::identidade::papeis_dos_administradores()
            .iter()
            .any(|p| p == papel)
}

/// Se quem pede decidiria por um teto — ver [`e_papel_de_teto`].
fn papel_de_teto(quem: &Quem) -> bool {
    quem.papel.as_deref().is_some_and(e_papel_de_teto)
}

/// A decisão sobre uma sessão cujo papel é um teto.
const TETO_NAO_SE_EXERCE: (Codigo, &str) = (
    Codigo::DenyRole,
    "o papel e o teto de um administrador: delega, nao se exerce",
);

/// O maior recurso que a auditoria grava, em bytes. O recurso vem do pedido
/// — um caminho, um número —, e um pedido hostil poderia mandar um caminho
/// de quinhentos bytes para encher o anel com menos registros.
pub(crate) const MAIOR_RECURSO: usize = 128;

/// Corta um texto em `teto` bytes, numa fronteira de caractere.
fn cortado(texto: &str, teto: usize) -> &str {
    if texto.len() <= teto {
        return texto;
    }
    let mut fim = teto;
    while !texto.is_char_boundary(fim) {
        fim -= 1;
    }
    &texto[..fim]
}

/// Grava uma decisão na cadeia, e devolve o número dela — zero antes de a
/// cadeia existir.
///
/// O tempo é o lógico da persistência: o civil com o piso do journal, que
/// atravessa boots sem voltar. É o único lugar daqui que o lê: nenhuma
/// decisão lê o civil nem o lógico — o `xtask` confere. A cadeia vai ao journal — ver
/// [`crate::persistencia`] —, e um registro com o tempo desde o boot diria
/// pouco no boot seguinte.
fn auditar(
    quem: &Quem,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    parametros: &[u8],
    detalhe: &str,
) -> u64 {
    let inicio = crate::arch::ciclos();
    let recurso = cortado(recurso, MAIOR_RECURSO);
    let metodo = cortado(metodo, MAIOR_RECURSO);
    let evento = Evento {
        ts_ms: crate::persistencia::agora_ms(),
        titular: quem.titular,
        sessao: quem.sessao,
        sessao_de_pessoa: quem.sessao_de_pessoa,
        agente: quem.agente.clone(),
        chave: quem.chave,
        papel: quem.papel.clone().unwrap_or_default(),
        metodo: metodo.to_string(),
        recurso: recurso.to_string(),
        codigo,
        parametros: resumo_dos_parametros(parametros),
        // O programa que pediu vai no detalhe: o titular é quem responde por
        // ele, e o formato do registro — que o journal grava — não muda por
        // isso.
        detalhe: politica::auditoria::detalhe_composto(quem.processo.as_deref(), detalhe, ""),
    };
    // A memória do registro é pedida aqui, antes da trava; com ela, só a
    // conta do elo — ver "O anel e a trava de quem o guarda", em
    // `politica::auditoria`.
    let preparado = politica::auditoria::Preparado::novo(evento);
    // A fotografia que a gravação de quem tem a ordem pediu para o anexo da
    // execução dela, se é deste fio — tirada antes da trava e devolvida
    // depois; com a trava, só os ponteiros. Ver
    // `crate::persistencia::FotografiaNaExecucao`.
    let mut na_execucao = crate::persistencia::fotografia_pedida();
    let anexado = crate::arch::sem_interrupcoes(|| match AUDITORIA.lock().as_mut() {
        Some(c) => {
            let anexado = c.anexar_preparado(preparado);
            if let Some(f) = na_execucao.as_mut() {
                f.tirar(c, anexado.0);
            }
            Ok(anexado)
        }
        None => Err(preparado),
    });
    if let Some(f) = na_execucao {
        crate::persistencia::devolver_a_fotografia(f);
    }
    let (seq, soltar) = match anexado {
        Ok((seq, saiu)) => (seq, (saiu, None)),
        Err(preparado) => (0, (None, Some(preparado))),
    };
    // O custo do registro, e quando ele foi gravado — de onde sai a
    // latência da resposta do NSF —, antes de ele ser anunciado. Com dois
    // pedidos auditando ao mesmo tempo, o que anuncia um número maior pode
    // fazê-lo antes de o outro guardar o momento do seu: o NSF lê esse
    // registro sem o momento, e só a medida da latência perde a amostra.
    crate::metricas::registro_gravado(seq, crate::metricas::desde(inicio));
    ULTIMO_REGISTRO.fetch_max(seq, Ordering::AcqRel);
    // Com a trava solta — e as interrupções como quem chamou as tinha —, o
    // registro que saiu pela ponta do anel cheio, ou o preparado antes de a
    // cadeia existir, é solto depois do anúncio: devolver memória é tomar a
    // trava do alocador e percorrer a lista livre, e isso não se faz com o
    // gate parado, nem antes de o registro novo ser dito. Se um leitor ainda
    // segura o registro que saiu — a fotografia de um `audit.verify`, a
    // cauda de um `audit.tail` —, é ele quem o devolve ao alocador, quando
    // acabar, também fora da trava.
    drop(soltar);
    seq
}

/// Roda `f` com a cadeia da auditoria.
pub fn com_auditoria<R>(f: impl FnOnce(&Cadeia) -> R) -> Option<R> {
    crate::arch::sem_interrupcoes(|| AUDITORIA.lock().as_ref().map(f))
}

/// Grava um feito do próprio kernel — o desfecho da abertura da
/// persistência, no boot —, em nome dele.
pub fn auditar_do_kernel(metodo: &str, recurso: &str, codigo: Codigo, detalhe: &str) -> u64 {
    let quem = Quem {
        titular: Titular::Kernel,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: "kernel".to_string(),
        chave: None,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, metodo, recurso, codigo, &[], detalhe)
}

/// Adota a cadeia que o journal refez, no boot: ela passa a ser a
/// auditoria, e o que o boot registrou antes de ler o journal continua
/// depois dela, com as sequências e os elos de lá. Ver
/// [`politica::auditoria::Cadeia::continuar_tirando_de`].
///
/// # Com a trava
///
/// O gate anexa à cadeia que está aí, e quem lê a lê inteira, com a trava:
/// a do boot até a troca, a adotada depois — nenhum dos dois vê a adotada
/// pela metade, nem um registro do boot que ela ainda não continuou. Por
/// isso a continuação e a troca são uma tomada só. Com a trava, só o que
/// precisa dela: tirar cada registro do anel do boot, dar a ele a sequência,
/// o tempo, o anterior e o elo da adotada — o elo, o BLAKE2s, é a conta que
/// fica com a trava, pela decisão C1 —, e pô-lo no anel dela. Nada se pede
/// nem se devolve ao alocador: o registro do boot entra como está — o mesmo
/// `Arc` —, o lugar do que sai pela ponta da adotada foi reservado aqui
/// antes, e o que sai é solto depois de soltar a trava, com a cadeia do
/// boot. A exceção é o registro do boot que um leitor ainda segura: ele não
/// muda, e o da adotada é uma cópia, a única memória pedida com a trava — no
/// boot, ninguém lê a auditoria ainda.
///
/// A gravada — a última sequência do journal: a adotada inteira, até ali,
/// veio dele — troca junto, com a trava: quem lê a cadeia e a gravada na
/// mesma tomada nunca vê a do boot com a gravada do journal, nem a adotada
/// com a gravada de antes — ver `crate::persistencia::gravada_na_adocao`.
pub fn adotar_auditoria(mut do_journal: Cadeia) {
    let gravada = do_journal.ultima_seq();
    // Fora da trava: o lugar do que a continuação solta — o que sai pela
    // ponta do anel da adotada, cheio, e o registro do boot que alguém
    // ainda segura —, no máximo dois por registro do boot, que tem no
    // máximo um anel.
    let mut soltar = Vec::with_capacity(2 * CAPACIDADE_DA_AUDITORIA);
    let (a_do_boot, no_anel) = crate::arch::sem_interrupcoes(|| {
        let mut a = AUDITORIA.lock();
        // Quantos registros do boot ainda estão no anel dele: só a conta da
        // ocupação, que é dita fora da trava (a AUD-ANEL).
        let no_anel = a.as_ref().map_or(0, |boot| boot.guardados());
        let _copiados = match a.as_mut() {
            Some(boot) => do_journal.continuar_tirando_de(boot, &mut soltar),
            None => 0,
        };
        #[cfg(feature = "modo-teste")]
        COPIADOS_NA_ADOCAO.store(_copiados as u64, Ordering::Release);
        ULTIMO_REGISTRO.store(do_journal.ultima_seq(), Ordering::Release);
        crate::persistencia::gravada_na_adocao(gravada);
        (a.replace(do_journal), no_anel)
    });
    // Quantos registros o boot fez antes de o journal ser lido — a cadeia
    // do boot guarda a próxima sequência depois de esvaziada —, e o aviso,
    // fora da trava, se a conta passou da margem (a AUD-ANEL).
    let feitos = a_do_boot.as_ref().map_or(0, |boot| boot.ultima_seq());
    anotar_o_boot_no_anel(feitos, no_anel);
    // A cadeia do boot — com o anel já vazio — e o que a continuação soltou
    // são soltos fora da trava.
    drop(a_do_boot);
    drop(soltar);
}

/// A margem do boot no anel da auditoria (a AUD-ANEL): quantos registros o
/// boot pode fazer antes de o journal ser lido sem que o kernel avise. A
/// continuação da adoção só leva o anel da cadeia do boot — mais de
/// [`CAPACIDADE_DA_AUDITORIA`] registros antes do journal perderiam os
/// primeiros, sem lacuna —, e a margem é a metade dele: o boot de hoje faz
/// uns poucos (a medida está em `docs/PERSISTENCIA.md`, "Os registros do
/// boot antes do journal"), e a metade avisa muito antes da perda. Passar
/// dela não perde nada ainda: é o aviso de que a alternativa (a) da
/// AUD-ANEL, a lacuna marcada, voltou à mesa — uma decisão \[C\].
pub const MARGEM_DO_BOOT_NO_ANEL: u64 = CAPACIDADE_DA_AUDITORIA as u64 / 2;

/// Como os registros do boot antes do journal ficaram no anel — ver
/// [`MARGEM_DO_BOOT_NO_ANEL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OcupacaoDoBoot {
    /// Até a margem.
    NaMargem,
    /// Acima da margem, e todos ainda no anel: o aviso.
    AcimaDaMargem,
    /// Mais do que o anel: tantos saíram dele antes do journal, sem lacuna.
    Perdeu(u64),
}

/// A ocupação de um boot que fez `feitos` registros antes do journal, com
/// `no_anel` ainda no anel na hora da adoção.
pub fn ocupacao_do_boot(feitos: u64, no_anel: usize) -> OcupacaoDoBoot {
    let perdidos = feitos.saturating_sub(no_anel as u64);
    if perdidos > 0 {
        OcupacaoDoBoot::Perdeu(perdidos)
    } else if feitos > MARGEM_DO_BOOT_NO_ANEL {
        OcupacaoDoBoot::AcimaDaMargem
    } else {
        OcupacaoDoBoot::NaMargem
    }
}

/// Os registros do boot antes do journal na última adoção, e na primeira —
/// a do boot de verdade: a suíte reabre a persistência depois, com cadeias
/// do boot que ela monta. `u64::MAX` antes de qualquer adoção.
static DO_BOOT_NA_ADOCAO: AtomicU64 = AtomicU64::new(u64::MAX);
static DO_BOOT_NA_PRIMEIRA_ADOCAO: AtomicU64 = AtomicU64::new(u64::MAX);

/// Quantas adoções passaram da margem — o aviso no log —, desde o boot.
static BOOTS_ACIMA_DA_MARGEM: AtomicU64 = AtomicU64::new(0);

/// Guarda a conta do boot na adoção e a diz no log: a linha de informação
/// com a margem, o aviso acima dela, o erro com a perda — a detecção em
/// produção, e não só na suíte. Nenhum registro de auditoria: o limite é
/// uma limitação escrita (a alternativa (b) da AUD-ANEL).
fn anotar_o_boot_no_anel(feitos: u64, no_anel: usize) {
    DO_BOOT_NA_ADOCAO.store(feitos, Ordering::Release);
    let _ = DO_BOOT_NA_PRIMEIRA_ADOCAO.compare_exchange(
        u64::MAX,
        feitos,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    match ocupacao_do_boot(feitos, no_anel) {
        OcupacaoDoBoot::NaMargem => crate::log_info!(
            "auditoria",
            "o boot fez {} registro(s) antes do journal: margem de {} no anel de {}",
            feitos,
            MARGEM_DO_BOOT_NO_ANEL,
            CAPACIDADE_DA_AUDITORIA
        ),
        OcupacaoDoBoot::AcimaDaMargem => {
            BOOTS_ACIMA_DA_MARGEM.fetch_add(1, Ordering::Relaxed);
            crate::log_warn!(
                "auditoria",
                "o boot fez {} registros antes do journal, acima da margem de {} no anel de {}: perto de perder os primeiros",
                feitos,
                MARGEM_DO_BOOT_NO_ANEL,
                CAPACIDADE_DA_AUDITORIA
            );
        }
        OcupacaoDoBoot::Perdeu(perdidos) => {
            BOOTS_ACIMA_DA_MARGEM.fetch_add(1, Ordering::Relaxed);
            crate::log_error!(
                "auditoria",
                "o boot fez {} registros antes do journal: {} sairam do anel de {} sem lacuna",
                feitos,
                perdidos,
                CAPACIDADE_DA_AUDITORIA
            );
        }
    }
}

/// Só para a suíte: os registros do boot antes do journal — os da primeira
/// adoção, a do boot de verdade, e os da última —, e quantas adoções
/// passaram da margem. `None` antes de qualquer adoção. Fora da suíte, a
/// conta é a linha do log.
#[cfg(feature = "modo-teste")]
pub fn registros_do_boot_no_anel_de_teste() -> (Option<u64>, Option<u64>, u64) {
    let ler = |a: &AtomicU64| Some(a.load(Ordering::Acquire)).filter(|&n| n != u64::MAX);
    (
        ler(&DO_BOOT_NA_PRIMEIRA_ADOCAO),
        ler(&DO_BOOT_NA_ADOCAO),
        BOOTS_ACIMA_DA_MARGEM.load(Ordering::Relaxed),
    )
}

/// Só na suíte: quantos registros do boot a última adoção copiou, em vez de
/// tirá-los do anel — os que alguém ainda segurava.
#[cfg(feature = "modo-teste")]
static COPIADOS_NA_ADOCAO: AtomicU64 = AtomicU64::new(0);

/// Só para a suíte: ver [`COPIADOS_NA_ADOCAO`].
#[cfg(feature = "modo-teste")]
pub fn copiados_na_adocao_de_teste() -> u64 {
    COPIADOS_NA_ADOCAO.load(Ordering::Acquire)
}

/// Só para a suíte: a auditoria recomeça vazia — sem registro nenhum, e sem
/// nada gravado —, como no boot antes do primeiro registro. É o boot de
/// verdade que a reabertura da suíte imita: a cadeia que a adoção continua
/// é a do boot, e não a de tudo o que a suíte auditou antes. A troca e a
/// gravada vão juntas, com a trava, como na adoção; a cadeia velha é solta
/// fora dela.
#[cfg(feature = "modo-teste")]
pub fn recomecar_a_auditoria_de_teste() {
    let nova = Cadeia::nova(CAPACIDADE_DA_AUDITORIA);
    let velha = crate::arch::sem_interrupcoes(|| {
        let mut a = AUDITORIA.lock();
        ULTIMO_REGISTRO.store(0, Ordering::Release);
        crate::persistencia::gravada_na_adocao(0);
        a.replace(nova)
    });
    drop(velha);
}

/// Quem está na sessão `sessao`. `Err` com o que se sabe, se a sessão não é
/// autenticada — uma porta sem aperto completo.
// `Quem` vai por valor, um por decisão, e o `Err` leva quem pediu à
// auditoria: numa caixa, seria uma alocação a cada pedido.
#[allow(clippy::result_large_err)]
fn quem_da_sessao(sessao: u8) -> Result<Quem, Quem> {
    if sessao == crate::agent::sessao::SERIAL {
        return Ok(Quem {
            titular: Titular::Serial,
            sessao,
            sessao_de_pessoa: None,
            agente: "serial".to_string(),
            chave: None,
            papel: Some(com_politica(|p| p.serial().to_string())),
            processo: None,
            servico: None,
            remoto: None,
        });
    }
    match crate::sessoes::identidade(sessao) {
        // Um aperto do TCP ainda sem confirmação não é de agente nenhum:
        // quem o fez pode só ter repetido o de outro, capturado na rede — ver
        // `sessoes::Identificada::confirmada`. O canal só entrega pedidos
        // depois da confirmação; quem resolve a sessão pelo número mais
        // tarde — um Enter pedido pela árvore, um comando de console que
        // esperou — também não a vê como do agente cuja chave ela alega.
        Some(id) if !id.confirmada => Err(Quem {
            titular: Titular::Anonimo,
            sessao,
            sessao_de_pessoa: None,
            agente: String::new(),
            chave: None,
            papel: None,
            processo: None,
            servico: None,
            remoto: None,
        }),
        // A chave saiu do registro depois do aperto: a revogação vale na
        // hora, mesmo que a sessão ainda não tenha sido derrubada.
        Some(id) if crate::identidade::agente(&id.chave).is_none() => Err(Quem {
            titular: Titular::Agente,
            sessao,
            sessao_de_pessoa: None,
            agente: id.nome,
            chave: Some(id.chave),
            papel: None,
            processo: None,
            servico: None,
            remoto: None,
        }),
        Some(id) => Ok(Quem {
            titular: Titular::Agente,
            sessao,
            sessao_de_pessoa: None,
            papel: crate::identidade::papel_do_agente(&id.chave),
            agente: id.nome,
            chave: Some(id.chave),
            processo: None,
            servico: None,
            remoto: None,
        }),
        None => Err(Quem {
            titular: Titular::Anonimo,
            sessao,
            sessao_de_pessoa: None,
            agente: String::new(),
            chave: None,
            papel: None,
            processo: None,
            servico: None,
            remoto: None,
        }),
    }
}

/// Quem é uma sessão de pessoa, procurada agora. `Err` com o que se sabe,
/// se a sessão não vale mais.
// `Quem` vai por valor, um por decisão, e o `Err` leva quem pediu à
// auditoria: numa caixa, seria uma alocação a cada pedido.
#[allow(clippy::result_large_err)]
fn quem_da_pessoa(id: crate::pessoas::IdSessao) -> Result<Quem, Quem> {
    match crate::pessoas::sessao(id) {
        crate::pessoas::EstadoDaSessao::Ativa { pessoa, papel, .. } => Ok(Quem {
            titular: Titular::Pessoa,
            sessao: SESSAO_DA_PESSOA,
            sessao_de_pessoa: Some(id.0),
            agente: pessoa.texto(),
            chave: None,
            papel: Some(papel),
            processo: None,
            servico: None,
            remoto: None,
        }),
        _ => Err(Quem {
            titular: Titular::Anonimo,
            sessao: SESSAO_DA_PESSOA,
            sessao_de_pessoa: Some(id.0),
            agente: crate::pessoas::dona_da_sessao(id)
                .map(|p| p.texto())
                .unwrap_or_default(),
            chave: None,
            papel: None,
            processo: None,
            servico: None,
            remoto: None,
        }),
    }
}

/// Ninguém num console: o titular de um pedido feito antes do login.
fn quem_sem_login() -> Quem {
    Quem {
        titular: Titular::Anonimo,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: String::new(),
        chave: None,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    }
}

/// A autoridade local, com o papel que a política dá a ela agora: o dos
/// processos do sistema.
fn quem_local(agente: &str) -> Quem {
    Quem {
        titular: Titular::Sistema,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: agente.to_string(),
        chave: None,
        papel: Some(com_politica(|p| p.local().to_string())),
        processo: None,
        servico: None,
        remoto: None,
    }
}

/// Um serviço, com o papel que a política dá a ele agora — a linha
/// `servico`. Sem a linha, sem papel, e a decisão sem papel recusa.
fn quem_do_servico(s: Servico) -> Quem {
    Quem {
        titular: Titular::Servico,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: s.nome().to_string(),
        chave: None,
        papel: com_politica(|p| p.servico(s.nome()).map(ToString::to_string)),
        processo: None,
        servico: Some(s),
        remoto: None,
    }
}

/// Outro dispositivo, pela relação `relacao`, procurado agora: o nome que o
/// registro daqui dá a ele, o papel da relação, o da pessoa dela e o teto
/// `remoto`. `Err` com o que se sabe, se a relação não existe mais — o
/// dispositivo revogado, a relação que não é daquele par — ou a pessoa
/// dela não está ativa. O programa que a origem atesta vai à auditoria, e
/// a nada mais.
// `Quem` vai por valor, um por decisão, e o `Err` leva quem pediu à
// auditoria: numa caixa, seria uma alocação a cada pedido.
#[allow(clippy::result_large_err)]
fn quem_do_dispositivo(
    dispositivo: [u8; 32],
    relacao: [u8; 16],
    programa: Option<[u8; 32]>,
) -> Result<Quem, Quem> {
    // O nome do dispositivo vai no registro como quem agiu; o detalhe diz
    // a relação e o programa atestado, e cabe no teto dele com o motivo —
    // ver `politica::auditoria::MAIOR_DETALHE`.
    let pelo = |_nome: &str| {
        let id = politica::dispositivos::id_texto(&relacao);
        let mut d = alloc::format!("pela relacao {}", &id[..8]);
        if let Some(p) = programa.filter(|p| *p != [0; 32]) {
            d.push_str(&alloc::format!(
                ", atestado {:02x}{:02x}{:02x}{:02x}",
                p[0],
                p[1],
                p[2],
                p[3]
            ));
        }
        d
    };
    let sem = |nome: String| Quem {
        titular: Titular::Dispositivo,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        processo: Some(pelo(&nome)),
        agente: nome,
        chave: Some(dispositivo),
        papel: None,
        servico: None,
        remoto: Some(alloc::boxed::Box::new(QuemRemoto {
            relacao,
            tetos: [None, None],
            programa: programa.unwrap_or([0; 32]),
        })),
    };
    let Some((nome, rel)) = crate::dispositivos::relacao(&dispositivo, &relacao) else {
        return Err(sem(String::new()));
    };
    let Some(papel_da_pessoa) = crate::pessoas::papel_ativo(sigilo::pessoas::IdPessoa(rel.pessoa))
    else {
        return Err(sem(nome));
    };
    let teto = com_politica(|p| p.remoto().map(ToString::to_string));
    Ok(Quem {
        titular: Titular::Dispositivo,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        processo: Some(pelo(&nome)),
        agente: nome,
        chave: Some(dispositivo),
        papel: Some(rel.papel),
        servico: None,
        remoto: Some(alloc::boxed::Box::new(QuemRemoto {
            relacao,
            tetos: [Some(papel_da_pessoa), teto],
            programa: programa.unwrap_or([0; 32]),
        })),
    })
}

/// A decisão de `quem` sobre uma permissão e um recurso: a do papel dele
/// e, se ele é outro dispositivo, a dos tetos da relação também — o papel
/// da relação ∩ o da pessoa dela ∩ o teto `remoto`, pela mesma política e
/// pela mesma conta. O primeiro que não permite recusa, e a auditoria diz
/// qual.
fn decidir_de(quem: &Quem, permissao: Permissao, recurso: &str) -> (Codigo, &'static str) {
    let (codigo, detalhe) = decidir(quem.papel.as_deref(), permissao, recurso);
    let Some(r) = &quem.remoto else {
        return (codigo, detalhe);
    };
    if !codigo.permite() {
        return (codigo, detalhe);
    }
    let papeis = [
        quem.papel.as_deref(),
        r.tetos[0].as_deref(),
        r.tetos[1].as_deref(),
    ];
    let todos = com_politica(|p| p.decidir_por_todos(&papeis, permissao, Some(recurso)));
    if todos.permite() {
        return (todos, "");
    }
    let detalhe = match com_politica(|p| p.decidir(r.tetos[0].as_deref(), permissao, Some(recurso)))
    {
        c if !c.permite() => "o papel da pessoa da relacao nao permite",
        _ => "o teto remoto nao permite",
    };
    (todos, detalhe)
}

/// Quem é uma autoridade de sessão, procurado agora: o nome e o papel do
/// registro de hoje. Uma chave revogada não tem nenhum dos dois, e o papel
/// vazio recusa.
fn quem_da_autoridade(sessao: u8, chave: Option<[u8; 32]>) -> Quem {
    match (sessao, chave) {
        (crate::agent::sessao::SERIAL, None) => Quem {
            titular: Titular::Serial,
            sessao,
            sessao_de_pessoa: None,
            agente: "serial".to_string(),
            chave: None,
            papel: Some(com_politica(|p| p.serial().to_string())),
            processo: None,
            servico: None,
            remoto: None,
        },
        (_, Some(k)) => Quem {
            titular: Titular::Agente,
            sessao,
            sessao_de_pessoa: None,
            agente: crate::identidade::agente(&k).unwrap_or_else(|| "(revogado)".to_string()),
            chave: Some(k),
            papel: crate::identidade::papel_do_agente(&k),
            processo: None,
            servico: None,
            remoto: None,
        },
        (_, None) => Quem {
            titular: Titular::Anonimo,
            sessao,
            sessao_de_pessoa: None,
            agente: String::new(),
            chave: None,
            papel: None,
            processo: None,
            servico: None,
            remoto: None,
        },
    }
}

/// Gasta uma ficha do balde da sessão. `Err` se não havia. Na volta de uma
/// sequência recusada, grava quantas foram — ver [`BaldeDe::suprimidos`].
/// Uma recusa por taxa: o registro dela — zero se foi contada sem registro,
/// numa rajada — e quanto esperar pela próxima ficha.
struct Taxada {
    decisao: u64,
    espera_ms: u64,
}

/// O principal de `quem` para a taxa: o balde de quem ele gasta. `None`
/// para quem não tem taxa — a pessoa e o sistema no que pedem por si.
///
/// Uma sessão de qualquer canal do agente — a serial, uma porta, uma vaga
/// do TCP — gasta do balde da chave: o transporte não muda quem pede.
fn principal_da_taxa(quem: &Quem) -> Option<Principal> {
    if let Some(r) = &quem.remoto {
        Some(Principal::Relacao(r.relacao))
    } else if let Some(s) = quem.servico {
        Some(Principal::Servico(s))
    } else if crate::agent::sessao::Canal::da_sessao(quem.sessao).is_some() {
        Some(Principal::Chave(quem.chave))
    } else if quem.processo.is_some() {
        Some(match quem.sessao_de_pessoa {
            Some(sessao) => Principal::Pessoa(sessao),
            None => Principal::Sistema,
        })
    } else {
        None
    }
}

/// O principal de `quem` no caminho da auditoria: o mesmo da taxa, e a
/// pessoa e o sistema também no que pedem por si — o registro de uma
/// decisão de dados ocupa o caminho igual, venha de quem vier.
fn principal_da_capacidade(quem: &Quem) -> Principal {
    principal_da_taxa(quem).unwrap_or(match quem.sessao_de_pessoa {
        Some(sessao) => Principal::Pessoa(sessao),
        None => Principal::Sistema,
    })
}

fn passar_pela_taxa(quem: &Quem, metodo: &str, parametros: &[u8]) -> Result<(), Taxada> {
    let Some(papel) = quem.papel.as_deref() else {
        // Sem papel não há taxa a aplicar: a decisão vai recusar.
        return Ok(());
    };
    let taxa = com_politica(|p| p.papel(papel).map(|r| r.taxa));
    let Some(taxa) = taxa else {
        return Ok(());
    };
    // O principal: a chave do agente, ou a serial. A pessoa e o sistema não
    // têm taxa no que pedem por si — só no que os programas deles pedem.
    // Ver [`Principal`].
    let Some(dono) = principal_da_taxa(quem) else {
        return Ok(());
    };
    let agora = crate::tempo::uptime_ms();
    let (passou, suprimidos_ou_primeiro, espera_ms) = crate::arch::sem_interrupcoes(|| {
        let mut t = TAXAS.lock();
        let vaga = t
            .baldes
            .iter()
            .position(|b| b.is_some_and(|b| b.dono == dono))
            .or_else(|| t.baldes.iter().position(Option::is_none))
            .unwrap_or_else(|| {
                // Todas ocupadas por outros: sai a usada há mais tempo.
                (0..BALDES)
                    .min_by_key(|&i| t.baldes[i].map_or(0, |b| b.uso_ms))
                    .unwrap_or(0)
            });
        let b = match &mut t.baldes[vaga] {
            Some(b) if b.dono == dono => b,
            outro => outro.insert(BaldeDe {
                dono,
                balde: Balde::novo(taxa, agora),
                suprimidos: 0,
                uso_ms: agora,
            }),
        };
        b.uso_ms = agora;
        // O papel mudou de taxa: um balde novo, cheio, com a de agora.
        if b.balde.taxa() != taxa {
            b.balde = Balde::novo(taxa, agora);
        }
        if b.balde.tentar(agora) {
            (true, core::mem::take(&mut b.suprimidos), 0)
        } else {
            b.suprimidos += 1;
            (
                false,
                u64::from(b.suprimidos == 1),
                b.balde.espera_ms(agora).max(1),
            )
        }
    });
    if passou {
        if suprimidos_ou_primeiro > 1 {
            auditar(
                quem,
                metodo,
                "",
                Codigo::RateLimit,
                &[],
                &alloc::format!("{} pedidos recusados por taxa", suprimidos_ou_primeiro),
            );
        }
        return Ok(());
    }
    let decisao = if suprimidos_ou_primeiro == 1 {
        auditar(
            quem,
            metodo,
            "",
            Codigo::RateLimit,
            parametros,
            "taxa do papel esgotada",
        )
    } else {
        0
    };
    Err(Taxada { decisao, espera_ms })
}

/// `quem` não tem a taxa de um papel: sem papel, com um papel que a política
/// não tem — e a decisão recusa um e outro —, ou sem o principal da taxa.
/// [`passar_pela_taxa`] deixa passar quem não a tem; a recusa de um processo
/// assim passa pelo teto de [`auditar_recusa`].
fn sem_taxa(quem: &Quem) -> bool {
    principal_da_taxa(quem).is_none()
        || quem
            .papel
            .as_deref()
            .is_none_or(|papel| com_politica(|p| p.papel(papel).is_none()))
}

/// O texto do registro que agrega uma série de recusas de um processo sem
/// papel (a C-PEDIR (b), ver [`crate::contrapressao::teto_sem_papel`]):
/// `<n> contadas acima do teto; <motivo>`, depois de quem pediu.
pub const AGREGADO_SEM_PAPEL: &str = "contadas acima do teto";

/// Grava a recusa de `quem`, como [`auditar`] — menos a de um **processo**
/// sem a taxa de um papel ([`sem_taxa`]): a pessoa que o lançou saiu, o
/// agente foi revogado, e o processo continua pedindo. Essa passa pelo teto
/// de quem não tem papel, a decisão C-PEDIR (b), de 14/12/2026 — os baldes
/// da AUD-INUNDA, do processo, do titular do nascimento dele e de todos
/// ([`crate::contrapressao::teto_sem_papel`]) —: abaixo do teto, ela se
/// grava; acima, é a **mesma recusa**, sem registro, contada na série do
/// processo; e a próxima que se grava diz quantas foram, antes do motivo
/// ([`AGREGADO_SEM_PAPEL`]) — quem (o processo e o titular), o quê (o
/// método, o código e o motivo da última) e quantas. Um registro por ficha:
/// a soma não gasta ficha a mais.
///
/// Não decide nada: a recusa, o código e o motivo são os da decisão. Devolve
/// o número do registro, ou zero se a recusa só se contou.
fn auditar_recusa(
    chamador: Chamador,
    quem: &Quem,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    parametros: &[u8],
    motivo: &str,
) -> u64 {
    let Chamador::Processo {
        fio,
        autoridade,
        programa,
    } = chamador
    else {
        return auditar(quem, metodo, recurso, codigo, parametros, motivo);
    };
    // Um fio do kernel nunca passa pela contrapressão (ver
    // [`crate::contrapressao`]), nem quando a política não tem a linha do
    // serviço dele: a (b) é dos processos sem papel.
    if matches!(programa, Programa::Kernel) || !sem_taxa(quem) {
        return auditar(quem, metodo, recurso, codigo, parametros, motivo);
    }
    // O titular do processo é a identidade do nascimento dele: a sessão de
    // pessoa que acabou não faz dos processos dela outro titular, nem as
    // várias sessões de um agente, vários. Um fio que não é processo — o
    // chamador que a suíte monta — conta pela autoridade.
    let titular = crate::fios::identidade_do_processo(fio)
        .unwrap_or_else(|| crate::fios::IdentidadeDaCota::de(autoridade));
    match crate::contrapressao::teto_sem_papel(fio, titular) {
        crate::contrapressao::Teto::Conta => 0,
        crate::contrapressao::Teto::Grava { contadas: 0 } => {
            auditar(quem, metodo, recurso, codigo, parametros, motivo)
        }
        crate::contrapressao::Teto::Grava { contadas } => {
            let agregado = alloc::format!("{contadas} {AGREGADO_SEM_PAPEL}; {motivo}");
            auditar(quem, metodo, recurso, codigo, parametros, &agregado)
        }
    }
}

/// O recurso de um pedido, como texto: o valor do parâmetro que o comando
/// declarou — **cru**, exatamente como o handler o lê (`as_str`), e não
/// desescapado. A decisão tem de ser sobre o mesmo valor que a operação
/// usa: um caminho com `\u002e` decidido na forma desescapada e aberto na
/// crua seria a diferença por onde um prefixo escaparia. Um valor que não é
/// texto — um número — vai como foi escrito.
fn recurso_do_pedido(comando: &Command, params: Json) -> String {
    let Some(nome) = comando.recurso else {
        return String::new();
    };
    let Some(valor) = params.member(nome) else {
        return String::new();
    };
    match valor.as_str() {
        Some(texto) => texto.to_string(),
        None => core::str::from_utf8(valor.0)
            .unwrap_or("")
            .trim()
            .to_string(),
    }
}

/// Os recursos de um pedido além do primeiro — ver [`Mais`]: crus, como
/// [`recurso_do_pedido`]. Um parâmetro de recurso que não é texto, ou uma
/// lista que não é lista, dá um recurso vazio — que nenhuma permissão de
/// caminho alcança.
fn mais_recursos(comando: &Command, params: Json) -> Vec<String> {
    let texto = |v: Option<Json>| match v.and_then(|v| v.as_str()) {
        Some(t) => t.to_string(),
        None => String::new(),
    };
    match comando.mais {
        Mais::Nada => Vec::new(),
        Mais::Parametro(nome) => alloc::vec![texto(params.member(nome))],
        Mais::Lote(campo) => {
            let Some(ops) = params.member(campo) else {
                return alloc::vec![String::new()];
            };
            // Até uma operação além do teto do lote: o handler recusa o lote
            // grande demais, e o gate não varre uma lista sem fim.
            let mut v = Vec::new();
            for op in (0..=MAIS_OPS_POR_LOTE).map_while(|i| ops.item(i)) {
                v.push(texto(op.member("path")));
                if op.member("to").is_some() {
                    v.push(texto(op.member("to")));
                }
            }
            if v.is_empty() {
                v.push(String::new());
            }
            v
        }
    }
}

/// Os recursos que o gate decide: o do parâmetro `recurso`, quando o
/// comando declara um, e os de [`Mais`]. Um comando sem nenhum decide o
/// recurso vazio — que nenhuma permissão de caminho alcança.
fn todos_os_recursos<'r>(
    comando: &Command,
    recurso: &'r str,
    mais: &'r [String],
) -> impl Iterator<Item = &'r str> {
    let primeiro = (comando.recurso.is_some() || mais.is_empty()).then_some(recurso);
    primeiro.into_iter().chain(mais.iter().map(String::as_str))
}

/// A decisão sobre uma permissão e um recurso, com a regra que vale para
/// todo papel: o diretório reservado do kernel não é recurso de ninguém.
fn decidir(papel: Option<&str>, permissao: Permissao, recurso: &str) -> (Codigo, &'static str) {
    if permissao.recurso_e_caminho()
        && politica::caminho::normalizar(recurso).is_some_and(|c| crate::vfs::reservado(&c))
    {
        return (Codigo::DenyResource, "reservado ao kernel");
    }
    let inicio = crate::arch::ciclos();
    let codigo = com_politica(|p| p.decidir(papel, permissao, Some(recurso)));
    crate::metricas::POLITICA.somar(crate::metricas::desde(inicio));
    let detalhe = match codigo {
        Codigo::DenyRole => "sem papel, ou papel que a politica nao tem",
        Codigo::DenyPermission => "o papel nao tem a permissao",
        Codigo::DenyResource => "recurso fora do alcance do papel",
        _ => "",
    };
    (codigo, detalhe)
}

/// A decisão sobre uma permissão e um recurso já em texto, pela mesma conta
/// do gate — para a operação administrativa cujo recurso vem dos
/// parâmetros, como o dispositivo de `device.suspend`, `dispositivo:<nome>`.
pub fn decidir_recurso(
    papel: Option<&str>,
    permissao: Permissao,
    recurso: &str,
) -> (Codigo, &'static str) {
    decidir(papel, permissao, recurso)
}

/// A decisão de uma permissão cujo recurso é o papel de um destinatário —
/// `message.send`. O destinatário é resolvido aqui, e o papel dele é o
/// recurso: `papel:<nome>`, contra o alcance enumerado de quem pede.
///
/// A permissão vem antes da existência: quem não tem `message.send` ouve
/// `DENY_PERMISSION`, e não descobre se o destinatário existe. Quem tem, e
/// pede um destinatário inexistente, revogado ou sem papel, ouve
/// `DENY_RESOURCE` — o mesmo de um fora do alcance —, e a auditoria grava o
/// motivo exato. Devolve o destinatário só quando a decisão permite.
pub fn decidir_destino(
    papel: Option<&str>,
    permissao: Permissao,
    alvo: &str,
) -> (Codigo, &'static str, Option<crate::mensagens::Destino>) {
    match crate::mensagens::resolver(alvo) {
        Ok(d) => {
            let recurso = alloc::format!("{}{}", politica::arquivo::PREFIXO_DE_DESTINO, d.papel);
            let (codigo, detalhe) = decidir(papel, permissao, &recurso);
            let d = codigo.permite().then_some(d);
            (codigo, detalhe, d)
        }
        Err(motivo) => match decidir(papel, permissao, "") {
            (Codigo::DenyResource, _) => (Codigo::DenyResource, motivo, None),
            (codigo, detalhe) => (codigo, detalhe, None),
        },
    }
}

/// A decisão de uma contenção — ou do inverso dela: o recurso é o papel de
/// quem o alvo alcança — o dono do processo, o agente, o titular da
/// credencial —, `papel:<nome>`, contra o alcance enumerado de quem pede.
///
/// Como num destinatário, a permissão vem antes da existência: quem não tem
/// a permissão ouve `DENY_PERMISSION`, e não descobre se o alvo existe;
/// quem tem, e pede um alvo que não existe — um processo que acabou —,
/// ouve `DENY_RESOURCE`, com o motivo.
pub fn decidir_contencao(
    papel: Option<&str>,
    permissao: Permissao,
    metodo: &str,
    alvo: &str,
) -> (Codigo, &'static str) {
    let papel_do_alvo = crate::contencao::Alvo::do_texto(metodo, alvo)
        .ok_or("alvo inexistente")
        .and_then(|a| a.papel());
    match papel_do_alvo {
        Ok(p) => {
            let recurso = alloc::format!("{}{}", politica::arquivo::PREFIXO_DE_DESTINO, p);
            match decidir(papel, permissao, &recurso) {
                (Codigo::DenyResource, _) => (
                    Codigo::DenyResource,
                    "o papel do alvo esta fora do alcance do papel",
                ),
                outra => outra,
            }
        }
        Err(motivo) => match decidir(papel, permissao, "") {
            (Codigo::DenyResource, _) => (Codigo::DenyResource, motivo),
            outra => outra,
        },
    }
}

/// Quem pede um comando.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chamador {
    /// Uma sessão do canal: a serial, uma porta, ou um agente confirmando
    /// no Terminal — que age como a sessão dele.
    Sessao(u8),
    /// Uma pessoa, pela sessão que ela abriu num console.
    Pessoa(crate::pessoas::IdSessao),
    /// Um processo, pela interface nativa: o fio que pediu, a autoridade
    /// dele — a de quem o lançou — e o programa que ele executa, lidos do
    /// fio quando o pedido foi feito.
    Processo {
        fio: u64,
        autoridade: Autoridade,
        programa: Programa,
    },
    /// Outro dispositivo, pelo enlace: a chave que provou o aperto, a
    /// relação que o pedido diz — só entre as daquele par —, a época do
    /// boot da origem, o resumo da imagem do programa que a origem atesta
    /// — que vai à auditoria, e não é critério de nada — e o domínio por
    /// onde o pedido chegou, que diz o conjunto fechado que o gate aceita
    /// dele.
    Remoto {
        dispositivo: [u8; 32],
        relacao: [u8; 16],
        epoca: [u8; 8],
        programa: [u8; 32],
        dominio: Dominio,
    },
}

/// Por onde chega o pedido de outro dispositivo: cada domínio tem o seu
/// respondedor, o seu prólogo e o seu conjunto fechado de métodos — e o
/// gate aceita, de cada um, só o dele. Não é autoridade: a autoridade é a
/// mesma, a composição da relação, da pessoa dela e do teto `remoto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dominio {
    /// O enlace do estágio 1: um pedido da malha por conexão — ver
    /// `politica::enlace::METODOS`.
    Enlace,
    /// O fluxo entre dispositivos: o `abrir` e cada `dados` — ver
    /// `politica::fluxo::METODOS_REMOTOS`. Montado só pela sessão do fluxo
    /// no Duke que recebe — ver `crate::fluxo::par`.
    Fluxo,
}

impl Dominio {
    /// Se `metodo` é do conjunto fechado deste domínio.
    pub fn aceita(self, metodo: &str) -> bool {
        match self {
            Dominio::Enlace => politica::enlace::metodo_do_enlace(metodo),
            Dominio::Fluxo => politica::fluxo::metodo_remoto(metodo),
        }
    }
}

/// Outro dispositivo, como o chamador o diz: a chave, a relação, a época da
/// origem e o programa atestado.
pub type PeloPar = ([u8; 32], [u8; 16], [u8; 8], [u8; 32]);

impl Chamador {
    /// Se é outro dispositivo: a chave, a relação, a época da origem e o
    /// programa atestado. Para quem lê o chamador sem montá-lo — só o
    /// respondedor do enlace o monta, e o `xtask` confere.
    pub fn remoto(&self) -> Option<PeloPar> {
        match *self {
            Chamador::Remoto {
                dispositivo,
                relacao,
                epoca,
                programa,
                ..
            } => Some((dispositivo, relacao, epoca, programa)),
            _ => None,
        }
    }
}

/// Os comandos que só um canal do agente pede: os que respondem pelo
/// próprio canal. As operações por prova guardam o desafio na sessão do
/// canal; `debug.trigger` agenda a falha fatal para depois de a resposta
/// sair pelo canal — num processo, ela ficaria agendada para o próximo
/// pedido de um agente, que morreria sem saber por quê.
fn so_do_canal(comando: &Command) -> bool {
    matches!(comando.acesso, Acesso::PorProva) || comando.nome == "debug.trigger"
}

/// A licença para executar um comando: só [`autorizar`] a cria, e só ela
/// chama o handler.
pub struct Autorizado {
    comando: &'static Command,
    autoridade: Autoridade,
    /// Quem pediu.
    pedinte: Pedinte,
    /// O destinatário de um `message.send`, como a decisão o resolveu.
    destino: Option<crate::mensagens::Destino>,
    /// A decisão, para o handler registrar o que fez em nome dela.
    decidido: Decidido,
}

impl Autorizado {
    /// Executa o comando com a autoridade de quem pediu — que `user.run`,
    /// por exemplo, grava no processo que lança —, com o anexo do pedido —
    /// ver [`MAIOR_ANEXO`] e [`tirar_anexo`].
    pub fn executar_com_anexo(
        self,
        params: Json,
        anexo: Vec<u8>,
        w: &mut JsonWriter,
    ) -> fmt::Result {
        self.executar_suspensivel(params, anexo, false, w).0
    }

    /// [`Autorizado::executar_com_anexo`], com o comando podendo suspender
    /// se `permitir` — e a espera que ele armou, se suspendeu: então nada
    /// do que foi escrito em `w` é resposta, e quem chamou espera o
    /// desfecho e executa o pedido de novo, pelo gate. Ver [`suspender`].
    pub fn executar_suspensivel(
        self,
        params: Json,
        anexo: Vec<u8>,
        permitir: bool,
        w: &mut JsonWriter,
    ) -> (fmt::Result, Option<crate::rede::espera::Espera>) {
        let Autorizado {
            comando,
            autoridade,
            pedinte,
            destino,
            decidido,
        } = self;
        como_comando_suspensivel(
            autoridade,
            pedinte,
            destino,
            Some(decidido),
            permitir,
            || {
                #[cfg(feature = "modo-teste")]
                gancho_antes_do_handler();
                if !anexo.is_empty() {
                    por_anexo(anexo);
                }
                (comando.handler)(params, w)
            },
        )
    }
}

/// Só para a suíte: o que roda uma vez entre a decisão do gate — já na
/// cadeia da auditoria — e o handler do comando, no fio do comando, com a
/// decisão em curso ([`decisao_atual`]). É a janela da CI 509: a decisão
/// registrada antes de o handler tomar a ordem das gravações, que o coletor
/// pode levar num registro só de auditoria. Uma vez: quem passa a toma.
#[cfg(feature = "modo-teste")]
static ANTES_DO_HANDLER: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda antes do próximo handler —
/// ver [`ANTES_DO_HANDLER`].
#[cfg(feature = "modo-teste")]
pub fn antes_do_handler_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *ANTES_DO_HANDLER.lock() = f);
}

/// Só para a suíte: roda, uma vez, o que [`antes_do_handler_de_teste`] pôs.
#[cfg(feature = "modo-teste")]
fn gancho_antes_do_handler() {
    if let Some(f) = crate::arch::sem_interrupcoes(|| ANTES_DO_HANDLER.lock().take()) {
        f();
    }
}

/// Registra o que o comando em execução neste fio **fez** — ou por que não
/// fez depois de autorizado: o conflito de versão, o arrendamento de outro,
/// a persistência que falta —, em nome do mesmo principal que o gate
/// autorizou, com o método do comando e o número da decisão no detalhe.
/// Devolve o número do registro.
///
/// Não decide nada: a decisão foi a do gate, e esta é a execução dela. Fora
/// de um comando autorizado não registra nada e devolve zero — quem chama
/// trata zero como recusa: uma mudança sem o registro do que foi feito não
/// acontece.
///
/// # A exceção do lançamento
///
/// O comando é procurado **neste fio**, agora. O lançamento de um processo
/// tem um desfecho que acontece noutro fio, sem esperar a resposta do
/// comando — a imagem que não se mapeia no fio novo —, e guarda a execução
/// do comando no começo, no fio dele, para gravá-la de lá: o
/// [`DesfechoDoLancamento`], com a mesma conta ([`Execucao`]). É a única
/// execução gravada fora do fio do comando, e só o lançamento a guarda — o
/// `xtask` confere quem nomeia o tipo.
pub fn auditar_execucao(recurso: &str, codigo: Codigo, detalhe: &str) -> u64 {
    Execucao::deste_fio().map_or(0, |e| e.gravar(recurso, codigo, detalhe))
}

/// A execução do comando em execução num fio: quem o gate decidiu, como a
/// auditoria o gravou, o método do comando e o número da decisão — o que
/// [`auditar_execucao`] cita. Guardada, grava a execução da mesma decisão
/// em nome do mesmo principal, sem montá-lo de novo, como a
/// [`DecisaoDoProcesso`] guarda a de uma chamada de sistema.
#[derive(Clone)]
struct Execucao {
    quem: Quem,
    metodo: &'static str,
    decisao: u64,
}

impl Execucao {
    /// A do comando que este fio executa, se o gate o decidiu.
    fn deste_fio() -> Option<Execucao> {
        do_comando_deste_fio(|c| {
            c.decidido.as_ref().map(|d| Execucao {
                quem: d.quem.clone(),
                metodo: d.metodo,
                decisao: d.decisao,
            })
        })
        .flatten()
    }

    /// Grava o que a execução fez da decisão: o detalhe com quem pediu na
    /// frente e a decisão citada no fim ([`citando`]). Devolve o número do
    /// registro.
    fn gravar(mut self, recurso: &str, codigo: Codigo, detalhe: &str) -> u64 {
        let detalhe = citando(&mut self.quem, detalhe, self.decisao);
        auditar(&self.quem, self.metodo, recurso, codigo, &[], &detalhe)
    }
}

/// O desfecho de um lançamento que o gate permitiu e que não acontece —
/// ver `usuario::lancar_por` —, num lugar só: como o que a execução fez da
/// decisão do comando que lança — o `user.run`, com o número dela —, ou,
/// fora de um comando, em nome do kernel (`process.run`).
///
/// # Por que guardado, e não procurado na hora
///
/// [`auditar_execucao`] procura o comando **deste fio**, e o lançamento tem
/// um desfecho que acontece noutro: a imagem que não se mapeia no fio novo,
/// depois do nascimento, quando o comando responde, ou já respondeu,
/// `launched: true` — a memória do espaço novo, dos segmentos, da pilha.
/// Ali a procura não acha comando nenhum, e a falha cairia em nome do
/// kernel mesmo no `user.run` de um operador. Guardado no começo do
/// lançamento, no fio do comando, o desfecho vai em nome de quem o gate
/// decidiu, citando a decisão, como o `exec` grava a imagem que não se
/// mapeia depois do ponto sem volta ([`auditar_execucao_do_processo`]): nem
/// em nome do kernel, nem do programa que não rodou uma instrução (o F2 do
/// adversário do AE-1). No fio do comando, do começo ao fim do lançamento,
/// é a mesma conta de [`auditar_execucao`].
///
/// # Só o lançamento o guarda
///
/// É a única execução gravada fora do fio do comando. O `xtask` confere
/// que, fora deste arquivo, onde se define, só o `usuario/mod.rs` o nomeia
/// (`NOMES_PROTEGIDOS`): nenhum outro handler grava em nome de uma decisão
/// fora do fio dele. Não autoriza nada, e não é credencial: grava, na mesma
/// cadeia, em nome de quem o gate já decidiu.
#[derive(Clone)]
pub struct DesfechoDoLancamento {
    /// A execução do comando que lança; `None` fora de um comando decidido
    /// — o kernel por conta própria, no boot e na suíte —: em nome do
    /// kernel.
    execucao: Option<Execucao>,
    /// O recurso do lançamento na auditoria: o caminho, ou o exemplo.
    recurso: String,
    /// Só na suíte: a conta dos desfechos vivos — ver
    /// [`desfechos_vivos_de_teste`].
    #[cfg(feature = "modo-teste")]
    _vivo: VivoDeTeste,
}

/// O [`DesfechoDoLancamento`] do lançamento de `recurso` pelo comando que
/// este fio executa — ou pelo kernel, fora de um.
pub fn desfecho_do_lancamento(recurso: &str) -> DesfechoDoLancamento {
    DesfechoDoLancamento {
        execucao: Execucao::deste_fio(),
        recurso: recurso.to_string(),
        #[cfg(feature = "modo-teste")]
        _vivo: VivoDeTeste::novo(),
    }
}

impl DesfechoDoLancamento {
    /// Grava o desfecho: a execução da decisão do comando, ou, fora de um,
    /// em nome do kernel. Devolve o número do registro, ou zero.
    ///
    /// Só o lançamento que **não** acontece tem desfecho: o `codigo` é o de
    /// uma recusa ou `ERROR`, nunca um que permite — com um que permite, nas
    /// duas compilações, não grava nada, diz no log do kernel e devolve zero
    /// (ver [`DesfechoDoLancamento::gravar_o_que_nao_acontece`]). Um `ALLOW`
    /// gravado daqui com um `processo N lancado` no detalhe seria lido pelo
    /// NSF como um nascimento em nome de quem o gate decidiu: uma
    /// proveniência forjada, gravada fora do fio do comando (o I5 do
    /// adversário do lote A4). O nascimento é do `nasce`, pela última
    /// palavra. E só o `ALLOW` é lido assim: desde o lote A6, o NSF não lê
    /// nascimento num `ERROR` nem numa recusa, que antes bastava dizer o
    /// texto (o I1 do adversário do lote A5).
    pub fn gravar(&self, codigo: Codigo, detalhe: &str) -> u64 {
        self.gravar_o_que_nao_acontece(codigo, detalhe, true)
    }

    /// Grava o desfecho só dentro de um comando: o `ALLOW` dele não fica sem
    /// desfecho. Fora de um, nada — é o caso das perguntas sobre quem pede
    /// (ver [`permitir_processo_com_o_detalhe`]): a recusa delas já está na
    /// auditoria, como o gate a grava, e não há `ALLOW` a fechar; um registro
    /// em nome do kernel diria duas vezes a mesma recusa. Devolve o número
    /// do registro, ou zero. O `codigo` nunca permite, como em
    /// [`DesfechoDoLancamento::gravar`], e pela mesma guarda.
    pub fn gravar_no_comando(&self, codigo: Codigo, detalhe: &str) -> u64 {
        self.gravar_o_que_nao_acontece(codigo, detalhe, false)
    }

    /// Os dois, com a guarda num lugar só: com um `codigo` que permite, não
    /// grava, diz no log do kernel e devolve zero; senão, a execução da
    /// decisão do comando, ou — `fora_do_comando` — em nome do kernel.
    ///
    /// # Nas duas compilações, desde o lote A7
    ///
    /// Até o lote A6, a guarda era um `debug_assert!`: a compilação de
    /// release não a tinha, e um chamador de amanhã que passasse `ALLOW` com
    /// `processo N lancado` forjaria a proveniência de N — que o NSF, desde o
    /// lote A6, lê justamente por ser `ALLOW` (o I2 do adversário do lote
    /// A6). Agora a recusa é de execução, nas duas: nada se grava, o log diz
    /// o erro de quem chamou, e o zero é o que quem chama já trata como nada
    /// gravado. O código não se troca por outro: gravar um `ERROR` no lugar
    /// do `ALLOW` diria o que ninguém decidiu. A suíte confere os dois
    /// caminhos pelo embrulho `gravar_um_desfecho_de_teste`, que só ela tem.
    fn gravar_o_que_nao_acontece(
        &self,
        codigo: Codigo,
        detalhe: &str,
        fora_do_comando: bool,
    ) -> u64 {
        if codigo.permite() {
            crate::log_error!(
                "autorizacao",
                "o desfecho do lancamento de {} veio com {}: o desfecho grava so o que nao \
                 acontece, e nada foi gravado",
                self.recurso,
                codigo.nome()
            );
            return 0;
        }
        match &self.execucao {
            Some(e) => e.clone().gravar(&self.recurso, codigo, detalhe),
            None if fora_do_comando => {
                auditar_do_kernel("process.run", &self.recurso, codigo, detalhe)
            }
            None => 0,
        }
    }
}

/// Só para a suíte: o [`DesfechoDoLancamento`] de `recurso` — pelo comando
/// que este fio executa, ou pelo kernel —, gravado com `codigo` e
/// `detalhe` — pelo [`DesfechoDoLancamento::gravar`], ou, `no_comando`, pelo
/// [`DesfechoDoLancamento::gravar_no_comando`]. O número do registro, ou
/// zero. O caso da guarda do desfecho o alcança por aqui, sem nomear o
/// tipo protegido (`NOMES_PROTEGIDOS`, no `xtask`), como a conferência da
/// imagem pela `usuario::programa::conferir_a_imagem_de_teste`.
#[cfg(feature = "modo-teste")]
pub fn gravar_um_desfecho_de_teste(
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
    no_comando: bool,
) -> u64 {
    let desfecho = desfecho_do_lancamento(recurso);
    if no_comando {
        desfecho.gravar_no_comando(codigo, detalhe)
    } else {
        desfecho.gravar(codigo, detalhe)
    }
}

/// Só para a suíte: quantos [`DesfechoDoLancamento`] estão vivos — o do
/// lançador, até ele voltar, e o do fio novo, até ele largar a carga. Um
/// desfecho que ficasse vivo até `programa::entrar`, que não volta, ou até
/// `fios::terminar`, que também não, vazaria a cada lançamento: o caso do
/// mapeamento confere que a conta volta ao que era.
#[cfg(feature = "modo-teste")]
static DESFECHOS_VIVOS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Só para a suíte: a marca que conta um [`DesfechoDoLancamento`] vivo —
/// na criação e no clone — e o desconta quando ele sai.
#[cfg(feature = "modo-teste")]
struct VivoDeTeste;

#[cfg(feature = "modo-teste")]
impl VivoDeTeste {
    fn novo() -> VivoDeTeste {
        DESFECHOS_VIVOS.fetch_add(1, Ordering::AcqRel);
        VivoDeTeste
    }
}

#[cfg(feature = "modo-teste")]
impl Clone for VivoDeTeste {
    fn clone(&self) -> VivoDeTeste {
        VivoDeTeste::novo()
    }
}

#[cfg(feature = "modo-teste")]
impl Drop for VivoDeTeste {
    fn drop(&mut self) {
        DESFECHOS_VIVOS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Só para a suíte: ver [`DESFECHOS_VIVOS`].
#[cfg(feature = "modo-teste")]
pub fn desfechos_vivos_de_teste() -> usize {
    DESFECHOS_VIVOS.load(Ordering::Acquire)
}

/// O detalhe de uma execução, com quem pediu na frente e a decisão `decisao`
/// citada no fim — inteira mesmo acima do teto do detalhe: ver
/// [`politica::auditoria::detalhe_composto`]. Quem pediu sai de `quem`, que
/// [`auditar`] não o ponha duas vezes.
fn citando(quem: &mut Quem, detalhe: &str, decisao: u64) -> String {
    politica::auditoria::detalhe_composto(
        quem.processo.take().as_deref(),
        detalhe,
        &alloc::format!("; decisao {decisao}"),
    )
}

/// O número, na auditoria, da decisão do gate que autorizou o comando em
/// execução neste fio. `None` fora de um comando autorizado.
pub fn decisao_atual() -> Option<u64> {
    do_comando_deste_fio(|c| c.decidido.as_ref().map(|d| d.decisao)).flatten()
}

/// Quem o gate decidiu para o comando em execução neste fio, como a
/// auditoria o nomeia: o titular e o identificador — `service nsf`,
/// `agent explorador`, `serial serial`. `None` fora de um comando
/// autorizado.
pub fn quem_decidiu() -> Option<String> {
    do_comando_deste_fio(|c| {
        c.decidido
            .as_ref()
            .map(|d| alloc::format!("{} {}", d.quem.titular.nome(), d.quem.agente))
    })
    .flatten()
}

/// O principal que o gate decidiu para o comando em execução neste fio: a
/// chave do agente (ou a serial), a pessoa, o sistema, o serviço — o mesmo
/// da taxa e do caminho da auditoria. É a ele que um pedido de hora fica
/// ligado, e não ao fio nem a um PID: um processo do agente e o agente são
/// o mesmo principal, e outro fio do mesmo serviço também — ver
/// `crate::hora`. `None` fora de um comando autorizado.
pub fn principal_decidido() -> Option<Principal> {
    do_comando_deste_fio(|c| {
        c.decidido
            .as_ref()
            .map(|d| principal_da_capacidade(&d.quem))
    })
    .flatten()
}

/// Põe o anexo na vaga do comando deste fio.
fn por_anexo(anexo: Vec<u8>) {
    let eu = crate::fios::id_atual();
    crate::arch::sem_interrupcoes(|| {
        if let Some(c) = EM_EXECUCAO
            .lock()
            .iter_mut()
            .flatten()
            .find(|c| c.fio == eu)
        {
            c.anexo = anexo;
        }
    });
}

/// O anexo do pedido do comando em execução neste fio — tirado: um comando
/// o lê uma vez. Vazio fora de um comando, ou num pedido sem anexo.
pub fn tirar_anexo() -> Vec<u8> {
    let eu = crate::fios::id_atual();
    crate::arch::sem_interrupcoes(|| {
        EM_EXECUCAO
            .lock()
            .iter_mut()
            .flatten()
            .find(|c| c.fio == eu)
            .map(|c| core::mem::take(&mut c.anexo))
            .unwrap_or_default()
    })
}

/// Se `caminho` — na forma normal — é um dos recursos que o gate decidiu
/// para o comando em execução neste fio. O handler de uma mutação confere
/// cada caminho que vai mudar: nenhuma mudança alcança um caminho que a
/// decisão não viu, por mais que o handler o tenha montado certo.
pub fn recurso_decidido(caminho: &str) -> bool {
    do_comando_deste_fio(|c| {
        c.decidido.as_ref().is_some_and(|d| {
            d.recursos
                .iter()
                .any(|r| politica::caminho::normalizar(r).as_deref() == Some(caminho))
        })
    })
    .unwrap_or(false)
}

/// O destino de rede `destino`, na forma normal, é um dos recursos que o
/// gate decidiu para o comando em execução neste fio. O handler de um
/// comando de rede só disca, manda ou lê no destino que foi decidido.
pub fn endereco_decidido(destino: &str) -> bool {
    do_comando_deste_fio(|c| {
        c.decidido.as_ref().is_some_and(|d| {
            d.recursos
                .iter()
                .any(|r| politica::endereco::normalizar(r).as_deref() == Some(destino))
        })
    })
    .unwrap_or(false)
}

/// A falha de uma execução — o que o handler não fez depois do gate: o
/// conflito de versão, o arrendamento de outro, o que a ação pede e quem
/// pediu não tem —, como uma [`Recusa`]: o comando e a decisão do gate que
/// o autorizou, com o código e o motivo da falha. A explicação dela diz que
/// não é a política: `CONFLICT`, ler de novo e repetir; esperar; tomar o
/// arrendamento. `None` fora de um comando autorizado.
pub fn recusa_da_execucao(codigo: Codigo, motivo: &str) -> Option<Recusa> {
    do_comando_deste_fio(|c| {
        c.decidido.as_ref().map(|d| Recusa {
            codigo,
            metodo: d.metodo,
            permissao: d.permissao,
            recurso: d.recursos.join(" ; "),
            papel: d.quem.papel.clone(),
            motivo: motivo.to_string(),
            decisao: d.decisao,
            espera_ms: None,
        })
    })
    .flatten()
}

/// O alvo `texto` — de uma contenção, ou o caminho de um lançamento — é um
/// dos recursos que o gate decidiu para o comando em execução neste fio: o
/// handler só contém, ou solta, quem foi decidido, e só se lança o caminho
/// decidido (ver [`reconfirmar_o_lancamento`]).
pub fn alvo_decidido(texto: &str) -> bool {
    do_comando_deste_fio(|c| {
        c.decidido
            .as_ref()
            .is_some_and(|d| d.recursos.iter().any(|r| r == texto))
    })
    .unwrap_or(false)
}

/// Decide de novo, agora, o comando em execução neste fio — a mesma conta
/// do gate, sobre a mesma autoridade, a mesma permissão e os mesmos
/// recursos, com o registro e a política **de agora**.
///
/// # A decisão em curso
///
/// O gate decide antes de a operação começar; entre os dois, uma
/// revogação, uma troca de papel ou uma política nova podem passar. Uma
/// operação que muda estado chama isto no ponto de commit, com a ordem das
/// gravações na mão: as revogações e as mudanças de política gravam com a
/// mesma ordem, então a operação ou as vê — e recusa —, ou vem antes delas
/// inteira. Uma sessão de pessoa que acaba sem passar pela ordem (o
/// `logout`) acaba no instante em que sai do registro: a operação a vê se
/// chegar aqui depois disso.
///
/// A contenção também: quem foi contido entre a decisão e o commit — o
/// processo isolado, o agente suspenso, a credencial suspensa — não
/// conclui. É a mesma pergunta do gate, sobre quem pediu. E o processo que
/// pediu, se foi um, ainda pede: o que acabou, ou tem o fim pedido, é
/// recusado com o código do isolado e o detalhe do que aconteceu
/// (`DENY_CONTAINED`, "processo encerrado" — ver
/// `contencao::PROCESSO_ENCERRADO`), antes da contenção: o encerrado
/// isolado também ouve que foi encerrado. O `process.terminate` isola antes
/// de pedir o fim, mas o isolamento de quem morreu sai na poda, e o teto de
/// isolados pode nem tê-lo deixado entrar: sem esta pergunta, o pedido em
/// curso de quem já foi encerrado concluía (ver `fios::encerrado`).
///
/// E a confiança no editor do código de fora da imagem, que o gate
/// pergunta por último, depois de o papel permitir: o papel de agora ainda
/// confia em quem selou o programa de quem pede? A recusa leva o motivo da
/// falta (`politica::procedencia::Falta::motivo`) — sem o nome do editor,
/// que a descrição do programa já diz no registro da execução.
///
/// Não grava nada: a recusa é o resultado da execução do comando que o
/// gate autorizou, e quem chama a grava assim.
pub fn reconfirmar() -> Result<(), (Codigo, &'static str)> {
    let Some((autoridade, pedinte, permissao, recursos, programa, remoto)) =
        do_comando_deste_fio(|c| {
            c.decidido.as_ref().map(|d| {
                (
                    c.autoridade,
                    c.pedinte,
                    d.permissao,
                    d.recursos.clone(),
                    d.programa,
                    d.remoto.clone(),
                )
            })
        })
        .flatten()
    else {
        return Err(FORA_DE_UM_COMANDO);
    };
    let Some(permissao) = permissao else {
        return Ok(());
    };
    let quem = match autoridade {
        Autoridade::Sistema => quem_local("sistema"),
        Autoridade::Sessao { sessao, chave } => quem_da_autoridade(sessao, chave),
        Autoridade::Pessoa { sessao } => match quem_da_pessoa(sessao) {
            Ok(q) => q,
            Err(_) => {
                return Err((Codigo::DenyNotAuthenticated, "sessao de pessoa que acabou"));
            }
        },
        Autoridade::Servico(s) => quem_do_servico(s),
        Autoridade::Remoto {
            dispositivo,
            relacao,
            ..
        } => match quem_do_dispositivo(dispositivo, relacao, None) {
            Ok(q) => q,
            Err(_) => {
                return Err((
                    Codigo::DenyNotAuthenticated,
                    "relacao ou pessoa que nao esta mais ativa",
                ));
            }
        },
    };
    if credenciada(autoridade) && crate::persistencia::revogacoes_desconhecidas().is_some() {
        return Err(REVOGACOES_DESCONHECIDAS);
    }
    if programa.is_some_and(|p| !p.permite(permissao)) {
        return Err((
            Codigo::DenyPermission,
            "o manifesto nao declara a permissao",
        ));
    }
    let processo = match pedinte {
        Pedinte::Processo(fio) => Some(fio),
        _ => None,
    };
    // Quem pediu, se é um processo, ainda pede: vivo, e sem o fim pedido —
    // o encerrado é o isolado que vai acabar, e o detalhe diz que acabou.
    if processo.is_some_and(crate::fios::encerrado) {
        return Err(crate::contencao::PROCESSO_ENCERRADO);
    }
    if let Some(recusa) = crate::contencao::recusa_de(processo, autoridade) {
        return Err(recusa);
    }
    if papel_de_teto(&quem) {
        return Err(TETO_NAO_SE_EXERCE);
    }
    // A mesma conta do gate: o destinatário de uma permissão de destino é
    // resolvido de novo — o papel dele agora, e se ele ainda existe —, e um
    // caminho é decidido como caminho.
    let metodo = do_comando_deste_fio(|c| c.decidido.as_ref().map(|d| d.metodo))
        .flatten()
        .unwrap_or("");
    for r in &recursos {
        let (c, d) = if permissao.recurso_e_destino() {
            let (c, d, _) = decidir_destino(quem.papel.as_deref(), permissao, r);
            (c, d)
        } else if permissao.alvo_e_papel() {
            decidir_contencao(quem.papel.as_deref(), permissao, metodo, r)
        } else {
            decidir_de(&quem, permissao, r)
        };
        if !c.permite() {
            return Err((c, d));
        }
    }
    // O código de fora da imagem: o papel de agora ainda confia no editor
    // que o selou — a última condição do gate, depois de o papel permitir.
    if let Some((falta, _)) =
        programa.and_then(|p| sem_confianca_no_editor(&p, quem.papel.as_deref()))
    {
        return Err((Codigo::DenyPolicy, falta.motivo()));
    }
    // O dispositivo de um pedido a outro dispositivo: a mesma permissão de
    // novo — `fabric.remote`, ou `fabric.accepted` no fluxo que o par abriu
    // —, e o mesmo dispositivo e a mesma relação no espaço da pessoa —
    // revogado, suspenso ou trocado no meio, o pedido não sai.
    if let Some(d) = remoto {
        let (c, m) = decidir_de(&quem, d.permissao, &d.recurso);
        if !c.permite() {
            return Err((c, m));
        }
        if programa.is_some_and(|p| !p.permite(d.permissao)) {
            return Err((Codigo::DenyPermission, sem_no_manifesto(d.permissao)));
        }
        let pessoa = match autoridade {
            Autoridade::Pessoa { sessao } => crate::pessoas::dona_da_sessao(sessao),
            _ => None,
        };
        let mesmo = pessoa
            .and_then(|p| {
                politica::arquivo::nome_de_dispositivo(&d.recurso)
                    .and_then(|nome| crate::dispositivos::da_pessoa(nome, &p.0))
            })
            .is_some_and(|(chave, rel)| chave == d.chave && rel.id == d.relacao);
        if !mesmo {
            return Err((
                Codigo::DenyResource,
                "o dispositivo nao existe mais para quem pede",
            ));
        }
        if crate::contencao::dispositivo_suspenso(&d.chave) {
            return Err((Codigo::DenyCredential, "dispositivo suspenso"));
        }
    }
    Ok(())
}

/// Só para a suíte: o que roda no ponto de commit de uma mensagem, de uma
/// operação administrativa ou da troca da própria senha — com a ordem das
/// gravações na mão —, ou de uma rodada de hora — com a vez da hora —,
/// antes de a decisão ser feita de novo. É onde um caso põe a revogação ou
/// a política nova "no meio" da operação.
#[cfg(feature = "modo-teste")]
static ANTES_DA_RECONFIRMACAO: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda antes da reconfirmação.
#[cfg(feature = "modo-teste")]
pub fn antes_da_reconfirmacao_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *ANTES_DA_RECONFIRMACAO.lock() = f);
}

/// Só para a suíte: roda o que [`antes_da_reconfirmacao_de_teste`] pôs.
#[cfg(feature = "modo-teste")]
pub fn gancho_da_reconfirmacao() {
    if let Some(f) = crate::arch::sem_interrupcoes(|| *ANTES_DA_RECONFIRMACAO.lock()) {
        f();
    }
}

/// Só para a suíte: o que roda no lançamento de um processo pelo
/// `user.run`, antes das perguntas do gate sobre quem pede
/// ([`permitir_processo_com_o_detalhe`]) — entre o gate do comando e elas.
/// É a janela em que a contenção, a saída da pessoa, a confiança no editor
/// tirada, o journal recusado ou o fim pedido de quem pede chegam depois de
/// o gate decidir o comando; o caso `contencao: a recusa do user.run no
/// gate diz o codigo` a abre, uma de cada vez. Uma vez: quem passa a toma.
#[cfg(feature = "modo-teste")]
static ANTES_DO_GATE_DO_LANCAMENTO: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda antes das perguntas do gate
/// sobre quem pede, no próximo lançamento pelo `user.run`.
#[cfg(feature = "modo-teste")]
pub fn antes_do_gate_do_lancamento_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *ANTES_DO_GATE_DO_LANCAMENTO.lock() = f);
}

/// Só para a suíte: roda, uma vez, o que
/// [`antes_do_gate_do_lancamento_de_teste`] pôs — chamada pelo lançamento,
/// logo antes de [`permitir_processo_com_o_detalhe`].
#[cfg(feature = "modo-teste")]
pub fn gancho_do_gate_do_lancamento() {
    if let Some(f) = crate::arch::sem_interrupcoes(|| ANTES_DO_GATE_DO_LANCAMENTO.lock().take()) {
        f();
    }
}

/// Só para a suíte: o que roda no lançamento de um processo depois das
/// perguntas do gate sobre quem pede ([`permitir_processo_com_o_detalhe`]),
/// da leitura do código e da conferência da imagem, logo antes do
/// nascimento — entre a conta da cota do gate e a do nascimento. É a janela
/// em que outro processo do mesmo titular nasce, e a cota, contada de novo
/// ao reservar a vaga, recusa (`fios::NaoNasceu::Cota`); o caso `contencao:
/// a cota contada de novo no nascimento do user.run grava o desfecho` a
/// abre. Uma vez: quem passa a toma.
#[cfg(feature = "modo-teste")]
static ANTES_DO_NASCIMENTO_DO_LANCAMENTO: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda logo antes do próximo
/// nascimento de um lançamento — ver [`ANTES_DO_NASCIMENTO_DO_LANCAMENTO`].
#[cfg(feature = "modo-teste")]
pub fn antes_do_nascimento_do_lancamento_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *ANTES_DO_NASCIMENTO_DO_LANCAMENTO.lock() = f);
}

/// Só para a suíte: roda, uma vez, o que
/// [`antes_do_nascimento_do_lancamento_de_teste`] pôs — chamada pelo
/// lançamento, logo antes de `fios::criar_processo`.
#[cfg(feature = "modo-teste")]
pub fn gancho_do_nascimento_do_lancamento() {
    if let Some(f) =
        crate::arch::sem_interrupcoes(|| ANTES_DO_NASCIMENTO_DO_LANCAMENTO.lock().take())
    {
        f();
    }
}

/// O dono, no armazém, de quem o comando em execução neste fio age por: a
/// identidade, e não a sessão — um agente pela chave, uma pessoa pelo
/// identificador dela, o sistema e a serial pelo nome. É quem paga a cota
/// do que grava. `None` para quem não é ninguém.
pub fn dono_no_armazem() -> Option<String> {
    match autoridade_atual() {
        Autoridade::Sistema => Some("sistema".to_string()),
        Autoridade::Sessao {
            sessao: crate::agent::sessao::SERIAL,
            chave: None,
        } => Some("serial".to_string()),
        Autoridade::Sessao { chave: Some(k), .. } => {
            Some(alloc::format!("agente:{}", sigilo::hex(&k)))
        }
        Autoridade::Sessao { chave: None, .. } => None,
        Autoridade::Pessoa { sessao } => {
            crate::pessoas::dona_da_sessao(sessao).map(|id| alloc::format!("pessoa:{}", id.texto()))
        }
        Autoridade::Servico(s) => Some(alloc::format!("servico:{}", s.nome())),
        // Outro dispositivo não é dono de nada aqui: o que ele pede é da
        // malha, e a malha não grava.
        Autoridade::Remoto { .. } => None,
    }
}

/// A identidade durável de quem o comando em execução neste fio age por,
/// na forma canônica: `agente:<hex>`, `pessoa:<16 hex>`, `servico:<nome>`,
/// `sistema` ou `serial` — a identidade, e não a sessão, o processo ou a
/// credencial. É o dono de uma chave de assinatura — ver
/// [`crate::chaves`]. `None` para quem não é ninguém.
///
/// Difere de [`dono_no_armazem`] numa coisa: para uma pessoa, aquela
/// escreve o prefixo duas vezes (`pessoa:pessoa:<16 hex>`), e os volumes
/// do armazém já gravados têm essa forma — mudá-la é migrar o volume.
pub fn dono_duravel() -> Option<String> {
    match autoridade_atual() {
        Autoridade::Pessoa { sessao } => {
            crate::pessoas::dona_da_sessao(sessao).map(|id| id.texto())
        }
        _ => dono_no_armazem(),
    }
}

/// Se o papel de quem o comando em execução neste fio age por — o de
/// agora, na política de agora — usa o domínio de assinatura `dominio`: a
/// linha `dominios` dele. Sem papel, ou um teto, que não se exerce: não.
/// O handler de uma chave pergunta ao criar e a cada assinatura, no ponto
/// de commit — ver [`crate::chaves`].
pub fn usa_o_dominio(dominio: &str) -> bool {
    let quem = quem_do_processo(autoridade_atual());
    if papel_de_teto(&quem) {
        return false;
    }
    com_politica(|p| p.permite_dominio(quem.papel.as_deref(), dominio))
}

/// O registro `seq` da auditoria é um `ALLOW` de quem pede o comando em
/// execução neste fio — o mesmo titular, a mesma identidade e, se quem
/// pede é um processo, o **mesmo processo**: devolve o método dele. É a
/// âncora de uma declaração (`audit.declare` com `decision`): quem declara
/// só se ancora no que ele mesmo fez.
///
/// # Não é uma decisão
///
/// Nada se autoriza por isto: a declaração já passou pelo gate, e a âncora
/// só diz a que fato do kernel a alegação se refere — uma âncora que não é
/// de quem declara é `INVALID_ARGUMENT`, e a alegação não se grava. A
/// janela é a da memória, deste boot: um processo não sobrevive ao boot, e
/// o registro dele também não precisa — o rollback do rabo da auditoria
/// não muda o que se decide (ver `persistencia`).
///
/// # A descrição abreviada
///
/// Acima do teto do detalhe, a auditoria abrevia a descrição do programa
/// do processo — `(? <resumo> de <editor>)`, ver
/// [`politica::auditoria::detalhe_composto`] —, com citação ou sem. A
/// comparação aqui é com o `pelo` inteiro, e um registro abreviado não é
/// âncora: o mais restrito. Para o processo cuja descrição sozinha passa
/// do teto — o código de fora da imagem com o nome e o editor longos: os
/// dígitos do fio, o nome e o editor somando mais de 58 bytes, com o
/// resumo de 16 dígitos; os dois de 32 bytes passam com qualquer fio —
/// nada muda: as decisões dele vão
/// abreviadas, como antes iam cortadas no anel, sem o `)`, e ele não se
/// ancora em decisão nenhuma; declara ancorado na conexão, ou sem âncora.
/// Para os outros, a decisão que permite, sem texto, continua inteira e
/// continua âncora; um `ALLOW` com texto que passa do teto — a bifurcação,
/// `a autorizacao e a prova` — vai abreviado e deixa de servir, onde antes
/// servia cortado no fim.
pub fn decisao_de_quem_pede(seq: u64) -> Result<String, &'static str> {
    let Some(quem) =
        do_comando_deste_fio(|c| c.decidido.as_ref().map(|d| d.quem.clone())).flatten()
    else {
        return Err("fora de um comando autorizado");
    };
    // Com a trava, só o ponteiro do registro — ver "O anel e a trava de
    // quem o guarda", em `politica::auditoria`; a conferência, fora dela.
    let registro = com_auditoria(|c| {
        c.compartilhados_depois_de(seq.saturating_sub(1))
            .next()
            .filter(|r| r.seq == seq)
            .cloned()
    })
    .flatten();
    let Some(registro) = registro else {
        return Err("a decisao nao esta na janela da auditoria");
    };
    let e = &registro.evento;
    let mesmo_principal = e.titular == quem.titular
        && e.agente == quem.agente
        && e.chave == quem.chave
        && e.sessao == quem.sessao
        && e.sessao_de_pessoa == quem.sessao_de_pessoa;
    // O processo vai no começo do detalhe, como a auditoria o grava: o fio
    // nunca se repete, e o mesmo começo é o mesmo processo.
    let mesmo_processo = match &quem.processo {
        Some(pelo) => {
            e.detalhe == *pelo
                || e.detalhe
                    .strip_prefix(pelo.as_str())
                    .is_some_and(|resto| resto.starts_with(": "))
        }
        None => !e.detalhe.starts_with("pelo processo "),
    };
    if !mesmo_principal || !mesmo_processo || e.codigo != Codigo::Allow {
        return Err("a decisao nao e um ALLOW de quem declara");
    }
    Ok(e.metodo.clone())
}

/// A cota de armazém de quem o comando em execução neste fio age por: a
/// linha `armazem` do papel dele, na política de agora. Sem papel, ou sem
/// a linha, nenhuma.
pub fn cota_no_armazem() -> ::armazem::Cota {
    let quem = quem_do_processo(autoridade_atual());
    if papel_de_teto(&quem) {
        return ::armazem::Cota::NENHUMA;
    }
    com_politica(|p| {
        quem.papel
            .as_deref()
            .and_then(|n| p.papel(n))
            .map_or(::armazem::Cota::NENHUMA, |r| ::armazem::Cota {
                bytes: r.armazem.bytes,
                objetos: r.armazem.objetos,
            })
    })
}

/// Decide um comando. `Ok` com a licença para executá-lo; `Err` com o código
/// da recusa. A decisão vai para a auditoria nos dois casos.
/// Uma recusa do gate, dita a quem pediu: o código que a auditoria gravou,
/// e o que a explicação precisa — o que foi pedido, sobre o quê, com que
/// papel, o motivo, o registro da decisão e, numa recusa por taxa, quanto
/// esperar.
///
/// Não é uma segunda decisão: é a mesma, contada. Quem responde a quem
/// pediu a transforma na explicação estruturada de um agente e na frase de
/// uma pessoa — ver [`politica::explicacao`] e `docs/USABILIDADE.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recusa {
    pub codigo: Codigo,
    pub metodo: &'static str,
    /// A permissão que o comando exige — nenhuma numa operação por prova.
    pub permissao: Option<Permissao>,
    /// O recurso decidido, como a auditoria o gravou.
    pub recurso: String,
    /// O papel com que o gate decidiu, se havia um.
    pub papel: Option<String>,
    /// O motivo, como a auditoria o gravou.
    pub motivo: String,
    /// O número do registro da decisão; zero quando a recusa não foi
    /// gravada — a taxa grava a primeira de uma rajada e conta as outras.
    pub decisao: u64,
    /// Numa recusa por taxa: em quantos milissegundos há ficha.
    pub espera_ms: Option<u64>,
}

impl Recusa {
    /// O que o gate decidiu, como a explicação o lê.
    pub fn decidido(&self) -> politica::explicacao::Decidido<'_> {
        politica::explicacao::Decidido {
            codigo: self.codigo,
            permissao: self.permissao.map(Permissao::nome),
            metodo: self.metodo,
            recurso: &self.recurso,
            papel: self.papel.as_deref(),
            motivo: &self.motivo,
        }
    }

    /// A explicação: a razão, se adianta repetir, e o que fazer.
    pub fn explicacao(&self) -> Option<politica::explicacao::Explicacao> {
        politica::explicacao::explicar(&self.decidido())
    }

    /// A frase para uma pessoa — o que ela pediu, o papel dela, e o que
    /// fazer —, sem detalhe que ela não tenha.
    pub fn frase(&self) -> String {
        match self.explicacao() {
            Some(e) => politica::explicacao::frase(&self.decidido(), &e),
            None => String::new(),
        }
    }

    /// O membro `explain` de um erro: a mesma recusa, estruturada para um
    /// agente se recuperar sem adivinhar.
    pub fn escrever(&self, w: &mut JsonWriter) -> fmt::Result {
        let Some(e) = self.explicacao() else {
            return w.null_value();
        };
        w.begin_object()?;
        // `outcome`, e não `result`: dentro de um erro, um membro `result`
        // faria uma recusa parecer sucesso a quem procura o resultado.
        w.field_str("outcome", e.resultado())?;
        w.field_str("reason", e.razao.nome())?;
        w.field_str("code", self.codigo.nome())?;
        if let Some(p) = self.permissao {
            w.field_str("permission", p.nome())?;
        }
        w.field_str("resource", &self.recurso)?;
        w.key("role")?;
        match &self.papel {
            Some(p) => w.str_value(p)?,
            None => w.null_value()?,
        }
        w.key("decision")?;
        match self.decisao {
            0 => w.null_value()?,
            d => w.u64_value(d)?,
        }
        w.field_bool("recoverable", e.recuperavel())?;
        w.field_str("retry", e.repetir.nome())?;
        if let Some(espera) = self.espera_ms {
            w.field_u64("retry_after_ms", espera)?;
        }
        w.field_str("next_action", e.proxima.nome())?;
        w.field_str("message", &self.frase())?;
        w.end_object()
    }
}

/// O que o gate fez de um pedido que não recusou.
///
/// A licença vai por valor, uma por pedido, e é consumida na hora por quem
/// despachou: numa caixa, seria uma alocação do heap a cada decisão.
#[allow(clippy::large_enum_variant)]
pub enum Decisao {
    /// Decidido e gravado: a licença para executar.
    Licenca(Autorizado),
    /// Um pedido do plano de dados, com `wait`, que o gate autorizaria e
    /// que o caminho da auditoria não tem lugar para registrar agora:
    /// **não** foi gravado nem executado, e a decisão de agora não vale
    /// para depois. Quem despachou guarda a espera, como guarda a que um
    /// comando arma, e quando ela acaba executa o pedido de novo, inteiro,
    /// por este gate — ver [`crate::oleoduto`].
    Adiada(crate::rede::espera::Espera),
}

/// O orçamento que um pedido consome — ver `registry::Plano`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Orcamento {
    /// O exercício de autoridade: a ficha da taxa do papel.
    Taxa,
    /// Dados por um recurso já aberto do principal: a capacidade do
    /// caminho da auditoria.
    Dados(Principal),
    /// O fecho de um recurso já aberto do principal: nada — fechar devolve
    /// capacidade, e a ficha gasta não prende o recurso aberto.
    Fecho(Principal),
}

/// O orçamento do pedido de `quem`, antes da decisão.
///
/// O plano do comando sozinho não basta: um pedido só sai da taxa do papel
/// quando é sobre um recurso **já aberto** de quem pede — o número
/// resolve, para ele, numa conexão viva dele (ou, para fechar, numa que o
/// firewall cortou) —, e quem pede não está contido. O número de outro
/// titular, o que não existe e o pedido de um contido seguem o caminho de
/// todo exercício de autoridade: a taxa, e depois a contenção. E o pedido
/// que passa daqui ainda tem de ser autorizado: o que o gate recusa paga
/// a ficha depois da decisão — ver [`decidir_o_pedido`].
fn orcamento_do_pedido(
    chamador: Chamador,
    autoridade: Autoridade,
    quem: &Quem,
    comando: &Command,
    params: Json,
) -> Orcamento {
    let cortada_vale = match comando.plano {
        Plano::Controle => return Orcamento::Taxa,
        Plano::Dados => false,
        Plano::Fecho => true,
    };
    // O recurso aberto, pelo id que a abertura devolveu: a conexão, ou o
    // fluxo — os dois recursos que se abrem e se usam por id.
    let conexao = comando.recurso == Some(crate::rede::conexoes::PARAMETRO);
    let fluxo = comando.recurso == Some(crate::fluxo::PARAMETRO);
    if !conexao && !fluxo {
        return Orcamento::Taxa;
    }
    if crate::contencao::recusa(chamador, autoridade).is_some() {
        return Orcamento::Taxa;
    }
    let aberto = if conexao {
        let dono = crate::rede::conexoes::Dono::do_chamador(chamador, quem.chave);
        let numero = params
            .member(crate::rede::conexoes::PARAMETRO)
            .and_then(|v| v.as_u64());
        crate::rede::conexoes::aberta(numero, &dono, cortada_vale)
    } else {
        // O fluxo aberto, vivo, de que quem pede é ponta e de que não saiu
        // — ver `fluxo::aberto_para_o_pedido`.
        crate::fluxo::aberto_para_o_pedido(chamador, params)
    };
    if !aberto {
        return Orcamento::Taxa;
    }
    let principal = principal_da_capacidade(quem);
    match comando.plano {
        Plano::Fecho => Orcamento::Fecho(principal),
        _ => Orcamento::Dados(principal),
    }
}

/// Decide um pedido: `Ok` com a licença, ou com o adiamento de um pedido
/// de dados que pode esperar (`pode_adiar`: quem despachou sabe esperar, e
/// esta é a primeira execução dele); `Err` com a recusa.
pub fn autorizar(
    chamador: Chamador,
    comando: &'static Command,
    params: Json,
    pode_adiar: bool,
) -> Result<Decisao, Recusa> {
    // O custo da decisão — do pedido à licença, sem o handler —, para
    // `security.metrics`. Nada daqui volta para a decisão.
    let inicio = crate::arch::ciclos();
    let mut orcamento = Orcamento::Taxa;
    let r = decidir_o_pedido(chamador, comando, params, pode_adiar, &mut orcamento);
    // A recusa de uma leitura ou escrita pela política encerra o fluxo: o
    // fluxo nunca é autorização permanente — ver `fluxo::recusado_pelo_gate`.
    if let Err(recusa) = &r {
        crate::fluxo::recusado_pelo_gate(
            chamador,
            comando.nome,
            params,
            recusa.codigo,
            &recusa.motivo,
        );
        // A recusa também é a decisão do gate sobre a operação do dono: o
        // aviso da malha do objeto que o pedido nomeia está consumido — ver
        // `aviso::recusado_pelo_gate`.
        crate::aviso::recusado_pelo_gate(chamador, comando.nome, params);
    }
    let codigo = match &r {
        // Adiado não é decisão: nada foi decidido nem gravado.
        Ok(Decisao::Adiada(_)) => return r,
        Ok(Decisao::Licenca(_)) => Codigo::Allow,
        Err(recusa) => recusa.codigo,
    };
    crate::metricas::decisao(codigo, crate::metricas::desde(inicio));
    crate::metricas::decisao_do_plano(match orcamento {
        Orcamento::Taxa => Plano::Controle,
        Orcamento::Dados(_) => Plano::Dados,
        Orcamento::Fecho(_) => Plano::Fecho,
    });
    r
}

/// A decisão de [`autorizar`], sem a medida. `orcamento` sai com o que o
/// pedido consumiu.
fn decidir_o_pedido(
    chamador: Chamador,
    comando: &'static Command,
    params: Json,
    pode_adiar: bool,
    orcamento: &mut Orcamento,
) -> Result<Decisao, Recusa> {
    let parametros = params.0;
    let exigida = match comando.acesso {
        Acesso::Exige(p) => Some(p),
        Acesso::PorProva => None,
    };
    // Uma recusa, com o que a explicação precisa.
    let recusa = |codigo: Codigo, quem: &Quem, recurso: &str, motivo: &str, decisao: u64| Recusa {
        codigo,
        metodo: comando.nome,
        permissao: exigida,
        recurso: recurso.to_string(),
        papel: quem.papel.clone(),
        motivo: motivo.to_string(),
        decisao,
        espera_ms: None,
    };
    // A recusa por taxa: a ficha do papel acabou.
    let taxa_esgotada = |t: Taxada, quem: &Quem| Recusa {
        espera_ms: Some(t.espera_ms),
        ..recusa(
            Codigo::RateLimit,
            quem,
            "",
            "taxa do papel esgotada",
            t.decisao,
        )
    };
    // Quem pede, e com que autoridade o comando roda se passar. A pessoa
    // decide pelo papel dela no registro, procurado agora pela sessão — a
    // mesma conta dos agentes, e a mesma auditoria.
    let (quem, autoridade) = match chamador {
        Chamador::Pessoa(id) => match quem_da_pessoa(id) {
            Ok(q) => (q, Autoridade::Pessoa { sessao: id }),
            Err(q) => {
                let motivo = "sessao de pessoa que acabou";
                let d = auditar(
                    &q,
                    comando.nome,
                    "",
                    Codigo::DenyNotAuthenticated,
                    parametros,
                    motivo,
                );
                return Err(recusa(Codigo::DenyNotAuthenticated, &q, "", motivo, d));
            }
        },
        Chamador::Processo {
            fio,
            autoridade,
            programa,
        } => {
            let mut q = quem_do_processo(autoridade);
            q.processo = Some(pelo_processo(fio, &programa));
            let manifesto;
            let antes = if let Autoridade::Pessoa { sessao } = autoridade
                && quem_da_pessoa(sessao).is_err()
            {
                // Uma pessoa que saiu, ou uma chave revogada, não deixa o
                // processo dela pedir nada — como recusaria o pedido dela.
                Some((Codigo::DenyNotAuthenticated, "sessao de pessoa que acabou"))
            } else if so_do_canal(comando) {
                Some((
                    Codigo::DenyPermission,
                    "so um canal do agente pede este comando",
                ))
            } else if let Acesso::Exige(p) = comando.acesso
                && !programa.permite(p)
            {
                // O manifesto: o que o programa não declarou ele não exerce,
                // qualquer que seja o papel de quem o lançou.
                manifesto = alloc::format!("o manifesto nao declara {}", p.nome());
                Some((Codigo::DenyPermission, manifesto.as_str()))
            } else {
                None
            };
            if let Some((codigo, motivo)) = antes {
                // A C-PEDIR (a): o programa que insiste num comando que não
                // declarou, ou que só o canal do agente pede, paga a ficha do
                // papel de quem o lançou antes de a recusa se gravar — como
                // o processo contido, mais abaixo —, e a insistência dele
                // passa a ouvir a recusa da taxa, que a auditoria agrega. Sem
                // papel não há ficha: a recusa passa pelo teto de quem não
                // tem papel, a C-PEDIR (b) — ver [`auditar_recusa`].
                if let Err(t) = passar_pela_taxa(&q, comando.nome, parametros) {
                    return Err(taxa_esgotada(t, &q));
                }
                let d = auditar_recusa(chamador, &q, comando.nome, "", codigo, parametros, motivo);
                return Err(recusa(codigo, &q, "", motivo, d));
            }
            (q, autoridade)
        }
        // Outro dispositivo: a relação e a pessoa dela, procuradas agora.
        Chamador::Remoto {
            dispositivo,
            relacao,
            epoca,
            programa,
            ..
        } => match quem_do_dispositivo(dispositivo, relacao, Some(programa)) {
            Ok(q) => (
                q,
                Autoridade::Remoto {
                    dispositivo,
                    relacao,
                    epoca,
                },
            ),
            Err(q) => {
                let motivo = "relacao ou pessoa que nao esta ativa";
                let d = auditar(
                    &q,
                    comando.nome,
                    "",
                    Codigo::DenyNotAuthenticated,
                    parametros,
                    motivo,
                );
                return Err(recusa(Codigo::DenyNotAuthenticated, &q, "", motivo, d));
            }
        },
        Chamador::Sessao(sessao) => match quem_da_sessao(sessao) {
            Ok(q) => {
                let chave = q.chave;
                (q, Autoridade::Sessao { sessao, chave })
            }
            Err(q) => {
                let detalhe = if q.chave.is_some() {
                    "chave revogada"
                } else {
                    "sessao sem aperto"
                };
                let d = auditar(
                    &q,
                    comando.nome,
                    "",
                    Codigo::DenyNotAuthenticated,
                    parametros,
                    detalhe,
                );
                return Err(recusa(Codigo::DenyNotAuthenticated, &q, "", detalhe, d));
            }
        },
    };
    // De outro dispositivo só chega o conjunto fechado do domínio por onde
    // o pedido veio — o da malha pelo enlace, `politica::enlace::METODOS`;
    // o do fluxo, `politica::fluxo::METODOS_REMOTOS` —, e nunca com
    // `device`: o pedido que chegou não vai a um terceiro. Antes de tudo o
    // que vale para quem é daqui: um comando de fora do conjunto é
    // recusado por isso. O motivo cabe no teto do detalhe com a relação e
    // o programa atestado que o precedem — ver `quem_do_dispositivo`.
    if let Chamador::Remoto { dominio, .. } = chamador {
        let motivo = if !dominio.aceita(comando.nome) {
            Some("de outro dispositivo so chega o conjunto fechado")
        } else if params.member(politica::enlace::PARAMETRO).is_some() {
            Some("um pedido de outro dispositivo nao vai a um terceiro")
        } else {
            None
        };
        if let Some(motivo) = motivo {
            let d = auditar(
                &quem,
                comando.nome,
                "",
                Codigo::DenyPermission,
                parametros,
                motivo,
            );
            return Err(recusa(Codigo::DenyPermission, &quem, "", motivo, d));
        }
    }
    // O endpoint da malha é de um processo, e só ele o abre, o fecha, lê o
    // que chega por ele e confirma — ver `malha::so_de_processo`.
    if crate::malha::so_de_processo(comando.nome) && !matches!(chamador, Chamador::Processo { .. })
    {
        let motivo = "so um processo pede este comando: o endpoint da malha e dele";
        let d = auditar(
            &quem,
            comando.nome,
            "",
            Codigo::DenyPermission,
            parametros,
            motivo,
        );
        return Err(recusa(Codigo::DenyPermission, &quem, "", motivo, d));
    }
    // As pontas de um fluxo são processos — daqui, ou o par, pelo domínio
    // do fluxo, que só chega aos dele. Ver `fluxo::so_de_processo`.
    if crate::fluxo::so_de_processo(comando.nome)
        && !matches!(chamador, Chamador::Processo { .. })
        && !matches!(
            chamador,
            Chamador::Remoto {
                dominio: Dominio::Fluxo,
                ..
            }
        )
    {
        let motivo = "so um processo e ponta de um fluxo";
        let d = auditar(
            &quem,
            comando.nome,
            "",
            Codigo::DenyPermission,
            parametros,
            motivo,
        );
        return Err(recusa(Codigo::DenyPermission, &quem, "", motivo, d));
    }
    // Um journal recusado: as revogações que ele perdeu não se sabem, e
    // nenhuma credencial vale — ver `persistencia::revogacoes_desconhecidas`.
    if credenciada(autoridade)
        && let Some(motivo) = crate::persistencia::revogacoes_desconhecidas()
    {
        let detalhe = "journal recusado: as revogacoes nao se sabem";
        let d = auditar_recusa(
            chamador,
            &quem,
            comando.nome,
            "",
            Codigo::DenyNotAuthenticated,
            parametros,
            detalhe,
        );
        crate::log_warn!("autorizacao", "credencial recusada: {}", motivo);
        return Err(recusa(Codigo::DenyNotAuthenticated, &quem, "", detalhe, d));
    }
    // O orçamento — ver [`orcamento_do_pedido`]. O exercício de autoridade
    // paga a ficha do papel aqui, antes de tudo, como sempre. O pedido sobre
    // um recurso já aberto de quem pede só tem o orçamento dele depois da
    // decisão: é só o que o gate autoriza que sai da taxa.
    *orcamento = orcamento_do_pedido(chamador, autoridade, &quem, comando, params);
    if *orcamento == Orcamento::Taxa
        && let Err(t) = passar_pela_taxa(&quem, comando.nome, parametros)
    {
        return Err(taxa_esgotada(t, &quem));
    }
    // Quem está contido pede, e o gate recusa: o processo isolado, o agente
    // suspenso, a credencial suspensa — ver [`crate::contencao`]. Depois da
    // taxa, para a insistência de um contido não encher a auditoria. Uma
    // operação por prova passa: a prova é a autoridade, e a sessão por onde
    // ela veio é só o transporte — o administrador recupera o sistema
    // mesmo pela porta de quem foi contido.
    if exigida.is_some()
        && let Some((codigo, motivo)) = crate::contencao::recusa(chamador, autoridade)
    {
        let d = auditar_recusa(
            chamador,
            &quem,
            comando.nome,
            "",
            codigo,
            parametros,
            motivo,
        );
        return Err(recusa(codigo, &quem, "", motivo, d));
    }

    // Um comando sobre uma conexão aberta — `net.send`, `net.recv`,
    // `net.close` — nomeia a conexão pelo número, e o recurso é o destino
    // dela, resolvido para quem pede: o número de outro titular, ou um que
    // não existe, não resolve. Ver `rede::conexoes`. Um comando da malha
    // decide a intenção — a do pedido, ou a do endpoint ou da entrega que
    // ele nomeia, resolvida do mesmo jeito. Ver `malha::recurso_do_pedido`.
    let mut sem_recurso = None;
    let recurso = if exigida.is_some_and(Permissao::alvo_e_papel) {
        // O alvo de uma contenção — ou do término de um processo —, no
        // texto em que a auditoria o grava;
        // vazio se o pedido não diz um alvo que se leia — a decisão diz por
        // quê.
        crate::contencao::Alvo::do_pedido(comando.nome, params)
            .map(|a| a.texto())
            .unwrap_or_default()
    } else if comando.recurso == Some(crate::rede::conexoes::PARAMETRO) {
        let dono = crate::rede::conexoes::Dono::do_chamador(chamador, quem.chave);
        let numero = params
            .member(crate::rede::conexoes::PARAMETRO)
            .and_then(|v| v.as_u64());
        match crate::rede::conexoes::destino_para(numero, &dono) {
            Ok(destino) => destino.texto(),
            Err(motivo) => {
                sem_recurso = Some(motivo);
                recurso_do_pedido(comando, params)
            }
        }
    } else if exigida.is_some_and(Permissao::recurso_e_intencao) {
        // Um pedido a outro dispositivo resolve a entrega no que este canal
        // mandou a ele — ver `enlace::recurso_do_pedido`.
        let resolvido = if exigida == Some(Permissao::FabricStream) {
            // O fluxo resolve o dele: a intenção do pedido, a do endpoint
            // de quem aceita, a do fluxo de que quem pede é ponta — ver
            // `fluxo::recurso_do_pedido`.
            crate::fluxo::recurso_do_pedido(chamador, comando, params)
        } else if params.member(politica::enlace::PARAMETRO).is_some() {
            crate::enlace::recurso_do_pedido(chamador, comando, params)
        } else {
            crate::malha::recurso_do_pedido(chamador, quem.chave, comando, params)
        };
        match resolvido {
            Ok(intencao) => intencao,
            Err(motivo) => {
                sem_recurso = Some(motivo);
                recurso_do_pedido(comando, params)
            }
        }
    } else {
        recurso_do_pedido(comando, params)
    };
    // Os outros recursos do pedido — o destino de um rename, os caminhos
    // de um lote —: cada um decidido pela mesma conta, e o primeiro que
    // recusa recusa o pedido inteiro.
    let mais = mais_recursos(comando, params);
    let mut destino = None;
    let (codigo, detalhe) = match comando.acesso {
        // A prova é conferida dentro da operação, e a decisão dela é
        // gravada lá, com o papel do administrador.
        Acesso::PorProva => (Codigo::Allow, "a autorizacao e a prova"),
        Acesso::Exige(_) if papel_de_teto(&quem) => TETO_NAO_SE_EXERCE,
        // A conexão — ou o endpoint, ou a entrega — que não resolveu: a
        // permissão vem antes da existência, como num destinatário — quem
        // não tem `net.connect` ouve `DENY_PERMISSION` e não descobre se o
        // número existe; quem tem ouve `DENY_RESOURCE`, e a auditoria grava
        // o motivo.
        Acesso::Exige(permissao) if let Some(motivo) = sem_recurso => {
            match decidir_de(&quem, permissao, "") {
                (Codigo::DenyResource, _) => (Codigo::DenyResource, motivo),
                outra => outra,
            }
        }
        Acesso::Exige(permissao) if permissao.recurso_e_destino() => {
            let (codigo, detalhe, resolvido) =
                decidir_destino(quem.papel.as_deref(), permissao, &recurso);
            destino = resolvido;
            (codigo, detalhe)
        }
        Acesso::Exige(permissao) if permissao.alvo_e_papel() => {
            decidir_contencao(quem.papel.as_deref(), permissao, comando.nome, &recurso)
        }
        Acesso::Exige(permissao) => todos_os_recursos(comando, &recurso, &mais)
            .map(|r| decidir_de(&quem, permissao, r))
            .find(|(c, _)| !c.permite())
            .unwrap_or((Codigo::Allow, "")),
    };
    // O código de fora da imagem pede só enquanto o papel de quem o lançou
    // confia no editor que o selou: a última condição, depois de o papel
    // ter permitido — então há papel a perguntar —, e decidida a cada
    // pedido, como o papel.
    let sem_confianca;
    let (codigo, detalhe) = match chamador {
        Chamador::Processo { programa, .. } if codigo.permite() && exigida.is_some() => {
            match editor_sem_confianca(&programa, quem.papel.as_deref()) {
                Some(motivo) => {
                    sem_confianca = motivo;
                    (Codigo::DenyPolicy, sem_confianca.as_str())
                }
                None => (codigo, detalhe),
            }
        }
        _ => (codigo, detalhe),
    };
    // O pedido da malha a outro dispositivo: a segunda permissão,
    // `fabric.remote`, sobre o dispositivo — na mesma decisão, depois da
    // primeira ter permitido. O fluxo também: o `device` de quem abre e o
    // par de um fluxo aberto daqui, a cada escrita e leitura, com
    // `fabric.remote`; o par de um fluxo que ele abriu e a ponta daqui
    // aceitou, com `fabric.accepted` (a HO-I1) — ver
    // `fluxo::dispositivo_do_pedido`.
    let mut remoto = None;
    let do_fluxo = if exigida == Some(Permissao::FabricStream) {
        crate::fluxo::dispositivo_do_pedido(chamador, comando, params)
    } else {
        None
    };
    // Um `device` que não é texto vai à decisão como o texto vazio, e ela
    // o recusa: nunca passa por local.
    let do_enlace = politica::enlace::metodo_do_enlace(comando.nome)
        .then(|| {
            params.member(politica::enlace::PARAMETRO).map(|v| {
                (
                    Permissao::FabricRemote,
                    String::from(v.as_str().unwrap_or("")),
                )
            })
        })
        .flatten();
    let segunda = do_enlace.as_ref().or(do_fluxo.as_ref());
    let (codigo, detalhe) = match (comando.acesso, segunda) {
        (Acesso::Exige(_), Some((permissao, texto))) if codigo.permite() => {
            match decidir_o_dispositivo(chamador, autoridade, &quem, *permissao, texto) {
                Ok(d) => {
                    remoto = Some(d);
                    (codigo, detalhe)
                }
                Err(r) => r,
            }
        }
        _ => (codigo, detalhe),
    };
    // O orçamento do pedido sobre um recurso já aberto, decidido o pedido.
    // O que o gate recusa não é operação sobre um recurso autorizado: segue
    // o caminho de todo exercício de autoridade, e paga a ficha — a
    // insistência de quem perdeu a autoridade não enche a auditoria. O que
    // ele autoriza respeita a capacidade do caminho da auditoria — ver
    // [`crate::oleoduto`].
    match *orcamento {
        Orcamento::Taxa => {}
        _ if !codigo.permite() => {
            *orcamento = Orcamento::Taxa;
            if let Err(t) = passar_pela_taxa(&quem, comando.nome, parametros) {
                return Err(taxa_esgotada(t, &quem));
            }
        }
        Orcamento::Fecho(_) => {}
        Orcamento::Dados(p) if crate::oleoduto::tem_lugar(p) => {}
        Orcamento::Dados(p) => {
            let espera = params.member("wait").and_then(|v| v.as_u64()).unwrap_or(0);
            if espera > 0 && !pode_adiar {
                // A reexecução de quem já esperou: passa, na margem do anel
                // — uma por pedido suspenso.
                crate::metricas::DADOS_NA_MARGEM.fetch_add(1, Ordering::Relaxed);
            } else if let Some(e) = (espera > 0)
                .then(|| crate::rede::espera::Espera::pela_auditoria(p, espera))
                .flatten()
            {
                // Adiado: nem gravado, nem executado — a decisão de agora
                // não vale para depois. Quem despachou espera o caminho
                // andar, e pede de novo, inteiro, por este gate.
                crate::oleoduto::adiou(p);
                crate::metricas::ADIADOS.fetch_add(1, Ordering::Relaxed);
                return Ok(Decisao::Adiada(e));
            } else {
                // Sem `wait` — ou sem relógio para o prazo —, o pedido não
                // pode esperar, e não passa de graça: volta a gastar a ficha
                // do papel, como qualquer pedido, e a taxa grava a primeira
                // recusa e conta as outras.
                crate::metricas::DADOS_PELA_TAXA.fetch_add(1, Ordering::Relaxed);
                *orcamento = Orcamento::Taxa;
                if let Err(t) = passar_pela_taxa(&quem, comando.nome, parametros) {
                    return Err(taxa_esgotada(t, &quem));
                }
            }
        }
    }
    // O recurso da auditoria: todos, em ordem.
    let mut recurso_gravado = String::new();
    let dispositivo_pedido = params
        .member(politica::enlace::PARAMETRO)
        .and_then(|v| v.as_str())
        .filter(|_| politica::enlace::metodo_do_enlace(comando.nome))
        .or(do_fluxo
            .as_ref()
            .map(|(_, d)| d.as_str())
            .filter(|d| !d.is_empty()));
    for r in todos_os_recursos(comando, &recurso, &mais).chain(dispositivo_pedido) {
        if !recurso_gravado.is_empty() {
            recurso_gravado.push_str(" ; ");
        }
        recurso_gravado.push_str(r);
    }
    // A recusa do processo sem papel passa pelo teto dele — a C-PEDIR (b),
    // ver [`auditar_recusa`] —; a licença se grava sempre.
    let decisao = if codigo.permite() {
        auditar(
            &quem,
            comando.nome,
            &recurso_gravado,
            codigo,
            parametros,
            detalhe,
        )
    } else {
        auditar_recusa(
            chamador,
            &quem,
            comando.nome,
            &recurso_gravado,
            codigo,
            parametros,
            detalhe,
        )
    };
    // O registro de um pedido sobre um recurso aberto ocupa o caminho da
    // auditoria até um consumidor levá-lo: entra na conta do principal.
    if let Orcamento::Dados(p) | Orcamento::Fecho(p) = *orcamento {
        crate::oleoduto::registrou(p, decisao);
    }
    if !codigo.permite() {
        return Err(recusa(codigo, &quem, &recurso_gravado, detalhe, decisao));
    }
    // Depois do `ALLOW`, e só dele: quem foi recusado não agiu.
    let permissao = match comando.acesso {
        Acesso::Exige(p) => Some(p),
        Acesso::PorProva => None,
    };
    contar(&quem, comando.nome, permissao);
    let (pedinte, programa) = match chamador {
        Chamador::Sessao(s) => (Pedinte::Canal(s), None),
        Chamador::Pessoa(_) => (Pedinte::Pessoa, None),
        Chamador::Processo { fio, programa, .. } => (Pedinte::Processo(fio), Some(programa)),
        Chamador::Remoto { .. } => (Pedinte::Enlace, None),
    };
    let recursos: Vec<String> = todos_os_recursos(comando, &recurso, &mais)
        .map(String::from)
        .collect();
    Ok(Decisao::Licenca(Autorizado {
        comando,
        autoridade,
        pedinte,
        destino,
        decidido: Decidido {
            quem,
            metodo: comando.nome,
            decisao,
            permissao,
            recursos,
            programa,
            remoto,
        },
    }))
}

/// A segunda permissão de um pedido da malha a outro dispositivo —
/// `permissao` sobre `dispositivo:<nome>`, com o papel de quem pede, e o
/// manifesto, se é um processo: `fabric.remote` para levar ao par e para o
/// fluxo que a ponta daqui abriu, `fabric.accepted` para o fluxo que o par
/// abriu e a ponta daqui aceitou (ver `fluxo::dispositivo_do_pedido`). Só
/// quem age por uma pessoa fala com outro dispositivo, e o nome se resolve
/// no espaço dela: o dispositivo de outra pessoa responde o mesmo que um
/// que não existe. O suspenso não recebe nada daqui.
fn decidir_o_dispositivo(
    chamador: Chamador,
    autoridade: Autoridade,
    quem: &Quem,
    permissao: Permissao,
    texto: &str,
) -> Result<DispositivoDecidido, (Codigo, &'static str)> {
    let pessoa = match autoridade {
        Autoridade::Pessoa { sessao } => crate::pessoas::dona_da_sessao(sessao),
        _ => None,
    }
    .ok_or((
        Codigo::DenyPermission,
        "so quem age por uma pessoa fala com outro dispositivo",
    ))?;
    if let Chamador::Processo { programa, .. } = chamador
        && !programa.permite(permissao)
    {
        return Err((Codigo::DenyPermission, sem_no_manifesto(permissao)));
    }
    let nome = politica::arquivo::nome_de_dispositivo(texto).ok_or((
        Codigo::InvalidArgument,
        "`device` nao e `dispositivo:<nome>`",
    ))?;
    let (c, d) = decidir_de(quem, permissao, texto);
    if !c.permite() {
        return Err((c, d));
    }
    let (chave, relacao) = crate::dispositivos::da_pessoa(nome, &pessoa.0).ok_or((
        Codigo::DenyResource,
        "o dispositivo nao existe para quem pede",
    ))?;
    if crate::contencao::dispositivo_suspenso(&chave) {
        return Err((Codigo::DenyCredential, "dispositivo suspenso"));
    }
    Ok(DispositivoDecidido {
        recurso: String::from(texto),
        chave,
        relacao: relacao.id,
        permissao,
    })
}

/// O motivo da recusa pelo manifesto que não declara a segunda permissão:
/// `fabric.remote`, ou a do fluxo aceito — as duas únicas que o gate
/// decide sobre o dispositivo de um pedido a outro Duke.
fn sem_no_manifesto(permissao: Permissao) -> &'static str {
    if permissao == Permissao::FabricRemote {
        "o manifesto nao declara fabric.remote"
    } else {
        "o manifesto nao declara fabric.accepted"
    }
}

/// Grava um pedido que não chegou a ser um comando: JSON quebrado, método
/// desconhecido, parâmetros recusados. `INVALID_ARGUMENT`.
///
/// Pela taxa de quem pediu, como um pedido válido: um pedido quebrado custa
/// o mesmo trabalho e o mesmo registro. Sem ela, um programa — que pede na
/// velocidade de uma máquina — enchia a auditoria e o journal de lixo, e a
/// enxurrada empurrava para fora do anel o que importa. Passada a rajada,
/// a taxa grava a primeira recusa e conta as seguintes.
pub fn auditar_invalido(chamador: Chamador, metodo: &str, parametros: &[u8], detalhe: &str) {
    let quem = match chamador {
        Chamador::Pessoa(id) => match quem_da_pessoa(id) {
            Ok(q) | Err(q) => q,
        },
        Chamador::Sessao(s) => match quem_da_sessao(s) {
            Ok(q) | Err(q) => q,
        },
        Chamador::Processo {
            fio,
            autoridade,
            programa,
        } => {
            let mut q = quem_do_processo(autoridade);
            q.processo = Some(pelo_processo(fio, &programa));
            q
        }
        Chamador::Remoto {
            dispositivo,
            relacao,
            programa,
            ..
        } => match quem_do_dispositivo(dispositivo, relacao, Some(programa)) {
            Ok(q) | Err(q) => q,
        },
    };
    if passar_pela_taxa(&quem, metodo, parametros).is_err() {
        return;
    }
    // O processo sem papel não tem a taxa: o teto dele — a C-PEDIR (b).
    auditar_recusa(
        chamador,
        &quem,
        metodo,
        "",
        Codigo::InvalidArgument,
        parametros,
        detalhe,
    );
}

/// Grava um registro de enchimento, como a serial e sem passar pela taxa:
/// para os casos da auditoria do journal, que precisam de muitos registros
/// — transbordar o anel, empurrar uma decisão — e não de pedidos.
#[cfg(feature = "modo-teste")]
pub fn auditar_enchimento_de_teste(metodo: &str, parametros: &[u8], detalhe: &str) {
    let quem = match quem_da_sessao(crate::agent::sessao::SERIAL) {
        Ok(q) | Err(q) => q,
    };
    auditar(
        &quem,
        metodo,
        "",
        Codigo::InvalidArgument,
        parametros,
        detalhe,
    );
}

/// Só para a suíte: um registro do kernel com os cinco textos vazios —
/// agente, papel, método, recurso e detalhe —, sem sessão de pessoa nem
/// chave: o menor que a codificação dá
/// ([`politica::auditoria::MENOR_CODIFICADO`]). Para o caso que enche um
/// registro do journal com o maior lote de ponteiros que a cópia do coletor
/// pode copiar.
#[cfg(feature = "modo-teste")]
pub fn auditar_minimo_de_teste() -> u64 {
    let quem = Quem {
        titular: Titular::Kernel,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: String::new(),
        chave: None,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, "", "", Codigo::Allow, &[], "")
}

/// Só para a suíte: este núcleo tem a trava da auditoria na mão agora —
/// pela conferência da ordem das travas, sem tomá-la.
#[cfg(feature = "modo-teste")]
pub fn auditoria_na_mao_de_teste() -> bool {
    AUDITORIA.na_mao_deste_nucleo()
}

/// Só para a suíte: a última sequência da cadeia, lida com a trava — a
/// rede da suíte que confere que só se diz gravado o que a cadeia tem (ver
/// `persistencia::auditoria_foi_gravada`).
#[cfg(feature = "modo-teste")]
pub fn ultima_seq_de_teste() -> u64 {
    crate::arch::sem_interrupcoes(|| AUDITORIA.lock().as_ref().map_or(0, |c| c.ultima_seq()))
}

/// Só na suíte: quantas vezes um fio vigiado pediu memória ao alocador, e
/// quantas devolveu, com a trava da auditoria na mão — o que nem a cópia
/// da auditoria para o journal (ver "A cópia", em `persistencia`), nem quem
/// anexa ao anel pelo gate, nem os relatórios que leem o anel, nem o boot
/// que adota a cadeia do journal fazem: o registro novo vem com a memória
/// pedida antes, o que sai pela ponta é devolvido depois, quem lê copia
/// ponteiros para um lugar reservado antes, e a adoção tira os registros do
/// boot do anel dele em vez de copiá-los (ver [`adotar_auditoria`]). Ou,
/// com [`vigiar_a_reposta`](alocacoes_sob_a_auditoria_de_teste::vigiar_a_reposta),
/// com a trava da cadeia que o journal refaz no boot na mão — ver
/// `persistencia::repor_lido_na_auditoria`. O alocador pergunta a cada
/// pedido e a cada devolução, antes de tomar a trava dele, e a pergunta não
/// aloca nem toma trava nenhuma.
#[cfg(feature = "modo-teste")]
pub mod alocacoes_sob_a_auditoria_de_teste {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// O fio vigiado, como `id + 1`; zero, nenhum.
    static VIGIADO: AtomicU64 = AtomicU64::new(0);
    static PEDIDOS: AtomicU64 = AtomicU64::new(0);
    static DEVOLUCOES: AtomicU64 = AtomicU64::new(0);
    /// A trava vigiada é a da cadeia que o journal refaz, e não a da
    /// auditoria.
    static A_REPOSTA: AtomicBool = AtomicBool::new(false);

    /// Vigia o fio `fio`, com as duas contas zeradas, com a trava da
    /// auditoria.
    pub fn vigiar(fio: u64) {
        PEDIDOS.store(0, Ordering::Release);
        DEVOLUCOES.store(0, Ordering::Release);
        A_REPOSTA.store(false, Ordering::Release);
        VIGIADO.store(fio + 1, Ordering::Release);
    }

    /// Vigia o fio `fio`, com as duas contas zeradas, com a trava da cadeia
    /// que o journal refaz.
    pub fn vigiar_a_reposta(fio: u64) {
        PEDIDOS.store(0, Ordering::Release);
        DEVOLUCOES.store(0, Ordering::Release);
        A_REPOSTA.store(true, Ordering::Release);
        VIGIADO.store(fio + 1, Ordering::Release);
    }

    /// Para de vigiar; devolve a conta dos pedidos.
    pub fn esquecer() -> u64 {
        VIGIADO.store(0, Ordering::Release);
        PEDIDOS.load(Ordering::Acquire)
    }

    /// A conta das devoluções da última vigia — lida depois de
    /// [`esquecer`], que para a conta.
    pub fn devolucoes() -> u64 {
        DEVOLUCOES.load(Ordering::Acquire)
    }

    /// Se quem chama é o fio vigiado, com a trava vigiada na mão.
    fn vigiado_com_a_trava() -> bool {
        let vigiado = VIGIADO.load(Ordering::Relaxed);
        vigiado != 0
            && vigiado == crate::fios::id_atual_sem_trava() + 1
            && if A_REPOSTA.load(Ordering::Relaxed) {
                crate::persistencia::reposta_na_mao_de_teste()
            } else {
                super::AUDITORIA.na_mao_deste_nucleo()
            }
    }

    /// Chamada pelo alocador a cada pedido de memória.
    pub fn ao_alocar() {
        if vigiado_com_a_trava() {
            PEDIDOS.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Chamada pelo alocador a cada devolução de memória.
    pub fn ao_devolver() {
        if vigiado_com_a_trava() {
            DEVOLUCOES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Só para a suíte: os baldes dos serviços saem, e o pedido seguinte de
/// cada um começa um cheio. Os casos do tecido fazem as voltas do NSF uma
/// atrás da outra, sem a cadência do fio, e o balde é um só para todos
/// eles: sem isto, o que um caso gastou faltava ao seguinte, conforme a
/// velocidade da máquina. Os do serviço de hora, igual.
#[cfg(feature = "modo-teste")]
pub fn encher_a_taxa_do_servico_de_teste() {
    crate::arch::sem_interrupcoes(|| {
        for b in TAXAS.lock().baldes.iter_mut() {
            if b.is_some_and(|b| matches!(b.dono, Principal::Servico(_))) {
                *b = None;
            }
        }
    });
}

/// Decide uma chamada de sistema de um processo: abrir um arquivo, executar
/// um programa, prender-se ao pseudo-terminal. Com a autoridade do processo,
/// que é a de quem o lançou.
///
/// Um processo do sistema — o servidor de janelas, o Terminal, o que a
/// pessoa lançou — decide pelo papel da autoridade local, e vai para a
/// auditoria como os outros: a autoridade dele é a máxima que a política
/// enumera, e não um passe livre. O de um agente decide pelo papel do
/// agente, procurado agora.
pub fn autorizar_processo(permissao: Permissao, recurso: &str, metodo: &str) -> Codigo {
    // A mesma conta e o mesmo registro de [`autorizar_processo_com_decisao`],
    // sem guardar a decisão: quem só quer o código não paga a cópia do
    // recurso que a decisão de novo pede.
    let (quem, codigo, detalhe) = conta_da_chamada(permissao, recurso);
    auditar(&quem, metodo, recurso, codigo, &[], &detalhe);
    codigo
}

/// A decisão do gate sobre uma chamada de sistema de um processo, guardada
/// para a execução dela: o código, o número do registro e quem o gate
/// decidiu — o titular, o principal e o processo com o programa que pediu,
/// como a decisão os gravou. A execução ([`auditar_execucao_do_processo`])
/// vai em nome dele, como a de um comando ([`auditar_execucao`]): a sessão
/// que acaba entre a decisão e a gravação, ou o programa que o processo
/// adotou depois do ponto sem volta do `executar`, não mudam quem agiu.
///
/// E a permissão e o recurso decididos, para a decisão ser feita de novo
/// sobre eles, e não sobre outros; e o fio que pediu, para ela ser feita de
/// novo só nele — ver [`DecisaoDoProcesso::reconfirmar_com_o_codigo`].
pub struct DecisaoDoProcesso {
    codigo: Codigo,
    numero: u64,
    quem: Quem,
    permissao: Permissao,
    recurso: String,
    /// O fio da chamada que o gate decidiu: o processo, dentro dela.
    fio: u64,
}

impl DecisaoDoProcesso {
    /// O código da decisão.
    pub fn codigo(&self) -> Codigo {
        self.codigo
    }

    /// O número do registro da decisão, na auditoria — a execução o cita
    /// sozinha; só a suíte o pergunta.
    #[cfg(feature = "modo-teste")]
    pub fn numero(&self) -> u64 {
        self.numero
    }

    /// Decide de novo, agora, a chamada que o gate decidiu, com o código que
    /// ela vai rodar: a mesma conta ([`conta_da_chamada`]), sobre a mesma
    /// permissão e o mesmo recurso, com a autoridade e o programa do fio, o
    /// registro, a política, a contenção e a confiança no editor **de
    /// agora**; e a confiança no editor do código novo, se ele é de fora da
    /// imagem (`editor`), pela regra da conferência dele
    /// (`usuario::codigo::obter`): [`confianca_no_editor`], com o papel de
    /// quem chama. É o [`reconfirmar`] de uma chamada de sistema: ela não é
    /// um comando, e a decisão dela não mora na vaga do fio, mas aqui — o
    /// `reconfirmar` não a vê.
    ///
    /// É a última palavra do `executar` no ponto sem volta: o gate decide
    /// antes de o arquivo ser lido, e a leitura, a conferência do código e a
    /// preparação da imagem levam o tempo do arquivo — uma revogação, uma
    /// política nova ou uma contenção que chegue no meio não trocava a
    /// imagem por isso (o F4 do adversário do AE-1). A confiança no editor
    /// da imagem nova também: a conferência a pergunta antes de preparar, e
    /// um `policy.apply` que tira o editor do papel, ou o editor que sai do
    /// registro, no meio, não parava a troca — o código de quem já não é
    /// confiado entrava no processo, com os descritores dele.
    ///
    /// As perguntas, na ordem:
    ///
    /// - a decisão é desta chamada: o fio que pergunta é o que o gate
    ///   decidiu, e o gate permitiu — senão, fora de uma decisão autorizada
    ///   (`ERROR`, "fora de um comando autorizado"). Ela não se faz de novo
    ///   por outro fio, nem uma recusa vira permissão por ter sido feita de
    ///   novo depois;
    /// - quem chama ainda pede: vivo, e sem o fim pedido — a pergunta do
    ///   [`reconfirmar`] dos comandos (`DENY_CONTAINED`, "processo
    ///   encerrado", ver `contencao::PROCESSO_ENCERRADO`). Com o teto de
    ///   isolados cheio, o `process.terminate` só pede o fim, e o gate não
    ///   recusa quem não foi isolado: sem ela, a troca acontecia, os fluxos
    ///   da ponta acabavam com "o programa mudou", e o processo morria na
    ///   volta sem rodar a imagem nova;
    /// - a conta do gate, com as recusas dele;
    /// - a confiança no editor do código novo: `DENY_POLICY`, com o motivo
    ///   da falta e o editor (`politica::procedencia::Falta::motivo`, e
    ///   `politica::procedencia::nao_confiado`) — como o gate grava o editor
    ///   do programa de quem pede, e como a conferência grava o do código
    ///   novo no começo da mesma chamada. O processo ouve o `NEGADO` da
    ///   decisão de novo, como para as outras recusas dela.
    ///
    /// Não grava nada: a recusa é o resultado da execução da decisão, e
    /// quem chama a grava assim ([`auditar_execucao_do_processo`]).
    pub fn reconfirmar_com_o_codigo(
        &self,
        editor: Option<&[u8; 32]>,
    ) -> Result<(), (Codigo, Cow<'static, str>)> {
        if crate::fios::id_atual() != self.fio || !self.codigo.permite() {
            return Err((FORA_DE_UM_COMANDO.0, Cow::Borrowed(FORA_DE_UM_COMANDO.1)));
        }
        if crate::fios::encerrado(self.fio) {
            let (codigo, motivo) = crate::contencao::PROCESSO_ENCERRADO;
            return Err((codigo, Cow::Borrowed(motivo)));
        }
        let (quem, codigo, detalhe) = conta_da_chamada(self.permissao, &self.recurso);
        if !codigo.permite() {
            return Err((codigo, detalhe));
        }
        if let Some(chave) = editor
            && let Err((_, motivo)) = confianca_no_editor(quem.papel.as_deref(), chave)
        {
            return Err((Codigo::DenyPolicy, Cow::Owned(motivo)));
        }
        Ok(())
    }
}

/// Quem pede uma chamada de sistema, como a decisão o grava: a autoridade
/// do fio — a de quem o lançou; uma sessão de pessoa que acabou não tem
/// papel, e o papel vazio recusa — e, de um processo, o programa que ele
/// executa.
fn quem_da_chamada() -> (Quem, u64, Programa) {
    let mut quem = quem_do_processo(crate::fios::autoridade_atual());
    // O programa do fio: um processo é gravado como tal, e o manifesto dele
    // limita o que a autoridade alcançaria. Um fio do kernel não tem
    // imagem a atenuar.
    let (id, programa) = crate::fios::programa_atual();
    if programa != Programa::Kernel {
        quem.processo = Some(pelo_processo(id, &programa));
    }
    (quem, id, programa)
}

/// [`autorizar_processo`], com a decisão inteira — o número do registro e
/// quem o gate decidiu —, para quem grava depois o que a execução fez dela,
/// como `executar` com o código que não confere, e para quem a decide de
/// novo antes de concluir ([`DecisaoDoProcesso::reconfirmar_com_o_codigo`]).
pub fn autorizar_processo_com_decisao(
    permissao: Permissao,
    recurso: &str,
    metodo: &str,
) -> DecisaoDoProcesso {
    let (quem, codigo, detalhe) = conta_da_chamada(permissao, recurso);
    let numero = auditar(&quem, metodo, recurso, codigo, &[], &detalhe);
    DecisaoDoProcesso {
        codigo,
        numero,
        quem,
        permissao,
        recurso: recurso.to_string(),
        fio: crate::fios::id_atual(),
    }
}

/// A conta do gate sobre uma chamada de sistema do fio atual: quem pede —
/// ver [`quem_da_chamada`] —, o código e o detalhe, sem gravar nada. Uma
/// só, para a decisão ([`autorizar_processo_com_decisao`]) e para a decisão
/// de novo ([`DecisaoDoProcesso::reconfirmar_com_o_codigo`]): as mesmas
/// perguntas, na mesma ordem, com as mesmas recusas.
fn conta_da_chamada(permissao: Permissao, recurso: &str) -> (Quem, Codigo, Cow<'static, str>) {
    let (quem, id, programa) = quem_da_chamada();
    let autoridade = crate::fios::autoridade_atual();
    // O processo isolado, o agente suspenso, a credencial suspensa: as
    // chamadas de sistema também — abrir, executar, o terminal.
    let contida = crate::contencao::recusa(
        Chamador::Processo {
            fio: id,
            autoridade,
            programa,
        },
        autoridade,
    );
    let (codigo, detalhe): (Codigo, Cow<'static, str>) =
        match crate::persistencia::revogacoes_desconhecidas() {
            Some(_) if credenciada(autoridade) => (
                REVOGACOES_DESCONHECIDAS.0,
                Cow::Borrowed(REVOGACOES_DESCONHECIDAS.1),
            ),
            _ if let Some((codigo, motivo)) = contida => (codigo, Cow::Borrowed(motivo)),
            _ if !programa.permite(permissao) => (
                Codigo::DenyPermission,
                Cow::Owned(alloc::format!(
                    "o manifesto nao declara {}",
                    permissao.nome()
                )),
            ),
            _ if papel_de_teto(&quem) => {
                (TETO_NAO_SE_EXERCE.0, Cow::Borrowed(TETO_NAO_SE_EXERCE.1))
            }
            _ => {
                let (codigo, detalhe) = decidir(quem.papel.as_deref(), permissao, recurso);
                (codigo, Cow::Borrowed(detalhe))
            }
        };
    // A confiança no editor do código de fora da imagem: a última
    // condição, como no pedido de um comando.
    let (codigo, detalhe) = match editor_sem_confianca(&programa, quem.papel.as_deref()) {
        Some(motivo) if codigo.permite() => (Codigo::DenyPolicy, Cow::Owned(motivo)),
        _ => (codigo, detalhe),
    };
    (quem, codigo, detalhe)
}

/// Só na suíte: uma decisão de número `numero` sobre uma chamada do fio
/// atual, como [`autorizar_processo_com_decisao`] a guardaria, sem decidir
/// nem gravar — para o caso que confere só a forma da execução.
#[cfg(feature = "modo-teste")]
pub fn decisao_do_processo_de_teste(numero: u64) -> DecisaoDoProcesso {
    DecisaoDoProcesso {
        codigo: Codigo::Allow,
        numero,
        quem: quem_da_chamada().0,
        permissao: Permissao::ProcessRun,
        recurso: String::new(),
        fio: crate::fios::id_atual(),
    }
}

/// Se o processo `fio`, vivo, exerceria agora `permissao` sobre `recurso`:
/// a mesma conta do gate para um pedido dele — a autoridade de quem o
/// lançou e o programa que ele executa, a sessão da pessoa, as revogações
/// que o journal não perdeu, a contenção, o manifesto, o papel e a confiança
/// no editor —, com a política e o registro de agora, sem gravar nada.
///
/// É a pergunta da malha sobre o **outro lado**: um endpoint só aparece na
/// descoberta, e uma entrega só vai a ele, enquanto o dono receberia por
/// ele — ver [`crate::malha`]. Quem pede já foi decidido pelo gate; esta
/// conta não decide nada por ele.
pub fn processo_exerceria(fio: u64, permissao: Permissao, recurso: &str) -> bool {
    let Some((autoridade, programa)) = crate::fios::processo(fio) else {
        return false;
    };
    if let Autoridade::Pessoa { sessao } = autoridade
        && quem_da_pessoa(sessao).is_err()
    {
        return false;
    }
    if credenciada(autoridade) && crate::persistencia::revogacoes_desconhecidas().is_some() {
        return false;
    }
    let chamador = Chamador::Processo {
        fio,
        autoridade,
        programa,
    };
    if crate::contencao::recusa(chamador, autoridade).is_some() || !programa.permite(permissao) {
        return false;
    }
    let quem = quem_do_processo(autoridade);
    !papel_de_teto(&quem)
        && decidir(quem.papel.as_deref(), permissao, recurso)
            .0
            .permite()
        && editor_sem_confianca(&programa, quem.papel.as_deref()).is_none()
}

/// Se o par `dispositivo`, pela relação `relacao`, exerceria agora
/// `permissao` sobre `recurso`: a mesma conta do gate para um pedido dele —
/// a relação ativa e a pessoa dela, o dispositivo não suspenso, as
/// revogações que o journal não perdeu, e a interseção do papel da relação,
/// do da pessoa e do teto `remoto` —, com a política e o registro de agora,
/// sem gravar nada.
///
/// É a reconfirmação de quem abriu um fluxo vindo de outro Duke, no aceite —
/// ver [`crate::fluxo`]. Não monta chamador nenhum: decide pela mesma conta.
pub fn remoto_exerceria(
    dispositivo: &[u8; 32],
    relacao: &[u8; 16],
    permissao: Permissao,
    recurso: &str,
) -> bool {
    if crate::persistencia::revogacoes_desconhecidas().is_some()
        || crate::contencao::dispositivo_suspenso(dispositivo)
    {
        return false;
    }
    let Ok(quem) = quem_do_dispositivo(*dispositivo, *relacao, None) else {
        return false;
    };
    !papel_de_teto(&quem) && decidir_de(&quem, permissao, recurso).0.permite()
}

/// Grava o que a execução de uma chamada de sistema fez da decisão
/// `decisao` — o `executar` que o gate deixou, e que o código lido recusou,
/// que a ordem adiou ou que falhou —, em nome do mesmo principal que o gate
/// decidiu: o titular, o principal e o processo com o programa que pediu,
/// guardados na decisão, como a execução de um comando
/// ([`auditar_execucao`]). Não os monta de novo: a sessão que acabou no
/// meio sairia anônima, e o processo que trocou de imagem sairia em nome
/// do programa novo, que não pediu nada. O detalhe leva a decisão no fim.
pub fn auditar_execucao_do_processo(
    decisao: &DecisaoDoProcesso,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
) -> u64 {
    let mut quem = decisao.quem.clone();
    let detalhe = citando(&mut quem, detalhe, decisao.numero);
    auditar(&quem, metodo, recurso, codigo, &[], &detalhe)
}

/// Se a autoridade vem de uma credencial que pode ter sido revogada: a
/// chave de um agente, ou uma pessoa. A serial e o `sistema` não.
fn credenciada(a: Autoridade) -> bool {
    matches!(
        a,
        Autoridade::Sessao { chave: Some(_), .. }
            | Autoridade::Pessoa { .. }
            | Autoridade::Remoto { .. }
    )
}

/// Quem faz uma transição de mensagem, para a auditoria: a autoridade do
/// comando em execução, um titular que não está agindo — o revogado, o
/// administrador pela prova —, ou o próprio kernel, quando o prazo vence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtorDeMensagem {
    Autoridade(Autoridade),
    Dono(politica::mensagens::Dono),
    Kernel,
}

/// Grava um evento de mensagem — ver [`crate::mensagens`]. Nunca o corpo:
/// o recurso é o id, e o detalhe, o que aconteceu.
pub fn auditar_mensagem(
    ator: AtorDeMensagem,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
) {
    auditar(&quem_do_ator(ator), metodo, recurso, codigo, &[], detalhe);
}

/// As cotas de um envio, pela política em vigor: a de remetente do papel
/// de quem manda — resolvido como a auditoria o resolve —, e a de caixa do
/// papel do destinatário, o que a decisão resolveu.
pub fn cotas_de_mensagens(
    ator: AtorDeMensagem,
    papel_do_destinatario: &str,
) -> politica::mensagens::Cotas {
    let remetente = quem_do_ator(ator).papel;
    com_politica(|p| p.cotas_de_mensagens(remetente.as_deref(), Some(papel_do_destinatario)))
}

/// Quem é o ator de uma transição de mensagem, com o papel de agora.
fn quem_do_ator(ator: AtorDeMensagem) -> Quem {
    use politica::mensagens::Dono;
    match ator {
        AtorDeMensagem::Autoridade(Autoridade::Sistema) => quem_local("sistema"),
        AtorDeMensagem::Autoridade(Autoridade::Sessao { sessao, chave }) => {
            quem_da_autoridade(sessao, chave)
        }
        AtorDeMensagem::Autoridade(Autoridade::Pessoa { sessao }) => match quem_da_pessoa(sessao) {
            Ok(q) | Err(q) => q,
        },
        AtorDeMensagem::Autoridade(Autoridade::Servico(s)) => quem_do_servico(s),
        AtorDeMensagem::Autoridade(Autoridade::Remoto {
            dispositivo,
            relacao,
            ..
        }) => match quem_do_dispositivo(dispositivo, relacao, None) {
            Ok(q) | Err(q) => q,
        },
        AtorDeMensagem::Dono(Dono::Serial) => {
            quem_da_autoridade(crate::agent::sessao::SERIAL, None)
        }
        AtorDeMensagem::Dono(Dono::Agente(k)) => quem_da_autoridade(SESSAO_DA_PESSOA, Some(k)),
        AtorDeMensagem::Dono(Dono::Pessoa(p)) => {
            let id = sigilo::pessoas::IdPessoa(p);
            Quem {
                titular: Titular::Pessoa,
                sessao: SESSAO_DA_PESSOA,
                sessao_de_pessoa: None,
                agente: id.texto(),
                chave: None,
                papel: crate::pessoas::pessoa(id).map(|p| p.papel),
                processo: None,
                servico: None,
                remoto: None,
            }
        }
        AtorDeMensagem::Dono(Dono::Administrador(k)) => {
            let papel = crate::identidade::papel_do_administrador(&k);
            Quem {
                titular: Titular::Administrador,
                sessao: SESSAO_DA_PESSOA,
                sessao_de_pessoa: None,
                agente: papel.as_ref().map(|(n, _)| n.clone()).unwrap_or_default(),
                chave: Some(k),
                papel: papel.and_then(|(_, p)| p),
                processo: None,
                servico: None,
                remoto: None,
            }
        }
        AtorDeMensagem::Kernel => Quem {
            titular: Titular::Kernel,
            sessao: SESSAO_DA_PESSOA,
            sessao_de_pessoa: None,
            agente: "kernel".to_string(),
            chave: None,
            papel: None,
            processo: None,
            servico: None,
            remoto: None,
        },
    }
}

/// Grava um evento de arrendamento — ver [`crate::coordenacao`] —, em nome
/// de quem o tem ou o pediu: a pessoa pela sessão dela, o agente pela
/// sessão do canal e a chave. Sem titular, ninguém: uma pessoa num console
/// sem login.
pub fn auditar_arrendamento(
    titular: Option<&politica::arrendamento::Titular>,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
) {
    use politica::arrendamento::Titular as T;
    let quem = match titular {
        Some(T::Pessoa { sessao, .. }) => match quem_da_pessoa(crate::pessoas::IdSessao(*sessao)) {
            Ok(q) | Err(q) => q,
        },
        Some(T::Agente { sessao, chave }) => quem_da_autoridade(*sessao, *chave),
        None => quem_sem_login(),
    };
    auditar(&quem, metodo, recurso, codigo, &[], detalhe);
}

/// Recusa um pedido feito num console sem ninguém entrado: só `login` e
/// `ajuda` passam antes do login, e o resto — um comando, conhecido ou não,
/// uma palavra do console, uma tecla de função — é `DENY_NOT_AUTHENTICATED`,
/// gravado com o console; menos o `logout`, que só diz que ninguém entrou,
/// sem registro.
///
/// O `metodo` é o do pedido — o nome do comando que existe, o de uma
/// palavra do console (a troca da própria senha, o pareamento), a tecla
/// —, ou [`COMANDO_DESCONHECIDO`] para a linha que não é comando — quem
/// chama confere o registro antes —, e **nunca** vai o resumo dos
/// parâmetros: o registro leva o resumo do vazio, o de sempre de quem não
/// tem parâmetros. O que se digita num
/// console sem ninguém pode ser uma senha no lugar errado — antes de
/// `login`, ou no console que não era o da senha —: a primeira palavra
/// iria em claro para a auditoria, que o journal guarda, e o resto — também
/// o que vem depois do nome de um comando — num resumo sem chave, que se
/// adivinha fora da máquina por dicionário. É a regra do login, que não
/// grava o nome que não é de ninguém (ver [`crate::pessoas::autenticar`]),
/// e a de que a senha não vai à auditoria: o N6 a aplicou à linha que não é
/// comando, e o I7, ao comando que existe. Antes do login, a decisão é a
/// mesma qualquer que seja o parâmetro, e o registro também — e não mudam
/// nem com a presença dele: a troca da própria senha com algo na linha,
/// que o console recusava antes sem registro, chega aqui como a `senha`
/// sozinha desde o lote B2 do #448 (`interpretador::comecar_troca`).
pub fn recusar_sem_login(console: crate::pessoas::Console, metodo: &str) {
    auditar(
        &quem_sem_login(),
        metodo,
        &console.texto(),
        Codigo::DenyNotAuthenticated,
        &[],
        "ninguem entrou no console",
    );
}

/// O método que vai à auditoria por uma linha que não é comando, digitada
/// num console sem ninguém entrado — ver [`recusar_sem_login`]. Sempre o
/// mesmo, e, como o comando que existe, sem o resumo dos parâmetros: o que
/// a pessoa digitou não fica em lugar nenhum do registro. Os parênteses e o
/// espaço não cabem num nome do registro de comandos, e o marcador não
/// colide com nenhum.
pub const COMANDO_DESCONHECIDO: &str = "(comando desconhecido)";

/// Decide uma ação da pessoa de um console na interface — uma tecla de
/// função, um clique num botão da barra —: `ui.act` sobre o elemento, com a
/// sessão de quem está no console. Sem ninguém entrado, ou com uma sessão
/// que acabou, `DENY_NOT_AUTHENTICATED`. Grava nos dois casos.
pub fn autorizar_acao_da_pessoa(
    console: crate::pessoas::Console,
    sessao: Option<crate::pessoas::IdSessao>,
    elemento: u32,
) -> Codigo {
    let recurso = alloc::format!("{} elemento {}", console.texto(), elemento);
    let quem = match sessao.map(quem_da_pessoa) {
        Some(Ok(q)) => q,
        Some(Err(q)) => {
            auditar(
                &q,
                "ui.act",
                &recurso,
                Codigo::DenyNotAuthenticated,
                &[],
                "sessao de pessoa que acabou",
            );
            return Codigo::DenyNotAuthenticated;
        }
        None => {
            auditar(
                &quem_sem_login(),
                "ui.act",
                &recurso,
                Codigo::DenyNotAuthenticated,
                &[],
                "ninguem entrou no console",
            );
            return Codigo::DenyNotAuthenticated;
        }
    };
    let contida = sessao.and_then(|id| {
        crate::contencao::recusa(Chamador::Pessoa(id), Autoridade::Pessoa { sessao: id })
    });
    let (codigo, detalhe) = if let Some(recusa) = contida {
        recusa
    } else if papel_de_teto(&quem) {
        TETO_NAO_SE_EXERCE
    } else {
        decidir(quem.papel.as_deref(), Permissao::UiAct, "")
    };
    auditar(&quem, "ui.act", &recurso, codigo, &[], detalhe);
    if codigo.permite() {
        contar(&quem, "ui.act", Some(Permissao::UiAct));
    }
    codigo
}

/// O método da troca da própria senha — o nome da permissão —, na
/// auditoria e no marcador da operação no journal.
pub const TROCA_DA_PROPRIA_SENHA: &str = "credential.change_self";

/// A pessoa da sessão `sessao` pode trocar a própria senha agora?
/// `credential.change_self`, com o papel que o registro dá a ela **agora**,
/// e as mesmas perguntas, na mesma ordem, de toda ação de pessoa: a sessão
/// vale; o journal não foi recusado — senão nenhuma credencial vale —; a
/// credencial não está suspensa; o papel não é um teto; e a política dá a
/// permissão. Não há outro caminho: nem o `sistema`, nem a serial, nem um
/// agente chegam aqui — só a sessão de uma pessoa, e a troca é da
/// credencial da dona dela.
///
/// Decide quem **pode**, e não quem **é**: a prova da senha atual é a
/// outra metade, feita pela troca — ver
/// [`crate::pessoas::trocar_a_propria_senha`]. Não grava: quem pergunta
/// grava o desfecho, uma vez, com [`auditar_troca_da_propria_senha`].
pub fn decidir_troca_da_propria_senha(sessao: crate::pessoas::IdSessao) -> (Codigo, &'static str) {
    let Ok(quem) = quem_da_pessoa(sessao) else {
        return (Codigo::DenyNotAuthenticated, "sessao de pessoa que acabou");
    };
    if crate::persistencia::revogacoes_desconhecidas().is_some() {
        return (
            Codigo::DenyNotAuthenticated,
            "journal recusado: as revogacoes nao se sabem",
        );
    }
    if let Some(recusa) =
        crate::contencao::recusa(Chamador::Pessoa(sessao), Autoridade::Pessoa { sessao })
    {
        return recusa;
    }
    if papel_de_teto(&quem) {
        return TETO_NAO_SE_EXERCE;
    }
    decidir(quem.papel.as_deref(), Permissao::CredentialChangeSelf, "")
}

/// Grava um desfecho da troca da própria senha: a pessoa da sessão como
/// titular — com o papel dela de agora, se a sessão ainda vale —, o
/// recurso que a troca alcança — `pessoa:<id>`, a dona da sessão —, o
/// código e o detalhe. Nada secreto vai junto: nem as senhas, nem o
/// verificador, nem o sal — os parâmetros gravados são os de pedido
/// nenhum. Devolve o número do registro; o que valeu conta na atividade.
pub fn auditar_troca_da_propria_senha(
    sessao: crate::pessoas::IdSessao,
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
) -> u64 {
    let (Ok(quem) | Err(quem)) = quem_da_pessoa(sessao);
    let seq = auditar(&quem, TROCA_DA_PROPRIA_SENHA, recurso, codigo, &[], detalhe);
    if codigo.permite() {
        contar(
            &quem,
            TROCA_DA_PROPRIA_SENHA,
            Some(Permissao::CredentialChangeSelf),
        );
    }
    seq
}

/// O método da cerimônia de pareamento — o nome da permissão —, na
/// auditoria e no marcador da operação no journal.
pub const PAREAMENTO: &str = "device.pair";

/// O método de desfazer uma relação — o nome da permissão.
pub const ESQUECIMENTO: &str = "device.forget";

/// O método do aperto de uma cerimônia de pareamento, no Duke que aceita:
/// como o `link.open` do enlace, de ninguém ainda.
pub const APERTO_DO_PAREAMENTO: &str = "pair.open";

/// A pessoa da sessão `sessao` pode abrir — ou gravar, no commit — uma
/// cerimônia de pareamento para o dispositivo de nome `nome`? As mesmas
/// perguntas, na mesma ordem, da troca da própria senha: a sessão vale; o
/// journal não foi recusado; nem a sessão nem a credencial estão contidas;
/// o papel não é um teto. E então a política: `device.pair` — sem alcance
/// — **e** `device.forget dispositivo:<nome>`: ninguém cria uma relação que
/// não consiga desfazer, e o nome fica enumerado pela política, como todo
/// alcance de dispositivo. Só a sessão de uma pessoa chega aqui: nem o
/// `sistema`, nem a serial, nem um agente, nem um processo.
///
/// Decide quem **pode**, e não quem **é**: a prova — o código digitado nos
/// dois teclados e a senha — é a cerimônia. Não grava: quem pergunta grava
/// o desfecho, com [`auditar_pareamento`].
pub fn decidir_pareamento(sessao: crate::pessoas::IdSessao, nome: &str) -> (Codigo, &'static str) {
    let Ok(quem) = quem_da_pessoa(sessao) else {
        return (Codigo::DenyNotAuthenticated, "sessao de pessoa que acabou");
    };
    if crate::persistencia::revogacoes_desconhecidas().is_some() {
        return (
            Codigo::DenyNotAuthenticated,
            "journal recusado: as revogacoes nao se sabem",
        );
    }
    if let Some(recusa) =
        crate::contencao::recusa(Chamador::Pessoa(sessao), Autoridade::Pessoa { sessao })
    {
        return recusa;
    }
    if papel_de_teto(&quem) {
        return TETO_NAO_SE_EXERCE;
    }
    let (codigo, motivo) = decidir(quem.papel.as_deref(), Permissao::DevicePair, "");
    if !codigo.permite() {
        return (codigo, motivo);
    }
    let recurso = alloc::format!("{}{nome}", politica::arquivo::PREFIXO_DE_DISPOSITIVO);
    match decidir(quem.papel.as_deref(), Permissao::DeviceForget, &recurso) {
        (Codigo::Allow, _) => (Codigo::Allow, ""),
        (Codigo::DenyPermission, _) => (
            Codigo::DenyPermission,
            "o papel nao tem device.forget: a relacao nao se desfaria",
        ),
        (codigo, _) => (
            codigo,
            "o nome nao esta no alcance de device.forget do papel",
        ),
    }
}

/// Grava um desfecho da cerimônia de pareamento — a abertura, a recusa, a
/// gravação, o fim sem gravar —: a pessoa da sessão como titular, com o
/// papel dela de agora, se a sessão ainda vale; o recurso,
/// `dispositivo:<nome>`; o código e o detalhe. Nada da prova vai junto:
/// nem o código de conferência, nem o nonce, nem a senha. Devolve o número
/// do registro — o da gravação vai ao journal com a relação.
pub fn auditar_pareamento(
    sessao: crate::pessoas::IdSessao,
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
) -> u64 {
    let (Ok(quem) | Err(quem)) = quem_da_pessoa(sessao);
    let seq = auditar(&quem, PAREAMENTO, recurso, codigo, &[], detalhe);
    if codigo.permite() {
        contar(&quem, PAREAMENTO, Some(Permissao::DevicePair));
    }
    seq
}

/// Grava o desfazimento de uma relação que a própria cerimônia gravou e o
/// outro lado desistiu de gravar: a pessoa da sessão como titular, o
/// recurso `dispositivo:<nome>`. Tirar é a direção segura: o desfazimento
/// não depende de a sessão ainda valer.
pub fn auditar_esquecimento(
    sessao: crate::pessoas::IdSessao,
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
) -> u64 {
    let (Ok(quem) | Err(quem)) = quem_da_pessoa(sessao);
    auditar(&quem, ESQUECIMENTO, recurso, codigo, &[], detalhe)
}

/// Grava um aperto de cerimônia de pareamento no Duke que aceita, de
/// ninguém ainda, com a chave que ele alegou — ou nenhuma, se nem a
/// primeira mensagem abriu.
pub fn auditar_aperto_do_pareamento(chave: Option<[u8; 32]>, codigo: Codigo, detalhe: &str) {
    let quem = Quem {
        titular: Titular::Anonimo,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: String::new(),
        chave,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, APERTO_DO_PAREAMENTO, "", codigo, &[], detalhe);
}

/// Pode nascer mais um processo com a autoridade `autoridade`? A cota de
/// processos do papel de quem é a autoridade — a linha `processos` da
/// política —, contada pela identidade, e não pela sessão (a decisão
/// COTA-SOMA): a chave de um agente, em todas as sessões dela; uma pessoa,
/// em todos os logins; o sistema (ver [`crate::fios::IdentidadeDaCota`]).
/// Sem papel, nada nasce. Uma recusa vai para a auditoria, com a
/// contagem.
///
/// A cota conta toda vaga que um processo do titular ocupa na tabela de
/// fios: os vivos, os que estão nascendo, os zumbis — o filho que saiu e
/// que o pai, vivo, ainda não colheu — e os mortos que não são zumbis — o
/// filho colhido, o órfão, o do `user.run` —, até o coletor recolher o
/// morto (a decisão 14.1, com a alternativa 1 da decisão sobre o achado
/// A1; ver [`crate::fios::processos_de`]). O morto conta para a autoridade
/// dele — a do processo que morreu, herdada do pai numa bifurcação — e
/// para nenhuma outra.
///
/// Devolve a cota, que quem lança passa ao escalonador: a contagem daqui é
/// a resposta rápida, e a que vale é a do nascimento, feita junto com a
/// reserva da vaga — ver [`crate::fios::criar_processo`]. Quando aquela
/// recusa, quem lança chama [`recusar_pela_cota`], e a recusa vai para a
/// auditoria do mesmo jeito. E o que pode mudar até o nascimento é
/// conferido de novo nele, antes de o processo poder rodar: no `fork`, as
/// perguntas daqui menos a conta ([`reconfirmar_bifurcacao`]); no
/// `user.run`, o comando inteiro ([`reconfirmar_o_lancamento`]).
///
/// Quem pede é o de [`quem_pede_um_processo`]: num `user.run` que um
/// processo pede pela interface nativa, o processo do pedido, e não o
/// executor que roda o comando.
///
/// A recusa devolve o código e o motivo, como quem pediu os ouve: o da
/// auditoria, menos o que é só deste caso — o nome do editor, a contagem
/// da cota ([`crate::fios::COTA_ESGOTADA`]) —, que a auditoria guarda. Com
/// o detalhe que ela gravou, [`permitir_processo_com_o_detalhe`].
pub fn permitir_processo(
    autoridade: Autoridade,
    metodo: &str,
) -> Result<usize, (Codigo, &'static str)> {
    permitir_processo_com_o_detalhe(autoridade, metodo)
        .map_err(|(codigo, ouvido, _)| (codigo, ouvido))
}

/// Uma recusa das perguntas sobre quem pede um processo: o código; o motivo
/// como quem pediu o ouve — sem o que é só deste caso, o nome do editor, a
/// contagem da cota —; e o detalhe como a auditoria o gravou, com eles. É o
/// detalhe que o desfecho do `user.run` repete (`usuario::lancar_por`).
pub type RecusaDeQuemPede = (Codigo, &'static str, Cow<'static, str>);

/// [`permitir_processo`], com o detalhe que a auditoria gravou na recusa —
/// para o lançamento gravar, dentro de um comando, o desfecho do `user.run`
/// com ele (ver `usuario::lancar_por`).
///
/// # A recusa, gravada como o gate a grava
///
/// A recusa vai à auditoria aqui, como sempre foi: `process.run` — ou
/// `process.fork` —, o recurso vazio, quem pede de agora e o detalhe. É a
/// decisão do gate sobre quem pede, e continua sem citar a decisão do
/// comando que lança. O desfecho do `user.run` é outro registro, que quem
/// lança grava: a execução da decisão do comando, com o mesmo código e o
/// mesmo detalhe, em nome de quem o gate decidiu (o lote A4, #466) — acima
/// do teto, abreviado pela citação, como toda execução (`citando`); a
/// recusa daqui, sem a citação, tem mais lugar.
pub fn permitir_processo_com_o_detalhe(
    autoridade: Autoridade,
    metodo: &str,
) -> Result<usize, RecusaDeQuemPede> {
    let (quem, cota) = perguntar_por_quem_pede(autoridade, metodo)?;
    if let Some(ocupacao) = crate::fios::cota_cheia(autoridade, cota) {
        let crate::fios::Ocupacao {
            ocupados,
            mortos_por_recolher,
        } = ocupacao;
        let (codigo, detalhe) =
            recusar_pela_cota_com(quem, metodo, ocupados, mortos_por_recolher, cota);
        return Err((codigo, crate::fios::COTA_ESGOTADA, Cow::Owned(detalhe)));
    }
    Ok(cota)
}

/// O método de uma bifurcação, na decisão e na auditoria.
const BIFURCACAO: &str = "process.fork";

/// A recusa de quem pede sem decisão — o comando que não foi decidido pelo
/// gate, o pedido nativo sem o programa que o gate decidiu —: a mesma de
/// [`reconfirmar`] fora de um comando autorizado; e o lançamento que não é o
/// do comando — outra autoridade, um caminho que o gate não decidiu — e o
/// do kernel por conta própria depois do boot (ver
/// [`reconfirmar_o_lancamento`]).
const FORA_DE_UM_COMANDO: (Codigo, &str) = (Codigo::Error, "fora de um comando autorizado");

/// A recusa de quem tem credencial com o journal recusado: as revogações
/// que ele perdeu não se sabem, e nenhuma credencial vale — ver
/// `persistencia::revogacoes_desconhecidas`. A mesma do gate de um comando
/// e de uma chamada de sistema, e da reconfirmação.
const REVOGACOES_DESCONHECIDAS: (Codigo, &str) = (
    Codigo::DenyNotAuthenticated,
    "journal recusado: as revogacoes nao se sabem",
);

/// Quem pede um processo — o fio e o programa que fazem o pedido — e como
/// a auditoria o grava: o titular da autoridade e, se quem pede é um
/// processo, `pelo processo N (<programa>)`, como em todo pedido de um
/// processo ([`pelo_processo`]).
struct QuemPede {
    quem: Quem,
    fio: u64,
    /// O programa de quem pede; `None` se não se sabe — o pedido nativo
    /// sem o programa que o gate decidiu (ver [`quem_pede_um_processo`]):
    /// quem pergunta recusa, e não supõe um.
    programa: Option<Programa>,
}

/// [`QuemPede`] um processo com `autoridade`, agora.
///
/// # Quem pede
///
/// Num `fork`, o fio de agora: o processo, dentro da chamada. Num
/// `user.run` que um processo pede pela interface nativa, o comando roda
/// no executor, e não no fio do processo (ver [`crate::nativo`]): quem
/// pede é o processo do pedido ([`Pedinte::Processo`]), com o programa que
/// o gate decidiu ([`programa_decidido`]) — o fio de agora é o do
/// executor, que ninguém isola, e perguntar por ele deixava o processo
/// isolado lançar. Pelo canal, pelo console, ou fora de um comando — o
/// boot —, o fio de agora é um fio do kernel: o titular, sem processo.
///
/// # O programa que não se sabe
///
/// O pedido nativo sem o programa que o gate decidiu não vem de produção —
/// o gate decide todo pedido de um processo com o programa dele —, e não se
/// supõe outro: nem o que o fio tem agora, nem "sem imagem", que passava
/// pela confiança no editor sem pergunta nenhuma. O programa fica `None`, e
/// quem pergunta recusa, como fora de um comando autorizado. Na auditoria,
/// quem pede vai como `pelo processo N (sem imagem)`.
fn quem_pede_um_processo(autoridade: Autoridade) -> QuemPede {
    let mut quem = quem_do_processo(autoridade);
    let (fio, programa) = match pedinte() {
        Some(Pedinte::Processo(fio)) => (fio, programa_decidido()),
        _ => {
            let (fio, programa) = crate::fios::programa_atual();
            (fio, Some(programa))
        }
    };
    if programa != Some(Programa::Kernel) {
        quem.processo = Some(pelo_processo(fio, &programa.unwrap_or(Programa::SemImagem)));
    }
    QuemPede {
        quem,
        fio,
        programa,
    }
}

/// As perguntas do gate sobre quem pede um processo, menos a conta da
/// cota: quem pede é sabido; as revogações que o journal não perdeu; quem
/// pede, se é um processo, vivo e sem o fim pedido; a contenção; a
/// confiança no editor; e o papel, que diz a cota. Cada recusa vai para a
/// auditoria com quem pede (ver [`QuemPede`]) e volta o código, o motivo
/// como quem pediu os ouve (ver [`permitir_processo`]) e o detalhe que a
/// auditoria gravou ([`RecusaDeQuemPede`]); passando, voltam quem pede e a
/// cota.
fn perguntar_por_quem_pede(
    autoridade: Autoridade,
    metodo: &str,
) -> Result<(Quem, usize), RecusaDeQuemPede> {
    let QuemPede {
        quem,
        fio,
        programa,
    } = quem_pede_um_processo(autoridade);
    // As recusas de texto fixo: o que quem pediu ouve é o que a auditoria
    // grava.
    let recusar = |(codigo, motivo): (Codigo, &'static str)| -> RecusaDeQuemPede {
        auditar(&quem, metodo, "", codigo, &[], motivo);
        (codigo, motivo, Cow::Borrowed(motivo))
    };
    // O pedido de um processo sem o programa que o gate decidiu: não se
    // pergunta mais nada sobre quem não se sabe.
    let Some(programa) = programa else {
        return Err(recusar(FORA_DE_UM_COMANDO));
    };
    // Um journal recusado: nenhuma credencial vale — a pergunta do gate de
    // todo comando e de toda chamada de sistema, que a reconfirmação refaz.
    // Sem ela aqui, o processo de uma chave ou de uma pessoa bifurcava com
    // o journal recusado: o `fork` não passa por outro gate.
    if credenciada(autoridade) && crate::persistencia::revogacoes_desconhecidas().is_some() {
        return Err(recusar(REVOGACOES_DESCONHECIDAS));
    }
    // Quem pede, se é um processo, ainda pede: o que acabou, ou tem o fim
    // pedido, é o isolado que vai acabar — o código da contenção, logo
    // abaixo, com o detalhe do que aconteceu, também sem o isolamento que a
    // poda tira do morto, ou que o teto de isolados não deixou entrar (ver
    // `fios::encerrado` e `contencao::PROCESSO_ENCERRADO`). Um fio do kernel
    // não é processo: o titular pede por ele.
    if programa != Programa::Kernel && crate::fios::encerrado(fio) {
        return Err(recusar(crate::contencao::PROCESSO_ENCERRADO));
    }
    // Quem está contido não lança nem bifurca: o filho de um processo
    // isolado nasceria livre.
    if let Some(recusa) = crate::contencao::recusa(
        Chamador::Processo {
            fio,
            autoridade,
            programa,
        },
        autoridade,
    ) {
        return Err(recusar(recusa));
    }
    // O código de fora da imagem em cujo editor o papel não confia mais
    // também não lança nem bifurca: o filho levaria o mesmo programa, e
    // nasceria só para ser recusado em cada pedido. A auditoria leva o
    // editor; quem pediu ouve a falta.
    if let Some((falta, motivo)) = sem_confianca_no_editor(&programa, quem.papel.as_deref()) {
        auditar(&quem, metodo, "", Codigo::DenyPolicy, &[], &motivo);
        return Err((Codigo::DenyPolicy, falta.motivo(), Cow::Owned(motivo)));
    }
    // Sem papel — a sessão de pessoa que acabou, a chave revogada —, nada
    // nasce.
    let cota = quem
        .papel
        .as_deref()
        .and_then(|papel| com_politica(|p| p.papel(papel).map(|r| r.processos)));
    let Some(cota) = cota else {
        const SEM_PAPEL: (Codigo, &str) = (Codigo::DenyRole, "sem papel, nenhum processo");
        return Err(recusar(SEM_PAPEL));
    };
    Ok((quem, cota as usize))
}

/// As perguntas do gate sobre quem bifurca, de novo, no nascimento do
/// filho — as revogações, a vida, a contenção, a confiança no editor e o
/// papel —: a última palavra da chamada antes de o filho poder rodar — ver
/// [`crate::fios::bifurcar`].
///
/// # Por que de novo
///
/// O gate pergunta em [`permitir_processo`], antes de o espaço ser copiado
/// e de a vaga ser reservada, e o que ele perguntou pode mudar no meio. Um
/// `process.isolate` — ou um `process.terminate`, que isola antes —
/// deixava nascer um filho livre de um processo que já estava isolado: o
/// isolamento é do fio, e o filho nasce com outro. A credencial suspensa,
/// a sessão de pessoa que acabou, a chave revogada, a confiança no editor
/// retirada, o journal recusado deixavam nascer um filho que o gate
/// recusaria — sem papel, só ocupando a vaga, recusado em cada pedido. E o
/// fim pedido de quem bifurca, com o teto de isolados cheio, deixava nascer
/// o filho de quem já ia acabar. Aqui as mesmas perguntas, sobre o mesmo
/// fio e a mesma autoridade, com as mesmas recusas, gravadas como as do
/// gate: nenhuma regra nova; as de sempre, conferidas onde a janela acaba.
///
/// # Menos a conta
///
/// A cota não é contada aqui: a conta que vale é a do escalonador, na
/// seção crítica que reservou a vaga do filho — com ele já contado —, e
/// pela cota que o gate leu. Uma cota rebaixada no meio vale para o
/// próximo pedido, como a de um processo que já existe.
///
/// Uma mudança depois destas perguntas acha o filho já na tabela,
/// nascendo, como um filho nascido um instante antes dela: o isolamento é
/// de um processo, e não da árvore.
///
/// A recusa gravada aqui é o registro dela, e o único: o gate do `fork` é
/// este, e não há decisão de um comando a fechar — o desfecho que o
/// `user.run` grava das mesmas perguntas não vale aqui.
pub fn reconfirmar_bifurcacao(autoridade: Autoridade) -> Result<(), (Codigo, &'static str)> {
    perguntar_por_quem_pede(autoridade, BIFURCACAO)
        .map(|_| ())
        .map_err(|(codigo, ouvido, _)| (codigo, ouvido))
}

/// Quem lança um processo, para a última palavra do nascimento — ver
/// [`reconfirmar_o_lancamento`] e `usuario::lancar_conferido`.
///
/// Só dois arquivos o nomeiam — este e `usuario/mod.rs`, que lança —, e o
/// `xtask` confere: [`Lancador::Kernel`], que passa fora de um comando sem
/// decisão nenhuma até o boot fechar os lançamentos do kernel
/// ([`fechar_os_lancamentos_do_kernel`]), não se diz de outro lugar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lancador {
    /// O comando em execução neste fio — o `user.run`, pedido pelo canal,
    /// pelo console ou pela interface nativa —, que o gate decidiu.
    Comando,
    /// O próprio kernel, por conta própria, e não um comando: o servidor de
    /// janelas e o Terminal, no boot (`usuario::lancar_como_sistema`); e a
    /// suíte, que lança direto. Ninguém pediu.
    Kernel,
}

/// A última palavra do nascimento de um processo: o comando que o lança —
/// o `user.run` —, decidido de novo ([`reconfirmar`]), antes de o processo
/// poder rodar (ver `usuario::lancar_conferido`).
///
/// # Só o comando decidido para `process.run`
///
/// O comando em volta lança só se o gate o decidiu para `process.run` — a
/// permissão do `user.run`, e de nenhum outro comando. Outro comando
/// decidido — um `fs.read`, uma operação por prova —, cujo handler
/// chamasse o lançamento, seria decidido de novo pela permissão **dele**, e
/// passaria: o processo nasceria sem decisão nenhuma de `process.run`.
/// Recusado como fora de um comando autorizado. Vale para os dois
/// lançadores: dentro de um comando, o lançamento é dele, diga quem lança o
/// que disser.
///
/// # Com a autoridade e o caminho do comando
///
/// O comando decidido de novo diz que **ele** ainda vale, e não que o
/// lançamento é o dele. Dentro do `user.run` de um operador, um lançamento
/// como o sistema (`usuario::lancar_como_sistema`), um `usuario::lancar_como`
/// com outra autoridade, ou um `usuario::lancar_conferido` com outro caminho
/// passavam: a auditoria gravava "processo N lancado" como a execução da
/// decisão do operador, e o processo nascia com outra autoridade, ou rodava
/// o que o gate não decidiu (o item 2 do lote A3 do #448). O único
/// chamador — o handler do `user.run` — passa a autoridade de agora e o
/// mesmo `path`, e a garantia era só essa linha. Num comando decidido para
/// `process.run`, qualquer que seja o lançador, o lançamento é o do
/// comando, ou não é:
///
/// - a `autoridade` do processo que nasce é a do comando
///   ([`autoridade_atual`]);
/// - o `caminho` é um dos recursos que o gate decidiu ([`alvo_decidido`]),
///   cru, como o handler o leu do pedido e o gate o decidiu. O exemplo
///   embutido, sem caminho, é o recurso vazio — e é assim que o gate decide
///   o `user.run` sem `path`: o `process.run` é de caminho, e o vazio não se
///   normaliza, `DENY_RESOURCE` para todo papel que tem `process.run`, o
///   sistema inclusive. O exemplo nunca nasce de dentro de um comando
///   decidido.
///
/// Recusado como fora de um comando autorizado — `ERROR` —, que quem chama
/// grava como a execução do comando, como a recusa do comando que não é o
/// `user.run`. A autoridade e o caminho vêm antes do comando decidido de
/// novo: o lançamento que não é o do comando é recusado por isso, qualquer
/// que seja o estado do comando. Não se conta quantos lançamentos o comando
/// faz: a amarração é pela autoridade e pelo caminho.
///
/// # Sem decisão, recusa
///
/// O que não se sabe não passa: fora de um comando decidido, a recusa de
/// [`reconfirmar`] — `ERROR`, "fora de um comando autorizado". As
/// exceções não são "qualquer um sem decisão"; cada uma se reconhece pelo
/// que é:
///
/// - o kernel que lança por conta própria — o servidor de janelas e o
///   Terminal, no boot; a suíte, que lança direto —: quem lança diz que é
///   ele ([`Lancador::Kernel`]), e só fora de um comando. Dentro de um, o
///   lançamento é do comando, e o comando é decidido de novo, diga quem
///   lança o que disser. Fora da suíte, só o boot diz isso
///   (`usuario::lancar_o_servidor_de_janelas` e `usuario::lancar_o_terminal`,
///   pelo `usuario::lancar_como_sistema`) — o `xtask` confere quem chama
///   cada um;
/// - a suíte que chama o handler do `user.run` direto, sem o gate: o
///   comando que ela monta não tem decisão (`como_comando_de_teste`,
///   `como_canal_de_teste`), e só ela o monta. Fora da compilação da
///   suíte o braço dele não existe, e o comando sem decisão é recusado.
///
/// # O kernel só lança por conta própria até o boot acabar de lançar
///
/// O `main.rs` fecha os lançamentos do kernel por conta própria depois do
/// servidor de janelas e do Terminal ([`fechar_os_lancamentos_do_kernel`]);
/// daí em diante, fora da suíte — que não os fecha no boot, e lança direto,
/// caso a caso; só o caso do trinco os fecha, e os reabre —, também o
/// [`Lancador::Kernel`] fora de um comando é recusado como fora de um
/// comando autorizado, gravado em nome do kernel. A documentação já dizia
/// "fora da suíte, só o boot", e o `xtask` confere quem chama; o trinco faz
/// o mesmo valer em tempo de execução — também para um lançamento do kernel
/// por conta própria num outro fio, sem comando, que a conferência das
/// fontes não distingue do boot. Nenhum caminho de produção lança como o
/// kernel depois do boot: o Terminal que a barra abre de novo, o servidor
/// de janelas o lança — um processo, pelo `bifurcar` e pelo `executar`,
/// chamadas dele, pelo gate —; o NSF, a hora, a energia e o botão são fios
/// do kernel, e não processos (o trinco do item 1 do lote A3 do #448).
///
/// # A mesma pergunta, antes
///
/// O que não é a decisão refeita — quem lança, com que autoridade, de que
/// caminho, e o trinco — o lançamento pergunta também no começo, antes das
/// perguntas sobre quem pede e da leitura do código
/// ([`conferir_o_lancamento`]): sem isso, um lançamento que não é o do
/// comando lia o arquivo com a autoridade dele, e a leitura que falhava se
/// gravava como a execução da decisão do operador, para um recurso que ela
/// não cobriu — e, com o trinco fechado, em nome do kernel, sem o trinco
/// chegar a recusar (o achado 2 do adversário do lote A3 do #448). A
/// mesma regra, mais cedo; aqui, no nascimento, ela vale inteira de novo,
/// com o comando decidido de novo.
///
/// Não grava nada, como [`reconfirmar`]: quem chama grava a recusa como a
/// execução do comando — ou, fora de um, em nome do kernel.
pub fn reconfirmar_o_lancamento(
    lancador: Lancador,
    autoridade: Autoridade,
    caminho: Option<&str>,
) -> Result<(), (Codigo, &'static str)> {
    if amarrado_ao_comando(lancador, autoridade, caminho)? {
        reconfirmar()
    } else {
        Ok(())
    }
}

/// A pergunta de [`reconfirmar_o_lancamento`] sobre o lançamento — quem
/// lança, com que autoridade e de que caminho, e o trinco do boot —, sem
/// decidir o comando de novo, para o começo do lançamento
/// (`usuario::lancar_conferido` e `usuario::lancar_pelo_kernel`): o que
/// ela recusa não lê o código nem pergunta nada sobre quem pede, e a
/// recusa é a mesma da última palavra — fora de um comando autorizado,
/// `ERROR` —, que quem chama grava como ela. A última palavra continua
/// inteira no nascimento.
///
/// Não grava nada.
pub fn conferir_o_lancamento(
    lancador: Lancador,
    autoridade: Autoridade,
    caminho: Option<&str>,
) -> Result<(), (Codigo, &'static str)> {
    amarrado_ao_comando(lancador, autoridade, caminho).map(|_| ())
}

/// O lançamento é o do comando, ou uma das exceções sem decisão — ver
/// [`reconfirmar_o_lancamento`]: `Ok(true)` num comando decidido para
/// `process.run`, com a autoridade e um dos caminhos dele — falta decidi-lo
/// de novo ([`reconfirmar`]) —; `Ok(false)` numa exceção; e a recusa, fora
/// de um comando autorizado.
fn amarrado_ao_comando(
    lancador: Lancador,
    autoridade: Autoridade,
    caminho: Option<&str>,
) -> Result<bool, (Codigo, &'static str)> {
    let decidido = do_comando_deste_fio(|c| c.decidido.as_ref().map(|d| d.permissao));
    match (decidido, lancador) {
        (Some(Some(Some(Permissao::ProcessRun))), _) => {
            if autoridade != autoridade_atual() || !alvo_decidido(caminho.unwrap_or("")) {
                return Err(FORA_DE_UM_COMANDO);
            }
            Ok(true)
        }
        #[cfg(feature = "modo-teste")]
        (Some(None), _) => Ok(false),
        (None, Lancador::Kernel) if !LANCAMENTOS_DO_KERNEL_FECHADOS.load(Ordering::Acquire) => {
            Ok(false)
        }
        _ => Err(FORA_DE_UM_COMANDO),
    }
}

/// O boot já lançou os programas dele — ver [`fechar_os_lancamentos_do_kernel`]
/// e [`reconfirmar_o_lancamento`]. Fora da suíte, nada o reabre.
static LANCAMENTOS_DO_KERNEL_FECHADOS: AtomicBool = AtomicBool::new(false);

/// Fecha os lançamentos do kernel por conta própria, fora de um comando: o
/// `main.rs` o chama depois de lançar o servidor de janelas e o Terminal, e
/// só ele, fora da suíte — o `xtask` confere que, fora deste arquivo, onde
/// se define, só o `main.rs` o nomeia, e lá uma vez, logo depois dos dois
/// lançamentos, no mesmo bloco, pelo caminho do pacote, que nada sombreia,
/// e fora de uma macro. Fechar
/// só estreita: chamado antes da hora, o boot não lançaria os dois — o
/// servidor e o Terminal ficariam de fora, com a recusa no log e na
/// auditoria —, e nada que o gate não decidiu nasceria.
pub fn fechar_os_lancamentos_do_kernel() {
    LANCAMENTOS_DO_KERNEL_FECHADOS.store(true, Ordering::Release);
}

/// Só para a suíte: reabre os lançamentos do kernel por conta própria,
/// depois do caso que os fecha — a suíte lança direto, caso a caso.
#[cfg(feature = "modo-teste")]
pub fn reabrir_os_lancamentos_do_kernel_de_teste() {
    LANCAMENTOS_DO_KERNEL_FECHADOS.store(false, Ordering::Release);
}

/// O escalonador recusou o nascimento porque a cota encheu entre a
/// decisão e a reserva da vaga — outro processo do mesmo titular nasceu,
/// em outro núcleo. Vai para a auditoria como a recusa de
/// [`permitir_processo`], com `M de M`: a recusa do nascimento é a que só
/// sabe que a cota encheu no meio, e é por esse texto que a auditoria a
/// distingue da do gate. Os mortos por recolher são os da conta do
/// nascimento — `ocupacao`, tirada na mesma seção crítica que recusou —,
/// no máximo M.
///
/// Devolve o código e o detalhe que gravou — `cota de processos do papel:
/// M de M[, …]` —, para o lançamento gravar, dentro de um comando, o
/// desfecho do `user.run` com ele (ver `usuario::lancar_por`). O `fork` não
/// o usa: o gate dele é este registro.
pub fn recusar_pela_cota(
    autoridade: Autoridade,
    metodo: &str,
    ocupacao: crate::fios::Ocupacao,
    cota: usize,
) -> (Codigo, String) {
    recusar_pela_cota_com(
        quem_pede_um_processo(autoridade).quem,
        metodo,
        cota,
        ocupacao.mortos_por_recolher.min(cota),
        cota,
    )
}

/// A recusa da cota na auditoria, pela política, com a contagem (ver
/// [`detalhe_da_cota`]). `quem` é o de [`quem_pede_um_processo`]: a de um
/// processo — o que bifurca, ou o que pede o `user.run` pela interface
/// nativa — diz também o processo, o fio e o programa, como o registro da
/// bifurcação permitida ([`auditar_bifurcacao`]). O titular é o mesmo de
/// antes; o processo vai no detalhe, como em todo pedido de um processo.
/// Devolve o código e o detalhe gravado, sem quem pede na frente.
fn recusar_pela_cota_com(
    quem: Quem,
    metodo: &str,
    ocupados: usize,
    mortos_por_recolher: usize,
    cota: usize,
) -> (Codigo, String) {
    let detalhe = detalhe_da_cota(ocupados, mortos_por_recolher, cota);
    auditar(&quem, metodo, "", Codigo::DenyPolicy, &[], &detalhe);
    (Codigo::DenyPolicy, detalhe)
}

/// O texto da recusa da cota: `cota de processos do papel: N de M` — N, o
/// que o titular ocupa na conta do gate (a do nascimento grava M, ver
/// [`recusar_pela_cota`]); M, a cota — e, quando há entre os N mortos que
/// esperam o coletor, `, K mortos por recolher` (ou `1 morto`).
///
/// # Os mortos por recolher
///
/// A conta vê os mortos que não são zumbis até o coletor os recolher, e o
/// `process.list` não os mostra: quem ouvia "N de M" podia ver na lista
/// menos de N processos do titular — o achado A1-4. Com os K dito, N − K é
/// o que a lista mostrava do titular no instante da conta (ver
/// [`crate::fios::Ocupacao`]). Sem mortos por recolher, o texto é o de
/// sempre: a contagem, a decisão e o registro não mudam, só o texto diz
/// mais.
///
/// # O teto do detalhe
///
/// Curto de propósito: com o `pelo processo N (…)` de uma bifurcação, o
/// detalhe passa do teto da auditoria
/// ([`politica::auditoria::MAIOR_DETALHE`]), e o que encolhe primeiro é a
/// descrição do programa — o nome, depois o editor —, e não este texto
/// ([`politica::auditoria::detalhe_composto`]). Os números têm no máximo
/// dois dígitos — a cota tem teto de 64, e a tabela, 95 vagas —, e o texto,
/// no máximo 36 bytes sem os mortos por recolher e 60 com eles. Ao lado de
/// quem pediu abreviado — 35 bytes mais os dígitos do fio, no código da
/// imagem; 40 mais os dígitos, com o editor, desde o resumo de 16 dígitos
/// da descrição (eram 27 e 32) —, o texto sem os mortos cabe inteiro com
/// um fio de até 18 dígitos; com eles, acima do teto, perde o fim numa
/// fronteira de palavra (`…, 12 mortos por ?`), e a conta — `N de M` — fica
/// com um fio de até 15 dígitos ao lado do editor, e com qualquer fio no
/// código da imagem.
fn detalhe_da_cota(ocupados: usize, mortos_por_recolher: usize, cota: usize) -> String {
    match mortos_por_recolher {
        0 => alloc::format!("cota de processos do papel: {ocupados} de {cota}"),
        1 => {
            alloc::format!("cota de processos do papel: {ocupados} de {cota}, 1 morto por recolher")
        }
        k => alloc::format!(
            "cota de processos do papel: {ocupados} de {cota}, {k} mortos por recolher"
        ),
    }
}

/// O papel com que o gate decide os pedidos de quem age com `autoridade`:
/// o de quem lançou o processo. É o recurso de uma contenção dele —
/// `papel:<este>`.
pub fn papel_da_autoridade(autoridade: Autoridade) -> Option<String> {
    quem_do_processo(autoridade).papel
}

fn quem_do_processo(autoridade: Autoridade) -> Quem {
    match autoridade {
        Autoridade::Sistema => quem_local("sistema"),
        Autoridade::Sessao { sessao, chave } => quem_da_autoridade(sessao, chave),
        Autoridade::Pessoa { sessao } => match quem_da_pessoa(sessao) {
            Ok(q) | Err(q) => q,
        },
        Autoridade::Servico(s) => quem_do_servico(s),
        Autoridade::Remoto {
            dispositivo,
            relacao,
            ..
        } => match quem_do_dispositivo(dispositivo, relacao, None) {
            Ok(q) | Err(q) => q,
        },
    }
}

/// Grava o nascimento de um processo: como execução do comando que o
/// lançou — o `user.run`, com o número da decisão —, ou, fora de um
/// comando, em nome do kernel (o servidor de janelas e o Terminal no
/// boot). É a proveniência que o tecido de segurança lê: quem lançou o fio
/// `filho`, pela auditoria, e não por um canal à parte.
///
/// `selado` é o código de fora da imagem: o editor que o selou e o resumo
/// do que ele selou — o mesmo que vai depois em cada pedido do processo, com
/// os mesmos 16 dígitos da descrição ([`Programa::descricao`]). Pedido por
/// um processo, acima do teto, o texto perde o fim numa palavra inteira, e
/// o resumo sai com o editor — pedido por um processo de fora, sempre; por
/// um da imagem, menos com o filho, o fio e a decisão somando até 5
/// dígitos —: a descrição do processo novo o diz
/// inteiro no primeiro pedido dele (ver "O pior caso, medido", em
/// [`politica::auditoria::detalhe_composto`]).
pub fn auditar_nascimento(recurso: &str, filho: u64, selado: Option<(&str, &[u8; 32])>) {
    let detalhe = match selado {
        None => alloc::format!("processo {filho} lancado"),
        Some((editor, r)) => alloc::format!(
            "processo {filho} lancado: codigo {} de {editor}",
            politica::auditoria::comeco_do_resumo(r)
        ),
    };
    if auditar_execucao(recurso, Codigo::Allow, &detalhe) == 0 {
        auditar_do_kernel("process.run", recurso, Codigo::Allow, &detalhe);
    }
}

/// Grava uma bifurcação, em nome do processo que bifurcou — a autoridade e
/// o programa do fio que chama —, com o fio do filho, inteiro: acima do
/// teto do detalhe, é a descrição do programa que encolhe (ver
/// [`politica::auditoria::detalhe_composto`]). O pedaço do número seria o
/// de outro processo, e o NSF daria a criação dele a quem bifurcou.
pub fn auditar_bifurcacao(filho: u64) {
    let mut quem = quem_do_processo(crate::fios::autoridade_atual());
    let (id, programa) = crate::fios::programa_atual();
    quem.processo = Some(pelo_processo(id, &programa));
    auditar(
        &quem,
        BIFURCACAO,
        "",
        Codigo::Allow,
        &[],
        &alloc::format!("filho {filho}"),
    );
}

/// Zera as janelas de apertos de todas as sessões cifradas, para a suíte:
/// cada caso com agentes começa como um agente que acabou de chegar. Em
/// release a suíte corre mais depressa, e os apertos de casos seguidos
/// caíam na mesma janela da política — a recusa era de outro caso.
#[cfg(feature = "modo-teste")]
pub fn esquecer_apertos() {
    crate::arch::sem_interrupcoes(|| {
        let mut t = TAXAS.lock();
        t.janelas = [Janela::NOVA; crate::sessoes::CIFRADAS];
        t.apertos_suprimidos = [0; crate::sessoes::CIFRADAS];
    });
}

/// Conta um aperto de mão na janela da sessão cifrada `p` — uma porta, ou
/// uma vaga do canal TCP. Falso se passou do limite da política — e grava
/// o primeiro da sequência. Uma sessão que não é cifrada não faz aperto.
pub fn permitir_aperto(p: u8) -> bool {
    let Some(i) = crate::sessoes::indice(p) else {
        return false;
    };
    let limite = com_politica(|pol| pol.apertos());
    let agora = crate::tempo::uptime_ms();
    let (passou, primeiro) = crate::arch::sem_interrupcoes(|| {
        let mut t = TAXAS.lock();
        if t.janelas[i].contar(limite, agora) {
            t.apertos_suprimidos[i] = 0;
            (true, false)
        } else {
            t.apertos_suprimidos[i] += 1;
            (false, t.apertos_suprimidos[i] == 1)
        }
    });
    if !passou && primeiro {
        let quem = Quem {
            titular: Titular::Anonimo,
            sessao: p,
            sessao_de_pessoa: None,
            agente: String::new(),
            chave: None,
            papel: None,
            processo: None,
            servico: None,
            remoto: None,
        };
        auditar(
            &quem,
            "session.open",
            "",
            Codigo::RateLimit,
            &[],
            "apertos demais na janela",
        );
    }
    passou
}

/// Grava um aperto de mão: o que entrou, ou o que foi recusado e por quê.
pub fn auditar_aperto(p: u8, chave: Option<[u8; 32]>, nome: &str, codigo: Codigo, detalhe: &str) {
    let papel = match (&chave, codigo) {
        (Some(k), Codigo::Allow) => crate::identidade::papel_do_agente(k),
        _ => None,
    };
    // Um aperto que entrou é de um agente; um recusado, de ninguém ainda —
    // o nome e a chave dizem o que ele alegou.
    let titular = if codigo.permite() {
        Titular::Agente
    } else {
        Titular::Anonimo
    };
    let quem = Quem {
        titular,
        sessao: p,
        sessao_de_pessoa: None,
        agente: nome.to_string(),
        chave,
        papel,
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, "session.open", "", codigo, &[], detalhe);
}

/// Se a vaga `v` do enlace pode fazer mais um aperto: o mesmo limite da
/// política que o canal do agente, numa conta à parte. Grava a primeira
/// recusa a mais da janela, e conta as outras.
pub fn permitir_aperto_do_enlace(v: u8) -> bool {
    let Some(i) = v
        .checked_sub(crate::rede::canal::VAGAS + 1)
        .map(usize::from)
        .filter(|&i| i < crate::rede::canal::VAGAS_DO_ENLACE as usize)
    else {
        return false;
    };
    let limite = com_politica(|pol| pol.apertos());
    let agora = crate::tempo::uptime_ms();
    let (passou, primeiro) = crate::arch::sem_interrupcoes(|| {
        let mut t = TAXAS.lock();
        if t.janelas_do_enlace[i].contar(limite, agora) {
            t.apertos_do_enlace_suprimidos[i] = 0;
            (true, false)
        } else {
            t.apertos_do_enlace_suprimidos[i] += 1;
            (false, t.apertos_do_enlace_suprimidos[i] == 1)
        }
    });
    if !passou && primeiro {
        auditar_aperto_do_enlace(
            None,
            "",
            Codigo::RateLimit,
            "apertos de enlace demais na janela",
        );
    }
    passou
}

/// Só para a suíte: as janelas de apertos do enlace recomeçam — cada caso
/// faz os apertos dele sem herdar a conta do anterior.
#[cfg(feature = "modo-teste")]
pub fn esquecer_apertos_do_enlace_de_teste() {
    crate::arch::sem_interrupcoes(|| {
        let mut t = TAXAS.lock();
        t.janelas_do_enlace = [Janela::NOVA; crate::rede::canal::VAGAS_DO_ENLACE as usize];
        t.apertos_do_enlace_suprimidos = [0; crate::rede::canal::VAGAS_DO_ENLACE as usize];
    });
}

/// Grava um aperto de enlace: o que entrou, como o dispositivo do registro
/// daqui; o recusado, de ninguém ainda, com a chave que ele alegou.
pub fn auditar_aperto_do_enlace(
    chave: Option<[u8; 32]>,
    nome: &str,
    codigo: Codigo,
    detalhe: &str,
) {
    let titular = if codigo.permite() {
        Titular::Dispositivo
    } else {
        Titular::Anonimo
    };
    let quem = Quem {
        titular,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: nome.to_string(),
        chave,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, "link.open", "", codigo, &[], detalhe);
}

/// O método do aperto de uma sessão de fluxo, no Duke que recebe: como o
/// `link.open` do enlace e o `pair.open` da cerimônia, de ninguém ainda
/// quando recusado — ver [`crate::fluxo`].
pub const APERTO_DO_FLUXO: &str = "stream.session";

/// Grava um aperto de sessão de fluxo que chegou de outro Duke: o que
/// entrou, com o nome do dispositivo, e o recusado, com a chave alegada. A
/// relação e o programa atestado vão no detalhe, com o par.
pub fn auditar_aperto_do_fluxo(chave: Option<[u8; 32]>, nome: &str, codigo: Codigo, detalhe: &str) {
    let titular = if codigo.permite() {
        Titular::Dispositivo
    } else {
        Titular::Anonimo
    };
    let quem = Quem {
        titular,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: nome.to_string(),
        chave,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, APERTO_DO_FLUXO, "", codigo, &[], detalhe);
}

/// Decide uma operação administrativa, já com a prova conferida: o papel do
/// administrador tem a permissão? Não grava: quem grava é a operação, uma
/// vez, com o desfecho inteiro — ver [`auditar_administracao`].
pub fn decidir_administracao(papel: Option<&str>, permissao: Permissao) -> Codigo {
    com_politica(|p| p.decidir(papel, permissao, None))
}

/// Se o papel tem a permissão, sem olhar recurso: o primeiro passo de uma
/// operação administrativa cujo recurso só se conhece depois de ler os
/// parâmetros — o destinatário de `message.send`, decidido em seguida por
/// [`decidir_destino`], com o papel do administrador.
pub fn papel_tem(papel: Option<&str>, permissao: Permissao) -> Codigo {
    com_politica(|p| match papel.and_then(|n| p.papel(n)) {
        None => Codigo::DenyRole,
        Some(r) if !r.tem(permissao) => Codigo::DenyPermission,
        Some(_) => Codigo::Allow,
    })
}

/// Conta, na atividade, uma operação administrativa que executou: o
/// administrador `nome`, pela prova, com o `papel` dele. Quem chama é a
/// operação, depois de executar — a decisão dela é a prova e o papel, e
/// mora lá.
pub fn contar_administracao(nome: &str, papel: &str, metodo: &'static str, permissao: Permissao) {
    let quem = Quem {
        titular: Titular::Administrador,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: nome.to_string(),
        chave: None,
        papel: Some(papel.to_string()),
        processo: None,
        servico: None,
        remoto: None,
    };
    contar(&quem, metodo, Some(permissao));
}

/// Grava um desfecho de operação administrativa. `administrador` vazio
/// quando a recusa veio antes de se saber quem era.
#[allow(clippy::too_many_arguments)]
pub fn auditar_administracao(
    sessao: u8,
    administrador: Option<(&str, &[u8; 32])>,
    papel: Option<&str>,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    parametros: &[u8],
    detalhe: &str,
) -> u64 {
    // Sem administrador conhecido — a prova não conferiu —, ninguém ainda.
    let titular = if administrador.is_some() {
        Titular::Administrador
    } else {
        Titular::Anonimo
    };
    let quem = Quem {
        titular,
        sessao,
        sessao_de_pessoa: None,
        agente: administrador.map(|a| a.0.to_string()).unwrap_or_default(),
        chave: administrador.map(|a| *a.1),
        papel: papel.map(ToString::to_string),
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, metodo, recurso, codigo, parametros, detalhe)
}

/// Grava um desfecho de operação de quórum, em nome das credenciais que
/// assinaram — todas, pelo nome, `adm-1+adm-2`. Sem nenhuma conferida
/// ainda, ninguém. As impressões das chaves vão no detalhe: o registro tem
/// lugar para uma chave só.
#[allow(clippy::too_many_arguments)]
pub fn auditar_quorum(
    sessao: u8,
    assinantes: &[&str],
    papel: Option<&str>,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    parametros: &[u8],
    detalhe: &str,
) -> u64 {
    let titular = if assinantes.is_empty() {
        Titular::Anonimo
    } else {
        Titular::Administrador
    };
    let quem = Quem {
        titular,
        sessao,
        sessao_de_pessoa: None,
        agente: assinantes.join("+"),
        chave: None,
        papel: papel.map(ToString::to_string),
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, metodo, recurso, codigo, parametros, detalhe)
}

/// Grava um desfecho de sessão de pessoa: o login, a saída, uma tentativa
/// recusada por limite. Com a pessoa e a sessão, o titular é a pessoa; sem,
/// é ninguém ainda — um console sem login.
pub fn auditar_pessoa(
    pessoa: Option<(&str, [u8; 8])>,
    papel: Option<&str>,
    metodo: &str,
    recurso: &str,
    codigo: Codigo,
    detalhe: &str,
) {
    let quem = Quem {
        titular: if pessoa.is_some() {
            Titular::Pessoa
        } else {
            Titular::Anonimo
        },
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: pessoa.map(|p| p.1),
        agente: pessoa.map(|p| p.0.to_string()).unwrap_or_default(),
        chave: None,
        papel: papel.map(ToString::to_string),
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, metodo, recurso, codigo, &[], detalhe);
}

/// Grava um login recusado. O titular é ninguém — não houve autenticação —,
/// e o identificador é o da pessoa que se tentou ser, se o nome era de
/// alguém: é o que mostra uma pessoa sendo atacada. Um nome que não é de
/// ninguém não é gravado.
pub fn auditar_pessoa_recusada(alvo: Option<&str>, metodo: &str, recurso: &str, detalhe: &str) {
    auditar_pessoa_recusada_com(Codigo::DenyNotAuthenticated, alvo, metodo, recurso, detalhe);
}

/// [`auditar_pessoa_recusada`], com outro código: a credencial suspensa,
/// que conferiu e não entra.
pub fn auditar_pessoa_recusada_com(
    codigo: Codigo,
    alvo: Option<&str>,
    metodo: &str,
    recurso: &str,
    detalhe: &str,
) {
    let quem = Quem {
        titular: Titular::Anonimo,
        sessao: SESSAO_DA_PESSOA,
        sessao_de_pessoa: None,
        agente: alvo.unwrap_or_default().to_string(),
        chave: None,
        papel: None,
        processo: None,
        servico: None,
        remoto: None,
    };
    auditar(&quem, metodo, recurso, codigo, &[], detalhe);
}

/// Muda a política em vigor por uma conta sobre ela, numa seção só: ler a
/// de agora, validar a nova e trocar acontecem sem outra mudança no meio.
/// Uma recusa deixa a de agora como estava.
pub fn mudar_politica<E>(f: impl FnOnce(&Politica) -> Result<Politica, E>) -> Result<(), E> {
    let velha = crate::arch::sem_interrupcoes(|| {
        let mut guarda = POLITICA.lock();
        let nova = match guarda.as_ref() {
            Some(p) => f(p),
            None => f(&Politica::emergencia()),
        }?;
        VERSAO_DA_POLITICA.fetch_add(1, Ordering::SeqCst);
        Ok(guarda.replace(nova))
    })?;
    // A velha sai fora da seção: largar uma política é devolver memória.
    drop(velha);
    Ok(())
}

/// Destrava a política, a auditoria e as taxas à força, para uso exclusivo
/// do caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe {
        POLITICA.force_unlock();
        AUDITORIA.force_unlock();
        TAXAS.force_unlock();
        EM_EXECUCAO.force_unlock();
        #[cfg(feature = "modo-teste")]
        ANTES_DA_RECONFIRMACAO.force_unlock();
        #[cfg(feature = "modo-teste")]
        ANTES_DO_GATE_DO_LANCAMENTO.force_unlock();
        #[cfg(feature = "modo-teste")]
        ANTES_DO_NASCIMENTO_DO_LANCAMENTO.force_unlock();
    }
}

// ---------------------------------------------------------------------------
// A morte de um processo por uma falha selecionada, na auditoria (a AUD-FALHA)
// ---------------------------------------------------------------------------

/// O limite das mortes por falha registradas de um principal: a rajada e,
/// depois, uma por segundo. O excedente é contado, e vai num resumo
/// ([`resumir_mortes_suprimidas`]).
pub const MORTES_POR_PRINCIPAL: politica::arquivo::Taxa = politica::arquivo::Taxa {
    por_segundo: 1,
    rajada: 8,
};

/// O limite de todas, de todo principal junto: todo registro do caminho das
/// mortes — a morte, o resumo — gasta uma ficha deste balde, e uma enxurrada
/// de vários principais põe na auditoria no máximo a rajada e quatro por
/// segundo. Uma morte só acontece a um processo que nasceu — pelo gate, com
/// o registro do lançamento e o da bifurcação —, e o registro dela custa no
/// máximo um a mais que o nascimento, e só até aqui.
pub const MORTES_NO_TODO: politica::arquivo::Taxa = politica::arquivo::Taxa {
    por_segundo: 4,
    rajada: 32,
};

/// Quantos principais o limite das mortes acompanha ao mesmo tempo.
const VAGAS_DAS_MORTES: usize = 16;

/// As mortes de um principal: o balde dele, as suprimidas por categoria
/// desde o último resumo, e quem ele é — sem o processo — para o resumo que
/// a passada do coletor grava sem uma morte nova na mão.
struct MortesDe {
    dono: Principal,
    balde: Balde,
    suprimidas: [u64; 2],
    /// Quem é o principal, como a última morte dele o disse: tirado pelo
    /// resumo da passada, e posto de volta pela morte seguinte.
    quem: Option<Quem>,
    uso_ms: u64,
}

/// O estado do limite das mortes: uma trava só dele — nenhum caminho de
/// decisão a toma, e ela não pede nem devolve memória: o `Quem` entra e
/// sai por movimento, e o que sai é solto fora dela.
struct Mortes {
    vagas: [Option<MortesDe>; VAGAS_DAS_MORTES],
    todo: Option<Balde>,
    /// As suprimidas de quem não achou vaga — todas ocupadas por principais
    /// com um resumo devido —, por categoria: resumidas em nome do kernel.
    sem_vaga: [u64; 2],
}

static MORTES: Mutex<Mortes> = Mutex::new(Mortes {
    vagas: [const { None }; VAGAS_DAS_MORTES],
    todo: None,
    sem_vaga: [0; 2],
});

/// Quantas mortes selecionadas chegaram ao limite, quantas foram
/// registradas uma a uma e quantas foram suprimidas — as contas que a suíte
/// confere contra a auditoria.
///
/// A registrada e a resumida só contam depois de o registro estar no anel:
/// quem vê as contas fechadas — vistas igual a registradas mais resumidas —
/// acha cada registro delas na auditoria.
static MORTES_VISTAS: AtomicU64 = AtomicU64::new(0);
static MORTES_REGISTRADAS: AtomicU64 = AtomicU64::new(0);
static MORTES_SUPRIMIDAS: AtomicU64 = AtomicU64::new(0);
static MORTES_RESUMIDAS: AtomicU64 = AtomicU64::new(0);

/// Uma ficha do principal e uma do todo, ou nenhuma: o todo é consultado
/// antes, sem gastar, e só a ficha do principal que passou gasta a dele.
/// Um principal sem a vez não toca o todo — a enxurrada de um não gasta a
/// vez dos outros —, e o todo sem ficha não gasta a do principal.
fn ficha_dos_dois(balde: &mut Balde, todo: &mut Balde, agora_ms: u64) -> bool {
    if todo.espera_ms(agora_ms) != 0 || !balde.tentar(agora_ms) {
        return false;
    }
    todo.tentar(agora_ms)
}

/// O que uma morte decidiu, com a trava das mortes: se ela é registrada, o
/// resumo devido que vai antes dela, e o `Quem` que saiu da vaga — solto
/// fora da trava.
struct Contada {
    registrar: bool,
    resumo: Option<[u64; 2]>,
    solto: Option<Quem>,
}

impl Mortes {
    /// A vaga de `dono`: a dele, uma vazia, ou a usada há mais tempo entre
    /// as que não têm resumo devido — o que ela tinha some sem perder conta
    /// nenhuma. `None` se todas têm um resumo devido.
    fn vaga(&self, dono: Principal) -> Option<usize> {
        self.vagas
            .iter()
            .position(|v| v.as_ref().is_some_and(|v| v.dono == dono))
            .or_else(|| self.vagas.iter().position(Option::is_none))
            .or_else(|| {
                (0..VAGAS_DAS_MORTES)
                    .filter(|&i| {
                        self.vagas[i]
                            .as_ref()
                            .is_some_and(|v| v.suprimidas == [0; 2])
                    })
                    .min_by_key(|&i| self.vagas[i].as_ref().map_or(0, |v| v.uso_ms))
            })
    }

    /// Conta uma morte de `categoria` do principal `dono`, que `quem` (sem
    /// o processo) diz quem é, em `agora_ms`: o resumo devido dele vai
    /// antes, se há ficha — dele e do todo —, e a morte é registrada se há
    /// outra; senão, é suprimida e contada.
    fn contar(
        &mut self,
        dono: Principal,
        quem: Quem,
        categoria: crate::traps::Categoria,
        agora_ms: u64,
    ) -> Contada {
        let Some(i) = self.vaga(dono) else {
            self.sem_vaga[categoria.indice()] += 1;
            return Contada {
                registrar: false,
                resumo: None,
                solto: Some(quem),
            };
        };
        let todo = self
            .todo
            .get_or_insert_with(|| Balde::novo(MORTES_NO_TODO, agora_ms));
        let (solto, v) = match &mut self.vagas[i] {
            Some(v) if v.dono == dono => (v.quem.replace(quem), v),
            outra => (
                outra.take().and_then(|v| v.quem),
                outra.insert(MortesDe {
                    dono,
                    balde: Balde::novo(MORTES_POR_PRINCIPAL, agora_ms),
                    suprimidas: [0; 2],
                    quem: Some(quem),
                    uso_ms: agora_ms,
                }),
            ),
        };
        v.uso_ms = agora_ms;
        let mut resumo = None;
        if v.suprimidas != [0; 2] && ficha_dos_dois(&mut v.balde, todo, agora_ms) {
            resumo = Some(core::mem::take(&mut v.suprimidas));
        }
        let registrar = ficha_dos_dois(&mut v.balde, todo, agora_ms);
        if !registrar {
            v.suprimidas[categoria.indice()] += 1;
        }
        Contada {
            registrar,
            resumo,
            solto,
        }
    }
}

/// O texto do resumo das suprimidas: quantas, e de cada categoria.
fn texto_do_resumo(contas: [u64; 2]) -> String {
    let [contador, privilegiada] = contas;
    alloc::format!(
        "{} mortes por falha suprimidas: {} {}, {} {}",
        contador + privilegiada,
        contador,
        crate::traps::Categoria::Contador.recurso(),
        privilegiada,
        crate::traps::Categoria::InstrucaoPrivilegiada.recurso()
    )
}

/// O recurso do resumo das suprimidas.
pub const RECURSO_DAS_SUPRIMIDAS: &str = "suprimidas";

/// Grava a morte do processo `fio`, que executava `programa` com
/// `autoridade`, por uma falha selecionada (a AUD-FALHA) — chamada pelo
/// coletor, fora de toda trava, nunca pelo tratador da exceção.
///
/// # O registro
///
/// [`politica::auditoria::MORTE_POR_FALHA`], com o mesmo `Quem` de uma
/// decisão do processo — quem o lançou, e o fio e o programa no detalhe,
/// como na bifurcação ([`auditar_bifurcacao`]) —, a categoria no recurso, o
/// código `ERROR` — o processo rodou, e falhou — e `morto em pc=P` no
/// texto. Não é uma decisão: nada é permitido nem negado por ele, e nenhuma
/// decisão o lê; o NSF o lê pelo `audit.tail`, como os outros.
///
/// # O limite
///
/// Com a trava das mortes, e não a da taxa do gate: por principal
/// ([`MORTES_POR_PRINCIPAL`]) e de todos ([`MORTES_NO_TODO`]). A morte que
/// passa do limite não é registrada: é contada, por principal e categoria,
/// e a conta vai à auditoria num resumo — antes da próxima morte registrada
/// dele, ou pela passada do coletor ([`resumir_mortes_suprimidas`]) —, em
/// nome do mesmo principal, sem processo: toda morte selecionada é um
/// registro ou uma unidade de um resumo, uma vez só. O registro vai ao anel
/// como qualquer outro, e não espera o journal.
pub fn auditar_morte_por_falha(
    autoridade: Autoridade,
    fio: u64,
    programa: Programa,
    morte: crate::traps::MorteSelecionada,
) {
    let mut quem = quem_do_processo(autoridade);
    // A sessão da pessoa pode ter acabado entre a morte e o coletor — ela
    // saiu, foi revogada, o console fechou —: o registro diz quem lançou
    // o processo, como a tabela ainda a lembra, e não um anônimo sem
    // nome. O titular é o da hora do registro: a sessão não autentica
    // mais, e o principal do limite continua o da sessão.
    if let Autoridade::Pessoa { sessao } = autoridade
        && quem.agente.is_empty()
        && let Some(pessoa) = crate::pessoas::dona_da_encerrada(sessao)
    {
        quem.agente = pessoa.texto();
    }
    quem.processo = Some(pelo_processo(fio, &programa));
    let dono = principal_da_capacidade(&quem);
    let mut sem_o_processo = quem.clone();
    sem_o_processo.processo = None;
    let agora = crate::tempo::uptime_ms();
    MORTES_VISTAS.fetch_add(1, Ordering::Relaxed);
    let contada = crate::arch::sem_interrupcoes(|| {
        MORTES
            .lock()
            .contar(dono, sem_o_processo, morte.categoria, agora)
    });
    drop(contada.solto);
    if let Some(contas) = contada.resumo {
        let mut do_resumo = quem.clone();
        do_resumo.processo = None;
        auditar_resumo_das_mortes(&do_resumo, contas);
    }
    if contada.registrar {
        auditar(
            &quem,
            politica::auditoria::MORTE_POR_FALHA,
            morte.categoria.recurso(),
            Codigo::Error,
            &[],
            &alloc::format!("morto em pc={:#x}", morte.pc),
        );
        MORTES_REGISTRADAS.fetch_add(1, Ordering::Release);
    } else {
        MORTES_SUPRIMIDAS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Grava o resumo de `contas` suprimidas, em nome de `quem`.
fn auditar_resumo_das_mortes(quem: &Quem, contas: [u64; 2]) {
    auditar(
        quem,
        politica::auditoria::MORTE_POR_FALHA,
        RECURSO_DAS_SUPRIMIDAS,
        Codigo::Error,
        &[],
        &texto_do_resumo(contas),
    );
    MORTES_RESUMIDAS.fetch_add(contas.iter().sum::<u64>(), Ordering::Release);
}

/// A passada do coletor: o resumo das suprimidas de cada principal que tem
/// a vez de novo — uma ficha dele e uma do todo —, e o das que não acharam
/// vaga, em nome do kernel, com uma ficha do todo. O resumo devido a quem
/// ainda não tem ficha espera a passada seguinte, ou a próxima morte dele.
pub fn resumir_mortes_suprimidas() {
    // Uma pergunta barata, sem a trava, quase sempre: nenhuma suprimida.
    if MORTES_SUPRIMIDAS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let agora = crate::tempo::uptime_ms();
    // O lugar dos resumos, pedido fora da trava.
    let mut devidos: Vec<(Quem, [u64; 2])> = Vec::with_capacity(VAGAS_DAS_MORTES);
    let sem_vaga = crate::arch::sem_interrupcoes(|| {
        let mut m = MORTES.lock();
        let m = &mut *m;
        let todo = m.todo.as_mut()?;
        for v in m.vagas.iter_mut().flatten() {
            if devidos.len() == devidos.capacity() {
                break;
            }
            if v.suprimidas == [0; 2] || v.quem.is_none() {
                continue;
            }
            if ficha_dos_dois(&mut v.balde, todo, agora) {
                let quem = v.quem.take().expect("conferido acima");
                devidos.push((quem, core::mem::take(&mut v.suprimidas)));
            }
        }
        (m.sem_vaga != [0; 2] && todo.tentar(agora)).then(|| core::mem::take(&mut m.sem_vaga))
    });
    for (quem, contas) in &devidos {
        auditar_resumo_das_mortes(quem, *contas);
    }
    if let Some(contas) = sem_vaga {
        auditar_do_kernel(
            politica::auditoria::MORTE_POR_FALHA,
            RECURSO_DAS_SUPRIMIDAS,
            Codigo::Error,
            &texto_do_resumo(contas),
        );
        MORTES_RESUMIDAS.fetch_add(contas.iter().sum::<u64>(), Ordering::Release);
    }
}

/// As contas das mortes selecionadas desde o boot (só para a suíte).
#[cfg(feature = "modo-teste")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContasDasMortes {
    /// As que chegaram ao limite.
    pub vistas: u64,
    /// As registradas uma a uma, já no anel.
    pub registradas: u64,
    /// As suprimidas pelo limite.
    pub suprimidas: u64,
    /// As suprimidas que um resumo já contou, no anel.
    pub resumidas: u64,
}

/// Só para a suíte: as [`ContasDasMortes`] desde o boot.
#[cfg(feature = "modo-teste")]
pub fn contas_das_mortes_de_teste() -> ContasDasMortes {
    // As registradas e as resumidas primeiro: com `Acquire`, o registro
    // de cada uma já está no anel quando a conta dela aparece.
    let registradas = MORTES_REGISTRADAS.load(Ordering::Acquire);
    let resumidas = MORTES_RESUMIDAS.load(Ordering::Acquire);
    ContasDasMortes {
        vistas: MORTES_VISTAS.load(Ordering::Acquire),
        registradas,
        suprimidas: MORTES_SUPRIMIDAS.load(Ordering::Acquire),
        resumidas,
    }
}

/// Só para a suíte: o limite das mortes recomeça — os baldes cheios, nada
/// suprimido —, como no boot. O que estava suprimido sem resumo é
/// descartado: cada caso começa sem a conta de outro.
#[cfg(feature = "modo-teste")]
pub fn esquecer_mortes_de_teste() {
    let velhas = crate::arch::sem_interrupcoes(|| {
        let mut m = MORTES.lock();
        m.todo = None;
        m.sem_vaga = [0; 2];
        core::mem::replace(&mut m.vagas, [const { None }; VAGAS_DAS_MORTES])
    });
    drop(velhas);
}

/// Só para a suíte: a regra do limite das mortes, sem a trava e sem a
/// auditoria — uma tabela nova, as mortes de `donos` (o índice de um
/// principal de teste e a categoria) nos instantes dados —: o que cada uma
/// decidiu, se foi registrada e o resumo que foi antes dela.
#[cfg(feature = "modo-teste")]
pub fn regra_das_mortes_de_teste(
    mortes: &[(u8, crate::traps::Categoria, u64)],
) -> Vec<(bool, Option<[u64; 2]>)> {
    regra_das_mortes_com_pendentes_de_teste(mortes).0
}

/// Só para a suíte: o que uma morte decidiu na regra pura — se foi
/// registrada, e o resumo que foi antes dela.
#[cfg(feature = "modo-teste")]
pub type DecididaDeTeste = (bool, Option<[u64; 2]>);

/// Só para a suíte: [`regra_das_mortes_de_teste`], e as suprimidas que ainda
/// esperam um resumo no fim — nas vagas e as de quem não achou vaga —: a
/// conta que fecha com as mortes também quando há mais principais que
/// vagas.
#[cfg(feature = "modo-teste")]
pub fn regra_das_mortes_com_pendentes_de_teste(
    mortes: &[(u8, crate::traps::Categoria, u64)],
) -> (Vec<DecididaDeTeste>, u64) {
    let mut m = Mortes {
        vagas: [const { None }; VAGAS_DAS_MORTES],
        todo: None,
        sem_vaga: [0; 2],
    };
    let decididas = mortes
        .iter()
        .map(|&(dono, categoria, agora)| {
            let c = m.contar(
                Principal::Relacao([dono; 16]),
                quem_local("teste"),
                categoria,
                agora,
            );
            (c.registrar, c.resumo)
        })
        .collect();
    let pendentes = m
        .vagas
        .iter()
        .flatten()
        .map(|v| v.suprimidas.iter().sum::<u64>())
        .sum::<u64>()
        + m.sem_vaga.iter().sum::<u64>();
    (decididas, pendentes)
}

/// Só para a suíte: quantas mortes suprimidas ainda esperam um resumo — de
/// todos os principais, e as sem vaga.
#[cfg(feature = "modo-teste")]
pub fn mortes_pendentes_de_teste() -> u64 {
    crate::arch::sem_interrupcoes(|| {
        let m = MORTES.lock();
        m.vagas
            .iter()
            .flatten()
            .map(|v| v.suprimidas.iter().sum::<u64>())
            .sum::<u64>()
            + m.sem_vaga.iter().sum::<u64>()
    })
}
