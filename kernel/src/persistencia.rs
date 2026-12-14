//! A persistência: o journal na partição de estado, ancorado no TPM.
//!
//! # O que este módulo garante
//!
//! Que uma mudança no estado de autoridade — um agente registrado ou
//! revogado, um papel atribuído, a política escrita, uma pessoa registrada,
//! revogada ou com a credencial trocada, uma sessão encerrada, uma
//! credencial administrativa revogada por quórum — sobrevive a um boot, e
//! que um disco devolvido a uma cópia anterior não faz o sistema voltar a
//! antes dela. Em particular: uma credencial administrativa revogada não
//! reaparece válida depois de uma reinicialização. Ver
//! `docs/PERSISTENCIA.md`, requisitos R1 a R6.
//!
//! # As peças
//!
//! - O formato e as regras do journal são do pacote `diario`, testado no
//!   hospedeiro.
//! - O contador monotônico do TPM é do pacote `ancora`; o transporte até o
//!   chip é [`crate::tpm`].
//! - A escrita no disco é [`crate::virtio::blk`], restrita à janela da
//!   partição de estado — e este é o **único** módulo que a chama: a
//!   conferência de invariantes do `xtask` recusa qualquer outro.
//!
//! # Gravar antes de responder
//!
//! Uma operação que muda autoridade passa por aqui duas vezes: antes, para
//! saber se há persistência confiável (sem ela a operação é recusada, sem
//! exceção para o `sistema`); depois, para gravar o que ela mudou. A
//! gravação é: montar o registro, escrevê-lo, descarregar o disco, avançar
//! o contador do TPM. Só então a operação responde. Se a gravação falhar,
//! a mudança que concedia algo é desfeita; a que tirava algo fica — nunca
//! se fica mais fraco do que o pedido — e a persistência passa a
//! indisponível, o que bloqueia as próximas.
//!
//! # A auditoria
//!
//! Todo registro gravado leva, no fim, os registros da cadeia da auditoria
//! que ainda não estão no disco, na ordem da cadeia — ver
//! [`politica::auditoria`].
//!
//! Uma mudança decidida pelo gate grava, com a ordem das gravações na mão
//! ([`em_ordem`]), a **execução** que cita a decisão — o registro que diz o
//! que foi feito dela, com `; decisao <n>` no detalhe
//! ([`crate::autorizacao::auditar_execucao`]) —, e a gravação exige que a
//! execução vá **neste** registro, e nunca num anterior ([`concluir`],
//! [`gravar_sozinho`]): a mudança e a execução entram juntas no journal, ou
//! nenhuma das duas. A decisão do gate é a autorização, e pode ir antes,
//! num registro só de auditoria que o coletor gravou na janela entre ela e
//! a ordem; nunca depois da mudança. Assim o disco distingue a autorização
//! da execução persistida: depois de uma queda, uma decisão sem a execução
//! que a cita é uma mudança autorizada e não executada. Os caminhos que
//! decidem com a ordem na mão — as operações administrativas, a troca da
//! própria senha, a cerimônia de pareamento — gravam o desfecho executado,
//! com a ordem, e é ele que vai junto. O que não muda estado —
//! uma leitura, uma recusa — vai no próximo registro de qualquer tipo, ou
//! num registro só de auditoria que o coletor grava de tempos em tempos
//! ([`gravar_auditoria_se_preciso`]).
//!
//! # O boot
//!
//! [`abrir`] roda depois de o registro da imagem, a política e as pessoas
//! carregarem, e **antes** de as portas abrirem e de o primeiro desafio
//! administrativo existir. Ela lê o journal, julga contra o contador do
//! TPM, e reaplica cada registro autêntico — mesmo quando o julgamento
//! recusa o journal: o que ele diz é mais recente que a imagem, e uma
//! lápide lida é uma credencial a menos. Recusado, o journal deixa a
//! administração bloqueada até alguém resolver por fora.
//!
//! # As chaves seladas
//!
//! As sementes das chaves de assinatura não vêm para o disco: o journal
//! guarda o objeto selado no TPM — ver `ancora::cofre` —, preso a uma
//! geração do índice de geração. Com o journal confirmado pela âncora, o
//! boot abre o cofre: o primário, recriado; o índice, conferido com a
//! geração que o journal diz — e um avanço interrompido, completado —; e
//! cada chave viva, aberta. Uma falha aqui é um journal que não se
//! confirma: recusado, e nenhuma semente de outro lugar no lugar dela.
//!
//! Toda morte de chave — a destruição, a anulação, a revogação do dono —
//! avança a geração em três passos, com a ordem das gravações na mão: o
//! registro da operação com a lápide, as vivas seladas para a geração
//! seguinte e a geração pendente; o índice do TPM avançado; e o registro
//! que confirma o avanço. O índice nunca anda antes de os selados novos
//! estarem confirmados no journal, e o boot conclui a qualquer altura uma
//! sequência interrompida.
//!
//! Com a identidade do selo medido (R13-I4, I4.4), o avanço tem a ordem
//! A1–A6 do desenho (§2.4): entre o registro e o índice, a área do selo
//! ganha o S2 da identidade na geração seguinte, para cada medição do
//! conjunto vivo, nas duas cópias relidas; depois da confirmação, a área
//! fica só com a geração nova. O conjunto vivo que encolhe — a transição do
//! estado da atualização que um registro grava — também avança (§8.4). O
//! passo R do boot refaz, a partir do journal e do índice, o que uma queda
//! deixou pela metade — ver [`passo_r_antes_do_avanco`].

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use politica::auditoria::Cadeia;

use crate::trava::Mutex;
use diario::estado::{self, tipo};
use diario::{Conteudo, Escritor, Meio, Relogio, Veredito};

/// O índice de NV do contador da âncora, na faixa que a especificação do
/// TCG reserva para o dono do TPM.
pub const INDICE_DA_ANCORA: u32 = 0x0180_D0E0;

/// O índice do nascimento da âncora: o valor que o contador tinha quando
/// nasceu — ver o módulo `ancora`. É o que separa uma criação interrompida
/// de um disco apagado.
pub const INDICE_DO_NASCIMENTO: u32 = 0x0180_D0E1;

/// O índice de geração da selagem: o contador cujo valor prende os objetos
/// selados das chaves vivas — ver `ancora::cofre`.
pub const INDICE_DA_GERACAO: u32 = 0x0180_D0E2;

/// O que a persistência é agora.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Estado {
    /// Ainda não aberta: o boot não chegou lá.
    Fechada,
    /// O journal é o atual, e uma gravação é possível.
    Disponivel,
    /// Não há como gravar com confiança: sem disco durável, sem TPM, sem a
    /// chave do Duke, ou uma gravação que falhou. As operações de
    /// autoridade ficam bloqueadas.
    Indisponivel(&'static str),
    /// O journal não confere com a âncora: o disco é anterior ao que o TPM
    /// já viu, ou o TPM não é o deste disco. As operações de autoridade
    /// ficam bloqueadas, e o que o journal disse foi reaplicado.
    Recusada(&'static str),
}

impl Estado {
    pub fn como_str(&self) -> &'static str {
        match self {
            Estado::Fechada => "closed",
            Estado::Disponivel => "available",
            Estado::Indisponivel(_) => "unavailable",
            Estado::Recusada(_) => "refused",
        }
    }

    pub fn motivo(&self) -> &'static str {
        match self {
            Estado::Fechada => "a persistencia ainda nao foi aberta",
            Estado::Disponivel => "",
            Estado::Indisponivel(m) | Estado::Recusada(m) => m,
        }
    }
}

/// O que a persistência guarda entre uma gravação e outra.
struct Aberta {
    escritor: Escritor,
    ancora: ancora::Ancora,
    chave: [u8; 32],
    /// O cofre, aberto no boot depois de a âncora confirmar o journal.
    selagem: Option<Selagem>,
    /// Os setores que a base ocupou na última compactação desde a
    /// abertura; `None` antes de qualquer uma — o boot não a conhece. É o
    /// que diz se compactar de novo adianta: ver [`precisa_compactar`].
    base: Option<u64>,
}

/// O cofre, como o boot o encontrou: o índice de geração, a geração em que
/// as chaves vivas estão seladas, e o nome do primário. O primário não fica
/// no TPM entre uma operação e outra — ver [`abrir_o_cofre`].
struct Selagem {
    geracao: ancora::cofre::Geracao,
    valor: u64,
    primario: [u8; 34],
    /// O avanço com o registro do A1 no journal e sem a confirmação (A5):
    /// um por vez (o desenho da R13-I4, §2.4 e §8.4).
    pendente: Option<u64>,
}

struct Persistencia {
    estado: Estado,
    aberta: Option<Aberta>,
    /// A geração administrativa: sobe a cada mudança de autoridade.
    geracao: u64,
    /// Quantos registros o journal tem.
    registros: u64,
    /// Quantos deles são só de auditoria.
    registros_de_auditoria: u64,
    /// Quantos boots o journal contou, este incluído.
    boots: u64,
    relogio: Relogio,
    /// O identificador da instalação, do registro de abertura.
    instalacao: Option<[u8; 16]>,
    /// A região em que o journal mora: 0 ou 1.
    regiao: usize,
    /// Quantas compactações o journal já teve.
    compactacoes: u64,
}

static PERSISTENCIA: Mutex<Persistencia> = Mutex::new(Persistencia {
    estado: Estado::Fechada,
    aberta: None,
    geracao: 0,
    registros: 0,
    registros_de_auditoria: 0,
    boots: 0,
    relogio: Relogio::novo(0),
    instalacao: None,
    regiao: 0,
    compactacoes: 0,
});

/// A última sequência da auditoria que está no journal.
static AUDITORIA_GRAVADA: AtomicU64 = AtomicU64::new(0);

/// O elo do último registro da auditoria que está no journal: de onde a
/// cadeia continua na base de uma compactação, mesmo que o anel da memória
/// já não o tenha.
static ELO_GRAVADO: Mutex<[u8; 32]> = Mutex::new([0; 32]);

/// A auditoria está no journal até `ate`, cujo elo é `elo`.
fn auditoria_foi_gravada(ate: u64, elo: [u8; 32]) {
    // A rede da suíte: só se diz gravado o que a cadeia tem. Dita antes da
    // adoção, a gravada do journal ficava ao lado da cadeia do boot (o
    // achado 1 do adversário do B4). Quem chama tem a ordem das gravações,
    // e nenhuma trava de giro.
    #[cfg(feature = "modo-teste")]
    assert!(
        ate <= crate::autorizacao::ultima_seq_de_teste(),
        "a gravada passou da cadeia da auditoria"
    );
    crate::arch::sem_interrupcoes(|| {
        *ELO_GRAVADO.lock() = elo;
        AUDITORIA_GRAVADA.store(ate, Ordering::Release);
    });
    // O journal é um dos consumidores do caminho da auditoria: quem espera
    // por lugar nele confere de novo — ver `crate::oleoduto`.
    crate::oleoduto::avancou();
}

/// A gravada da cadeia que o boot adota: a última sequência do journal.
/// Só [`crate::autorizacao::adotar_auditoria`] a chama — e, na suíte, o
/// gancho que recomeça a auditoria —, com a trava da auditoria na mão, na
/// mesma tomada em que troca a cadeia — quem lê a
/// cadeia e a gravada com a trava vê as duas da mesma cadeia: a do boot,
/// com a gravada de antes, ou a adotada, com a do journal. Gravada antes da
/// troca, a do journal ficava ao lado da cadeia do boot, e os registros do
/// boot — que nenhum journal tem — se diziam no disco. O elo e o aviso ao
/// caminho da auditoria vêm depois, em [`auditoria_foi_gravada`]: o elo só
/// o leem a cópia para o journal e a compactação, com a ordem das
/// gravações, que o boot tem.
pub(crate) fn gravada_na_adocao(ate: u64) {
    // A rede da suíte: com a trava da auditoria e a ordem das gravações na
    // mão, ou a gravada troca fora da tomada da cadeia (o achado 1 do
    // adversário do B4).
    #[cfg(feature = "modo-teste")]
    assert!(
        ordem_na_mao_sem_trava() && crate::autorizacao::auditoria_na_mao_de_teste(),
        "a gravada da adocao fora da tomada da cadeia, ou sem a ordem das gravacoes"
    );
    AUDITORIA_GRAVADA.store(ate, Ordering::Release);
    // A cadeia trocou de numeração: a cabeça da tomada, na de antes, não
    // diz nada da nova. O que está até a gravada está no journal; o que vem
    // depois dela, nesta tomada, conta como registrado com a ordem.
    CABECA_NA_TOMADA.store(ate, Ordering::Relaxed);
}

/// A cadeia que o journal refaz no boot, enquanto ele é lido. Ela só vira
/// a auditoria com o journal confirmado pela âncora — ver [`abrir`].
static REPOSTA: Mutex<Option<Cadeia>> = Mutex::new(None);

/// Só para a suíte: este núcleo tem a trava da cadeia que o journal refaz
/// na mão agora — pela conferência da ordem das travas, sem tomá-la. É a
/// pergunta da vigia das alocações — ver
/// `autorizacao::alocacoes_sob_a_auditoria_de_teste`.
#[cfg(feature = "modo-teste")]
pub fn reposta_na_mao_de_teste() -> bool {
    REPOSTA.na_mao_deste_nucleo()
}

/// Só para a suíte: roda `f` com a trava da cadeia que o journal refaz na
/// mão — o controle da vigia das alocações.
#[cfg(feature = "modo-teste")]
pub fn com_a_reposta_de_teste<R>(f: impl FnOnce() -> R) -> R {
    crate::arch::sem_interrupcoes(|| {
        let _trava = REPOSTA.lock();
        f()
    })
}

/// Só na suíte: o que o boot chama logo antes de adotar a cadeia que o
/// journal refez — já confirmado pela âncora, com a cadeia tirada de
/// [`REPOSTA`] e a ordem das gravações na mão. É onde a suíte olha a
/// auditoria que o gate mostra no meio da abertura.
#[cfg(feature = "modo-teste")]
static ANTES_DA_ADOCAO: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: ver [`ANTES_DA_ADOCAO`].
#[cfg(feature = "modo-teste")]
pub fn antes_da_adocao_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *ANTES_DA_ADOCAO.lock() = f);
}

/// Só na suíte: o que o boot chama logo depois de adotar a cadeia — antes
/// do elo do último gravado, do aviso ao caminho da auditoria e do registro
/// de boot. É onde a suíte confere que o gate já mostra a adotada com a
/// gravada do journal, e nunca com a de antes.
#[cfg(feature = "modo-teste")]
static DEPOIS_DA_ADOCAO: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: ver [`DEPOIS_DA_ADOCAO`].
#[cfg(feature = "modo-teste")]
pub fn depois_da_adocao_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *DEPOIS_DA_ADOCAO.lock() = f);
}

/// O que o journal disse da selagem, juntado enquanto ele é lido no boot.
#[derive(Clone, Copy, Debug, Default)]
struct SelagemLida {
    /// A última geração confirmada.
    confirmada: Option<u64>,
    /// A geração que ia subir, depois da última confirmada.
    pendente: Option<u64>,
    /// A limpeza da partição está por fazer.
    limpeza: bool,
    /// Quantas entradas de chave do formato antigo — com a semente — a
    /// região tem.
    antigas: u64,
}

static SELAGEM_LIDA: Mutex<SelagemLida> = Mutex::new(SelagemLida {
    confirmada: None,
    pendente: None,
    limpeza: false,
    antigas: 0,
});

/// A limpeza da partição está por fazer: a base de uma compactação a leva,
/// até o registro que diz que ela acabou.
static LIMPEZA_POR_FAZER: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Quem tem a ordem das gravações: o fio, como `id + 1`, ou zero.
///
/// Uma gravação de cada vez — o registro seguinte depende do anterior, e o
/// contador do TPM também —, e mais que isso: quem muda o estado que vai
/// ao journal e grava o registro do que mudou faz as duas coisas com a
/// ordem na mão, para que o journal tenha os registros na ordem em que as
/// mudanças aconteceram na memória. O coletor de vencimentos é um fio
/// preemptivo, e sem a ordem a vencida que ele tira poderia entrar no
/// journal antes da confirmação que a precedeu.
///
/// A tranca de [`PERSISTENCIA`] é mantida só enquanto se lê e se troca o
/// estado; esta é a que serializa uma gravação inteira, com o disco e o
/// TPM no meio. Ver [`em_ordem`].
static DONO_DA_ORDEM: AtomicU64 = AtomicU64::new(0);

/// A cabeça da cadeia da auditoria — o último registro anunciado,
/// [`crate::autorizacao::ultimo_registro`] — quando a ordem das gravações
/// foi tomada de fora. O que a cadeia recebe depois foi registrado com ela
/// na mão, e nenhum outro escritor o leva ao journal até ela ser solta; o
/// que veio antes, não — o coletor, ou a gravação de outro fio, pode tê-lo
/// levado, ou levá-lo na próxima vez que ganhar a ordem. Só quem toma a
/// ordem a escreve, e só quem a tem a lê: ver [`gravar_sozinho`].
static CABECA_NA_TOMADA: AtomicU64 = AtomicU64::new(0);

/// Só na suíte: a próxima gravação falha antes de tocar o disco, como se o
/// disco ou o TPM tivessem recusado.
#[cfg(feature = "modo-teste")]
static FALHAR_A_PROXIMA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Roda `f` com a ordem das gravações na mão.
///
/// Reentrante pelo mesmo fio — uma operação de autoridade grava o registro
/// dela, e o que ela chama pode querer gravar —, e quem espera cede a CPU
/// em vez de girar: quem tem a ordem pode estar preemptado, e só volta se
/// alguém lhe der o processador. Nunca com as interrupções desligadas, e
/// nunca de dentro de um handler — uma chamada de sistema: ali, quem precisa
/// da ordem a pede sem esperar, com [`em_ordem_sem_esperar`].
#[track_caller]
pub fn em_ordem<R>(f: impl FnOnce() -> R) -> R {
    let eu = crate::fios::id_atual() + 1;
    if DONO_DA_ORDEM.load(Ordering::Acquire) == eu {
        return f();
    }
    // A ordem é uma trava também, do fio: pedida com outra na mão, é a
    // aresta que a conferência da ordem precisa ver.
    #[cfg(feature = "modo-teste")]
    crate::ordem_das_travas::ao_pedir_a_ordem();
    while DONO_DA_ORDEM
        .compare_exchange(0, eu, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        // Esperar mascarado é esperar com alguma trava na mão — a de quem
        // mascarou —, e quem tem a ordem pode precisar dela: um núcleo
        // parado, sem nenhum erro. Na compilação de depuração, o erro.
        debug_assert!(
            crate::arch::interrupcoes_habilitadas(),
            "a ordem das gravacoes esperada com as interrupcoes mascaradas"
        );
        crate::fios::ceder();
    }
    CABECA_NA_TOMADA.store(crate::autorizacao::ultimo_registro(), Ordering::Relaxed);
    // Quem toma a ordem de fora está num ponto seguro — ver
    // [`compactar_na_vez`].
    compactar_na_vez();
    let r = f();
    DONO_DA_ORDEM.store(0, Ordering::Release);
    r
}

/// Como [`em_ordem`], sem esperar e sem compactar: roda `f` com a ordem das
/// gravações na mão se ela está livre — ou já é deste fio —, e devolve
/// `None`, sem rodar `f`, se ela está com outro fio.
///
/// # Para quem não pode esperar
///
/// Uma chamada de sistema roda num handler: no x86, com as interrupções
/// mascaradas pelo `SFMask`; no ARM, na pilha de exceção do núcleo, de onde
/// ceder a CPU é um pânico (`ceder_cpu`). [`em_ordem`] espera cedendo, e ali
/// não pode — a asserção de depuração dele é esse erro. Quem ouve `None` não
/// mudou nada, e tenta de novo de fora do handler: a chamada dá a vez e roda
/// outra vez (`fios::ceder_e_reexecutar`), que é a espera de [`em_ordem`] —
/// ceder e tentar de novo — feita do lado de fora.
///
/// # Sem compactar
///
/// Quem toma a ordem de fora, num ponto seguro, compacta em [`em_ordem`]
/// ([`compactar_na_vez`]); aqui a compactação — o disco e o TPM — correria
/// dentro do handler. O coletor e o próximo que tomar a ordem por
/// [`em_ordem`] compactam.
///
/// O pedido sem espera não entra na conferência da ordem das travas como
/// aresta — como o `try_lock`: sem espera, não há impasse —; o que se pede
/// com a ordem na mão entra, como em [`em_ordem`].
pub fn em_ordem_sem_esperar<R>(f: impl FnOnce() -> R) -> Option<R> {
    let eu = crate::fios::id_atual() + 1;
    if DONO_DA_ORDEM.load(Ordering::Acquire) == eu {
        return Some(f());
    }
    #[cfg(feature = "modo-teste")]
    if COM_OUTRO_UMA_VEZ
        .compare_exchange(eu, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        return None;
    }
    DONO_DA_ORDEM
        .compare_exchange(0, eu, Ordering::Acquire, Ordering::Relaxed)
        .ok()?;
    CABECA_NA_TOMADA.store(crate::autorizacao::ultimo_registro(), Ordering::Relaxed);
    let r = f();
    DONO_DA_ORDEM.store(0, Ordering::Release);
    Some(r)
}

/// Só na suíte: o fio, como `id + 1`, cuja próxima ordem tomada sem esperar
/// ([`em_ordem_sem_esperar`]) ouve que ela está com outro — uma vez —, ou
/// zero. É a volta "no meio" da troca de quem é ponta de fluxo num núcleo
/// só: sem outro núcleo, nenhum fio toma a ordem entre a conferência do
/// começo da chamada e o ponto sem volta (o F5 do adversário do AE-1).
#[cfg(feature = "modo-teste")]
static COM_OUTRO_UMA_VEZ: AtomicU64 = AtomicU64::new(0);

/// Só na suíte: a próxima ordem tomada sem esperar pelo fio `fio` ouve que
/// ela está com outro, uma vez — ver [`COM_OUTRO_UMA_VEZ`].
#[cfg(feature = "modo-teste")]
pub fn com_outro_uma_vez_de_teste(fio: u64) {
    COM_OUTRO_UMA_VEZ.store(fio + 1, Ordering::Release);
}

/// Só na suíte: desarma [`com_outro_uma_vez_de_teste`]; devolve se ainda
/// estava armado — a ordem não chegou a ser pedida.
#[cfg(feature = "modo-teste")]
pub fn desarmar_com_outro_de_teste() -> bool {
    COM_OUTRO_UMA_VEZ.swap(0, Ordering::AcqRel) != 0
}

/// A ordem das gravações está com outro fio agora? Sem tomá-la nem esperar:
/// para quem prefere dar a vez antes de fazer qualquer coisa — a troca de
/// imagem de quem é ponta de fluxo, que de outro modo decidiria e gravaria a
/// cada volta. A resposta vale para o instante: quem precisa da ordem a toma
/// com [`em_ordem_sem_esperar`].
pub fn ordem_com_outro() -> bool {
    let dono = DONO_DA_ORDEM.load(Ordering::Acquire);
    dono != 0 && dono != crate::fios::id_atual() + 1
}

/// Se o fio que executa tem a ordem das gravações na mão.
pub fn ordem_na_mao() -> bool {
    DONO_DA_ORDEM.load(Ordering::Acquire) == crate::fios::id_atual() + 1
}

/// Se o fio deste núcleo tem a ordem das gravações, sem tomar trava
/// nenhuma: a conferência da ordem das travas pergunta de dentro de cada
/// `lock`.
#[cfg(feature = "modo-teste")]
pub fn ordem_na_mao_sem_trava() -> bool {
    let eu = crate::fios::id_atual_sem_trava() + 1;
    DONO_DA_ORDEM.load(Ordering::Acquire) == eu
}

fn com<R>(f: impl FnOnce(&mut Persistencia) -> R) -> R {
    crate::arch::sem_interrupcoes(|| f(&mut PERSISTENCIA.lock()))
}

/// O estado da persistência.
pub fn estado() -> Estado {
    com(|p| p.estado)
}

/// O journal está levando a auditoria do anel: a persistência está de pé
/// e — na suíte — a gravação periódica não está pausada. É um dos
/// consumidores do caminho da auditoria, e até onde ele levou é
/// [`auditoria_gravada`] — ver `crate::oleoduto`.
pub fn drenando() -> bool {
    #[cfg(feature = "modo-teste")]
    if MARCAS_DA_AUDITORIA.load(Ordering::Acquire) & PAUSADA != 0 {
        return false;
    }
    estado() == Estado::Disponivel
}

/// A geração administrativa em vigor.
pub fn geracao() -> u64 {
    com(|p| p.geracao)
}

/// O identificador desta instalação: o que o journal sorteou ao nascer, e
/// que a abertura dele traz a cada boot. Diz esta máquina, e não outra com a
/// mesma imagem — uma cópia de segurança fica presa a ele (ver
/// [`crate::copia`]). `None` sem journal aberto.
pub fn instalacao() -> Option<[u8; 16]> {
    com(|p| p.instalacao)
}

/// O relatório para o `system.info`: o que ele diz da persistência, lido
/// de uma vez só — ver [`relatorio`].
#[derive(Clone, Copy)]
pub struct Relatorio {
    pub estado: Estado,
    pub geracao: u64,
    /// O valor do contador que o journal confirmou por último.
    pub ancora: Option<u64>,
    /// Quantos registros o journal tem.
    pub registros: u64,
    /// Quantos deles são só de auditoria.
    pub de_auditoria: u64,
    pub boots: u64,
    /// A região em que o journal mora, e quantas compactações ele já teve.
    pub regiao: usize,
    pub compactacoes: u64,
    /// Quantos setores da região estão ocupados, de quantos.
    pub usados: u64,
    pub setores: u64,
}

/// O relatório, com a trava tomada uma vez só.
///
/// # Por que de uma vez
///
/// Porque o coletor grava a auditoria de outro núcleo a qualquer hora. Lido
/// em pedaços — os registros numa tomada da trava, os só de auditoria em
/// outra —, um registro só de auditoria gravado entre as duas entra num
/// número e não no outro, e a diferença entre eles, que é quantos registros
/// de estado o journal tem, sai menor do que ele tem. Foi o que a bancada
/// de persistência viu na CI, com o journal inteiro no disco.
pub fn relatorio() -> Relatorio {
    com(|p| {
        let (usados, setores) = p.aberta.as_ref().map_or((0, 0), |a| a.escritor.ocupacao());
        Relatorio {
            estado: p.estado,
            geracao: p.geracao,
            ancora: p.aberta.as_ref().map(|a| a.escritor.ancora()),
            registros: p.registros,
            de_auditoria: p.registros_de_auditoria,
            boots: p.boots,
            regiao: p.regiao,
            compactacoes: p.compactacoes,
            usados,
            setores,
        }
    })
}

/// Só para a suíte: a região do journal, quantas compactações ele já teve,
/// e quantos setores da região estão ocupados, de quantos.
#[cfg(feature = "modo-teste")]
pub fn regiao() -> (usize, u64, u64, u64) {
    let r = relatorio();
    (r.regiao, r.compactacoes, r.usados, r.setores)
}

/// Só para a suíte: quantos registros do journal são só de auditoria.
#[cfg(feature = "modo-teste")]
pub fn registros_de_auditoria() -> u64 {
    relatorio().de_auditoria
}

/// A última sequência da auditoria que está no journal: escrita,
/// descarregada e ancorada. As posteriores, por enquanto, só em memória.
pub fn auditoria_gravada() -> u64 {
    AUDITORIA_GRAVADA.load(Ordering::Acquire)
}

/// O tempo lógico: o relógio civil, em segundos, com o piso do journal —
/// nunca volta. Antes da primeira amostra autenticada, o civil é o RTC:
/// é o comportamento de sempre, sem o CMOS a cada registro. O civil é lido
/// antes, e solto: nenhuma trava dele fica na mão com a desta — ver
/// `crate::hora::civil`.
pub fn agora() -> u64 {
    let civil = crate::hora::civil_s();
    com(|p| p.relogio.agora(civil))
}

/// O piso do tempo lógico, sem andá-lo: o maior que ele já devolveu, ou o
/// que o journal gravou. É a referência do teto de um salto do civil para
/// a frente — o que passa do piso não se desfaz.
pub fn piso() -> u64 {
    com(|p| p.relogio.piso())
}

/// O tempo lógico em milissegundos, para os prazos das mensagens.
///
/// A resolução é de um segundo, a do tempo lógico. Um prazo vence no
/// primeiro segundo lógico que o alcança — nunca antes, e nunca depois de
/// um reboot que volte o RTC, porque o piso não volta. O tempo desde o boot, que teria
/// milissegundos, não serve: recomeça a cada boot, e um prazo medido nele
/// voltaria a correr depois de um.
pub fn agora_ms() -> u64 {
    agora().saturating_mul(1000)
}

// ---------------------------------------------------------------------------
// As mensagens
// ---------------------------------------------------------------------------

/// O que as mensagens mudaram e ainda não está no journal, já como
/// entradas de registro, na ordem em que mudou.
///
/// Quem muda uma mensagem anota aqui, com a ordem das gravações na mão; o
/// próximo registro gravado — o da própria operação de mensagem, ou o de
/// uma operação de autoridade que anulou mensagens — leva tudo. Assim a
/// ordem do journal é a ordem da memória, e uma operação continua sendo um
/// registro só.
static PENDENTES: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

fn tirar_pendentes() -> Vec<Vec<u8>> {
    crate::arch::sem_interrupcoes(|| core::mem::take(&mut *PENDENTES.lock()))
}

/// Anota uma entrada para o próximo registro.
///
/// Sem persistência, nada se anota: o que muda vale só em memória, e diz
/// isso — ver [`gravar_mensagens`]. Uma entrada que não se montou não se
/// anota: os campos são todos de tamanho limitado, e não acontece.
pub fn anotar(e: Result<Vec<u8>, &'static str>) {
    let Ok(mut e) = e else {
        return;
    };
    if estado() != Estado::Disponivel {
        politica::sigiloso::zerar_bloco(&mut e);
        return;
    }
    crate::arch::sem_interrupcoes(|| PENDENTES.lock().push(e));
}

/// A entrada de uma mensagem aceita. Pura: não trava nada, e pode ser
/// montada com a tabela de mensagens na mão.
pub fn entrada_criada(g: politica::mensagens::Gravada) -> Result<Vec<u8>, &'static str> {
    entrada(
        tipo::MENSAGEM_CRIADA,
        &[
            &g.id.to_le_bytes(),
            &g.de.bytes(),
            &g.para.bytes(),
            &g.criada_ms.to_le_bytes(),
            &g.expira_ms.to_le_bytes(),
            g.corpo,
        ],
    )
}

/// Transições de mensagens, para o próximo registro.
pub fn anotar_transicoes(ts: &[politica::mensagens::Transicao]) {
    for t in ts {
        anotar(entrada(
            tipo::MENSAGEM_ESTADO,
            &[
                &t.id.to_le_bytes(),
                &[t.estado.codigo()],
                &t.versao.to_le_bytes(),
            ],
        ));
    }
}

/// Grava o que as mensagens mudaram desde o último registro, se mudaram.
/// `Ok` é o que está no disco — escrito, descarregado e ancorado — ou não
/// havia nada a gravar; `Err` é o motivo de a mudança valer só em memória.
///
/// Sem a persistência disponível, as mensagens continuam, só em memória, e
/// quem chama diz isso na resposta. Uma gravação que falha deixa a
/// persistência indisponível, como qualquer outra.
pub fn gravar_mensagens() -> Result<(), &'static str> {
    em_ordem(|| {
        let pendentes = tirar_pendentes();
        let estado = estado();
        if estado != Estado::Disponivel {
            return Err(estado.motivo());
        }
        if pendentes.is_empty() {
            return Ok(());
        }
        let mut conteudo =
            estado::campos(&pendentes.iter().map(Vec::as_slice).collect::<Vec<_>>())?;
        let gravado = gravar(tipo::MENSAGENS, &conteudo);
        // Os corpos não ficam no heap depois de cifrados no disco.
        politica::sigiloso::zerar_bloco(&mut conteudo);
        for mut p in pendentes {
            politica::sigiloso::zerar_bloco(&mut p);
        }
        gravado
    })
}

/// A entrada que confirma o volume do armazém — ver
/// [`tipo::ARMAZEM_CONFIRMADO`] e [`crate::volume`].
fn entrada_do_armazem(c: &crate::volume::Confirmado) -> Result<Vec<u8>, &'static str> {
    entrada(
        tipo::ARMAZEM_CONFIRMADO,
        &[
            &c.geometria.id,
            &c.geometria.setores.to_le_bytes(),
            &c.geometria.setores_do_diario.to_le_bytes(),
            &c.ancora.to_le_bytes(),
            &c.elo,
        ],
    )
}

/// O último [`tipo::ARMAZEM_CONFIRMADO`] lido do journal: o que o boot
/// entrega ao volume.
static ARMAZEM_LIDO: Mutex<Option<crate::volume::Confirmado>> = Mutex::new(None);

/// Confirma um registro do journal do armazém, num registro
/// [`tipo::ARMAZEM`] deste journal — com o registro `execucao` da
/// auditoria, quando é o lote de um comando, e, como todo registro, o que
/// as mensagens mudaram e ainda não foi gravado.
///
/// **É o ponto de commit do armazém**: `Ok` é este registro escrito,
/// descarregado e ancorado no TPM, e só então o lote vale — ver
/// [`crate::volume`]. **Estrita**: sem a persistência disponível, `Err`
/// antes de gravar qualquer coisa. Uma gravação que falha deixa a
/// persistência indisponível, como qualquer outra; o lote não vale em
/// memória, e o boot seguinte decide pelo que o disco tem.
pub fn confirmar_armazem(c: &crate::volume::Confirmado, execucao: u64) -> Result<(), &'static str> {
    confirmar_o_volume(c, None, execucao)
}

/// [`confirmar_armazem`] de uma restauração ([`crate::volume::substituir`]):
/// a execução do comando é registrada **aqui** — `execucao`, que devolve o
/// número dela —, com a ordem das gravações na mão, depois de a base estar
/// escrita e descarregada e logo antes do ponto de commit, com a fotografia
/// do que a gravação leva tirada no anexo dela ([`FotografiaNaExecucao`]).
///
/// Registrada antes da base — o que era —, a execução esperava a E/S da
/// base inteira no anel, e os registros que a auditoria recebesse nesse
/// meio — os de quem não espera pela vez da contrapressão — a tiravam
/// dele: a gravação a recusava, e a persistência caía até o boot (a A3 do
/// adversário da AUD-INUNDA). Nada muda no disco: a base, e depois o
/// registro do journal de estado com a auditoria até a execução, como
/// antes.
///
/// `execucao` é chamada no máximo uma vez, e só depois de a persistência
/// estar de pé ([`exigir`]): a recusa antes dela não a chama, e quem
/// restaura a registra depois, uma vez — ver `copia::restaurar_em_ordem`.
/// Zero não confirma nada: uma restauração não vai ao journal sem a
/// execução, e o tipo do registro, que a compactação usa sem ela, não a
/// exigiria.
pub fn confirmar_a_restauracao(
    c: &crate::volume::Confirmado,
    execucao: &mut dyn FnMut() -> u64,
) -> Result<(), &'static str> {
    confirmar_o_volume(c, Some(execucao), 0)
}

/// [`confirmar_armazem`] e [`confirmar_a_restauracao`]: com a execução
/// `registrar` a registrar aqui, ou com a `execucao` já registrada.
fn confirmar_o_volume(
    c: &crate::volume::Confirmado,
    registrar: Option<&mut dyn FnMut() -> u64>,
    execucao: u64,
) -> Result<(), &'static str> {
    em_ordem(|| {
        exigir()?;
        let (execucao, fotografia) = match registrar {
            None => (execucao, None),
            Some(registrar) => match registrar_com_a_fotografia(registrar) {
                (0, _) => return Err("uma restauracao sem o registro da auditoria do comando"),
                registrada => {
                    #[cfg(feature = "modo-teste")]
                    rodar_o_gancho_depois_da_execucao();
                    registrada
                }
            },
        };
        let mut entradas = alloc::vec![entrada_do_armazem(c)?];
        entradas.extend(tirar_pendentes());
        let mut conteudo = estado::campos(&entradas.iter().map(Vec::as_slice).collect::<Vec<_>>())?;
        for e in &mut entradas {
            politica::sigiloso::zerar_bloco(e);
        }
        let gravado =
            gravar_com_a_execucao_e_a_fotografia(tipo::ARMAZEM, &conteudo, execucao, fotografia);
        politica::sigiloso::zerar_bloco(&mut conteudo);
        gravado
    })
}

/// Só para a suíte: o que a última reaplicação do journal disse do volume.
#[cfg(feature = "modo-teste")]
pub fn armazem_lido_de_teste() -> Option<crate::volume::Confirmado> {
    crate::arch::sem_interrupcoes(|| *ARMAZEM_LIDO.lock())
}

/// A partição de estado como meio do journal: setores relativos ao começo
/// dela, em pedidos que cabem numa ida ao disco.
struct Particao {
    primeiro: u64,
    setores: u64,
}

impl Meio for Particao {
    fn setores(&self) -> u64 {
        self.setores
    }

    fn ler(&mut self, setor: u64, destino: &mut [u8]) -> Result<(), &'static str> {
        let mut feito = 0;
        while feito < destino.len() {
            let n = (destino.len() - feito).min(crate::bloco::MAIOR_LEITURA);
            let s = self.primeiro + setor + (feito / diario::TAM_SETOR) as u64;
            crate::bloco::com_o_disco(|d| d.ler(s, &mut destino[feito..feito + n]))
                .ok_or("nao ha disco")??;
            feito += n;
        }
        Ok(())
    }

    fn escrever(&mut self, setor: u64, origem: &[u8]) -> Result<(), &'static str> {
        let mut feito = 0;
        while feito < origem.len() {
            let n = (origem.len() - feito).min(crate::bloco::MAIOR_LEITURA);
            let s = self.primeiro + setor + (feito / diario::TAM_SETOR) as u64;
            crate::bloco::com_o_disco(|d| {
                d.gravar_setores(crate::bloco::Janela::Estado, s, &origem[feito..feito + n])
            })
            .ok_or("nao ha disco")??;
            feito += n;
        }
        Ok(())
    }

    fn descarregar(&mut self) -> Result<(), &'static str> {
        crate::bloco::com_o_disco(|d| d.descarregar_disco()).ok_or("nao ha disco")?
    }
}

/// A partição de estado: a janela de escrita que o boot fixou. Para ler
/// basta ela; para gravar, ver [`particao`].
fn janela() -> Result<Particao, &'static str> {
    let (primeiro, setores) =
        crate::bloco::com_o_disco(|d| d.janela(crate::bloco::Janela::Estado).unwrap_or((0, 0)))
            .ok_or("nao ha disco")?;
    if setores == 0 {
        return Err("nao ha particao de estado");
    }
    Ok(Particao { primeiro, setores })
}

/// Se uma escrita no disco pode ser tornada durável.
fn duravel() -> Result<(), &'static str> {
    if crate::bloco::com_o_disco(|d| d.duravel()).unwrap_or(false) {
        Ok(())
    } else {
        Err("o disco nao aceita descarga: nenhuma escrita seria duravel")
    }
}

/// O tamanho das regiões, se alguém o encolheu: a suíte, para encher uma
/// região depressa; a bancada, pelo plano dela. Zero é o tamanho inteiro.
#[cfg(feature = "modo-teste")]
static LIMITE_DE_TESTE: AtomicU64 = AtomicU64::new(0);

fn limite() -> Option<u64> {
    #[cfg(feature = "modo-teste")]
    {
        let l = LIMITE_DE_TESTE.load(Ordering::Acquire);
        if l != 0 {
            return Some(l);
        }
    }
    #[cfg(feature = "quedas")]
    if let Some(l) = crate::quedas::limite() {
        return Some(l);
    }
    None
}

/// As duas regiões da partição de estado, como meios do journal — ver
/// `diario::regioes`.
/// As duas regiões no tamanho inteiro da partição, sem o limite: para ler
/// a de agora inteira na compactação.
fn regioes_inteiras() -> Result<[Particao; 2], &'static str> {
    let p = janela()?;
    Ok(
        diario::regioes(p.setores, None).map(|(inicio, setores)| Particao {
            primeiro: p.primeiro + inicio,
            setores,
        }),
    )
}

fn regioes() -> Result<[Particao; 2], &'static str> {
    let p = janela()?;
    Ok(
        diario::regioes(p.setores, limite()).map(|(inicio, setores)| Particao {
            primeiro: p.primeiro + inicio,
            setores,
        }),
    )
}

/// A região `i`, para gravar: num disco durável.
fn particao(i: usize) -> Result<Particao, &'static str> {
    duravel()?;
    let [a, b] = regioes()?;
    Ok(if i == 0 { a } else { b })
}

/// Um journal percorrido e vazio: o de uma região que não vale.
fn vazio() -> diario::Percorrido {
    diario::Percorrido::vazio()
}

/// Os campos do fecho de uma base: a instalação, os boots e as
/// compactações.
/// O fecho de uma base: a instalação, os boots, as compactações, e a EK.
struct Fecho {
    instalacao: [u8; 16],
    boots: u64,
    compactacoes: u64,
    ponto: Option<[u8; 64]>,
}

fn fecho(conteudo: &[u8]) -> Result<Fecho, &'static str> {
    let campos = estado::ler_campos(conteudo)?;
    let (instalacao, boots, compactacoes, ponto) = match campos.as_slice() {
        [i, b, c] => (i, b, c, None),
        [i, b, c, p] => (i, b, c, Some(ponto_da_chave(p)?)),
        _ => return Err("o fecho da base nao tem os campos dele"),
    };
    Ok(Fecho {
        instalacao: (*instalacao)
            .try_into()
            .map_err(|_| "instalacao que nao tem 16 bytes")?,
        boots: u64_de(boots)?,
        compactacoes: u64_de(compactacoes)?,
        ponto,
    })
}

fn ponto_da_chave(b: &[u8]) -> Result<[u8; 64], &'static str> {
    b.try_into()
        .map_err(|_| "ponto da chave do TPM que nao tem 64 bytes")
}

/// O ponto da EK que o journal conhece, juntado enquanto ele é lido no
/// boot: o da abertura, de um registro de boot, ou do fecho de uma base.
static FIXADA: Mutex<Option<[u8; 64]>> = Mutex::new(None);

/// O journal diz que a EK é `ponto`. Todo registro que diz isso tem de
/// dizer a mesma: um journal que fala de duas EKs não se confirma.
fn fixar(ponto: [u8; 64]) -> Result<(), &'static str> {
    crate::arch::sem_interrupcoes(|| {
        let mut f = FIXADA.lock();
        match *f {
            Some(antes) if antes != ponto => Err("o journal fala de duas chaves de TPM"),
            _ => {
                *f = Some(ponto);
                Ok(())
            }
        }
    })
}

/// A entrada que fixa a EK, para a abertura e o registro de boot.
fn entrada_da_chave(ponto: &[u8; 64]) -> Result<Vec<u8>, &'static str> {
    estado::campos(&[&entrada(tipo::CHAVE_DO_TPM, &[ponto])?])
}

/// O ponto da EK com que o journal fala, se a persistência está aberta.
pub fn ponto_da_ek() -> Option<[u8; 64]> {
    com(|p| p.aberta.as_ref().map(|a| a.ancora.ponto_do_tpm()))
}

/// O ponto da EK com que a persistência fala agora.
fn ponto_atual() -> Result<[u8; 64], &'static str> {
    com(|p| p.aberta.as_ref().map(|a| a.ancora.ponto_do_tpm()))
        .ok_or("a persistencia nao esta aberta")
}

/// A chave do journal e a senha da âncora, derivadas da chave do Duke.
///
/// Duas derivações com rótulos diferentes: a chave que cifra o journal não
/// é a senha que vai pelo barramento até o TPM, e saber uma não dá a outra.
fn segredos() -> Option<([u8; 32], [u8; 32])> {
    crate::identidade::com_chave_do_duke(|k| {
        let sal = b"Duke persistencia v1";
        (
            cifra_do_journal(k),
            sigilo::resumo::hkdf_rfc5869(sal, k, &[b"ancora: senha do contador"]),
        )
    })
}

/// A chave que cifra o journal da identidade `k` — a mesma derivação de
/// [`segredos`], para uma chave que ainda não está em uso.
fn cifra_do_journal(k: &[u8; 32]) -> [u8; 32] {
    sigilo::resumo::hkdf_rfc5869(b"Duke persistencia v1", k, &[b"journal: cifra"])
}

/// A senha do índice de geração: uma terceira derivação da chave do Duke,
/// com outro rótulo — nem a chave do journal nem a senha da âncora dão
/// esta.
fn senha_da_geracao() -> Option<[u8; 32]> {
    crate::identidade::com_chave_do_duke(|k| {
        sigilo::resumo::hkdf_rfc5869(b"Duke persistencia v1", k, &[b"cofre: senha da geracao"])
    })
}

/// A âncora recém-conectada no boot. Se o boot não chega a ficar com ela —
/// uma recusa, um erro —, ela sai do TPM com a EK e a sessão: nenhuma
/// saída deixa vaga ocupada no TPM.
struct Conectada(Option<ancora::Ancora>);

impl Drop for Conectada {
    fn drop(&mut self) {
        if let Some(a) = self.0.take() {
            crate::tpm::com_o_tpm(|t| a.encerrar(t));
        }
    }
}

/// O gerador do kernel, para os nonces e o par efêmero da sessão com o
/// TPM.
pub(crate) struct Sorteio;

impl ancora::Sorteio for Sorteio {
    fn sortear(&mut self, destino: &mut [u8]) -> Result<(), ancora::Erro> {
        crate::aleatorio::preencher(destino).map_err(|_| ancora::Erro::SemEntropia)
    }
}

/// Um nonce sorteado para um registro.
fn nonce() -> Result<[u8; diario::TAM_NONCE], &'static str> {
    let mut n = [0u8; diario::TAM_NONCE];
    crate::aleatorio::preencher(&mut n).map_err(|_| "sem entropia para o nonce")?;
    Ok(n)
}

/// Abre a persistência, no boot. Ver o cabeçalho do módulo.
///
/// Inteira com a ordem das gravações na mão. O coletor já roda no boot, e
/// grava a auditoria e compacta assim que a persistência fica disponível:
/// sem a ordem, ele gravaria um registro só de auditoria antes da abertura
/// — e uma região que não começa pela abertura não é um journal inteiro —,
/// ou compactaria antes de as mensagens do journal serem adotadas, numa
/// base sem elas.
pub fn abrir() {
    em_ordem(abrir_em_ordem);
    ABERTURA_TERMINOU.store(true, core::sync::atomic::Ordering::Release);
}

/// Se a primeira abertura do boot já terminou, aberta ou não: as sementes —
/// a última abertura do boot — ficam para trás dela. O fecho confere isto
/// (ver [`crate::fecho`]).
static ABERTURA_TERMINOU: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Se a abertura da persistência já terminou neste boot, com qualquer
/// desfecho.
pub fn abertura_terminou() -> bool {
    ABERTURA_TERMINOU.load(core::sync::atomic::Ordering::Acquire)
}

fn abrir_em_ordem() {
    // Só a suíte abre a persistência de novo no mesmo boot: cada abertura
    // decide de novo se o boot está fora do conjunto vivo.
    #[cfg(feature = "modo-teste")]
    crate::selo::sair_de_fora_de_teste();
    let estado = match abrir_de_fato() {
        Ok(e) => e,
        Err(motivo) => Estado::Indisponivel(motivo),
    };
    com(|p| p.estado = estado);
    // O boot fora do conjunto vivo (A4 (b)): o registro de boot levou o A5
    // e a auditoria do passo R; daqui em diante nada grava, e a chave sai da
    // memória. A reconciliação reinicia, ou para.
    if crate::selo::fora().is_some() {
        ficar_fora_do_conjunto_vivo();
    }
    let estado = com(|p| p.estado);
    // O volume do armazém, com o que o journal confirmou dele — só com o
    // journal confirmado: um disco anterior ao que o TPM viu diria que vale
    // um volume que já mudou.
    let lido = crate::arch::sem_interrupcoes(|| ARMAZEM_LIDO.lock().take());
    if estado == Estado::Disponivel {
        crate::volume::abrir(lido);
    } else {
        crate::volume::sem_persistencia(estado.motivo());
    }
    // A auditoria do journal, se não foi adotada, fica de fora pela mesma
    // razão das mensagens, logo abaixo: a cadeia continua só em memória,
    // do começo — ver [`abrir_de_fato`].
    let _ = crate::arch::sem_interrupcoes(|| REPOSTA.lock().take());
    // As mensagens do journal valem só com ele confirmado pela âncora. Um
    // journal recusado é um disco antigo, ou estragado: as mensagens dele
    // trariam de volta como pendente o que já foi confirmado ou anulado.
    // Sem a âncora, o mesmo, por não se saber. Nesses casos a tabela começa
    // vazia, numa época sorteada, e vale só em memória.
    match (estado, com(|p| p.instalacao)) {
        (Estado::Disponivel, Some(instalacao)) => {
            let mut epoca = [0u8; 8];
            epoca.copy_from_slice(&instalacao[..8]);
            crate::mensagens::adotar(epoca);
        }
        _ => crate::mensagens::descartar(),
    }
    // A reaplicação das revogações anula mensagens, e anota; o journal já
    // tem essas anulações.
    let _ = tirar_pendentes();
    // O desfecho vai para a auditoria — um journal recusado, e por quê,
    // fica registrado como qualquer decisão. Disponível, o registro vai ao
    // journal na próxima gravação: o coletor não espera para isso.
    match estado {
        Estado::Disponivel => {
            let Relatorio {
                geracao: g,
                ancora: a,
                registros: r,
                boots: b,
                ..
            } = relatorio();
            crate::log_info!(
                "persistencia",
                "journal aberto: {} registros, geracao {}, ancora {}, boot {}",
                r,
                g,
                a.unwrap_or(0),
                b
            );
            crate::autorizacao::auditar_do_kernel(
                "persistence.open",
                "",
                politica::Codigo::Allow,
                &alloc::format!(
                    "available; registros {r}; geracao {g}; ancora {}; boot {b}",
                    a.unwrap_or(0)
                ),
            );
        }
        outro => {
            crate::log_error!(
                "persistencia",
                "{}: {} — as operacoes que mudam autoridade ficam bloqueadas",
                outro.como_str(),
                outro.motivo()
            );
            crate::autorizacao::auditar_do_kernel(
                "persistence.open",
                "",
                politica::Codigo::Error,
                &alloc::format!("{}; {}", outro.como_str(), outro.motivo()),
            );
        }
    }
}

/// Sem a identidade do Duke, o journal não se lê. Se há um no disco, o
/// que se perdeu dele pode ser uma revogação: recusado, como qualquer
/// journal que não se confirma — e as credenciais fecham. Sem journal, só
/// não há onde gravar.
fn sem_identidade() -> Result<Estado, &'static str> {
    let motivo = crate::identidade::sem_chave_porque().unwrap_or("sem a chave do Duke");
    match ha_journal() {
        Ok(false) => Err(motivo),
        _ => Ok(Estado::Recusada(motivo)),
    }
}

fn abrir_de_fato() -> Result<Estado, &'static str> {
    let Some((chave, senha)) = segredos() else {
        return sem_identidade();
    };
    #[cfg(feature = "quedas")]
    crate::quedas::carregar(&mut janela()?);

    // As duas regiões, lidas sem reaplicar nada: qual é o journal é a que
    // está inteira com a última âncora maior — ver `diario::escolher`. A
    // outra é uma compactação que não terminou, ou o journal de antes da
    // última compactação: nenhuma das duas diz nada.
    let mut regioes = regioes()?;
    let mut percorridas = [None, None];
    for (i, r) in regioes.iter_mut().enumerate() {
        percorridas[i] = Some(
            diario::percorrer(r, &chave, |_| Ok::<(), ()>(())).map_err(|e| match e {
                diario::Interrompido::Meio(m) => m,
                diario::Interrompido::Recusado { .. } => "o percurso nao recusa nada aqui",
            })?,
        );
    }
    let percorridas = percorridas.map(|p| p.unwrap_or_else(vazio));
    let escolhida = diario::escolher(&percorridas);
    // Nenhuma inteira, com registros autênticos no disco — só uma base sem
    // fecho, ou duas inteiras com a mesma âncora —, não é um journal novo
    // nem uma criação interrompida: nenhuma das duas chega aí sem que
    // alguém mexa no disco. Recusado, sem escolher.
    if escolhida.is_none() && percorridas.iter().any(|p| p.quantos > 0) {
        return Ok(Estado::Recusada("nenhuma regiao do journal esta inteira"));
    }
    let regiao = escolhida.unwrap_or(0);
    crate::log_info!(
        "persistencia",
        "regioes: {} e {} registros; vale a {}",
        percorridas[0].quantos,
        percorridas[1].quantos,
        match escolhida {
            Some(0) => "primeira",
            Some(_) => "segunda",
            None => "nenhuma",
        }
    );

    // O journal é lido e reaplicado antes de qualquer outra conferência, e
    // vale mesmo que a persistência acabe indisponível ou recusada: o que
    // ele diz é mais recente que a imagem, e uma lápide lida é uma
    // credencial a menos. Ler não precisa de descarga nem de TPM.
    //
    // Um registro de cada vez: o journal pode ocupar a região inteira, e
    // o heap do kernel é bem menor que ela. Do caminho fica só o que o
    // boot precisa — a instalação, o último boot, quantos de auditoria.
    //
    // A cadeia nasce fora da trava, e fora da seção mascarada: ela reserva
    // o lugar do anel cheio. A troca devolve a de antes, se houvesse uma, e
    // ela seria solta fora também — o que não acontece: toda abertura tira
    // a cadeia refeita, na adoção ou no fim de [`abrir_em_ordem`].
    let nova = Cadeia::nova(crate::autorizacao::CAPACIDADE_DA_AUDITORIA);
    let velha = crate::arch::sem_interrupcoes(|| REPOSTA.lock().replace(nova));
    drop(velha);
    let mut instalacao = None;
    let mut boots = 0u64;
    let mut compactacoes = 0u64;
    let mut de_auditoria = 0u64;
    crate::arch::sem_interrupcoes(|| *FIXADA.lock() = None);
    crate::arch::sem_interrupcoes(|| *ARMAZEM_LIDO.lock() = None);
    crate::arch::sem_interrupcoes(|| *SELAGEM_LIDA.lock() = SelagemLida::default());
    esquecer_a_sobreposicao();
    let lido = match escolhida {
        None => Ok(vazio()),
        Some(i) => diario::percorrer(&mut regioes[i], &chave, |r| {
            reaplicar(&r)?;
            match r.tipo {
                tipo::ABERTURA if r.sequencia == 0 => {
                    instalacao =
                        primeiro_campo(&r.conteudo).and_then(|id| <[u8; 16]>::try_from(id).ok());
                }
                tipo::BOOT => {
                    boots = primeiro_campo(&r.conteudo)
                        .and_then(|b| b.try_into().ok().map(u64::from_le_bytes))
                        .unwrap_or(0);
                }
                tipo::BASE_FIM => {
                    let f = fecho(&r.conteudo)?;
                    instalacao = Some(f.instalacao);
                    boots = f.boots;
                    compactacoes = f.compactacoes;
                    if let Some(p) = f.ponto {
                        fixar(p)?;
                    }
                }
                tipo::AUDITORIA => de_auditoria += 1,
                _ => {}
            }
            Ok::<(), &'static str>(())
        }),
    };
    let lido = match lido {
        Ok(l) => {
            // O replay terminou: a fotografia do que ele citou, antes de
            // qualquer gravação deste boot (a revisão adversarial do lote
            // da troca, M-1) — ver [`sobreposicao_do_replay`].
            fotografar_a_sobreposicao();
            l
        }
        Err(diario::Interrompido::Meio(m)) => return Err(m),
        Err(diario::Interrompido::Recusado { sequencia, motivo }) => {
            crate::log_error!(
                "persistencia",
                "o registro {} nao se reaplica: {}",
                sequencia,
                motivo
            );
            return Ok(Estado::Recusada(
                "um registro autentico do journal nao se reaplica",
            ));
        }
    };
    // As anulações que a reposição das revogações anotou já estão no
    // journal: nada fica pendente — e a compactação do boot, logo abaixo,
    // exige isso.
    for mut e in tirar_pendentes() {
        politica::sigiloso::zerar_bloco(&mut e);
    }
    if let diario::Parada::Ilegivel { setor, motivo } = lido.parada {
        crate::log_warn!(
            "persistencia",
            "a leitura parou no setor {} da regiao: {}",
            setor,
            motivo
        );
    }
    if let Some(id) = instalacao {
        com(|p| p.instalacao = Some(id));
    }
    if let Some(ultimo) = lido.ultimo {
        crate::autorizacao::fixar_versao_da_politica(ultimo.versao_da_politica);
        com(|p| {
            p.geracao = ultimo.geracao;
            p.relogio = Relogio::novo(ultimo.tempo);
        });
    }
    com(|p| {
        p.registros = lido.quantos;
        p.registros_de_auditoria = de_auditoria;
        p.boots = boots;
        p.compactacoes = compactacoes;
        p.regiao = regiao;
    });

    let fixada = crate::arch::sem_interrupcoes(|| FIXADA.lock().take());
    // Na suíte: o journal fixou outra EK — como diante de outro TPM.
    #[cfg(feature = "modo-teste")]
    let fixada = match fixada {
        Some(mut f) if EK_TROCADA.swap(false, Ordering::AcqRel) => {
            f[0] ^= 1;
            Some(f)
        }
        f => f,
    };

    // Agora, se dá para gravar: um disco durável e a âncora.
    duravel()?;
    // Um journal que existe foi ancorado num TPM. Sem o TPM, ele não se
    // confirma — e um disco devolvido a uma cópia antiga, com o TPM tirado
    // da máquina, traria de volta um agente revogado. Recusado, como
    // qualquer journal que a âncora não confirma. Sem journal e sem TPM é
    // uma máquina sem TPM: a persistência fica só indisponível.
    if !crate::tpm::presente() {
        if lido.quantos > 0 {
            return Ok(Estado::Recusada(
                "ha journal e nenhum TPM: nada confirma que o disco e o atual",
            ));
        }
        return Err("sem TPM: nao ha ancora contra um disco restaurado");
    }
    // Daqui em diante, toda falha do TPM — a EK que não é a fixada, uma
    // resposta que não confere com a sessão, um transporte que não
    // responde — é um journal que não se confirma: recusado.
    let recusa = |e: ancora::Erro| Ok(Estado::Recusada(e.motivo()));

    // Uma âncora de uma abertura anterior — na suíte, que reabre — sai do
    // TPM antes: a EK e a sessão dela ocupam vagas, e um TPM tem poucas.
    if let Some(velha) = com(|p| p.aberta.take()) {
        crate::tpm::com_o_tpm(|t| velha.ancora.encerrar(t));
    }
    // A autenticação: a EK do TPM, conferida com a fixada no journal. A
    // sessão salgada com ela abre no primeiro comando ao contador.
    let conectada = crate::tpm::com_o_tpm(|t| {
        ancora::Ancora::conectar(t, INDICE_DA_ANCORA, senha, fixada.as_ref())
    })
    .ok_or("sem TPM")?;
    let mut guarda = Conectada(Some(match conectada {
        Ok(a) => a,
        Err(e) => return recusa(e),
    }));
    let a = guarda.0.as_mut().expect("posta acima");
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::DepoisDaChave);
    // O contador: lido pela sessão, ou ausente.
    let lido_do_tpm = crate::tpm::com_o_tpm(|t| -> Result<Option<u64>, ancora::Erro> {
        if a.existe(t)? {
            #[cfg(feature = "quedas")]
            if crate::quedas::contador_de_fora() {
                a.incrementar(t, &mut Sorteio)?;
            }
            a.valor(t, &mut Sorteio).map(Some)
        } else {
            Ok(None)
        }
    })
    .ok_or("sem TPM")?;
    let valor = match lido_do_tpm {
        Ok(v) => v,
        Err(e) => return recusa(e),
    };

    let total = regioes[regiao].setores();
    // A decisão.
    let valor = match (lido.quantos == 0, valor) {
        // Um journal vazio diante de uma âncora presente. Se o contador
        // nunca passou do valor com que nasceu, nenhum registro foi
        // confirmado contra ele: a criação foi interrompida — entre criar a
        // âncora e gravar a abertura —, e retomá-la não perde nada. Se
        // passou, houve registros, e o disco que os tinha foi apagado.
        (true, Some(v)) => {
            let nascimento =
                crate::tpm::com_o_tpm(|t| a.nascimento(t, INDICE_DO_NASCIMENTO, &mut Sorteio))
                    .ok_or("sem TPM")?;
            match nascimento {
                Ok(Some(n)) if n == v => {}
                // Sem nascimento guardado, a criação parou antes de
                // guardá-lo — e ele só é guardado antes do primeiro
                // registro, então nenhum registro existiu.
                Ok(None) => {
                    if let Err(e) = crate::tpm::com_o_tpm(|t| {
                        a.registrar_nascimento(t, INDICE_DO_NASCIMENTO, &[], &mut Sorteio)
                    })
                    .ok_or("sem TPM")?
                    {
                        return recusa(e);
                    }
                }
                Ok(Some(_)) => {
                    return Ok(Estado::Recusada(
                        diario::Recusa::JournalApagado { ancora: v }.motivo(),
                    ));
                }
                Err(e) => return recusa(e),
            }
            crate::log_warn!(
                "persistencia",
                "a criacao da ancora foi interrompida antes da abertura: retomada em {}",
                v
            );
            v
        }
        (_, valor) => match diario::julgar(lido.ultima_ancora(), valor) {
            Veredito::Recusado(r) => return Ok(Estado::Recusada(r.motivo())),
            Veredito::Confere => valor.ok_or("ancora sumiu")?,
            Veredito::Completar => {
                let novo =
                    match crate::tpm::com_o_tpm(|t| a.avancar(t, &mut Sorteio)).ok_or("sem TPM")? {
                        Ok(v) => v,
                        Err(e) => return recusa(e),
                    };
                if Some(novo) != lido.ultima_ancora() {
                    return Ok(Estado::Recusada(
                        "a ancora nao chegou ao ultimo registro ao completar o avanco",
                    ));
                }
                crate::log_warn!(
                    "persistencia",
                    "o ultimo registro estava gravado e a ancora nao: avanco completado"
                );
                novo
            }
            Veredito::Novo => {
                // Criar, e guardar o nascimento antes de qualquer registro.
                // O primeiro avanço é o da abertura — o mesmo caminho que
                // retoma um contador definido e nunca avançado.
                let criado = crate::tpm::com_o_tpm(|t| {
                    a.definir(t, &[], &mut Sorteio)?;
                    #[cfg(feature = "quedas")]
                    crate::quedas::aqui(crate::quedas::Ponto::AncoraDefinida);
                    a.valor(t, &mut Sorteio)?;
                    #[cfg(feature = "quedas")]
                    crate::quedas::aqui(crate::quedas::Ponto::AncoraAvancada);
                    let v = a.registrar_nascimento(t, INDICE_DO_NASCIMENTO, &[], &mut Sorteio)?;
                    #[cfg(feature = "quedas")]
                    crate::quedas::aqui(crate::quedas::Ponto::NascimentoGuardado);
                    Ok::<_, ancora::Erro>(v)
                })
                .ok_or("sem TPM")?;
                let v = match criado {
                    Ok(v) => v,
                    Err(e) => return recusa(e),
                };
                crate::log_info!("persistencia", "ancora criada no TPM, em {}", v);
                v
            }
        },
    };
    let ancora = guarda.0.take().expect("posta acima");
    let escritor = Escritor::depois_de(&lido, valor, total);
    let novo = escritor.ancora() == valor && lido.quantos == 0;
    // O journal está confirmado pela âncora: a cadeia que ele refez vira a
    // auditoria, e o que este boot registrou até aqui continua depois
    // dela — e vai no primeiro registro gravado depois: o de boot, logo
    // abaixo, ou, num journal novo, o de abertura, que vem antes dele, ou a
    // base de uma compactação no boot. A gravada troca junto
    // com a cadeia, com a trava da auditoria — ver [`gravada_na_adocao`] —;
    // o elo do último gravado e o aviso ao caminho da auditoria, depois.
    if let Some(reposta) = crate::arch::sem_interrupcoes(|| REPOSTA.lock().take()) {
        let (ate, elo) = (reposta.ultima_seq(), reposta.cabeca());
        #[cfg(feature = "modo-teste")]
        if let Some(f) = crate::arch::sem_interrupcoes(|| *ANTES_DA_ADOCAO.lock()) {
            f();
        }
        crate::autorizacao::adotar_auditoria(reposta);
        #[cfg(feature = "modo-teste")]
        if let Some(f) = crate::arch::sem_interrupcoes(|| *DEPOIS_DA_ADOCAO.lock()) {
            f();
        }
        auditoria_foi_gravada(ate, elo);
    }
    com(|p| {
        p.aberta = Some(Aberta {
            escritor,
            ancora,
            chave,
            selagem: None,
            base: None,
        });
        p.estado = Estado::Disponivel;
    });
    if novo {
        // Na bancada: duas voltas do coletor entre a persistência
        // disponível e a abertura. Ele não grava nada antes dela, porque a
        // ordem das gravações está com o boot — ver [`abrir`].
        #[cfg(feature = "quedas")]
        if crate::quedas::esperar_na_abertura() {
            let ate = crate::tempo::uptime_ms() + 2 * INTERVALO_DA_AUDITORIA_MS;
            while crate::tempo::uptime_ms() < ate {
                crate::fios::ceder();
            }
        }
        let mut instalacao = [0u8; 16];
        crate::aleatorio::preencher(&mut instalacao).map_err(|_| "sem entropia")?;
        let mut dados = estado::campos(&[&instalacao])?;
        dados.extend_from_slice(&entrada_da_chave(&ponto_atual()?)?);
        gravar(tipo::ABERTURA, &dados)?;
        com(|p| p.instalacao = Some(instalacao));
    }
    // O cofre, com o journal confirmado: as chaves seladas abertas, e as do
    // formato de antes dele migradas — ver o cabeçalho do módulo. Um journal
    // com um boot completo e que nunca falou de geração é de antes do
    // cofre. Um sem boot completo nenhum é uma criação interrompida — por
    // este kernel ou pelo de antes —, e não tem chave nenhuma: uma chave só
    // nasce depois do registro de boot, que o boot grava com a ordem das
    // gravações na mão.
    let lida = crate::arch::sem_interrupcoes(|| core::mem::take(&mut *SELAGEM_LIDA.lock()));
    #[cfg(feature = "quedas")]
    let sem_cofre = crate::quedas::chaves_antigas();
    #[cfg(not(feature = "quedas"))]
    let sem_cofre = false;
    if !sem_cofre {
        if let Err(e) = abrir_a_selagem(lida) {
            return Ok(e);
        }
        // Fora do conjunto vivo (A4 (b)), nada se sela de novo: o boot não
        // sobe.
        if crate::selo::fora().is_none()
            && let Err(e) = migrar(lida, boots > 0 && lida.confirmada.is_none())
        {
            return Ok(e);
        }
    }
    // O boot é um ponto seguro: o que está em memória é o que o journal
    // disse, e nada mais mudou. Uma região que passou do ponto — ou que
    // encheu e deixou o boot anterior sem gravar — compacta aqui, antes do
    // registro de boot. Se a base não couber, o boot tenta gravar assim
    // mesmo, e uma região cheia deixa a persistência indisponível.
    #[cfg(feature = "quedas")]
    let compactar_no_boot = !crate::quedas::boot_nao_compacta();
    #[cfg(not(feature = "quedas"))]
    let compactar_no_boot = true;
    if compactar_no_boot && precisa_compactar() {
        let _ = compactar();
    }
    // O registro de boot diz a EK com que este boot falou: a do journal, ou
    // — num journal de antes do 7.7 — a primeira, fixada agora. E a geração
    // em que as chaves vivas estão: a do journal, ou a que este boot
    // completou.
    let mut dados = estado::campos(&[&(boots + 1).to_le_bytes()])?;
    dados.extend_from_slice(&entrada_da_chave(&ponto_atual()?)?);
    if let Ok(valor) = geracao_da_selagem() {
        dados.extend_from_slice(&estado::campos(&[&entrada(
            tipo::SELAGEM_CONFIRMADA,
            &[&valor.to_le_bytes()],
        )?])?);
    }
    gravar(tipo::BOOT, &dados)?;
    com(|p| p.boots = boots + 1);
    Ok(Estado::Disponivel)
}

/// Grava um registro, pelo protocolo inteiro: montar, escrever,
/// descarregar, avançar o contador, confirmar. A geração que ele leva quem
/// dá é o journal, pelo tipo: um registro de operação sobe um.
///
/// O registro leva também a auditoria que falta gravar — ver
/// [`gravar_sozinho`].
///
/// Uma falha em qualquer passo deixa a persistência indisponível: o que
/// está no disco e o que o TPM diz podem ter ficado a um passo um do outro,
/// e só o próximo boot, pelo julgamento, sabe resolver isso com segurança.
fn gravar(tipo_do_registro: u16, dados: &[u8]) -> Result<(), &'static str> {
    gravar_com_a_execucao(tipo_do_registro, dados, 0)
}

/// Os tipos de registro que vão ao journal sem a execução de uma decisão do
/// gate — a lista **fechada** do que não é mudança decidida por ele:
///
/// - `AUDITORIA`: só a auditoria pendente — o coletor, e a que a assinatura
///   e o reinício pedem no disco ([`gravar_auditoria_ate`], que cita o
///   registro dela quando o tem);
/// - `MENSAGENS`: o que uma operação de mensagem mudou — cada transição é
///   registrada com a ordem, e uma mensagem não é autoridade;
/// - `ABERTURA` e `BOOT`: o nascimento do journal e cada boot, do kernel;
/// - `SELAGEM`: a custódia das chaves fora de uma operação — a geração
///   confirmada, a migração, a limpeza —, do kernel;
/// - `ARMAZEM`: a criação do volume e a compactação dele são do kernel; o
///   lote e a restauração, que são de um comando, recusam zero antes
///   (`armazem::mudar_em_ordem`, [`confirmar_a_restauracao`]).
///
/// A base e o fecho de uma compactação (`BASE`, `BASE_FIM`) não passam por
/// [`gravar_sozinho`] — o escritor os grava de uma vez — e por isso não
/// estão aqui. Todo outro tipo — a operação de autoridade (`OPERACAO`), o
/// desfecho da atualização A/B (`ATUALIZACAO`), e qualquer um que entrar
/// depois — exige a execução: um tipo novo esquecido aqui é recusado, e
/// não aceito calado (a I1 do adversário da AUD-JUNTO).
fn pode_ir_sem_a_execucao(tipo_do_registro: u16) -> bool {
    matches!(
        tipo_do_registro,
        tipo::AUDITORIA
            | tipo::MENSAGENS
            | tipo::ABERTURA
            | tipo::BOOT
            | tipo::SELAGEM
            | tipo::ARMAZEM
    )
}

/// Os tipos de registro de uma mudança decidida pelo gate, que não vão ao
/// journal sem a execução: [`gravar_sozinho`] recusa zero neles. Todos os
/// que não estão na lista fechada de [`pode_ir_sem_a_execucao`].
fn exige_a_execucao(tipo_do_registro: u16) -> bool {
    !pode_ir_sem_a_execucao(tipo_do_registro)
}

/// [`gravar`], exigindo que o registro `execucao` da auditoria vá **neste**
/// registro — ver [`gravar_sozinho`]. Zero não exige nada, e é recusado
/// nos tipos de mudança decidida pelo gate ([`exige_a_execucao`]).
fn gravar_com_a_execucao(
    tipo_do_registro: u16,
    dados: &[u8],
    execucao: u64,
) -> Result<(), &'static str> {
    gravar_com_a_execucao_e_a_fotografia(tipo_do_registro, dados, execucao, None)
}

/// [`gravar_com_a_execucao`], com a fotografia já tirada no anexo da
/// execução ([`registrar_com_a_fotografia`]), se há uma; sem ela, a gravação
/// fotografa ([`fotografar_ate`]).
fn gravar_com_a_execucao_e_a_fotografia(
    tipo_do_registro: u16,
    dados: &[u8],
    execucao: u64,
    fotografia: Option<Fotografia>,
) -> Result<(), &'static str> {
    let resultado = em_ordem(|| gravar_sozinho(tipo_do_registro, dados, execucao, fotografia));
    if let Err(motivo) = resultado {
        rebaixar_a_indisponivel("uma gravacao no journal falhou");
        crate::log_error!("persistencia", "a gravacao falhou: {}", motivo);
    }
    resultado
}

/// A auditoria que falta gravar, como campos de conteúdo de registro que
/// cabem em `orcamento` bytes.
struct DaAuditoria {
    campos: Vec<u8>,
    /// A última sequência que os campos levam; a já gravada, sem nenhum.
    ate: u64,
    /// O elo dela.
    elo: [u8; 32],
    /// As sequências que saíram do anel antes de chegar ao journal.
    perdidas: Option<(u64, u64)>,
}

/// O que a entrada de um registro da auditoria ocupa além da codificação
/// dele: o tipo, com o tamanho na frente, e o tamanho da codificação — ver
/// [`entrada`]. Com esta conta, e a de [`ENTRADA_DA_LACUNA`], a cópia decide
/// com a trava o que cabe; a montagem, depois, mede as entradas de verdade.
/// Na suíte, toda gravação confere que as duas dão o mesmo
/// (`coleta_de_teste::montada`).
const ENVELOPE_DO_EVENTO: usize = (2 + 2) + 2;

/// O que a entrada de uma lacuna ocupa: o tipo, a primeira, a última e o
/// elo, cada um com o tamanho na frente — ver [`entrada`].
const ENTRADA_DA_LACUNA: usize = (2 + 2) + (2 + 8) + (2 + 8) + (2 + 32);

/// Se uma entrada de `ocupa` bytes ainda cabe no `orcamento`, depois de
/// `usado` bytes de campos: como campo do conteúdo, ela leva mais dois
/// bytes de tamanho.
fn cabe(usado: usize, ocupa: usize, orcamento: usize) -> bool {
    usado + 2 + ocupa <= orcamento
}

/// Um registro da auditoria como o anel o guarda: o ponteiro que a cópia
/// para o journal e a compactação tiram dele com a trava na mão — ver "A
/// cópia", em [`auditoria_que_cabe`].
type DoAnel = Arc<politica::auditoria::Registro>;

/// A entrada do journal de um registro copiado do anel: o tipo e a
/// codificação dele — a de [`politica::auditoria::codificar`] —, feita em
/// `lugar`, que serve de um registro ao seguinte sem um vetor novo para cada
/// codificação. Com a trava da auditoria solta: o registro é o do ponteiro
/// copiado, e um registro nunca muda depois de entrar no anel.
fn entrada_do_registro(
    lugar: &mut Vec<u8>,
    r: &politica::auditoria::Registro,
) -> Result<Vec<u8>, &'static str> {
    lugar.clear();
    politica::auditoria::codificar_em(lugar, r.seq, &r.evento);
    entrada(tipo::AUDITORIA_EVENTO, &[lugar.as_slice()])
}

/// Uma fotografia do anel, de uma tomada só da trava da auditoria: a lacuna
/// depois da gravada, se o anel perdeu registros, e os ponteiros de todos os
/// registros seguintes até um, inclusive — ver [`fotografar_ate`].
struct Fotografia {
    lacuna: Option<politica::auditoria::Lacuna>,
    registros: Vec<DoAnel>,
}

/// A fotografia de tudo o que falta gravar até o registro `ate`, inclusive
/// — a execução de uma mudança —, numa tomada só: o lugar — o que falta
/// gravar até ela, no máximo o anel inteiro — é reservado antes de a trava
/// ser tomada, e com ela só se copiam ponteiros, como em
/// [`auditoria_que_cabe`]. [`gravar_sozinho`] a tira antes de toda cópia,
/// logo depois de a execução ser registrada.
///
/// É o que fecha a janela entre o registro da execução e a gravação dela
/// (a I2 do adversário da AUD-JUNTO): quando o que estava pendente antes
/// dela não cabe com ela num registro, os mais antigos vão antes, em
/// registros só de auditoria — um disco escrito e descarregado por
/// registro —, e cada cópia nova era uma fotografia nova, tirada do anel
/// como ele estivesse então. Uma enxurrada de registros nesse meio levava a
/// execução para fora do anel, e a gravação a recusava. Com a fotografia,
/// os registros desses registros e a execução saem todos da mesma tomada:
/// o que o anel descartar depois dela continua inteiro para quem segura o
/// ponteiro, e vai assim mesmo — a regra de toda cópia (ver "A cópia", em
/// [`auditoria_que_cabe`]), estendida às cópias de uma gravação só. A
/// auditoria gravada é a mesma que uma cópia só, naquele instante, daria.
fn fotografar_ate(ate: u64) -> Fotografia {
    #[cfg(feature = "modo-teste")]
    assert!(
        ordem_na_mao_sem_trava(),
        "a auditoria fotografada para o journal sem a ordem das gravacoes"
    );
    let gravada = auditoria_gravada();
    let mut registros: Vec<DoAnel> = Vec::with_capacity(
        usize::try_from(ate.saturating_sub(gravada))
            .unwrap_or(usize::MAX)
            .min(crate::autorizacao::CAPACIDADE_DA_AUDITORIA),
    );
    let lacuna = crate::autorizacao::com_auditoria(|c| {
        for r in c.compartilhados_depois_de(gravada) {
            // O lugar não cresce com a trava na mão.
            if r.seq > ate || registros.len() == registros.capacity() {
                break;
            }
            registros.push(Arc::clone(r));
        }
        c.lacuna_depois_de(gravada)
    })
    .flatten();
    Fotografia { lacuna, registros }
}

/// A fotografia de [`fotografar_ate`] tirada **na mesma tomada** da trava da
/// auditoria em que a execução de uma mudança entra no anel — o fecho do I1
/// do adversário da AUD-JUNTO-2.
///
/// # A janela que fecha
///
/// Entre o registro da execução — uma tomada da trava — e a fotografia que
/// a gravação tira dela — outra tomada — não há E/S, mas os fios do kernel
/// são preemptivos: o fio com a ordem que perde a vez logo depois de
/// registrar deixa os outros núcleos porem um anel inteiro de registros
/// nesse meio. A execução saía do anel antes da fotografia, a gravação a
/// recusava — consistente: nada calado —, a persistência caía, e a morte
/// valia só até o boot: a chave anulada voltava nele. A contrapressão das
/// chamadas de sistema ([`crate::contrapressao`]) estreita a fonte, mas não
/// fecha a janela: o kernel também registra, e a preempção não tem teto.
///
/// Com a fotografia tirada no anexo da execução, não há janela: o que a
/// gravação leva — a lacuna, se o anel perdeu registros depois da gravada,
/// os registros seguintes e a execução — sai da mesma tomada em que a
/// execução passou a existir. O que o anel descartar depois continua inteiro
/// para quem segura os ponteiros, como em toda cópia (ver "A cópia", em
/// [`auditoria_que_cabe`]).
///
/// # Por que a persistência não muda
///
/// A auditoria gravada é a mesma que [`fotografar_ate`] daria se nada
/// tivesse entrado no anel entre a execução e ela: os mesmos registros, na
/// mesma ordem, a mesma lacuna, a execução no registro da mudança, e as
/// mesmas recusas de [`gravar_sozinho`]. Nenhum formato, nenhuma ordem de
/// gravação e nenhuma regra mudam: só o instante da fotografia, que passa
/// a ser o do anexo.
///
/// # Como
///
/// Quem tem a ordem arma o pedido ([`registrar_com_a_fotografia`]) — o lugar
/// do anel inteiro reservado antes, e a gravada, que só quem tem a ordem
/// anda — e registra a execução. O anexo da auditoria
/// (`autorizacao::auditar`) tira o pedido antes de tomar a trava, se ele é
/// deste fio ([`fotografia_pedida`]), copia os ponteiros com ela na mão —
/// [`FotografiaNaExecucao::tirar`]: só ponteiros, nada pedido nem
/// devolvido ao alocador — e devolve o pedido depois de soltá-la. Uma
/// execução que não registra nada — quem já tinha o número o devolve — ou
/// que registra outra coisa antes da execução não acha o pedido com a
/// execução dela, e a gravação fotografa como antes ([`fotografar_ate`]).
///
/// # Quem passa por ela
///
/// Toda mudança que registra a execução — ou a decisão que é a execução
/// dela — dentro do fecho de [`concluir`], ou de
/// [`confirmar_a_restauracao`]: as mortes de chave e as revogações de
/// identidade, a desfeita de uma relação de dispositivo (`device.forget`, e
/// a do outro que desistiu), a troca da própria senha, o pareamento e a
/// restauração de uma cópia (a A3 do adversário da AUD-INUNDA). Quem
/// devolve um número já registrado antes de a gravação começar — o lote do
/// armazém, registrado com a ordem logo antes da confirmação, e as
/// operações que registram fora do fecho — fica com a fotografia da
/// gravação, e com a janela entre as duas.
pub struct FotografiaNaExecucao {
    gravada: u64,
    /// O registro em cujo anexo a fotografia foi tirada; zero, ainda não.
    ate: u64,
    lacuna: Option<politica::auditoria::Lacuna>,
    registros: Vec<DoAnel>,
}

impl FotografiaNaExecucao {
    /// Com a trava da auditoria na mão, logo depois de `seq` entrar no anel
    /// de `c`: a lacuna depois da gravada e os ponteiros dos registros
    /// seguintes até `seq`, inclusive, no lugar reservado. Uma vez só: o
    /// primeiro registro do fio com o pedido armado é o que ela leva.
    pub fn tirar(&mut self, c: &Cadeia, seq: u64) {
        if self.ate != 0 {
            return;
        }
        for r in c.compartilhados_depois_de(self.gravada) {
            // O lugar não cresce com a trava na mão.
            if r.seq > seq || self.registros.len() == self.registros.capacity() {
                break;
            }
            self.registros.push(Arc::clone(r));
        }
        self.lacuna = c.lacuna_depois_de(self.gravada);
        self.ate = seq;
    }
}

/// O pedido da fotografia na execução, armado por quem tem a ordem das
/// gravações — ver [`FotografiaNaExecucao`]. Uma trava só dele, nunca
/// tomada com a da auditoria na mão: o anexo o tira antes e o devolve
/// depois.
static NA_EXECUCAO: Mutex<Option<FotografiaNaExecucao>> = Mutex::new(None);

/// O fio, como `id + 1`, que armou o pedido; zero, nenhum. Lido sem trava
/// por todo anexo da auditoria: quase sempre zero.
static NA_EXECUCAO_DE: AtomicU64 = AtomicU64::new(0);

/// O pedido da fotografia na execução, se o fio que anexa é o que o armou —
/// ver [`FotografiaNaExecucao`]. Chamada pelo anexo da auditoria antes de
/// tomar a trava dela; quem recebe o pedido o devolve
/// ([`devolver_a_fotografia`]) depois de soltá-la.
pub fn fotografia_pedida() -> Option<FotografiaNaExecucao> {
    let de = NA_EXECUCAO_DE.load(Ordering::Acquire);
    if de == 0 {
        return None;
    }
    // O fio deste núcleo, e o pedido, com as interrupções mascaradas: um fio
    // do kernel é preemptivo, e a preempção entre a leitura do núcleo e a do
    // fio dele daria o fio de outro núcleo — o pedido tirado por quem não o
    // armou, ou não achado pelo que o armou, e a gravação de volta à
    // fotografia dela.
    crate::arch::sem_interrupcoes(|| {
        if de != crate::fios::id_atual_sem_trava() + 1 {
            return None;
        }
        NA_EXECUCAO.lock().take()
    })
}

/// Devolve o pedido que [`fotografia_pedida`] tirou.
pub fn devolver_a_fotografia(f: FotografiaNaExecucao) {
    crate::arch::sem_interrupcoes(|| *NA_EXECUCAO.lock() = Some(f));
}

/// Registra a execução de uma mudança (`execucao`) com a fotografia tirada
/// no anexo dela — ver [`FotografiaNaExecucao`] —, com a ordem das gravações
/// na mão. Devolve o número da execução, e a fotografia, se ela foi tirada
/// no anexo dessa execução.
///
/// O lugar da fotografia — o anel inteiro, 8 KiB — é pedido sem abortar: o
/// heap que não o tem não derruba o kernel com a ordem na mão; a execução é
/// registrada sem o pedido, e a gravação fotografa como antes
/// ([`fotografar_ate`]), com a janela de antes (a A7 do adversário da
/// AUD-INUNDA).
fn registrar_com_a_fotografia(execucao: impl FnOnce() -> u64) -> (u64, Option<Fotografia>) {
    #[cfg(feature = "modo-teste")]
    assert!(
        ordem_na_mao(),
        "a fotografia na execucao armada sem a ordem das gravacoes"
    );
    // O anel inteiro: o que falta gravar até a execução nunca passa dele.
    let mut registros = Vec::new();
    if registros
        .try_reserve_exact(crate::autorizacao::CAPACIDADE_DA_AUDITORIA)
        .is_err()
    {
        return (execucao(), None);
    }
    let pedido = FotografiaNaExecucao {
        gravada: auditoria_gravada(),
        ate: 0,
        lacuna: None,
        registros,
    };
    crate::arch::sem_interrupcoes(|| *NA_EXECUCAO.lock() = Some(pedido));
    NA_EXECUCAO_DE.store(crate::fios::id_atual() + 1, Ordering::Release);
    let seq = execucao();
    NA_EXECUCAO_DE.store(0, Ordering::Release);
    let pedido = crate::arch::sem_interrupcoes(|| NA_EXECUCAO.lock().take());
    // Os ponteiros do pedido que não serve são soltos aqui, fora de toda
    // trava.
    let foto = pedido
        .filter(|p| seq != 0 && p.ate == seq)
        .map(|p| Fotografia {
            lacuna: p.lacuna,
            registros: p.registros,
        });
    (seq, foto)
}

/// O que [`auditoria_que_cabe`] copia: a lacuna, e os ponteiros dos
/// registros de `registros` que cabem no `orcamento` — os de sequência
/// menor que `antes_de` —, com a conta das entradas que vão ser montadas.
fn escolher<'a>(
    lacuna: Option<politica::auditoria::Lacuna>,
    registros: impl Iterator<Item = &'a DoAnel>,
    orcamento: usize,
    antes_de: u64,
    copiados: &mut Vec<DoAnel>,
) -> (Option<politica::auditoria::Lacuna>, usize) {
    let mut usado = 0;
    if lacuna.is_some() {
        if !cabe(usado, ENTRADA_DA_LACUNA, orcamento) {
            return (lacuna, usado);
        }
        usado += 2 + ENTRADA_DA_LACUNA;
    }
    for r in registros {
        let ocupa = ENVELOPE_DO_EVENTO + politica::auditoria::tamanho_codificado(&r.evento);
        if r.seq >= antes_de
            || !cabe(usado, ocupa, orcamento)
            || copiados.len() == copiados.capacity()
        {
            break;
        }
        usado += 2 + ocupa;
        copiados.push(Arc::clone(r));
    }
    (lacuna, usado)
}

/// A auditoria que falta gravar — da seguinte à gravada em diante —, como
/// campos de conteúdo de registro que cabem em `orcamento` bytes. Só os
/// registros de sequência menor que `antes_de` entram — a lacuna, se
/// houver, sempre.
///
/// # A cópia
///
/// A trava da auditoria é a do gate: todo pedido auditado a toma, com as
/// interrupções mascaradas, para anexar o registro dele. Com ela na mão,
/// aqui só se **copia**: a lacuna, se o anel perdeu registros depois da
/// gravada, e os ponteiros — os `Arc` do anel — dos registros seguintes que
/// cabem no orçamento, para um lugar reservado antes de a trava ser tomada.
/// Copiar um ponteiro é somar um à conta dele: nada lá dentro chama o
/// alocador — que tem uma trava só, disputada por todos os núcleos, e
/// percorre a lista livre a cada chamada —, nem lê o texto de registro
/// nenhum. Montar as entradas do journal com a trava na mão, como era no
/// começo, custava quatro ou cinco alocações por registro, e outras tantas
/// devoluções, e um lote de 16 KiB segurava o gate por dezenas de
/// milissegundos; codificar os registros com ela, como foi depois, ainda
/// copiava o texto de cada um. A codificação e as entradas são feitas
/// depois, com a trava solta, pelas mesmas funções de sempre, a partir dos
/// mesmos registros: um registro nunca muda depois de entrar no anel — ver
/// "O anel e a trava de quem o guarda", em [`politica::auditoria`].
///
/// O que cabe continua decidido com a trava, pela conta das entradas que
/// vão ser montadas: o tamanho codificado de cada registro, que só soma os
/// tamanhos dos campos. Só se copia o ponteiro do que cabe; a montagem,
/// depois, mede as entradas de verdade — ver [`ENVELOPE_DO_EVENTO`].
///
/// A cópia é uma fotografia: a lacuna e os ponteiros saem da mesma tomada
/// da trava, e os registros são os seguidos à gravada — ou à lacuna. O que
/// for anexado depois dela tem sequência maior que a do último copiado, e
/// fica para a gravação seguinte. O que o anel descartar depois dela
/// continua inteiro para quem segura o ponteiro, e vai assim mesmo — e quem
/// o solta por último, aqui, devolve a memória dele ao alocador com a trava
/// da auditoria solta, e nenhuma que mascare as interrupções na mão: só a
/// ordem das gravações —; e, se o anel descartar também o que vinha depois
/// dos copiados, a gravação seguinte o diz numa lacuna, a partir do último
/// gravado.
///
/// Só quem tem a ordem das gravações chega aqui — [`gravar_sozinho`], por
/// [`gravar_com_a_execucao`] —, e só ela anda a gravada
/// ([`auditoria_foi_gravada`]), e só depois de o registro estar escrito e
/// descarregado: nenhum outro escritor copia a mesma faixa entre esta
/// cópia e a gravação dela, e a gravada não anda no meio. O formato não
/// muda: a codificação é a de [`politica::auditoria::codificar`], e as
/// entradas são as de [`entrada`].
///
/// Com uma `fotografia` ([`fotografar_ate`]), a cópia sai dela, e não do
/// anel: o que dela falta gravar — a lacuna, se a gravada ainda não passou
/// dela, e os registros depois da gravada —, sem a trava.
fn auditoria_que_cabe(
    orcamento: usize,
    antes_de: u64,
    fotografia: Option<&Fotografia>,
) -> Result<DaAuditoria, &'static str> {
    // A ordem das gravações é o que faz um escritor só, e o que segura a
    // gravada entre a cópia e a gravação.
    #[cfg(feature = "modo-teste")]
    assert!(
        ordem_na_mao_sem_trava(),
        "a auditoria copiada para o journal sem a ordem das gravacoes"
    );
    let gravada = auditoria_gravada();
    let elo_gravado = crate::arch::sem_interrupcoes(|| *ELO_GRAVADO.lock());
    // O lugar, fora da trava: um ponteiro para cada registro que pode caber
    // no orçamento — cada um ocupa nele, com o envelope e o tamanho do
    // campo, ao menos o menor codificado.
    let mut copiados: Vec<DoAnel> = Vec::with_capacity(
        orcamento / (2 + ENVELOPE_DO_EVENTO + politica::auditoria::MENOR_CODIFICADO) + 1,
    );
    // Com a trava: a lacuna, e os ponteiros dos registros que cabem — a
    // conta das entradas que vão ser montadas, e nada mais. Da fotografia,
    // sem trava: ela já é uma cópia.
    let (lacuna, usado) = match fotografia {
        Some(f) => escolher(
            f.lacuna.filter(|l| l.ultima > gravada),
            f.registros.iter().filter(|r| r.seq > gravada),
            orcamento,
            antes_de,
            &mut copiados,
        ),
        None => crate::autorizacao::com_auditoria(|c| {
            escolher(
                c.lacuna_depois_de(gravada),
                c.compartilhados_depois_de(gravada),
                orcamento,
                antes_de,
                &mut copiados,
            )
        })
        .unwrap_or((None, 0)),
    };
    // Sem a trava: quem audita daqui em diante entra no anel, e fica para a
    // gravação seguinte.
    #[cfg(feature = "modo-teste")]
    coleta_de_teste::depois_da_copia(copiados.len());
    let campo = |campos: &mut Vec<u8>, e: Vec<u8>| -> Result<bool, &'static str> {
        if !cabe(campos.len(), e.len(), orcamento) {
            return Ok(false);
        }
        campos.extend_from_slice(&estado::campos(&[&e])?);
        Ok(true)
    };
    let mut d = DaAuditoria {
        campos: Vec::with_capacity(usado),
        ate: gravada,
        elo: elo_gravado,
        perdidas: None,
    };
    if let Some(l) = lacuna {
        let e = entrada(
            tipo::AUDITORIA_LACUNA,
            &[&l.primeira.to_le_bytes(), &l.ultima.to_le_bytes(), &l.elo],
        )?;
        if !campo(&mut d.campos, e)? {
            // Com a trava, a conta parou na lacuna também, e nada foi
            // copiado.
            #[cfg(feature = "modo-teste")]
            coleta_de_teste::montada(usado, d.campos.len());
            return Ok(d);
        }
        d.ate = l.ultima;
        d.elo = l.elo;
        d.perdidas = Some((l.primeira, l.ultima));
    }
    // Cada copiado, na ordem da cópia: codificado, montado e solto logo
    // depois — se o anel já o deixou, é aqui que a memória dele volta ao
    // alocador, com a trava da auditoria solta.
    let mut lugar = Vec::new();
    for r in copiados {
        let e = entrada_do_registro(&mut lugar, &r)?;
        if !campo(&mut d.campos, e)? {
            break;
        }
        #[cfg(feature = "modo-teste")]
        coleta_de_teste::montou();
        d.ate = r.seq;
        d.elo = r.elo;
        #[cfg(feature = "modo-teste")]
        coleta_de_teste::soltando(&r);
    }
    // Na suíte: a montagem ocupou o que a conta com a trava disse — com as
    // duas iguais, todo copiado coube, e o `break` acima não acontece.
    #[cfg(feature = "modo-teste")]
    coleta_de_teste::montada(usado, d.campos.len());
    Ok(d)
}

/// Só na suíte: o que a cópia da auditoria para o journal fez, e os pontos
/// em volta dela — logo depois, com a trava solta e nada montado ainda; e,
/// na compactação, logo antes da tomada, com a gravada já lida. Ver "A
/// cópia", em `auditoria_que_cabe`. Fora da suíte não existe.
#[cfg(feature = "modo-teste")]
pub mod coleta_de_teste {
    use core::sync::atomic::{AtomicU64, Ordering};

    /// Quantos registros a suíte acrescenta à auditoria logo depois da
    /// próxima cópia, e logo antes da tomada da próxima compactação.
    static ANEXAR: AtomicU64 = AtomicU64::new(0);
    static ANEXAR_ANTES_DA_TOMADA: AtomicU64 = AtomicU64::new(0);
    /// O primeiro e o último registro que a suíte acrescentou ali; zero,
    /// nenhum.
    static PRIMEIRO_ANEXADO: AtomicU64 = AtomicU64::new(0);
    static ULTIMO_ANEXADO: AtomicU64 = AtomicU64::new(0);
    /// Quantas cópias houve, e quantos registros elas copiaram — os
    /// ponteiros, com a trava na mão —; quantos registros copiados viraram
    /// entrada do registro do journal, ou da base; e, desses, quantos com a
    /// trava da auditoria na mão de quem montava.
    static COPIAS: AtomicU64 = AtomicU64::new(0);
    static COPIADOS: AtomicU64 = AtomicU64::new(0);
    static MONTADOS: AtomicU64 = AtomicU64::new(0);
    static SOB_A_TRAVA: AtomicU64 = AtomicU64::new(0);
    /// Da última compactação: a gravada, e quantos registros o anel tinha
    /// até ela na tomada.
    static GRAVADA: AtomicU64 = AtomicU64::new(0);
    static NO_ANEL_NA_COPIA: AtomicU64 = AtomicU64::new(0);
    /// Dos montados, quantos a cópia soltou por último: o anel já os tinha
    /// deixado, e o ponteiro dela era o único que sobrava — a memória deles
    /// voltou ao alocador ali, com a trava solta.
    static SOLTOS_POR_ULTIMO: AtomicU64 = AtomicU64::new(0);
    /// A maior cópia, em registros: o lote com mais ponteiros.
    static MAIOR_COPIA: AtomicU64 = AtomicU64::new(0);

    /// As contas das cópias, desde [`zerar`] — ver [`contas`].
    pub struct Contas {
        pub copias: u64,
        /// Os registros copiados com a trava na mão, somados.
        pub copiados: u64,
        /// Os da maior cópia.
        pub maior_copia: u64,
        /// Os registros copiados que viraram entrada — e entraram no
        /// registro, ou na base —, somados.
        pub montados: u64,
        /// Desses, os montados com a trava da auditoria na mão.
        pub sob_a_trava: u64,
        /// Dos montados, os que a cópia soltou por último — o anel já os
        /// tinha deixado.
        pub soltos_por_ultimo: u64,
    }

    /// A próxima cópia é seguida de `n` registros novos na auditoria, com
    /// a trava solta e nada montado: quem audita no meio da coleta, no
    /// ponto exato — e não onde o tique deixar.
    pub fn anexar_depois_da_proxima_copia(n: u64) {
        ANEXAR.store(n, Ordering::Release);
    }

    /// A próxima compactação tem `n` registros novos na auditoria logo
    /// antes da tomada, com a gravada já lida: com o anel cheio, eles tiram
    /// da frente `n` dos de até a gravada.
    pub fn anexar_antes_da_tomada_da_proxima_compactacao(n: u64) {
        ANEXAR_ANTES_DA_TOMADA.store(n, Ordering::Release);
    }

    /// Zera as contas e desarma o que estava armado.
    pub fn zerar() {
        for c in [
            &ANEXAR,
            &ANEXAR_ANTES_DA_TOMADA,
            &PRIMEIRO_ANEXADO,
            &ULTIMO_ANEXADO,
            &COPIAS,
            &COPIADOS,
            &MONTADOS,
            &SOB_A_TRAVA,
            &GRAVADA,
            &NO_ANEL_NA_COPIA,
            &SOLTOS_POR_ULTIMO,
            &MAIOR_COPIA,
        ] {
            c.store(0, Ordering::Release);
        }
    }

    /// As cópias, os copiados e a maior cópia, os montados, os montados com
    /// a trava na mão e os soltos por último, desde [`zerar`].
    pub fn contas() -> Contas {
        Contas {
            copias: COPIAS.load(Ordering::Acquire),
            copiados: COPIADOS.load(Ordering::Acquire),
            maior_copia: MAIOR_COPIA.load(Ordering::Acquire),
            montados: MONTADOS.load(Ordering::Acquire),
            sob_a_trava: SOB_A_TRAVA.load(Ordering::Acquire),
            soltos_por_ultimo: SOLTOS_POR_ULTIMO.load(Ordering::Acquire),
        }
    }

    /// Da última compactação desde [`zerar`]: a gravada, e quantos
    /// registros o anel tinha até ela na tomada — o que a cópia tem de
    /// levar, inteiro.
    pub fn compactada() -> (u64, u64) {
        (
            GRAVADA.load(Ordering::Acquire),
            NO_ANEL_NA_COPIA.load(Ordering::Acquire),
        )
    }

    /// O primeiro e o último registro que a suíte acrescentou depois de uma
    /// cópia ou antes da tomada da compactação, desde [`zerar`]; zeros,
    /// nenhum.
    pub fn anexados() -> (u64, u64) {
        (
            PRIMEIRO_ANEXADO.load(Ordering::Acquire),
            ULTIMO_ANEXADO.load(Ordering::Acquire),
        )
    }

    /// Audita `n` registros, com a trava da auditoria solta, anotando o
    /// primeiro e o último.
    fn anexar(n: u64, detalhe: &str) {
        for _ in 0..n {
            let seq = crate::autorizacao::auditar_do_kernel(
                "teste.coleta",
                "",
                politica::Codigo::InvalidArgument,
                detalhe,
            );
            let _ = PRIMEIRO_ANEXADO.compare_exchange(0, seq, Ordering::AcqRel, Ordering::Acquire);
            ULTIMO_ANEXADO.store(seq, Ordering::Release);
        }
    }

    /// Logo depois de uma cópia de `copiados` registros, com a trava da
    /// auditoria solta.
    pub(super) fn depois_da_copia(copiados: usize) {
        COPIAS.fetch_add(1, Ordering::AcqRel);
        COPIADOS.fetch_add(copiados as u64, Ordering::AcqRel);
        MAIOR_COPIA.fetch_max(copiados as u64, Ordering::AcqRel);
        anexar(ANEXAR.swap(0, Ordering::AcqRel), "no meio da coleta");
    }

    /// Na compactação, com a `gravada` lida e a trava da auditoria solta,
    /// logo antes da tomada.
    pub(super) fn antes_da_tomada(gravada: u64) {
        GRAVADA.store(gravada, Ordering::Release);
        anexar(
            ANEXAR_ANTES_DA_TOMADA.swap(0, Ordering::AcqRel),
            "antes da tomada",
        );
    }

    /// Na tomada da compactação, com a trava da auditoria na mão: quantos o
    /// anel tem até a gravada. Só uma escrita atômica — nada aqui pede
    /// memória.
    pub(super) fn no_anel_na_copia(n: usize) {
        NO_ANEL_NA_COPIA.store(n as u64, Ordering::Release);
    }

    /// Quando a entrada de um registro copiado entra no registro do journal,
    /// ou na base: a que não coube não conta, e a conta dos montados fica
    /// abaixo da dos copiados — um ponteiro copiado à toa com a trava do
    /// gate na mão. Pública para o controle positivo da suíte: chamada com a
    /// trava na mão, de propósito, ela tem de contar.
    pub fn montou() {
        MONTADOS.fetch_add(1, Ordering::AcqRel);
        if crate::autorizacao::auditoria_na_mao_de_teste() {
            SOB_A_TRAVA.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Logo antes de a cópia soltar o ponteiro de um registro montado: se é
    /// o único que sobrou — o anel já o deixou —, é ela quem devolve a
    /// memória dele ao alocador, ali, com a trava solta.
    pub(super) fn soltando(r: &super::DoAnel) {
        if alloc::sync::Arc::strong_count(r) == 1 {
            SOLTOS_POR_ULTIMO.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Ao fim da montagem de uma cópia do coletor: os campos montados
    /// ocupam exatamente o que a conta feita com a trava disse — a lacuna e
    /// cada registro, pelo tamanho das entradas deles. Com as duas contas
    /// iguais, a montagem não descarta nada do que se copiou, e a tomada não
    /// deixa de copiar o que cabia. Divergindo, o journal sairia certo assim
    /// mesmo — a gravada segue o último montado —, e nenhum caso o veria:
    /// registros copiados à toa com a trava do gate na mão, ou lotes menores
    /// que o orçamento. Por isso a conferência fica aqui, em toda gravação da
    /// suíte, e é um pânico.
    pub(super) fn montada(usado: usize, montado: usize) {
        assert!(
            usado == montado,
            "a conta da copia da auditoria com a trava ({usado}) nao e a da montagem ({montado})"
        );
    }
}

/// Quanto da auditoria um registro leva, no máximo, em bytes. Um registro
/// cabe inteiro no heap algumas vezes — montado, cifrado, lido de volta —,
/// e o heap do kernel é pequeno: um registro de 64 KiB por causa da
/// auditoria seria pedir demais a ele. O resto vai no registro seguinte,
/// ou em registros só de auditoria antes deste.
pub const MAIOR_AUDITORIA_POR_REGISTRO: usize = 16 * 1024;

/// Grava um registro com a auditoria que falta gravar.
///
/// Tudo o que a auditoria registrou antes de a gravação começar vai neste
/// registro, ou antes dele: se não couber junto com o conteúdo, os mais
/// antigos vão antes, em registros só de auditoria. Assim o journal tem a
/// auditoria na ordem da cadeia, e a decisão de uma operação nunca fica
/// para depois dela.
///
/// # A execução, neste registro
///
/// A `execucao`, se há uma, vai **neste** registro, e nunca num anterior:
/// a mudança e a execução entram juntas, ou nenhuma entra. É o registro que
/// quem muda faz com a ordem das gravações na mão — o que foi feito da
/// decisão, citando-a ([`crate::autorizacao::auditar_execucao`]), ou o
/// desfecho de quem decide com a ordem na mão —, e por isso nenhum outro
/// escritor o leva antes: nem o coletor, nem a gravação de outro fio, que
/// tomam a mesma ordem. A decisão do gate não serve aqui: ela é registrada
/// antes de a ordem ser tomada, e o coletor pode levá-la num registro
/// anterior (a CI 509).
///
/// A gravação recusa, com erro, e nunca grava a mudança calada:
/// - zero num tipo de mudança decidida pelo gate ([`exige_a_execucao`]);
/// - a execução que já está no journal — ou na lacuna que ele leva —
///   antes deste registro: quem a registrou o fez sem a ordem;
/// - a execução registrada antes de a ordem ser tomada
///   ([`CABECA_NA_TOMADA`]) — a decisão do gate, ou outro registro de fora
///   —, ainda que o coletor não a tenha levado: recusada sempre, e não só
///   quando ele chega primeiro;
/// - a execução que não cabe junto com o conteúdo, ou que saiu do anel
///   antes de chegar aqui — mais de um anel inteiro de registros entre ela
///   e a gravação.
///
/// A assinatura e o reinício pedem o registro deles no disco por aqui
/// também ([`gravar_auditoria_ate`]), e só quando ele ainda não está lá.
fn gravar_sozinho(
    tipo_do_registro: u16,
    dados: &[u8],
    execucao: u64,
    tirada: Option<Fotografia>,
) -> Result<(), &'static str> {
    if execucao == 0 && exige_a_execucao(tipo_do_registro) {
        return Err("a mudanca nao tem a execucao que cita a decisao");
    }
    if execucao != 0 && execucao <= auditoria_gravada() {
        return Err("a execucao da mudanca ja foi ao journal antes do registro dela");
    }
    if execucao != 0
        && (exige_a_execucao(tipo_do_registro) || tipo_do_registro == tipo::ARMAZEM)
        && execucao <= CABECA_NA_TOMADA.load(Ordering::Relaxed)
    {
        return Err("a execucao da mudanca foi registrada antes da ordem das gravacoes");
    }
    // Sem execução, tudo o que veio antes da gravação; com ela, até ela —
    // o que outro fio registrou depois dela pode ir no registro seguinte.
    let exigir = if execucao == 0 {
        crate::autorizacao::com_auditoria(|c| c.ultima_seq()).unwrap_or(0)
    } else {
        execucao
    };
    let perdida = |a: &DaAuditoria| {
        a.perdidas
            .is_some_and(|(primeira, ultima)| (primeira..=ultima).contains(&execucao))
    };
    // Com a execução: a fotografia de tudo o que falta gravar até ela,
    // tirada antes de tudo, de onde saem todas as cópias desta gravação —
    // ver [`fotografar_ate`] —, ou já tirada no anexo da execução, sem
    // janela nenhuma entre as duas ([`FotografiaNaExecucao`]). O que outros
    // registraram depois dela fica para o registro seguinte.
    let fotografia = (execucao != 0).then(|| tirada.unwrap_or_else(|| fotografar_ate(execucao)));
    #[cfg(feature = "modo-teste")]
    if execucao != 0 {
        let cabeca = crate::autorizacao::com_auditoria(|c| c.ultima_seq()).unwrap_or(0);
        MEDIDA_DA_MORTE[2].store(cabeca.saturating_sub(execucao), Ordering::Release);
    }
    loop {
        let junto = diario::MAIOR_CONTEUDO
            .saturating_sub(dados.len())
            .min(MAIOR_AUDITORIA_POR_REGISTRO);
        let a = auditoria_que_cabe(junto, u64::MAX, fotografia.as_ref())?;
        if perdida(&a) {
            return Err("a execucao da mudanca saiu da auditoria antes de chegar ao journal");
        }
        if a.ate >= exigir {
            // Só auditoria, e nada dela pendente: não há o que gravar.
            if tipo_do_registro == tipo::AUDITORIA && dados.is_empty() && a.campos.is_empty() {
                return Ok(());
            }
            let mut conteudo = Vec::with_capacity(dados.len() + a.campos.len());
            conteudo.extend_from_slice(dados);
            conteudo.extend_from_slice(&a.campos);
            let gravado = gravar_um(tipo_do_registro, &conteudo);
            // O conteúdo pode ter o corpo de uma mensagem.
            politica::sigiloso::zerar_bloco(&mut conteudo);
            gravado?;
            contar_a_lacuna(&a);
            auditoria_foi_gravada(a.ate, a.elo);
            return Ok(());
        }
        // Não cabe junto: os mais antigos vão antes, num registro só deles,
        // com o teto inteiro — e sem a execução, que é deste registro. Com
        // ela, da fotografia: a enxurrada que vier enquanto eles vão ao disco
        // não a tira do que esta gravação leva.
        let limite = if execucao == 0 { u64::MAX } else { execucao };
        let antes = auditoria_que_cabe(MAIOR_AUDITORIA_POR_REGISTRO, limite, fotografia.as_ref())?;
        if perdida(&antes) {
            return Err("a execucao da mudanca saiu da auditoria antes de chegar ao journal");
        }
        if antes.campos.is_empty() {
            return Err("a execucao da mudanca nao cabe no registro dela");
        }
        gravar_um(tipo::AUDITORIA, &antes.campos)?;
        contar_a_lacuna(&antes);
        auditoria_foi_gravada(antes.ate, antes.elo);
    }
}

/// A lacuna que foi para o journal entra na conta da auditoria perdida —
/// ver `security.metrics`.
fn contar_a_lacuna(a: &DaAuditoria) {
    if let Some((primeira, ultima)) = a.perdidas {
        crate::metricas::AUDITORIA_PERDIDA.fetch_add(
            ultima.saturating_sub(primeira).saturating_add(1),
            Ordering::Relaxed,
        );
    }
}

/// Grava o que a auditoria registrou e ainda não está no journal, num
/// registro só dela. Sem a persistência disponível, nada: a auditoria
/// continua só em memória.
pub fn gravar_auditoria() -> Result<(), &'static str> {
    em_ordem(|| {
        if estado() != Estado::Disponivel {
            return Ok(());
        }
        let ultima = crate::autorizacao::com_auditoria(|c| c.ultima_seq()).unwrap_or(0);
        if ultima <= auditoria_gravada() {
            return Ok(());
        }
        gravar(tipo::AUDITORIA, &[])
    })
}

/// Para as gravações para a máquina parar — ver [`crate::energia`]: toma a
/// ordem, que espera a operação de autoridade em curso acabar e não deixa
/// outra começar, e a tranca do disco, que espera a escrita em curso;
/// descarrega o disco; avisa o dispositivo de que a energia vai acabar (um
/// NVMe põe no meio o que guarda — ver [`crate::bloco::Disco::avisar_desligamento`]);
/// e, com as duas na mão, chama `entregar` — que, fora da suíte, entrega a
/// máquina ao firmware e não volta. Sem disco, chama `entregar` com a
/// ordem só. Na suíte não há aviso: a máquina segue, e o disco com ela.
///
/// Aqui, e não na energia, porque escrever e descarregar o disco são do
/// journal e do volume do armazém — o `xtask` confere.
pub fn parar_as_gravacoes(entregar: impl FnOnce()) {
    em_ordem(|| {
        let mut entregar = Some(entregar);
        crate::bloco::com_o_disco(|d| {
            #[cfg(feature = "modo-teste")]
            let antes = d.contadores().1;
            if let Err(motivo) = d.descarregar_disco() {
                crate::log_warn!("energia", "a descarga final falhou: {}", motivo);
            }
            #[cfg(feature = "modo-teste")]
            {
                DESCARGA_FINAL[0].store(antes, Ordering::Release);
                DESCARGA_FINAL[1].store(d.contadores().1, Ordering::Release);
            }
            #[cfg(not(feature = "modo-teste"))]
            d.avisar_desligamento();
            if let Some(f) = entregar.take() {
                f();
            }
        });
        if let Some(f) = entregar.take() {
            f();
        }
    });
}

/// Só na suíte: as descargas que o disco contava logo antes e logo depois
/// da descarga final do último [`parar_as_gravacoes`] — já com as
/// gravações paradas.
#[cfg(feature = "modo-teste")]
static DESCARGA_FINAL: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Só na suíte: ver [`DESCARGA_FINAL`].
#[cfg(feature = "modo-teste")]
pub fn descarga_final_de_teste() -> (u64, u64) {
    (
        DESCARGA_FINAL[0].load(Ordering::Acquire),
        DESCARGA_FINAL[1].load(Ordering::Acquire),
    )
}

/// Grava no journal a auditoria até o registro `seq`, inclusive, e só
/// devolve `Ok` com ele lá — o que a assinatura de uma chave exige antes de
/// sair (ver [`crate::chaves`]): nenhuma assinatura sem o registro dela no
/// disco. Sem a persistência disponível, recusa, em vez de deixar o
/// registro só na memória, que uma queda levaria.
///
/// Pede o journal de pé, e não a autoridade do boot: gravar a auditoria
/// não decide nada, e um boot que a atualização A/B recusou grava o porquê
/// antes de reiniciar (ver [`crate::energia::reiniciar_pela_atualizacao`]).
/// Quem grava para decidir — a assinatura, o reinício pedido — confere a
/// autoridade antes, com [`exigir`].
///
/// Um registro só de auditoria, como os do coletor: não avança o contador
/// do TPM. É durável a uma queda; contra um rollback do disco, é o rabo da
/// auditoria de sempre — e nenhuma decisão depende dele.
pub fn gravar_auditoria_ate(seq: u64) -> Result<(), &'static str> {
    em_ordem(|| {
        exigir_o_journal()?;
        if auditoria_gravada() < seq {
            gravar_com_a_execucao(tipo::AUDITORIA, &[], seq)?;
        }
        if auditoria_gravada() < seq {
            return Err("o registro da auditoria nao chegou ao journal");
        }
        Ok(())
    })
}

/// De quanto em quanto tempo o coletor grava a auditoria pendente, em ms
/// desde o boot. É a janela do que uma queda de energia pode levar: as
/// leituras e as recusas dos últimos segundos. Uma mudança de estado leva
/// a sua auditoria no próprio registro, e não espera.
pub const INTERVALO_DA_AUDITORIA_MS: u64 = 2_000;

/// Com tantos registros esperando, o coletor grava sem esperar o
/// intervalo: metade do anel, para nenhum sair dele antes do disco.
const AUDITORIA_QUE_NAO_ESPERA: u64 = crate::autorizacao::CAPACIDADE_DA_AUDITORIA as u64 / 2;

/// Só na suíte: as duas marcas que param o coletor da auditoria, num
/// atômico só — a pausa ([`PAUSADA`]) e o journal segurado ([`SEGURADA`])
/// —, que o coletor lê de uma vez ([`gravar_auditoria_se_preciso`]). Em dois
/// atômicos, lidos um depois do outro, a devolução do estado da suíte —
/// pausa o coletor, depois solta o journal — deixava o coletor que lesse a
/// pausa antes dela, e o journal depois da soltura, gravar sem instante
/// nenhum com as duas tiradas, e sem a conta
/// ([`SOLTURAS_COM_O_JOURNAL_SOLTO`]) ver (o achado 6 do adversário do lote
/// A3 do #448). A suíte começa com o coletor pausado e o journal solto.
#[cfg(feature = "modo-teste")]
static MARCAS_DA_AUDITORIA: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(PAUSADA);

/// Só na suíte, a marca da pausa: o coletor deixa de gravar a auditoria
/// sozinho, e o journal sai do caminho dela ([`drenando`]). A suíte conta
/// registros, e um registro de auditoria no meio de um caso mudaria a
/// conta; os casos que o querem pedem [`gravar_auditoria`].
#[cfg(feature = "modo-teste")]
const PAUSADA: u8 = 1;

/// Só na suíte, a marca do journal segurado — de pé, e o consumidor do
/// caminho da auditoria, mas sem gravar: o disco que demora. Diferente da
/// pausa, que tira o journal do caminho; segurado, ele continua nele,
/// parado.
#[cfg(feature = "modo-teste")]
const SEGURADA: u8 = 2;

/// Só na suíte: põe ou tira a `marca` de [`MARCAS_DA_AUDITORIA`], e conta a
/// soltura que deixa as duas tiradas ([`SOLTURAS_COM_O_JOURNAL_SOLTO`]) —
/// na mesma operação que a tira, sem leitura à parte.
#[cfg(feature = "modo-teste")]
fn marcar_a_auditoria(marca: u8, posta: bool) {
    if posta {
        MARCAS_DA_AUDITORIA.fetch_or(marca, Ordering::AcqRel);
        return;
    }
    let antes = MARCAS_DA_AUDITORIA.fetch_and(!marca, Ordering::AcqRel);
    if antes & !marca == 0 {
        SOLTURAS_COM_O_JOURNAL_SOLTO.fetch_add(1, Ordering::AcqRel);
    }
}

/// Só para a suíte: pausa ou solta a gravação periódica da auditoria — ver
/// [`PAUSADA`].
#[cfg(feature = "modo-teste")]
pub fn pausar_a_auditoria_de_teste(pausada: bool) {
    marcar_a_auditoria(PAUSADA, pausada);
}

/// Só na suíte: quantas vezes o coletor ficou solto com o journal solto —
/// a pausa tirada com o journal solto, ou o journal solto com o coletor
/// sem a pausa. É o estado em que o coletor grava a auditoria sozinho. Os
/// casos que o querem gravando o fazem, e um deles confere que a conta
/// andou quando soltou o coletor com o journal solto, e o coletor gravou
/// (`auditoria: o que nao muda estado vai no registro seguinte, ou no do
/// coletor`, o controle positivo dela); o caso
/// do executor (`suite: o executor ve e devolve o coletor solto e o journal
/// segurado`) confere que, nele, a conta não anda: uma gravação do coletor
/// ali cairia num caso seguinte, e só seria vista se acontecesse naquele
/// instante (o item 6 do lote A3 do #448, e o achado 6 do adversário dele).
#[cfg(feature = "modo-teste")]
static SOLTURAS_COM_O_JOURNAL_SOLTO: AtomicU64 = AtomicU64::new(0);

/// Só para a suíte: ver [`SOLTURAS_COM_O_JOURNAL_SOLTO`].
#[cfg(feature = "modo-teste")]
pub fn solturas_com_o_journal_solto_de_teste() -> u64 {
    SOLTURAS_COM_O_JOURNAL_SOLTO.load(Ordering::Acquire)
}

/// Só para a suíte: segura ou solta o journal — ver [`SEGURADA`].
#[cfg(feature = "modo-teste")]
pub fn segurar_a_auditoria_de_teste(segurada: bool) {
    marcar_a_auditoria(SEGURADA, segurada);
}

/// Só para a suíte: se o coletor está pausado — ver [`PAUSADA`]. É o
/// estado da suíte, que o executor confere depois de cada caso.
#[cfg(feature = "modo-teste")]
pub fn auditoria_pausada_de_teste() -> bool {
    MARCAS_DA_AUDITORIA.load(Ordering::Acquire) & PAUSADA != 0
}

/// Só para a suíte: se o journal está segurado — ver [`SEGURADA`]. Solto é
/// o estado da suíte, que o executor confere depois de cada caso.
#[cfg(feature = "modo-teste")]
pub fn auditoria_segurada_de_teste() -> bool {
    MARCAS_DA_AUDITORIA.load(Ordering::Acquire) & SEGURADA != 0
}

/// Chamada pelo coletor: grava a auditoria pendente a cada
/// [`INTERVALO_DA_AUDITORIA_MS`], ou antes, se ela já ocupa meio anel.
pub fn gravar_auditoria_se_preciso() {
    static ULTIMA: AtomicU64 = AtomicU64::new(0);
    // As duas marcas da suíte, lidas de uma vez: ver [`MARCAS_DA_AUDITORIA`].
    #[cfg(feature = "modo-teste")]
    if MARCAS_DA_AUDITORIA.load(Ordering::Acquire) != 0 {
        return;
    }
    if estado() != Estado::Disponivel {
        return;
    }
    let agora = crate::tempo::uptime_ms();
    let pendentes = crate::autorizacao::com_auditoria(|c| c.ultima_seq())
        .unwrap_or(0)
        .saturating_sub(auditoria_gravada());
    if pendentes == 0 {
        return;
    }
    // Com um pedido de dados esperando lugar no caminho da auditoria, o
    // coletor grava sem esperar: é ele quem faz o journal andar — ver
    // `crate::oleoduto`.
    if pendentes < AUDITORIA_QUE_NAO_ESPERA
        && !crate::oleoduto::ha_quem_espere()
        && agora.saturating_sub(ULTIMA.load(Ordering::Relaxed)) < INTERVALO_DA_AUDITORIA_MS
    {
        return;
    }
    ULTIMA.store(agora, Ordering::Relaxed);
    let _ = gravar_auditoria();
}

// ---------------------------------------------------------------------------
// A compactação
// ---------------------------------------------------------------------------

/// Com a região ocupada daqui para cima, em quartos, o coletor e o boot
/// compactam: o quarto que sobra é a folga de quem grava entre um olhar do
/// coletor e o seguinte.
const COMPACTAR_A_PARTIR_DE_QUARTOS: u64 = 3;

/// O que o journal tem de ter crescido depois da última base para que
/// compactar de novo adiante: metade da folga que ela deixou na região —
/// `total - base` —, ou menos, para a folga livre não cair abaixo de
/// [`RESERVA`]; e no mínimo [`GANHO_MINIMO`].
///
/// # Por que um ganho, e não só os três quartos
///
/// Uma base que já passa de três quartos da região, e ainda cabe, deixava a
/// região "passada do ponto" logo depois da compactação: o coletor
/// compactava de novo a cada volta, para sempre, mesmo com a máquina
/// ociosa — reescrevendo a base inteira, avançando o contador do TPM,
/// gravando um `persistence.compact` e segurando a ordem das gravações a
/// cada vez (medido: 25 compactações em 60 s sem nenhuma operação). Com o
/// ganho, compacta-se de novo só depois de o journal consumir metade do que
/// a base deixou livre: parado, ele só cresce com a auditoria que o coletor
/// grava — o serviço de hora audita cada tentativa —, e compacta-se uma vez
/// por metade dela, não a cada volta; perto do teto, compacta-se na metade
/// do que resta, uma vez por metade.
///
/// O ganho se mede no journal. Só é espaço liberado de verdade com o anel
/// da auditoria cheio: o anel vai inteiro na base, e antes de ele dar a
/// volta a compactação só muda a auditoria do journal para a base.
///
/// Não é um intervalo fixo de registros: a conta é em setores, e a
/// compactação vem sempre com metade da folga ainda livre — a mesma conta
/// que, com a base até metade da região, dá os três quartos de antes.
fn ganho_que_adianta(base: u64, total: u64) -> u64 {
    let folga = total.saturating_sub(base);
    let metade = folga.div_ceil(2);
    let ate_a_reserva = folga.saturating_sub(RESERVA);
    let ganho = if ate_a_reserva == 0 {
        metade
    } else {
        metade.min(ate_a_reserva)
    };
    ganho.max(GANHO_MINIMO)
}

/// A folga livre que a compactação procura deixar a quem grava entre uma
/// conferência e a seguinte: o maior registro, 64 KiB.
///
/// # Por que além da metade
///
/// A metade da folga só é muito numa base longe do teto. Com a base perto
/// dele, a metade do que ela deixa pode ser menos que um registro grande —
/// uma política inteira, ou a auditoria pendente que vai junto com uma
/// operação —, e a gravação que não cabe deixa a persistência indisponível
/// até o boot: uma revogação inclusive. O laço de antes deixava a folga
/// inteira a cada operação; a metade, só a metade. Com a reserva, enquanto
/// a base deixa mais que ela, a compactação vem antes de a folga livre
/// cair abaixo dela — mais cedo que a metade só quando a folga é menor que
/// duas reservas, e nunca mais que uma vez a cada [`GANHO_MINIMO`] setores.
/// Com a base deixando menos que a reserva, nada a garante, e vale a
/// metade.
///
/// Não cobre tudo o que uma tomada da ordem grava: a auditoria pendente vai
/// em quantos registros precisar, e um anel inteiro dela passa da reserva.
const RESERVA: u64 = diario::MAIOR_REGISTRO_EM_SETORES as u64;

/// Se o journal, com `usados` setores de `total`, cresceu o bastante depois
/// da `base` da última compactação para que compactar de novo adiante. Sem
/// base conhecida — o boot, ou antes da primeira compactação desde a
/// abertura —, adianta sempre, e o critério é só o dos três quartos.
fn adianta(usados: u64, base: Option<u64>, total: u64) -> bool {
    base.is_none_or(|base| usados.saturating_sub(base) >= ganho_que_adianta(base, total))
}

/// O menor crescimento do journal que justifica compactar de novo, em
/// setores: 4 KiB.
///
/// # Por que não um setor
///
/// Toda compactação audita um `persistence.compact`, e o coletor o grava na
/// volta seguinte, num registro de um setor. Com a base no teto — a folga de
/// um ou dois setores —, a metade da folga era esse setor: a compactação
/// rearmava a seguinte sozinha, e o coletor compactava a cada
/// [`INTERVALO_DA_AUDITORIA_MS`], sem operação nenhuma, para sempre — o laço
/// que o ganho tirou, de volta no fim da região, com o contador do TPM
/// avançando a cada vez. Com o mínimo, a auditoria de uma compactação nunca
/// basta para a próxima, e a máquina parada compacta no máximo uma vez a
/// cada oito setores de auditoria que outros produziram.
///
/// Com a folga abaixo do mínimo, o tempo de execução não compacta mais: a
/// região enche e a gravação falha fechada, e o boot, que não conhece a
/// base, compacta pelos três quartos. É o fim da história — a base no teto
/// —, e compactar ali só gastaria o contador.
const GANHO_MINIMO: u64 = 8;

/// Depois de uma base que não coube na outra região, quantos registros
/// esperar antes de tentar de novo: o estado só diminui com operações, e
/// tentar a cada olhar do coletor seria ler a região inteira à toa.
const ESPERAR_DEPOIS_DE_NAO_CABER: u64 = 64;

/// Os registros da região quando a última base não coube; `u64::MAX` sem
/// nenhuma.
static NAO_COUBE_EM: AtomicU64 = AtomicU64::new(u64::MAX);

/// Só na suíte: o coletor não compacta sozinho. A suíte conta registros e
/// lê a região; os casos que querem a compactação a pedem.
#[cfg(feature = "modo-teste")]
static COMPACTACAO_PAUSADA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

/// Por que uma compactação não aconteceu.
enum FalhaDaCompactacao {
    /// Não era a hora — havia mudança por gravar —, e nada mudou.
    Adiada(&'static str),
    /// A base não cabe na outra região. A região atual continua a do
    /// journal, inteira e ancorada.
    NaoCabe,
    /// O disco ou o TPM falharam no meio: como numa gravação, só o próximo
    /// boot sabe resolver com segurança.
    Falhou(&'static str),
}

impl From<&'static str> for FalhaDaCompactacao {
    fn from(m: &'static str) -> Self {
        FalhaDaCompactacao::Falhou(m)
    }
}

/// Se a região passou do ponto de compactar: dos três quartos, e — depois
/// de uma compactação nesta abertura — do ganho que adianta
/// ([`ganho_que_adianta`]); e sem uma base que não coube há pouco.
fn precisa_compactar() -> bool {
    com(|p| {
        let Some(a) = p.aberta.as_ref() else {
            return false;
        };
        let (usados, total) = a.escritor.ocupacao();
        let nao_coube = NAO_COUBE_EM.load(Ordering::Acquire);
        p.estado == Estado::Disponivel
            && usados * 4 >= total * COMPACTAR_A_PARTIR_DE_QUARTOS
            && adianta(usados, a.base, total)
            && (nao_coube == u64::MAX || p.registros >= nao_coube + ESPERAR_DEPOIS_DE_NAO_CABER)
    })
}

/// A compactação está solta? Na suíte e na bancada, quem a solta é o caso.
fn compactacao_solta() -> bool {
    #[cfg(feature = "modo-teste")]
    let solta = !COMPACTACAO_PAUSADA.load(Ordering::Acquire);
    #[cfg(not(feature = "modo-teste"))]
    let solta = true;
    #[cfg(feature = "quedas")]
    let solta = solta && !crate::quedas::coletor_nao_compacta();
    solta
}

/// Compacta, se a região passou do ponto, quem acabou de tomar a ordem das
/// gravações **de fora** — sem outra operação dele em curso.
///
/// # Por que não só o coletor
///
/// Porque o coletor também precisa ganhar a ordem, e ela não tem fila: é um
/// `compare_exchange` com cessão, e quem a solta pode tomá-la de novo antes
/// de o coletor tentar. Com escritas seguidas — lotes do armazém, mensagens
/// —, nada garantia que ele a ganhasse antes de o quarto que sobra acabar, e
/// a região cheia deixa a persistência indisponível até o boot: dali em
/// diante nenhuma operação de autoridade grava, uma revogação inclusive.
/// Compactar não pode depender de quem perde a corrida.
///
/// # Por que aqui é um ponto seguro
///
/// É o mesmo do coletor: com a ordem na mão nenhuma operação está no meio,
/// e o que está em memória é o que está no journal. Toda mudança que a base
/// levaria acontece dentro da ordem — a de autoridade, a das mensagens, a
/// confirmação do armazém —, ou deixa entradas pendentes, e com pendentes a
/// compactação é adiada. Quem toma a ordem de fora ainda não mudou nada.
fn compactar_na_vez() {
    #[cfg(feature = "modo-teste")]
    vez_de_compactar_de_teste::anotar();
    #[cfg(feature = "modo-teste")]
    if QUEM_TOMA_A_ORDEM_NAO_COMPACTA.load(Ordering::Acquire) {
        return;
    }
    if compactacao_solta() && precisa_compactar() {
        let _ = compactar();
    }
}

/// Só para a suíte: se o fio vigiado chegou à vez de compactar
/// (`compactar_na_vez`) — a de quem toma a ordem das gravações de fora. A
/// troca de imagem de quem é ponta de fluxo a toma sem esperar e sem
/// compactar ([`crate::persistencia::em_ordem_sem_esperar`]), dentro do
/// handler da chamada de sistema, e não chega lá. Anotado antes de qualquer
/// conferência de se há o que compactar: a resposta não depende de como está
/// o journal. Fora da suíte não existe.
#[cfg(feature = "modo-teste")]
pub mod vez_de_compactar_de_teste {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// O fio vigiado, como `id + 1`; zero, nenhum.
    static VIGIADO: AtomicU64 = AtomicU64::new(0);
    static CHEGOU: AtomicBool = AtomicBool::new(false);

    /// Vigia o fio `fio`, e esquece o que se viu.
    pub fn vigiar(fio: u64) {
        CHEGOU.store(false, Ordering::Release);
        VIGIADO.store(fio + 1, Ordering::Release);
    }

    /// Para de vigiar — o caso que falha no meio não deixa a vigia armada
    /// para o seguinte.
    pub fn esquecer() {
        VIGIADO.store(0, Ordering::Release);
        CHEGOU.store(false, Ordering::Release);
    }

    /// Se o fio vigiado chegou à vez de compactar desde [`vigiar`].
    pub fn chegou() -> bool {
        CHEGOU.load(Ordering::Acquire)
    }

    /// Chamada por quem chega à vez de compactar, com a ordem na mão.
    pub(super) fn anotar() {
        let vigiado = VIGIADO.load(Ordering::Acquire);
        if vigiado != 0 && vigiado == crate::fios::id_atual() + 1 {
            CHEGOU.store(true, Ordering::Release);
        }
    }
}

/// Chamada pelo coletor: compacta se a região passou do ponto, com a ordem
/// das gravações na mão — o mesmo ponto seguro de [`compactar_na_vez`].
pub fn compactar_se_preciso() {
    #[cfg(feature = "modo-teste")]
    if COLETOR_NAO_COMPACTA.load(Ordering::Acquire) {
        return;
    }
    if compactacao_solta() && precisa_compactar() {
        em_ordem(|| {
            if precisa_compactar() {
                let _ = compactar();
            }
        });
    }
}

/// Só na suíte: o coletor não compacta, com a compactação solta — o caso
/// que confere que quem toma a ordem compacta sem esperar por ele.
#[cfg(feature = "modo-teste")]
static COLETOR_NAO_COMPACTA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Só na suíte: quem toma a ordem não compacta — o caso que confere que o
/// coletor, sozinho, compacta.
#[cfg(feature = "modo-teste")]
static QUEM_TOMA_A_ORDEM_NAO_COMPACTA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Só para a suíte: quem compacta quando a compactação está solta — o
/// coletor, quem toma a ordem, ou os dois.
#[cfg(feature = "modo-teste")]
pub fn quem_compacta_de_teste(coletor: bool, quem_toma_a_ordem: bool) {
    COLETOR_NAO_COMPACTA.store(!coletor, Ordering::Release);
    QUEM_TOMA_A_ORDEM_NAO_COMPACTA.store(!quem_toma_a_ordem, Ordering::Release);
}

/// Compacta, e diz o desfecho na auditoria. Uma falha do disco ou do TPM
/// deixa a persistência indisponível, como a de qualquer gravação; uma base
/// que não cabe, não — a região atual continua valendo, e o que não couber
/// nela falha quando for gravado.
fn compactar() -> Result<(), &'static str> {
    let resultado = em_ordem(compactar_sozinho);
    let (codigo, detalhe, r) = match resultado {
        Ok((regiao, registros, ancora, n)) => {
            NAO_COUBE_EM.store(u64::MAX, Ordering::Release);
            crate::log_info!(
                "persistencia",
                "compactado na regiao {}: {} registros, ancora {}",
                regiao,
                registros,
                ancora
            );
            (
                politica::Codigo::Allow,
                alloc::format!(
                    "regiao {regiao}; {registros} registros; ancora {ancora}; compactacao {n}"
                ),
                Ok(()),
            )
        }
        Err(FalhaDaCompactacao::Adiada(m)) => {
            crate::log_info!("persistencia", "compactacao adiada: {}", m);
            return Err(m);
        }
        Err(FalhaDaCompactacao::NaoCabe) => {
            NAO_COUBE_EM.store(com(|p| p.registros), Ordering::Release);
            crate::log_error!(
                "persistencia",
                "a compactacao nao cabe na outra regiao: o journal continua onde esta"
            );
            (
                politica::Codigo::Error,
                alloc::string::String::from("a base nao cabe na outra regiao"),
                Err("a base nao cabe na outra regiao"),
            )
        }
        Err(FalhaDaCompactacao::Falhou(m)) => {
            rebaixar_a_indisponivel("uma compactacao do journal falhou");
            crate::log_error!("persistencia", "a compactacao falhou: {}", m);
            (
                politica::Codigo::Error,
                alloc::string::String::from(m),
                Err(m),
            )
        }
    };
    crate::autorizacao::auditar_do_kernel("persistence.compact", "", codigo, &detalhe);
    r
}

/// O tipo de uma entrada.
fn tipo_da_entrada(e: &[u8]) -> Option<u16> {
    let campos = estado::ler_campos(e).ok()?;
    let t: [u8; 2] = (*campos.first()?).try_into().ok()?;
    Some(u16::from_le_bytes(t))
}

/// As entradas que mudam o estado de autoridade, e o marcador da operação:
/// o que a base carrega da região velha, na ordem em que aconteceu. As
/// chaves de assinatura não: a base as tira da memória — ver
/// [`compactar_sozinho`].
fn e_de_autoridade(t: u16) -> bool {
    matches!(
        t,
        tipo::OPERACAO
            | tipo::AGENTE_REGISTRADO
            | tipo::AGENTE_REVOGADO
            | tipo::PAPEL_ATRIBUIDO
            | tipo::POLITICA
            | tipo::PESSOA_REGISTRADA
            | tipo::PESSOA_REVOGADA
            | tipo::CREDENCIAL_ROTACIONADA
            | tipo::SESSAO_REVOGADA
            | tipo::LAPIDE
            | tipo::DISPOSITIVO_REGISTRADO
            | tipo::DISPOSITIVO_REVOGADO
            | tipo::RELACAO_DESFEITA
    )
}

/// O que a base leva de um registro da região velha, como um grupo — que
/// vai inteiro numa parte só.
///
/// - De uma operação: as mudanças de autoridade, o marcador, e a execução
///   que cita a decisão — com a decisão, se ela foi junto —: os registros
///   da auditoria com o método da operação, como
///   [`tipo::AUDITORIA_HISTORICA`]. A mudança não fica no journal sem a
///   execução dela, nem depois de compactada.
/// - De uma parte de uma base anterior: o que ela já carregava — as
///   mudanças e as decisões delas, juntas como estavam.
/// - Do resto — boots, auditoria, mensagens —, nada: o estado das
///   mensagens e a cadeia da auditoria a base tira da memória.
///
/// A política vai só uma vez: a do último registro que a tem, que é a que
/// vigora.
fn grupo_da_base(
    r: &diario::Registro,
    ultima_politica: Option<u64>,
) -> Result<Vec<Vec<u8>>, &'static str> {
    let fica = |t: u16| t != tipo::POLITICA || ultima_politica == Some(r.sequencia);
    let mut grupo = Vec::new();
    match r.tipo {
        tipo::BASE => {
            for e in entradas(r)? {
                let t = tipo_da_entrada(e).ok_or("entrada sem tipo")?;
                if (e_de_autoridade(t) && fica(t)) || t == tipo::AUDITORIA_HISTORICA {
                    grupo.push(e.to_vec());
                }
            }
        }
        tipo::OPERACAO => {
            let todas = entradas(r)?;
            let nome = todas
                .first()
                .and_then(|e| estado::ler_campos(e).ok())
                .and_then(|c| c.get(1).copied())
                .unwrap_or(&[]);
            for e in &todas {
                let t = tipo_da_entrada(e).ok_or("entrada sem tipo")?;
                if e_de_autoridade(t) && fica(t) {
                    grupo.push(e.to_vec());
                } else if t == tipo::AUDITORIA_EVENTO {
                    let campos = estado::ler_campos(e)?;
                    let codificado = campos.get(1).ok_or("auditoria sem registro")?;
                    let (_, ev) = politica::auditoria::decodificar(codificado)?;
                    if ev.metodo.as_bytes() == nome {
                        grupo.push(entrada(tipo::AUDITORIA_HISTORICA, &[codificado])?);
                    }
                }
            }
        }
        _ => {}
    }
    Ok(grupo)
}

/// A base sendo escrita na outra região: os grupos vão juntando numa parte
/// até ela encher, e cada parte cheia vai ao disco — sem descarga, que é
/// uma só, no fim.
struct EscritaDaBase<'a> {
    base: diario::Base,
    destino: &'a mut Particao,
    chave: [u8; 32],
    versao: u64,
    tempo: u64,
    parte: Vec<u8>,
    partes: u64,
}

impl EscritaDaBase<'_> {
    fn grupo(&mut self, grupo: &[Vec<u8>]) -> Result<(), FalhaDaCompactacao> {
        let tamanho: usize = grupo.iter().map(|e| e.len() + 2).sum();
        if tamanho > diario::MAIOR_CONTEUDO {
            return Err(FalhaDaCompactacao::Falhou(
                "um grupo da base nao cabe num registro",
            ));
        }
        if self.parte.len() + tamanho > diario::MAIOR_CONTEUDO {
            self.selar()?;
        }
        for e in grupo {
            self.parte.extend_from_slice(&estado::campos(&[e])?);
        }
        Ok(())
    }

    fn selar(&mut self) -> Result<(), FalhaDaCompactacao> {
        if self.parte.is_empty() {
            return Ok(());
        }
        let n = nonce()?;
        let parte = self
            .base
            .parte(&self.chave, n, self.versao, self.tempo, &self.parte)
            .map_err(nao_cabe)?;
        // A parte pode ter o corpo de uma mensagem.
        politica::sigiloso::zerar_bloco(&mut self.parte);
        self.parte.clear();
        self.destino.escrever(parte.setor, &parte.bytes)?;
        self.partes += 1;
        #[cfg(feature = "quedas")]
        if self.partes == 1 {
            crate::quedas::aqui(crate::quedas::Ponto::DepoisDaPrimeiraParte);
        }
        Ok(())
    }
}

/// A partição cheia, para a base, é a base que não cabe.
fn nao_cabe(m: &'static str) -> FalhaDaCompactacao {
    if m == "a particao de estado esta cheia" {
        FalhaDaCompactacao::NaoCabe
    } else {
        FalhaDaCompactacao::Falhou(m)
    }
}

/// A compactação, com a ordem das gravações na mão. Devolve a região nova,
/// quantos registros a base tem, a âncora dela e quantas compactações o
/// journal já teve.
///
/// # O protocolo
///
/// 1. A base inteira vai para a **outra** região: o histórico de autoridade
///    da região atual com as decisões, o estado das mensagens e o ponto de
///    onde a cadeia da auditoria continua — e o fecho. Tudo com a mesma
///    âncora, a seguinte.
/// 2. Uma descarga.
/// 3. O contador avança, uma vez.
/// 4. Só então o journal passa a ser o da região nova.
///
/// Até o passo 3, a região atual é a do journal — uma queda em qualquer
/// ponto deixa a base sem fecho, ou com o fecho e sem o contador; no
/// primeiro caso ela não vale, no segundo o boot completa o avanço, como o
/// de qualquer registro. Depois do 3, a região velha é um disco anterior ao
/// que o TPM viu: nunca mais é escolhida, e devolvida ao disco sozinha é
/// recusada.
///
/// # Só num ponto seguro
///
/// O estado das mensagens vem da memória, e o da memória tem de ser o do
/// journal: nenhuma operação no meio, nenhuma mudança anotada por gravar.
/// O coletor e o boot chamam daqui; uma operação, nunca — a base levaria
/// uma mudança sem a decisão dela.
fn compactar_sozinho() -> Result<(usize, u64, u64, u64), FalhaDaCompactacao> {
    use FalhaDaCompactacao::*;
    // A ordem das gravações é o que faz desta o único escritor, e o que
    // segura a gravada da leitura dela à tomada da cópia da auditoria,
    // abaixo, e até a base estar escrita.
    #[cfg(feature = "modo-teste")]
    assert!(
        ordem_na_mao_sem_trava(),
        "a compactacao sem a ordem das gravacoes"
    );
    if crate::arch::sem_interrupcoes(|| !PENDENTES.lock().is_empty()) {
        return Err(Adiada("ha mudancas de mensagem por gravar"));
    }
    let (estado, regiao, instalacao, boots, compactacoes) =
        com(|p| (p.estado, p.regiao, p.instalacao, p.boots, p.compactacoes));
    if estado != Estado::Disponivel {
        return Err(Adiada(estado.motivo()));
    }
    let instalacao = instalacao.ok_or(Falhou("o journal nao tem a instalacao"))?;
    let valor_da_selagem = geracao_da_selagem().map_err(Adiada)?;
    let (chave, _) = segredos().ok_or(Falhou("sem a chave do Duke"))?;
    duravel()?;
    let [a, b] = regioes()?;
    let (_, mut destino) = if regiao == 0 { (a, b) } else { (b, a) };
    // A região de agora se lê inteira, sem o limite que a suíte ou a bancada
    // põem no tamanho: encolhido depois de o journal crescer, ele a cortaria
    // no meio, e a base sairia sem o fim — a contagem abaixo o recusa.
    let [a0, b0] = regioes_inteiras()?;
    let mut origem = if regiao == 0 { a0 } else { b0 };
    let base = com(|p| {
        p.aberta
            .as_ref()
            .ok_or("a persistencia nao esta aberta")
            .and_then(|a| a.escritor.base(destino.setores))
    })?;
    #[cfg(feature = "quedas")]
    crate::quedas::gravacao_comecou(tipo::BASE_FIM);
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::AntesDaEscrita);

    let interrompido = |e: diario::Interrompido<FalhaDaCompactacao>| match e {
        diario::Interrompido::Meio(m) => Falhou(m),
        diario::Interrompido::Recusado { motivo, .. } => motivo,
    };
    // A primeira passada: de qual registro é a política que vigora — e de
    // qual é o `configure` da configuração candidata de agora, se há uma: o
    // registro em que o estado da atualização passou a dizê-la, como a
    // sobreposição o conta ([`Sobreposicao::citar`]).
    let candidata = crate::slots::configuracoes_do_journal().and_then(|c| c.candidata);
    let mut vista: Option<[u8; 32]> = None;
    let mut configure = None;
    // Se o registro em que a candidata de agora apareceu guarda a posição do
    // `configure`: um registro que não é de base, ou a parte de base com a
    // marca. A parte de base sem ela — de uma versão de antes, ou da
    // compactação que não achou o registro — leva o estado no fim: a ordem
    // já se perdeu ali, e marcá-la agora poria antes do `configure` o que o
    // journal citou depois dele.
    let mut na_ordem = false;
    let mut ultima_politica = None;
    let primeira = diario::percorrer(&mut origem, &chave, |r| {
        let es = entradas(&r).map_err(Falhou)?;
        if es
            .iter()
            .any(|e| tipo_da_entrada(e) == Some(tipo::POLITICA))
        {
            ultima_politica = Some(r.sequencia);
        }
        for e in &es {
            if let Some(c) = candidata_do_estado(e)
                && c != vista
            {
                vista = c;
                configure = Some(r.sequencia);
                na_ordem = r.tipo != tipo::BASE || marcado_na_ordem(e);
            }
        }
        Ok(())
    })
    .map_err(interrompido)?;
    // A ordem do `configure` (a C-COMPACTA-ORDEM, a direção (ii) decidida
    // pelo dono em 14/12/2026): a confirmação compara cada citação do
    // journal com a posição do registro que armou a candidata. A base leva o
    // estado da atualização no lugar desse registro na história, numa parte
    // só dele e marcada ([`MOTIVO_NA_ORDEM`]) — e não no fim: no fim, uma
    // citação gravada depois do `configure` ficaria antes dele, e a
    // confirmação refeita não a veria. Sem candidata, ou sem achar o
    // registro dela, no fim, como sempre, e sem a marca: a confirmação
    // recusa, como antes.
    // O `vista == candidata` é defensivo: no ponto seguro, a memória e o
    // journal só mudam juntos, com a ordem na mão, e a última candidata do
    // journal é a de agora — a mutação que o tira sobrevive por isso
    // (equivalente, conferido na revisão adversarial, A3).
    let configure = configure.filter(|_| candidata.is_some() && vista == candidata && na_ordem);
    #[cfg(feature = "modo-teste")]
    let configure = configure.filter(|_| !NA_ORDEM_DE_ANTES.load(Ordering::Acquire));
    let entrada_do_estado = |motivo: &str| -> Result<Option<Vec<u8>>, &'static str> {
        crate::slots::estado_do_journal()
            .map(|e| {
                let (ativo, candidato) = crate::slots::campos(&e);
                entrada_da_atualizacao(&ativo, &candidato, motivo)
            })
            .transpose()
    };

    let mut escrita = EscritaDaBase {
        base,
        destino: &mut destino,
        chave,
        versao: crate::autorizacao::versao_da_politica(),
        tempo: agora(),
        parte: Vec::new(),
        partes: 0,
    };
    // A segunda: o histórico de autoridade, com as decisões — e o estado da
    // atualização logo depois do registro do `configure`, numa parte só
    // dele, selada à parte: nenhum grupo de autoridade se parte, e cada
    // mudança continua na parte das decisões dela (a AUD-JUNTO).
    let mut estado_na_historia = false;
    let segunda = diario::percorrer(&mut origem, &chave, |r| {
        let grupo = grupo_da_base(&r, ultima_politica).map_err(Falhou)?;
        if !grupo.is_empty() {
            escrita.grupo(&grupo)?;
        }
        if configure == Some(r.sequencia)
            && let Some(e) = entrada_do_estado(MOTIVO_NA_ORDEM).map_err(Falhou)?
        {
            escrita.selar()?;
            escrita.grupo(&[e])?;
            escrita.selar()?;
            estado_na_historia = true;
        }
        Ok(())
    })
    .map_err(interrompido)?;
    // As duas passadas leram o mesmo journal (a revisão adversarial da
    // C-COMPACTA-ORDEM, A2): cada uma lê o disco de novo, e uma parada
    // antes — um setor que não abre numa leitura só — é um `Ok` para
    // `percorrer`. A segunda parando antes tiraria da base o fim da
    // história — lápides e revogações —; a primeira, a última política, na
    // deduplicação. E as duas leram tudo o que a persistência gravou: a
    // contagem de agora. Senão, nada se fecha nem se ancora: as partes já
    // escritas na outra região não valem sem o fecho e o contador, e a
    // região de agora fica.
    #[cfg(feature = "modo-teste")]
    let (primeira, segunda) = {
        // 1: só a segunda com um a menos; 2: as duas.
        let modo = DIVERGIR.swap(0, Ordering::AcqRel);
        let menos = |p: diario::Percorrido, sim: bool| diario::Percorrido {
            quantos: p.quantos - u64::from(sim),
            ..p
        };
        (menos(primeira, modo == 2), menos(segunda, modo != 0))
    };
    if segunda != primeira || primeira.quantos != com(|p| p.registros) {
        return Err(Falhou(
            "a compactacao leu o journal duas vezes e nao deu o mesmo, ou nao leu tudo o que foi gravado",
        ));
    }

    // As mensagens, da memória: as lápides, as vivas na ordem dos ids, e o
    // próximo id.
    let mut grupos = crate::mensagens::com_as_caixas(|c| -> Result<_, &'static str> {
        let mut g: Vec<Vec<Vec<u8>>> = Vec::new();
        for l in c.lapides() {
            g.push(alloc::vec![entrada(
                tipo::MENSAGEM_LAPIDE,
                &[
                    &l.id.to_le_bytes(),
                    &l.de.bytes(),
                    &l.para.bytes(),
                    &[l.estado.codigo()],
                    &l.versao.to_le_bytes(),
                ],
            )?]);
        }
        for m in c.todas() {
            let mut viva = alloc::vec![entrada_criada(m.gravada())?];
            if m.estado == politica::mensagens::Estado::Entregue {
                viva.push(entrada(
                    tipo::MENSAGEM_ESTADO,
                    &[
                        &m.id.to_le_bytes(),
                        &[m.estado.codigo()],
                        &m.versao.to_le_bytes(),
                    ],
                )?);
            }
            g.push(viva);
        }
        g.push(alloc::vec![entrada(
            tipo::MENSAGENS_PROXIMO,
            &[&c.proximo().to_le_bytes()]
        )?]);
        Ok(g)
    })?;
    // O armazém: só qual registro do journal dele vale. O conteúdo e os
    // metadados moram no volume — ver [`crate::volume`] —, e a base deste
    // journal não cresce com eles.
    if let Some(c) = crate::volume::confirmado() {
        grupos.push(alloc::vec![entrada_do_armazem(&c)?]);
    }
    // A atualização A/B: o estado de agora — a ativa, e com ela o piso, e
    // a candidata armada, se há —, se ele não foi no lugar do `configure`.
    if !estado_na_historia && let Some(e) = entrada_do_estado("base")? {
        grupos.push(alloc::vec![e]);
    }
    // A selagem: a geração em que as chaves vivas estão, e a limpeza, se
    // ainda falta.
    grupos.push(alloc::vec![entrada(
        tipo::SELAGEM_CONFIRMADA,
        &[&valor_da_selagem.to_le_bytes()]
    )?]);
    if LIMPEZA_POR_FAZER.load(Ordering::Acquire) {
        grupos.push(alloc::vec![entrada(tipo::LIMPEZA_PENDENTE, &[])?]);
    }
    // As chaves de assinatura, da memória: a viva com o objeto selado, a
    // morta só com o que é público. Depois do histórico: uma revogação
    // reposta dele não acha a chave ainda, e não anula a de quem foi
    // registrado de novo depois dela. Nunca do histórico: a base leva só o
    // objeto que vale de cada chave viva.
    for g in crate::chaves::gravaveis() {
        let e = if g.estado == crate::chaves::Estado::Ativa {
            let s = g
                .selado
                .as_ref()
                .ok_or("uma chave viva sem o objeto selado")?;
            entrada_da_chave_selada(&g, s)?
        } else {
            entrada_da_chave_morta(&g)?
        };
        grupos.push(alloc::vec![e]);
    }
    let mut escritas = Ok(());
    for g in &grupos {
        escritas = escrita.grupo(g);
        if escritas.is_err() {
            break;
        }
    }
    for g in grupos.iter_mut().flatten() {
        politica::sigiloso::zerar_bloco(g);
    }
    escritas?;

    // A auditoria: o que está no journal e o anel ainda tem vai inteiro; a
    // cadeia continua do elo de antes do primeiro deles — ou do último
    // gravado, se o anel já não tem nenhum.
    //
    // Copiada do anel como a do coletor — ver "A cópia", em
    // [`auditoria_que_cabe`]: com a trava da auditoria na mão, só os
    // ponteiros, para um lugar reservado antes; a codificação e as entradas,
    // com ela solta. Numa tomada só: o lugar é o do anel cheio — um ponteiro
    // por registro, [`crate::autorizacao::CAPACIDADE_DA_AUDITORIA`] deles,
    // 8 KiB, a capacidade de todo anel do kernel —, e não depende do tamanho
    // dos registros, que era o que uma primeira tomada media quando a cópia
    // os codificava. Um anel maior que o lugar faria o vetor crescer com a
    // trava na mão: a cópia sairia a mesma, só mais lenta — e a suíte, que
    // conta os pedidos ao alocador com ela, o veria. Os copiados são os que
    // o anel tem até a gravada na tomada: entre a leitura da gravada e ela,
    // o anel só perde registros pela ponta — primeiro os de até a gravada;
    // com mais de um anel auditado no meio, também os de depois dela, e a
    // cópia sai vazia —; os que entram têm sequência maior que a gravada, e
    // a gravada não anda, que a ordem das gravações é desta compactação. A
    // marca sai da tomada: do primeiro copiado, ou, sem nenhum, da gravada e
    // do elo guardado.
    let gravada = auditoria_gravada();
    let elo_gravado = crate::arch::sem_interrupcoes(|| *ELO_GRAVADO.lock());
    let mut copiados: Vec<DoAnel> = Vec::with_capacity(crate::autorizacao::CAPACIDADE_DA_AUDITORIA);
    // Na suíte: o anel que perde registros antes da tomada — os auditados
    // ali, com ele cheio, tiram da frente os de até a gravada.
    #[cfg(feature = "modo-teste")]
    coleta_de_teste::antes_da_tomada(gravada);
    let copiou = crate::autorizacao::com_auditoria(|c| {
        // Na suíte: quantos o anel tem até a gravada nesta tomada — o que a
        // cópia tem de levar, inteiro.
        #[cfg(feature = "modo-teste")]
        coleta_de_teste::no_anel_na_copia(c.guardados_ate(gravada).count());
        copiados.extend(c.compartilhados_ate(gravada).cloned());
    });
    #[cfg(feature = "modo-teste")]
    coleta_de_teste::depois_da_copia(copiados.len());
    if copiou.is_some() {
        let (antes, elo) = match copiados.first() {
            Some(primeiro) => (primeiro.seq - 1, primeiro.anterior),
            None => (gravada, elo_gravado),
        };
        if antes >= 1 {
            escrita.grupo(&[entrada(
                tipo::AUDITORIA_COMPACTADA,
                &[&1u64.to_le_bytes(), &antes.to_le_bytes(), &elo],
            )?])?;
        }
        // Cada copiado, na ordem da cópia: codificado, posto na base e solto
        // logo depois, como na cópia do coletor — o que o anel deixou no
        // meio volta ao alocador aqui, com a trava da auditoria solta, e a
        // memória que a compactação segura diminui a cada um.
        let mut lugar = Vec::new();
        for r in copiados {
            let e = entrada_do_registro(&mut lugar, &r)?;
            escrita.grupo(&[e])?;
            #[cfg(feature = "modo-teste")]
            coleta_de_teste::montou();
            #[cfg(feature = "modo-teste")]
            coleta_de_teste::soltando(&r);
        }
    }
    escrita.selar()?;

    // O fecho.
    let partes = escrita.partes;
    let n = nonce()?;
    let fechada = escrita
        .base
        .fechar(
            &chave,
            n,
            escrita.versao,
            escrita.tempo,
            &estado::campos(&[
                &instalacao,
                &boots.to_le_bytes(),
                &(compactacoes + 1).to_le_bytes(),
                &ponto_atual()?,
            ])?,
        )
        .map_err(nao_cabe)?;
    destino.escrever(fechada.setor, &fechada.bytes)?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::DepoisDaEscrita);
    destino.descarregar()?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::DepoisDaDescarga);
    let ancora_da_base = fechada.ancora;
    // Só depois de a base inteira estar descarregada o contador anda.
    // Se o TPM falhar e não tiver andado, a base fica na outra região sem
    // âncora: o boot seguinte a completa — é o mesmo estado — ou a deixa,
    // se o contador nunca chegar a ela. Nada se desfaz aqui.
    let avancado = match avancar_a_ancora(ancora_da_base) {
        Avanco::Feito(v) => v,
        Avanco::NaoAndou(m) | Avanco::Incerto(m) => return Err(Falhou(m)),
    };
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::DepoisDoContador);
    // Na suíte: o contador devolve outro valor que o da base — como se
    // alguém mais o tivesse avançado.
    #[cfg(feature = "modo-teste")]
    let avancado = if CONTADOR_TROCADO.swap(false, Ordering::AcqRel) {
        avancado.wrapping_add(1)
    } else {
        avancado
    };
    let escritor = fechada.confirmar(avancado)?;
    let nova = 1 - regiao;
    com(|p| {
        if let Some(a) = p.aberta.as_mut() {
            // A base que ficou: daqui o journal tem de crescer metade da
            // folga antes de a próxima compactação adiantar.
            a.base = Some(escritor.ocupacao().0);
            a.escritor = escritor;
        }
        p.regiao = nova;
        p.registros = partes + 1;
        p.registros_de_auditoria = 0;
        p.compactacoes = compactacoes + 1;
    });
    Ok((nova, partes + 1, ancora_da_base, compactacoes + 1))
}

/// O que aconteceu com um avanço do contador.
enum Avanco {
    /// Andou, e vale isto — lido de volta, pela sessão.
    Feito(u64),
    /// Não andou: uma leitura autenticada diz que ele está onde estava.
    NaoAndou(&'static str),
    /// Não se sabe: nem o avanço nem a leitura de conferência responderam.
    Incerto(&'static str),
}

/// Avança o contador da âncora, que tem de chegar a `esperado`: o
/// incremento e a leitura de volta, pela sessão autenticada.
///
/// Uma falha no meio não diz se o contador andou — o incremento pode ter
/// acontecido e a resposta se perdido, ou chegado adulterada. Uma leitura
/// autenticada, por uma sessão nova, diz: se ele está em `esperado`,
/// andou; se está um antes, não andou. Um valor que o TPM mostra sem a
/// sessão conferir não decide nada.
fn avancar_a_ancora(esperado: u64) -> Avanco {
    let avanco = com_a_ancora(|a, t| {
        a.incrementar(t, &mut Sorteio)?;
        #[cfg(feature = "quedas")]
        crate::quedas::aqui(crate::quedas::Ponto::DepoisDoIncremento);
        a.ler(t, &mut Sorteio)
    });
    let erro = match avanco {
        Ok(v) => return Avanco::Feito(v),
        Err(e) => e.motivo(),
    };
    crate::log_warn!(
        "persistencia",
        "o avanco do contador falhou ({}): conferindo pela leitura",
        erro
    );
    match com_a_ancora(|a, t| a.ler(t, &mut Sorteio)) {
        Ok(v) if v == esperado => Avanco::Feito(v),
        Ok(v) if v.checked_add(1) == Some(esperado) => Avanco::NaoAndou(erro),
        Ok(_) => Avanco::Incerto("o contador do TPM nao esta onde o journal espera"),
        Err(e) => Avanco::Incerto(e.motivo()),
    }
}

/// Chama `f` com a âncora aberta e o TPM.
fn com_a_ancora<R>(
    f: impl FnOnce(&mut ancora::Ancora, &mut crate::tpm::Interface) -> Result<R, ancora::Erro>,
) -> Result<R, ancora::Erro> {
    crate::tpm::com_o_tpm(|t| {
        com(|p| p.aberta.as_mut().map(|a| f(&mut a.ancora, t)))
            .ok_or(ancora::Erro::Transporte("a persistencia nao esta aberta"))?
    })
    .ok_or(ancora::Erro::Transporte("sem TPM"))?
}

/// O protocolo de um registro: montar, escrever, descarregar, avançar o
/// contador, confirmar.
fn gravar_um(tipo_do_registro: u16, dados: &[u8]) -> Result<(), &'static str> {
    #[cfg(feature = "quedas")]
    crate::quedas::gravacao_comecou(tipo_do_registro);
    let tempo = agora();
    let versao = crate::autorizacao::versao_da_politica();
    let n = nonce()?;
    let montado = com(|p| {
        if p.estado != Estado::Disponivel {
            return Err(p.estado.motivo());
        }
        let a = p.aberta.as_ref().ok_or("a persistencia nao esta aberta")?;
        a.escritor.montar(
            &a.chave,
            n,
            &Conteudo {
                tipo: tipo_do_registro,
                versao_da_politica: versao,
                tempo,
                dados,
            },
        )
    })?;
    let mut meio = particao(com(|p| p.regiao))?;
    // A falha provocada pela suíte é a do disco, no lugar da escrita: o
    // caso confere que, quando a escrita não acontece, o contador também
    // não andou.
    #[cfg(feature = "modo-teste")]
    if FALHAR_A_PROXIMA.swap(false, Ordering::AcqRel) {
        return Err("falha de gravacao provocada pela suite");
    }
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::AntesDaEscrita);
    meio.escrever(montado.setor, &montado.bytes)?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::DepoisDaEscrita);
    meio.descarregar()?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::DepoisDaDescarga);
    // Um registro só de auditoria não avança o contador: o tipo decide, no
    // journal, e o escritor só o confirma sem contador. O resto avança —
    // só depois de descarregado: um contador à frente do disco seria um
    // disco que parece velho no próximo boot.
    if !montado.avanca() {
        #[cfg(feature = "quedas")]
        crate::quedas::aqui(crate::quedas::Ponto::DepoisDoContador);
        return com(|p| {
            p.aberta
                .as_mut()
                .ok_or("a persistencia nao esta aberta")?
                .escritor
                .confirmar_sem_contador(&montado)?;
            p.registros += 1;
            p.registros_de_auditoria += 1;
            Ok(())
        });
    }
    let avancado = match avancar_a_ancora(montado.ancora) {
        Avanco::Feito(v) => v,
        // O registro está no disco, e o contador, conferido por uma
        // leitura autenticada, não andou: o TPM recusou — uma credencial
        // inválida, por exemplo. Desfeito, o registro não existe, e a
        // operação falhou de verdade: o próximo boot não a completa.
        Avanco::NaoAndou(m) => {
            crate::log_error!("persistencia", "o contador nao andou: {}", m);
            let zero = [0u8; diario::TAM_SETOR];
            return match meio
                .escrever(montado.setor, &zero)
                .and_then(|()| meio.descarregar())
            {
                Ok(()) => Err("o TPM nao avancou o contador, e o registro foi desfeito"),
                Err(_) => Err(
                    "o TPM nao avancou o contador, e o registro nao se desfez: o proximo boot decide",
                ),
            };
        }
        Avanco::Incerto(m) => {
            crate::log_error!("persistencia", "o contador ficou incerto: {}", m);
            return Err("o TPM nao confirmou o avanco do contador: o proximo boot decide");
        }
    };
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::DepoisDoContador);
    com(|p| -> Result<(), &'static str> {
        p.aberta
            .as_mut()
            .ok_or("a persistencia nao esta aberta")?
            .escritor
            .confirmar(&montado, avancado)?;
        p.geracao = montado.geracao;
        p.registros += 1;
        Ok(())
    })?;
    // O que o registro sobrepõe à configuração, como o replay o citaria.
    if let Ok(es) = entradas_de(tipo_do_registro, dados) {
        citar_o_registro(tipo_do_registro, es);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A selagem das chaves
// ---------------------------------------------------------------------------

/// Chama `f` com a âncora, o índice de geração e o TPM.
fn com_a_geracao<R>(
    f: impl FnOnce(
        &mut ancora::Ancora,
        &mut ancora::cofre::Geracao,
        &mut crate::tpm::Interface,
    ) -> Result<R, ancora::Erro>,
) -> Result<R, ancora::Erro> {
    crate::tpm::com_o_tpm(|t| {
        com(|p| {
            p.aberta.as_mut().map(|a| match a.selagem.as_mut() {
                Some(s) => f(&mut a.ancora, &mut s.geracao, t),
                None => Err(ancora::Erro::Transporte("o cofre nao esta aberto")),
            })
        })
        .ok_or(ancora::Erro::Transporte("a persistencia nao esta aberta"))?
    })
    .ok_or(ancora::Erro::Transporte("sem TPM"))?
}

/// O primário de armazenamento no TPM enquanto dura uma operação do cofre:
/// recriado no começo dela e tirado do TPM no fim, por qualquer saída. Fora
/// das operações o TPM fica só com a EK, como antes do cofre: um TPM tem
/// três vagas de objeto, e o `TPM2_Create` e o `TPM2_Load` precisam de uma
/// além do primário.
struct CofreAberto(Option<ancora::cofre::Cofre>);

impl Drop for CofreAberto {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            crate::tpm::com_o_tpm(|t| c.fechar(t));
        }
    }
}

/// Recria o primário para uma operação do cofre. Ele é determinístico — o
/// mesmo pedido, a mesma chave —, e tem de ser o do boot: outro é o TPM
/// limpo, ou outro TPM, e nada se sela nele.
fn abrir_o_cofre() -> Result<CofreAberto, ancora::Erro> {
    let cofre = CofreAberto(Some(com_a_ancora(|a, t| {
        a.abrir_cofre(t, &[], &mut Sorteio)
    })?));
    let do_boot = com(|p| {
        p.aberta
            .as_ref()
            .and_then(|a| a.selagem.as_ref())
            .map(|s| s.primario)
    })
    .ok_or(ancora::Erro::Transporte("o cofre nao esta aberto"))?;
    match cofre.0.as_ref() {
        Some(c) if *c.nome() == do_boot => Ok(cofre),
        _ => Err(ancora::Erro::SeladoEstranho),
    }
}

/// Chama `f` com a âncora, o primário recriado, o índice de geração e o
/// TPM.
fn com_o_cofre<R>(
    cofre: &mut CofreAberto,
    f: impl FnOnce(
        &mut ancora::Ancora,
        &mut ancora::cofre::Cofre,
        &mut ancora::cofre::Geracao,
        &mut crate::tpm::Interface,
    ) -> Result<R, ancora::Erro>,
) -> Result<R, ancora::Erro> {
    let c = cofre
        .0
        .as_mut()
        .ok_or(ancora::Erro::Transporte("o cofre nao esta aberto"))?;
    com_a_geracao(|a, g, t| f(a, c, g, t))
}

/// A geração em que as chaves vivas estão seladas.
fn geracao_da_selagem() -> Result<u64, &'static str> {
    com(|p| {
        p.aberta
            .as_ref()
            .and_then(|a| a.selagem.as_ref())
            .map(|s| s.valor)
    })
    .ok_or("o cofre nao esta aberto")
}

/// Sela a semente da chave viva `g` para a geração `valor`, sob o primário
/// do `cofre`: a semente vai cifrada ao TPM, e volta o objeto selado.
fn selar(
    cofre: &mut CofreAberto,
    g: &crate::chaves::Gravavel,
    valor: u64,
) -> Result<ancora::cofre::Selado, &'static str> {
    let privada = g.privada.as_ref().ok_or("chave viva sem a privada")?;
    privada
        .com_a_semente(|s| {
            com_o_cofre(cofre, |a, c, geracao, t| {
                a.selar(t, c, geracao, valor, s, &mut Sorteio)
            })
        })
        .map_err(|e| e.motivo())
}

/// A entrada de uma chave viva selada: `[dono, nome, domínio, criada em
/// ms, pública, geração, unique, bloco privado]` — o objeto selado, e nada
/// da semente.
fn entrada_da_chave_selada(
    g: &crate::chaves::Gravavel,
    s: &ancora::cofre::Selado,
) -> Result<Vec<u8>, &'static str> {
    entrada(
        tipo::CHAVE_SELADA,
        &[
            g.dono.as_bytes(),
            g.nome.as_bytes(),
            g.dominio.as_bytes(),
            &g.criada_ms.to_le_bytes(),
            &g.publica,
            &s.geracao().to_le_bytes(),
            s.unico(),
            s.privado(),
        ],
    )
}

/// A entrada da criação de uma chave: ela selada no TPM na geração atual,
/// com o objeto selado guardado na tabela. A semente não vai ao journal.
pub fn entrada_da_criacao(g: &crate::chaves::Gravavel) -> Result<Vec<u8>, &'static str> {
    // Na bancada da migração: o kernel de antes do cofre, que gravava a
    // semente.
    #[cfg(feature = "quedas")]
    if crate::quedas::chaves_antigas() {
        return entrada_antiga(g);
    }
    let valor = geracao_da_selagem()?;
    let mut cofre = abrir_o_cofre().map_err(|e| e.motivo())?;
    let s = selar(&mut cofre, g, valor)?;
    let e = entrada_da_chave_selada(g, &s)?;
    crate::chaves::guardar_selado(&g.dono, &g.nome, s)?;
    Ok(e)
}

/// A entrada de uma chave do formato de antes do cofre — `[dono, nome,
/// domínio, criada em ms, semente]` —, que o kernel não escreve mais: só a
/// bancada a escreve, no kernel de antes que ela imita, para conferir a
/// migração. A semente é emprestada pela privada só para a entrada, que
/// quem grava zera depois.
#[cfg(feature = "quedas")]
fn entrada_antiga(g: &crate::chaves::Gravavel) -> Result<Vec<u8>, &'static str> {
    let privada = g.privada.as_ref().ok_or("chave viva sem a privada")?;
    privada.com_a_semente(|semente| {
        entrada(
            tipo::CHAVE_CRIADA,
            &[
                g.dono.as_bytes(),
                g.nome.as_bytes(),
                g.dominio.as_bytes(),
                &g.criada_ms.to_le_bytes(),
                semente,
            ],
        )
    })
}

/// Uma morte de chave em andamento: a geração seguinte, e os objetos das
/// vivas selados para ela.
struct Proxima {
    valor: u64,
    selados: Vec<(String, String, ancora::cofre::Selado)>,
    /// Os membros do conjunto vivo **depois** do registro (`L₁`) que a área
    /// sela no A2 — os do estado que o registro grava, e não os da memória,
    /// que só vira o novo depois da gravação (o desenho da R13-I4, §2.4).
    vivos: Vec<crate::selo::Membro>,
    /// O estado da atualização que o registro grava, se grava um: o que o
    /// controle de boot passa a dizer no A3.
    estado: Option<atualizacao::estado::Estado>,
    /// As configurações aprovadas de `L₁` — as que o registro grava, ou as
    /// do journal —, com a plataforma prevista de cada uma (a C-3 (p)).
    configuracoes: Option<crate::slots::Configuracoes>,
}

/// O que o registro de uma operação faz ao conjunto vivo: nada; o
/// crescimento (G1–G3 do desenho da R13-I4, §3.5: a instalação de uma
/// versão, cuja área ganha a candidata na geração de agora, com os membros
/// de `L₁` que a área sela); ou um avanço da geração (A1–A6, §2.4: a morte
/// de uma chave, ou `L` que encolhe).
enum Transicao {
    Nenhuma,
    /// Os membros de `L₁` que a área sela, e as configurações aprovadas
    /// deles, com a plataforma prevista de cada uma (a C-3 (p)).
    Crescimento(
        Vec<crate::selo::Membro>,
        Option<crate::slots::Configuracoes>,
    ),
    Avanco(Proxima),
}

impl Transicao {
    /// O que vem depois do registro (G1 ou A1) confirmado pela âncora: o G2,
    /// ou o A2–A6.
    fn concluir(self) {
        match self {
            Transicao::Nenhuma => {}
            Transicao::Crescimento(vivos, configuracoes) => {
                crescer_a_area(&vivos, configuracoes.as_ref())
            }
            Transicao::Avanco(p) => concluir_a_proxima(p),
        }
    }
}

/// O primeiro passo (A1) de um avanço da geração. Se `entradas` têm a
/// lápide de alguma chave, ou se o estado da atualização que elas gravam
/// encolhe o conjunto vivo ([`depois_do_registro`], o desenho da R13-I4,
/// §8.4), todas as vivas são seladas de novo para a geração seguinte, e as
/// entradas delas e a geração pendente vão no mesmo registro que a
/// operação: tudo, ou nada. Sem nenhum dos dois, nada muda.
///
/// Um avanço por vez: com outro pendente — o registro dele no journal, e a
/// confirmação não —, a recusa. Não acontece com a persistência disponível
/// (toda falha depois do A1 a deixa indisponível, e o boot completa pelo
/// passo R); a recusa é a segunda rede.
///
/// Sem morte e sem encolher, o registro que faz a área selar um membro novo
/// — a instalação de uma versão — é o crescimento: depois dele, a área
/// ganha o S1 e o S2 da geração de agora para os membros de `L₁`
/// ([`crescer_a_area`], o G2).
fn selar_para_a_proxima(entradas: &mut Vec<Vec<u8>>) -> Result<Transicao, &'static str> {
    let morte = entradas
        .iter()
        .any(|e| tipo_da_entrada(e) == Some(tipo::CHAVE_MORTA));
    let do_journal = crate::slots::configuracoes_do_journal();
    let antes = crate::selo::conjunto_vivo(
        crate::slots::estado_do_journal().as_ref(),
        do_journal.as_ref(),
    );
    // Uma entrada do estado da atualização que não se lê é a recusa do
    // registro inteiro, também com uma morte (o adversário da I5.1): o boot
    // não a reaplicaria — `slots::restaurar` lê como [`depois_do_registro`]
    // —, e gravada ela faria o boot seguinte recusar o journal. É a recusa
    // de toda entrada que não se monta antes do disco: a morte vale até o
    // boot, e a resposta diz que não ficou gravada.
    let depois = depois_do_registro(entradas)?;
    let encolhe = depois
        .as_ref()
        .is_some_and(|d| crate::selo::encolhe(&antes, &d.vivo));
    if !morte && !encolhe {
        return Ok(match depois {
            Some(d) if crate::selo::cresce(&antes, &d.vivo) => {
                Transicao::Crescimento(crate::selo::selados_de(&d.vivo), d.configuracoes)
            }
            _ => Transicao::Nenhuma,
        });
    }
    // O `L₁` do registro: o do estado que ele grava; sem estado, o de agora.
    let vivos = crate::selo::selados_de(depois.as_ref().map_or(&antes, |d| &d.vivo));
    let configuracoes = match &depois {
        Some(d) => d.configuracoes,
        None => do_journal,
    };
    let estado = depois.map(|d| d.estado);
    let pendente = com(|p| {
        p.aberta
            .as_ref()
            .and_then(|a| a.selagem.as_ref())
            .and_then(|s| s.pendente)
    });
    if let Some(g) = pendente {
        crate::log_error!(
            "persistencia",
            "o avanco da geracao a {} esta pendente: outro nao comeca",
            g
        );
        return Err("um avanco da geracao esta pendente: o proximo boot o completa");
    }
    #[cfg(feature = "quedas")]
    if crate::quedas::chaves_antigas() {
        return Ok(Transicao::Nenhuma);
    }
    #[cfg(feature = "modo-teste")]
    let inicio = crate::tempo::uptime_ms();
    let valor = geracao_da_selagem()?
        .checked_add(1)
        .ok_or("a geracao da selagem esgotou")?;
    let mut cofre = abrir_o_cofre().map_err(|e| e.motivo())?;
    let mut selados = Vec::new();
    for g in crate::chaves::gravaveis() {
        if g.estado != crate::chaves::Estado::Ativa {
            continue;
        }
        let s = selar(&mut cofre, &g, valor)?;
        entradas.push(entrada_da_chave_selada(&g, &s)?);
        selados.push((g.dono, g.nome, s));
    }
    entradas.push(entrada(tipo::SELAGEM_PENDENTE, &[&valor.to_le_bytes()])?);
    #[cfg(feature = "modo-teste")]
    {
        MEDIDA_DA_MORTE[0].store(crate::tempo::uptime_ms() - inicio, Ordering::Release);
        MEDIDA_DA_MORTE[1].store(selados.len() as u64, Ordering::Release);
        rodar_o_gancho_do_fim_da_selagem();
    }
    Ok(Transicao::Avanco(Proxima {
        valor,
        selados,
        vivos,
        estado,
        configuracoes,
    }))
}

/// O segundo e o terceiro passos de uma morte de chave, com o registro do
/// primeiro confirmado pela âncora: os selados novos na tabela, o índice de
/// geração avançado e lido de volta, e o registro que confirma o avanço.
/// Uma falha aqui deixa a persistência indisponível — o registro da
/// operação está no journal, e o próximo boot completa o avanço, ou o
/// confirma.
fn concluir_a_proxima(p: Proxima) {
    let (vivos, estado) = (p.vivos.clone(), p.estado);
    // A4 (c): o avanço revogou a medição em que este boot roda — o `cancel`
    // da candidata na própria candidata. Depois do A5 — ou da falha que o
    // deixa para o boot seguinte —, nada fica no ar com a identidade dela:
    // o reinício, pelo mesmo caminho do passo R.
    if os_passos_da_proxima(p) {
        let d = crate::selo::ficar_fora(&vivos);
        ficar_fora_do_conjunto_vivo();
        crate::slots::fora_do_conjunto_vivo(d, estado, true);
    }
}

/// O A2–A6 de [`concluir_a_proxima`]. Devolve se a medição deste boot ficou
/// fora de `L₁` (A4 (c)), em todo caminho em que ela já se sabe: a previsão
/// de `L₁` vem antes de qualquer escrita.
fn os_passos_da_proxima(p: Proxima) -> bool {
    for (dono, nome, s) in p.selados {
        // Viva há pouco, com a ordem das gravações na mão: o erro não
        // acontece, e não mudaria nada no journal.
        let _ = crate::chaves::guardar_selado(&dono, &nome, s);
    }
    marcar_o_pendente(Some(p.valor));
    // A previsão do A2 — as medições de `L₁`, o do registro — e se a deste
    // boot está fora delas, antes de qualquer escrita: uma falha daqui em
    // diante já sabe se o boot sai (A4 (c)).
    let previsao = match vivas_da_proxima(&p.vivos, p.configuracoes.as_ref()) {
        Ok(v) => v,
        Err(m) => {
            rebaixar_a_indisponivel(
                "a area do selo nao recebeu a geracao seguinte: o proximo boot completa",
            );
            crate::log_error!(
                "persistencia",
                "a area do selo nao recebeu a geracao {}, e o indice nao avancou: {}",
                p.valor,
                m
            );
            return false;
        }
    };
    let fora = previsao.as_ref().is_some_and(|(_, f)| *f);
    // A4 (c): o avanço revoga a medição em que este boot roda — o `cancel`
    // da candidata na própria candidata. A auditoria vai no registro do A5.
    if fora {
        crate::selo::auditar_o_passo_r(
            "o avanco revoga a medicao deste boot: o boot fica fora do conjunto vivo",
        );
    }
    if previsao.is_some() {
        #[cfg(feature = "quedas")]
        crate::quedas::aqui(crate::quedas::Ponto::AreaAntesDoControle);
        // A3, antes do A2 (o adversário da I5.1): com o selo, o controle de
        // boot passa a dizer o estado do registro antes de a área perder o
        // S2 de `k` das medições que saem. `L₁` está contido em `L₀`: toda
        // medição para que o controle passa a apontar abre a área de antes
        // em `k`. Com a área primeiro, uma queda entre os dois deixaria o
        // controle numa medição sem selo — a versão velha de uma
        // confirmação na última tentativa, que o iniciador boota e que não
        // abre mais nada. Com a vez do slot tomada antes da ordem (A13).
        // Uma falha não deixa avançar: o boot seguinte faz o A3 pelo passo
        // R.
        if let Some(e) = &p.estado
            && let Err(m) = crate::slots::controle_do_avanco(e)
        {
            rebaixar_a_indisponivel(
                "o controle de boot nao passou a dizer o conjunto vivo: o proximo boot completa",
            );
            crate::log_error!(
                "persistencia",
                "o controle de boot nao foi gravado antes da geracao {}, e o indice nao avancou: {}",
                p.valor,
                m
            );
            return fora;
        }
    }
    // A2: a área com o S2 da identidade na geração seguinte, nas duas
    // cópias relidas, antes do avanço (A10), para o `L₁` do registro. Uma
    // escrita que falha não deixa seguir: o boot seguinte refaz pelo passo R.
    let area = match previsao {
        Some((vivas, _)) => match area_da_proxima(p.valor, &vivas) {
            Ok(a) => Some(a),
            Err(m) => {
                rebaixar_a_indisponivel(
                    "a area do selo nao recebeu a geracao seguinte: o proximo boot completa",
                );
                crate::log_error!(
                    "persistencia",
                    "a area do selo nao recebeu a geracao {}, e o indice nao avancou: {}",
                    p.valor,
                    m
                );
                return fora;
            }
        },
        None => None,
    };
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::GeracaoPendente);
    #[cfg(feature = "modo-teste")]
    rodar_no_avanco(0);
    if let Err(m) = avancar_a_geracao(p.valor) {
        rebaixar_a_indisponivel("a geracao da selagem nao avancou: o proximo boot completa");
        crate::log_error!(
            "persistencia",
            "a geracao da selagem nao chegou a {}: {}",
            p.valor,
            m
        );
        return fora;
    }
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::GeracaoAvancada);
    #[cfg(feature = "modo-teste")]
    rodar_no_avanco(1);
    let gravado = entrada(tipo::SELAGEM_CONFIRMADA, &[&p.valor.to_le_bytes()])
        .and_then(|e| estado::campos(&[&e]))
        .and_then(|dados| gravar(tipo::SELAGEM, &dados));
    if let Err(m) = gravado {
        crate::log_error!(
            "persistencia",
            "a geracao {} avancou, e a confirmacao nao foi gravada: {}",
            p.valor,
            m
        );
        return fora;
    }
    marcar_o_pendente(None);
    // A6: a limpeza da área, só com os S1 e os S2 da geração nova. Pode
    // cair: o passo R refaz no boot seguinte.
    if let Some(a) = area {
        #[cfg(feature = "quedas")]
        crate::quedas::aqui(crate::quedas::Ponto::AreaAntesDaLimpeza);
        if let Err(m) = limpar_a_area(&a, p.valor) {
            crate::log_warn!(
                "persistencia",
                "a area do selo nao foi limpa depois da geracao {}: {} — o proximo boot a refaz",
                p.valor,
                m
            );
        }
    }
    fora
}

/// O boot fora do conjunto vivo, depois do A5 (A4 (b) e (c)): a
/// persistência indisponível com o motivo dele — uma que já não estava
/// disponível fica com o dela —, a âncora encerrada, a cifra do journal e a
/// chave da identidade zeradas. Nada mais grava neste boot.
fn ficar_fora_do_conjunto_vivo() {
    let velha = com(|p| {
        if matches!(p.estado, Estado::Disponivel | Estado::Fechada) {
            p.estado = Estado::Indisponivel(crate::selo::FORA_DO_CONJUNTO_VIVO);
        }
        // Zeradas no lugar, antes de a aberta sair da tabela (o adversário
        // da I5.1): o `take` move os bytes e deixa a cópia velha onde
        // estavam. A cifra do journal, e a senha do índice de geração, que a
        // selagem guarda — o `Drop` da geração a zera onde ela está.
        if let Some(a) = p.aberta.as_mut() {
            sigilo::zeroize::Zeroize::zeroize(&mut a.chave);
            a.selagem = None;
        }
        p.aberta.take()
    });
    if let Some(velha) = velha {
        crate::tpm::com_o_tpm(|t| velha.ancora.encerrar(t));
    }
    crate::selo::largar_a_chave_fora();
}

/// O avanço pendente da selagem: posto com o A1 no journal, tirado com a
/// confirmação (A5).
fn marcar_o_pendente(g: Option<u64>) {
    com(|p| {
        if let Some(s) = p.aberta.as_mut().and_then(|a| a.selagem.as_mut()) {
            s.pendente = g;
        }
    });
}

/// Avança o índice de geração, que tem de chegar a `esperado`: o incremento
/// e a leitura de volta, pela sessão. Uma falha no meio não diz se ele
/// andou; uma leitura autenticada, por uma sessão nova, diz — como no
/// avanço da âncora.
fn avancar_a_geracao(esperado: u64) -> Result<(), &'static str> {
    let avanco = com_a_geracao(|a, g, t| {
        a.incrementar_geracao(t, g, &mut Sorteio)?;
        a.ler_geracao(t, g, &mut Sorteio)
    });
    let lido = match avanco {
        Ok(v) => v,
        Err(e) => {
            crate::log_warn!(
                "persistencia",
                "o avanco da geracao falhou ({}): conferindo pela leitura",
                e.motivo()
            );
            com_a_geracao(|a, g, t| a.ler_geracao(t, g, &mut Sorteio)).map_err(|e| e.motivo())?
        }
    };
    if lido != esperado {
        return Err("o indice de geracao nao esta onde o journal espera");
    }
    com(|p| {
        if let Some(s) = p.aberta.as_mut().and_then(|a| a.selagem.as_mut()) {
            s.valor = esperado;
        }
    });
    Ok(())
}

/// Abre cada chave viva selada, na geração `valor`: o cofre devolve a
/// semente, e a chave só a aceita se a pública que sai dela é a sua. A
/// primeira que não abre para tudo — com o motivo dela, e nenhuma semente
/// de outro lugar no lugar.
fn abrir_as_seladas(valor: u64) -> Result<usize, &'static str> {
    let seladas = crate::chaves::seladas();
    if seladas.is_empty() {
        return Ok(0);
    }
    let mut cofre = abrir_o_cofre().map_err(|e| e.motivo())?;
    let mut aberto = Ok(());
    for (dono, nome, selado) in &seladas {
        // Uma chave por vez com o TPM na mão — as interrupções esperam por
        // ele —, e o primário recriado uma vez só, para todas.
        aberto = if selado.geracao() != valor {
            Err("uma chave selada para outra geracao que a do TPM")
        } else {
            com_o_cofre(&mut cofre, |a, c, g, t| {
                a.abrir(t, c, g, selado, &mut Sorteio)
            })
            .map_err(|e| e.motivo())
            .and_then(|semente| crate::chaves::abrir_selada(dono, nome, semente.como_bytes()))
        };
        if let Err(m) = aberto {
            crate::log_error!(
                "persistencia",
                "a chave {} de {} nao abriu: {}",
                nome,
                dono,
                m
            );
            break;
        }
    }
    // O primário e a sessão de política saem do TPM com o cofre.
    drop(cofre);
    aberto.map(|()| seladas.len())
}

/// O cofre no boot, com o journal confirmado pela âncora: o primário
/// recriado; o índice de geração conferido com o que o journal diz — e um
/// avanço interrompido, completado —; e cada chave selada, aberta. Qualquer
/// falha é um journal que não se confirma: o estado em que a persistência
/// fica volta como erro.
fn abrir_a_selagem(lida: SelagemLida) -> Result<(), Estado> {
    let inicio = crate::tempo::uptime_ms();
    let recusa = |e: ancora::Erro| Estado::Recusada(e.motivo());
    let senha = senha_da_geracao().ok_or(Estado::Indisponivel("sem a chave do Duke"))?;
    // O primário deste boot: o nome dele é o que toda operação do cofre
    // confere ao recriá-lo.
    let cofre = CofreAberto(Some(
        com_a_ancora(|a, t| a.abrir_cofre(t, &[], &mut Sorteio)).map_err(recusa)?,
    ));
    let primario = *cofre.0.as_ref().map(|c| c.nome()).expect("posto acima");
    drop(cofre);
    com(|p| {
        if let Some(a) = p.aberta.as_mut() {
            a.selagem = Some(Selagem {
                geracao: ancora::cofre::Geracao::nova(INDICE_DA_GERACAO, senha),
                valor: 0,
                primario,
                pendente: None,
            });
        }
    });
    let existe = com_a_geracao(|a, g, t| a.geracao_existe(t, g)).map_err(recusa)?;
    if !existe {
        // Um journal que já falou de geração foi selado contra este índice:
        // sem ele nenhum selado abre, e um índice novo nasceria em outro
        // valor.
        if lida.confirmada.is_some() || lida.pendente.is_some() {
            return Err(Estado::Recusada(
                "o indice de geracao sumiu do TPM: as chaves seladas nao abrem",
            ));
        }
        com_a_geracao(|a, g, t| a.definir_geracao(t, g, &[], &mut Sorteio)).map_err(recusa)?;
    }
    let no_tpm = com_a_geracao(|a, g, t| a.valor_da_geracao(t, g, &mut Sorteio)).map_err(recusa)?;
    let seguinte = |c: u64| c.checked_add(1);
    let mut refeita = None;
    // A4 (b): este boot fora do conjunto vivo do journal (o `L₁` do registro
    // que encolheu `L`). O avanço se completa sem abrir as sementes.
    let mut fora = false;
    let valor = match (lida.confirmada, lida.pendente) {
        // O primeiro boot do cofre: um journal novo, ou de antes dele.
        (None, None) => no_tpm,
        (Some(c), None) if no_tpm == c => c,
        // O índice andou e a confirmação não chegou ao journal: o registro
        // de boot a leva.
        (Some(c), Some(p)) if seguinte(c) == Some(p) && no_tpm == p => p,
        // Os selados novos estão no journal e o índice não andou: a morte
        // que o registro diz aconteceu, e o avanço se completa agora.
        (Some(c), Some(p)) if seguinte(c) == Some(p) && no_tpm == c => {
            // O passo R, antes do avanço: o boot fora do conjunto vivo
            // anotado, o A3 e a área com o S2 de `p` para o conjunto vivo,
            // nas duas cópias relidas (A10) — nessa ordem. Sem eles, não se
            // avança: o boot seguinte tenta de novo.
            if let Some((area, f)) = passo_r_antes_do_avanco(c, p).map_err(Estado::Indisponivel)? {
                refeita = Some(area);
                fora = f;
            }
            let novo =
                com_a_geracao(|a, g, t| a.avancar_geracao(t, g, &mut Sorteio)).map_err(recusa)?;
            if novo != p {
                return Err(Estado::Recusada(
                    "a geracao nao chegou a pendente ao completar o avanco",
                ));
            }
            crate::log_warn!(
                "persistencia",
                "a morte de uma chave parou antes do avanco da geracao: completado em {}",
                p
            );
            if refeita.is_some() {
                crate::selo::auditar_o_passo_r(&alloc::format!(
                    "o passo R: o avanco da geracao completado neste boot, de {c} a {p}"
                ));
            }
            p
        }
        _ => {
            crate::log_error!(
                "persistencia",
                "a geracao no TPM e {}, e o journal diz {:?}",
                no_tpm,
                lida
            );
            return Err(Estado::Recusada(
                "a geracao do TPM nao e a que o journal diz",
            ));
        }
    };
    com(|p| {
        if let Some(s) = p.aberta.as_mut().and_then(|a| a.selagem.as_mut()) {
            s.valor = valor;
        }
    });
    // O passo R depois do avanço: a área só com a geração de agora (A6), ou
    // reconstruída do journal se ela não é a que o conjunto vivo pede.
    let completou = refeita.is_some();
    fora |= passo_r_depois_do_avanco(valor, refeita);
    if fora {
        // Fora do conjunto vivo, sem avanço a completar: o controle diz o
        // journal antes de o boot reiniciar. Uma falha aqui só deixa a
        // reconciliação sem reiniciar (`slots::fora_do_conjunto_vivo`).
        if !completou && let Err(m) = crate::slots::controle_do_passo_r() {
            crate::log_error!(
                "persistencia",
                "o controle de boot nao diz o journal fora do conjunto vivo: {}",
                m
            );
        }
        // As sementes não abrem: a medição deste boot não é a aprovada, e a
        // geração já é a que a revoga. O registro de boot leva o A5 e a
        // auditoria; depois dele, a persistência fica fora (ver
        // [`abrir_em_ordem`]).
        if !completou {
            crate::selo::ficar_fora(&conjunto_vivo_do_journal());
        }
        crate::log_warn!(
            "persistencia",
            "cofre na geracao {}: as chaves seladas nao abrem num boot fora do conjunto vivo",
            valor
        );
        return Ok(());
    }
    let abertas = abrir_as_seladas(valor).map_err(Estado::Recusada)?;
    crate::log_info!(
        "persistencia",
        "cofre aberto: geracao {}, {} chaves seladas abertas em {} ms",
        valor,
        abertas,
        crate::tempo::uptime_ms().saturating_sub(inicio)
    );
    Ok(())
}

/// O conjunto vivo do journal: o estado da atualização e as configurações
/// aprovadas reaplicados.
fn conjunto_vivo_do_journal() -> Vec<crate::selo::Membro> {
    crate::selo::conjunto_vivo(
        crate::slots::estado_do_journal().as_ref(),
        crate::slots::configuracoes_do_journal().as_ref(),
    )
}

/// A migração das chaves do formato de antes do cofre: seladas na geração
/// atual e gravadas, e a representação antiga eliminada pela limpeza. Num
/// journal de antes do cofre a limpeza acontece mesmo sem chave viva: uma
/// chave destruída deixou a semente na região, ou na outra.
fn migrar(lida: SelagemLida, de_antes_do_cofre: bool) -> Result<(), Estado> {
    let antigas = crate::chaves::antigas();
    let limpar = lida.limpeza || lida.antigas > 0 || de_antes_do_cofre;
    if antigas.is_empty() && !limpar {
        return Ok(());
    }
    let valor = geracao_da_selagem().map_err(Estado::Indisponivel)?;
    let mut entradas = alloc::vec![
        entrada(tipo::SELAGEM_CONFIRMADA, &[&valor.to_le_bytes()]).map_err(Estado::Indisponivel)?
    ];
    // Uma falha do TPM aqui é como na abertura: recusado.
    let mut cofre = if antigas.is_empty() {
        CofreAberto(None)
    } else {
        abrir_o_cofre().map_err(|e| Estado::Recusada(e.motivo()))?
    };
    for g in &antigas {
        let s = selar(&mut cofre, g, valor).map_err(Estado::Recusada)?;
        entradas.push(entrada_da_chave_selada(g, &s).map_err(Estado::Indisponivel)?);
        crate::chaves::guardar_selado(&g.dono, &g.nome, s).map_err(Estado::Indisponivel)?;
    }
    drop(cofre);
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::AntigasSeladas);
    if limpar {
        entradas.push(entrada(tipo::LIMPEZA_PENDENTE, &[]).map_err(Estado::Indisponivel)?);
        LIMPEZA_POR_FAZER.store(true, Ordering::Release);
    }
    let dados = estado::campos(&entradas.iter().map(Vec::as_slice).collect::<Vec<_>>())
        .map_err(Estado::Indisponivel)?;
    gravar(tipo::SELAGEM, &dados).map_err(Estado::Indisponivel)?;
    crate::log_info!(
        "persistencia",
        "{} chaves do formato de antes do cofre seladas na geracao {}",
        antigas.len(),
        valor
    );
    if limpar {
        limpar_a_particao()?;
    }
    Ok(())
}

/// A limpeza: uma compactação — a região nova tem só os objetos selados —,
/// os setores de fora do journal zerados, e o registro que diz que acabou.
/// Uma base que não cabe na outra região deixa a limpeza para o próximo
/// boot, pendente no journal; uma falha do disco ou do TPM deixa a
/// persistência indisponível.
fn limpar_a_particao() -> Result<(), Estado> {
    if compactar().is_err() {
        let e = estado();
        if e != Estado::Disponivel {
            return Err(e);
        }
        crate::log_error!(
            "persistencia",
            "a compactacao da limpeza nao aconteceu: a limpeza fica para o proximo boot"
        );
        return Ok(());
    }
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::LimpezaComecou);
    if let Err(m) = zerar_fora_do_journal() {
        rebaixar_a_indisponivel("a limpeza da particao falhou");
        crate::log_error!("persistencia", "a limpeza da particao falhou: {}", m);
        return Err(Estado::Indisponivel("a limpeza da particao falhou"));
    }
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::LimpezaTerminada);
    entrada(tipo::LIMPEZA_FEITA, &[])
        .and_then(|e| estado::campos(&[&e]))
        .and_then(|dados| gravar(tipo::SELAGEM, &dados))
        .map_err(Estado::Indisponivel)?;
    LIMPEZA_POR_FAZER.store(false, Ordering::Release);
    crate::log_info!(
        "persistencia",
        "limpeza feita: fora do journal, a particao de estado e so zeros"
    );
    Ok(())
}

/// Zera os setores da partição de estado que não são o journal de agora — a
/// região dele até onde está escrita — nem a reserva do fim: tudo o que
/// sobrou de antes, inclusive o que a chave do journal ainda decifraria,
/// sai do disco.
fn zerar_fora_do_journal() -> Result<(), &'static str> {
    const DE_UMA_VEZ: u64 = 32;
    duravel()?;
    let mut janela = janela()?;
    let [a, b] = regioes()?;
    let (regiao, usados) = com(|p| (p.regiao, p.aberta.as_ref().map(|a| a.escritor.ocupacao().0)));
    let usados = usados.ok_or("a persistencia nao esta aberta")?;
    let atual = if regiao == 0 { a } else { b };
    let inicio = atual.primeiro - janela.primeiro;
    let fim = inicio + usados;
    let total = janela.setores.saturating_sub(diario::RESERVA_NO_FIM);
    let zeros = alloc::vec![0u8; DE_UMA_VEZ as usize * diario::TAM_SETOR];
    let mut s = 0;
    while s < total {
        if (inicio..fim).contains(&s) {
            s = fim;
            continue;
        }
        let ate = if s < inicio { inicio.min(total) } else { total };
        let n = (ate - s).min(DE_UMA_VEZ);
        janela.escrever(s, &zeros[..n as usize * diario::TAM_SETOR])?;
        // Na bancada: a energia cai com o primeiro pedaço zerado.
        #[cfg(feature = "quedas")]
        crate::quedas::aqui(crate::quedas::Ponto::LimpezaNoMeio);
        s += n;
    }
    janela.descarregar()
}

// ---------------------------------------------------------------------------
// A área do selo da identidade
// ---------------------------------------------------------------------------

/// O setor da cópia `copia` da área v2 do selo da identidade: o começo da
/// reserva do fim da partição — fora das regiões do journal e fora da
/// limpeza —, 16 setores por cópia. Ver `ancora::area` e [`crate::selo`].
fn setor_da_area(setores: u64, copia: usize) -> Result<u64, &'static str> {
    setores
        .checked_sub(diario::RESERVA_NO_FIM)
        .filter(|&base| base > 0)
        .map(|base| base + (copia * ancora::area::SETORES_DA_COPIA) as u64)
        .ok_or("a particao de estado nao tem a reserva do fim")
}

// As duas cópias cabem na reserva, antes do último setor, que é o plano de
// quedas da bancada.
const _: () = assert!(2 * ancora::area::SETORES_DA_COPIA < diario::RESERVA_NO_FIM as usize);

/// As duas cópias da área v2 do selo da identidade, como estão no disco.
/// Uma cópia que o disco não lê é [`ancora::area::Leitura::Ilegivel`]; uma
/// `DUKEIDT1` num dos dois setores da v1, `SemMedicao`. No heap: duas
/// leituras com as entradas são uns 11 KiB.
pub(crate) fn ler_a_area_da_identidade()
-> Result<alloc::boxed::Box<[ancora::area::Leitura; 2]>, &'static str> {
    let mut j = janela()?;
    let mut b = alloc::vec![0u8; ancora::area::TAM_COPIA];
    let mut lidas = Vec::with_capacity(2);
    for copia in 0..2 {
        let setor = setor_da_area(j.setores, copia)?;
        lidas.push(match j.ler(setor, &mut b) {
            Ok(()) => ancora::area::ler(
                b.as_slice()
                    .try_into()
                    .map_err(|_| "o tamanho da copia da area")?,
            ),
            Err(_) => ancora::area::Leitura::Ilegivel,
        });
    }
    lidas
        .into_boxed_slice()
        .try_into()
        .map_err(|_| "as duas copias da area")
}

/// Grava a cópia `copia` da área v2 do selo da identidade, descarrega o
/// disco e a relê: quando volta, a cópia é durável e é a gravada (A10).
pub(crate) fn gravar_a_area_da_identidade(
    copia: usize,
    bytes: &[u8; ancora::area::TAM_COPIA],
) -> Result<(), &'static str> {
    duravel()?;
    let mut j = janela()?;
    let setor = setor_da_area(j.setores, copia)?;
    // A falha de escrita que a suíte provoca: a n-ésima gravação de uma
    // cópia, antes do disco.
    #[cfg(feature = "modo-teste")]
    if FALHAR_NA_ESCRITA.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
        == Ok(1)
    {
        return Err("falha de escrita da copia da area provocada pela suite");
    }
    j.escrever(setor, bytes)?;
    j.descarregar()?;
    let mut lida = alloc::vec![0u8; ancora::area::TAM_COPIA];
    j.ler(setor, &mut lida)?;
    if lida[..] != bytes[..] {
        return Err("a copia da area do selo relida nao e a gravada");
    }
    Ok(())
}

/// Só na suíte: quantas gravações de uma cópia da área faltam para a que
/// falha antes do disco; zero, nenhuma.
#[cfg(feature = "modo-teste")]
static FALHAR_NA_ESCRITA: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Só para a suíte: a `n`-ésima gravação de uma cópia da área do selo, a
/// partir de agora, falha antes do disco — o A2 grava a cópia 0 e a 1, e a
/// limpeza (A6) as duas de novo; zero desarma.
#[cfg(feature = "modo-teste")]
pub fn falhar_a_escrita_da_area_de_teste(n: u32) {
    FALHAR_NA_ESCRITA.store(n, Ordering::Release);
}

/// Só na suíte: o que roda logo antes do avanço do índice (o A2 feito, o
/// A4 não) e logo depois dele (o A4 feito, o A5 não), numa morte de chave.
#[cfg(feature = "modo-teste")]
static NO_AVANCO: Mutex<GanchosDoAvanco> = Mutex::new([None, None]);

/// O gancho de antes e o de depois do avanço.
#[cfg(feature = "modo-teste")]
type GanchosDoAvanco = [Option<fn()>; 2];

/// Só para a suíte: ver [`NO_AVANCO`] — `antes` e `depois` do avanço.
#[cfg(feature = "modo-teste")]
pub fn no_avanco_de_teste(antes: Option<fn()>, depois: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *NO_AVANCO.lock() = [antes, depois]);
}

#[cfg(feature = "modo-teste")]
fn rodar_no_avanco(qual: usize) {
    if let Some(f) = crate::arch::sem_interrupcoes(|| NO_AVANCO.lock()[qual]) {
        f();
    }
}

/// Só para a suíte: se as `entradas` de um registro começam um avanço da
/// geração ([`selar_para_a_proxima`]) — a lápide, ou o conjunto vivo que
/// encolhe contra o estado em memória —, e os membros de `L₁` que a área
/// selaria (A2), sem gravar nada: o que ele selou para a geração seguinte é
/// descartado, como numa montagem que falha.
#[cfg(feature = "modo-teste")]
pub fn comeca_um_avanco_de_teste(
    entradas: &[Vec<u8>],
) -> Result<Option<Vec<crate::selo::Membro>>, &'static str> {
    em_ordem(|| {
        let mut e = entradas.to_vec();
        let r = selar_para_a_proxima(&mut e).map(|p| match p {
            Transicao::Avanco(p) => Some(p.vivos),
            _ => None,
        });
        for x in e.iter_mut() {
            politica::sigiloso::zerar_bloco(x);
        }
        r
    })
}

/// Só para a suíte: os membros de `L₁` que a área ganharia na geração de
/// agora depois do registro de `entradas` — o crescimento, a instalação de
/// uma versão (G2) —, ou nenhum, sem nada gravar.
#[cfg(feature = "modo-teste")]
pub fn cresce_de_teste(
    entradas: &[Vec<u8>],
) -> Result<Option<Vec<crate::selo::Membro>>, &'static str> {
    em_ordem(|| {
        let mut e = entradas.to_vec();
        let r = selar_para_a_proxima(&mut e).map(|p| match p {
            Transicao::Crescimento(v, _) => Some(v),
            _ => None,
        });
        for x in e.iter_mut() {
            politica::sigiloso::zerar_bloco(x);
        }
        r
    })
}

/// Só para a suíte: grava um registro do estado da atualização com
/// `entradas` — como a operação de quórum (a instalação, o cancelamento) os
/// grava —, com a transição dele inteira: o crescimento (G1–G2), ou o
/// avanço (A1–A6). A execução é um desfecho do kernel na auditoria.
#[cfg(feature = "modo-teste")]
pub fn gravar_a_operacao_de_teste(
    nome: &str,
    entradas: &mut [Vec<u8>],
) -> Result<(), &'static str> {
    gravar_operacao(nome, "caso", entradas, || {
        crate::autorizacao::auditar_do_kernel(nome, "caso", politica::Codigo::Allow, "caso")
    })
}

/// Só para a suíte: se as `entradas` de um registro encolhem o conjunto
/// vivo `antes` — o gatilho do avanço pela transição do estado (§8.4).
#[cfg(feature = "modo-teste")]
pub fn encolhe_de_teste(
    entradas: &[Vec<u8>],
    antes: &[crate::selo::Membro],
) -> Result<bool, &'static str> {
    encolhe_contra(entradas, antes)
}

// ---------------------------------------------------------------------------
// A geração com a identidade (R13-I4, I4.4)
// ---------------------------------------------------------------------------
//
// A ordem de um avanço da geração (o desenho, §2.4): o A1 é o registro da
// operação, com os selados das vivas e `SELAGEM_PENDENTE(k+1)`
// ([`selar_para_a_proxima`]); o A2, a área com o S2 da identidade em `k+1`
// para cada medição do conjunto vivo, nas duas cópias relidas
// ([`area_da_proxima`]); o A4, o índice avançado e lido; o A5, a
// confirmação; o A6, a área só com `k+1` ([`limpar_a_area`]). O A3 — o
// controle de boot — é da (b1) da versão (a I5.1). Tudo com a ordem das
// gravações na mão: uma transição por vez. O passo R, no boot
// ([`passo_r_antes_do_avanco`], [`passo_r_depois_do_avanco`]), refaz o
// que uma queda deixou pela metade, a partir do journal e do índice.

/// Os PCR da `selecao` lidos agora pela âncora da persistência, numa
/// leitura autenticada: os do firmware da previsão do conjunto vivo.
pub(crate) fn ler_os_pcrs(
    selecao: ancora::medida::Selecao,
) -> Result<ancora::medida::Medicao, ancora::Erro> {
    com_a_ancora(|a, t| a.ler_pcrs(t, selecao, &mut Sorteio))
}

/// O estado da atualização que um registro grava, e o conjunto vivo dele
/// (`L₁`).
struct Depois {
    estado: atualizacao::estado::Estado,
    vivo: Vec<crate::selo::Membro>,
    /// As configurações aprovadas de `vivo`: as do registro, ou as do
    /// journal — com a plataforma prevista de cada uma (a C-3 (p)).
    configuracoes: Option<crate::slots::Configuracoes>,
}

/// O conjunto vivo que o registro de `entradas` grava (`L₁`, o desenho da
/// R13-I4, §8.4): o do estado da atualização dele — a última entrada, como
/// a reaplicação a lê —, com as configurações dela ou, sem elas, as do
/// journal; e o estado. Sem estado da atualização nas entradas, nenhum: o
/// registro não muda o conjunto vivo.
fn depois_do_registro(entradas: &[Vec<u8>]) -> Result<Option<Depois>, &'static str> {
    let tipo_do_estado = tipo::ATUALIZACAO_ESTADO.to_le_bytes();
    let Some(campos) = entradas
        .iter()
        .rev()
        .filter_map(|e| estado::ler_campos(e).ok())
        .find(|c| c.first().copied() == Some(&tipo_do_estado[..]))
    else {
        return Ok(None);
    };
    let (depois, configuracoes) = match campos[1..] {
        [ativo, candidato, _motivo] => crate::slots::ler_dos_campos(ativo, candidato, None)?,
        [ativo, candidato, _motivo, c] => crate::slots::ler_dos_campos(ativo, candidato, Some(c))?,
        _ => return Err("a entrada do estado da atualizacao nao tem os campos"),
    };
    let configuracoes = configuracoes.or_else(crate::slots::configuracoes_do_journal);
    let vivo = crate::selo::conjunto_vivo(Some(&depois), configuracoes.as_ref());
    Ok(Some(Depois {
        estado: depois,
        vivo,
        configuracoes,
    }))
}

/// Se o registro de `entradas` encolhe o conjunto vivo `antes`: o estado
/// da atualização que ele grava contra o de antes — a transição, e não o
/// tipo da entrada. Sem estado da atualização nas entradas, não.
#[cfg(feature = "modo-teste")]
fn encolhe_contra(
    entradas: &[Vec<u8>],
    antes: &[crate::selo::Membro],
) -> Result<bool, &'static str> {
    Ok(depois_do_registro(entradas)?.is_some_and(|d| crate::selo::encolhe(antes, &d.vivo)))
}

/// A área do selo para as medições `vivas` nas `geracoes`: para cada uma,
/// um S1 com a senha do índice de geração e um S2 da identidade em cada
/// geração — todos selados agora, pela âncora e pelo primário da
/// persistência, sob o índice do cofre. A EK é a da âncora, e a pública, a
/// da identidade em uso: **nada vem da área do disco** (§3.1), nem as
/// entradas — um S1 ou um S2 forjado que ela tenha não passa para a nova.
fn area_para(
    vivas: &[ancora::medida::Medicao],
    geracoes: &[u64],
) -> Result<alloc::boxed::Box<ancora::area::Area>, &'static str> {
    use ancora::area::Entrada;
    let ek = com(|p| p.aberta.as_ref().map(|a| a.ancora.ponto_do_tpm()))
        .ok_or("a persistencia nao esta aberta")?;
    let publica = crate::identidade::publica_do_duke().ok_or("sem a chave do Duke")?;
    // A sequência só diagnostica: o dobro da maior geração (a limpeza
    // soma um), sem ler o disco.
    let maior = geracoes.iter().copied().max().unwrap_or(0) as u32;
    let mut area = area_vazia(maior.wrapping_mul(2), ek, publica);
    let mut i = crate::identidade::com_chave_do_duke(|k| *k).ok_or("sem a chave do Duke")?;
    let mut cofre = abrir_o_cofre().map_err(|e| e.motivo())?;
    let r = (|| -> Result<(), &'static str> {
        for mu in vivas {
            let s1 = com_o_cofre(&mut cofre, |a, c, g, t| {
                a.selar_s1(t, c, mu, g, &mut Sorteio)
            })
            .map_err(|e| e.motivo())?;
            area.incluir(Entrada::s1(s1))
                .map_err(|_| "a area do selo nao tem lugar")?;
            for &k in geracoes {
                let s2 = com_o_cofre(&mut cofre, |a, c, g, t| {
                    let indice = g.indice();
                    a.selar_s2(t, c, mu, indice, k, &i, &mut Sorteio)
                })
                .map_err(|e| e.motivo())?;
                area.incluir(Entrada::s2(k, s2))
                    .map_err(|_| "a area do selo nao tem lugar")?;
            }
        }
        Ok(())
    })();
    sigilo::zeroize::Zeroize::zeroize(&mut i);
    drop(cofre);
    r.map(|()| area)
}

/// Uma área sem entradas, no heap. Fora da linha: a área tem uns 6 KiB, e
/// no perfil de depuração o temporário fica na pilha de quem a monta — aqui,
/// e não na de quem chama o TPM depois, num fio que mata uma chave.
#[inline(never)]
fn area_vazia(
    sequencia: u32,
    ek: [u8; 64],
    publica: [u8; 32],
) -> alloc::boxed::Box<ancora::area::Area> {
    alloc::boxed::Box::new(ancora::area::Area::nova(sequencia, ek, publica))
}

/// Grava `area` nas duas cópias: a 0 gravada, descarregada e relida; depois
/// a 1, do mesmo jeito (A10). `no_meio` é o ponto de queda da bancada entre
/// as duas.
fn gravar_a_area(
    area: &ancora::area::Area,
    #[cfg_attr(not(feature = "quedas"), allow(unused_variables))] no_meio: QuedaNoMeio,
) -> Result<(), &'static str> {
    // No heap: a cópia tem 8 KiB.
    let mut bytes = alloc::vec![0u8; ancora::area::TAM_COPIA];
    let copia: &mut [u8; ancora::area::TAM_COPIA] = bytes
        .as_mut_slice()
        .try_into()
        .map_err(|_| "o tamanho da copia da area")?;
    area.escrever(copia);
    let copia: &[u8; ancora::area::TAM_COPIA] = copia;
    gravar_a_area_da_identidade(0, copia)?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(match no_meio {
        QuedaNoMeio::DaProxima => crate::quedas::Ponto::AreaDaProximaNaCopia0,
        QuedaNoMeio::DaLimpeza => crate::quedas::Ponto::AreaLimpaNaCopia0,
    });
    gravar_a_area_da_identidade(1, copia)
}

/// Qual gravação da área: a do A2 (e do passo R), ou a da limpeza (A6).
#[derive(Clone, Copy)]
enum QuedaNoMeio {
    DaProxima,
    DaLimpeza,
}

/// A previsão do A2: com o selo medido ativo, as medições de `vivos` — os
/// membros de `L₁`, o conjunto vivo depois do registro —, e se a medição
/// deste boot ficou fora delas (A4 (c)); `None` sem o selo — a chave da
/// imagem —, e nada se grava.
#[allow(clippy::type_complexity)]
fn vivas_da_proxima(
    vivos: &[crate::selo::Membro],
    configuracoes: Option<&crate::slots::Configuracoes>,
) -> Result<Option<(Vec<ancora::medida::Medicao>, bool)>, &'static str> {
    let Some(ativo) = crate::selo::ativo() else {
        return Ok(None);
    };
    let vivas = crate::selo::medicoes_de(vivos, configuracoes)?;
    let fora = !vivas.contains(&ativo.medicao);
    Ok(Some((vivas, fora)))
}

/// O A2: a área com o S1 e o S2 de `valor - 1` e de `valor` para cada
/// medição de `vivas` — a previsão de `L₁` ([`vivas_da_proxima`]) —, nas
/// duas cópias. Devolve a área gravada, para a limpeza (A6).
fn area_da_proxima(
    valor: u64,
    vivas: &[ancora::medida::Medicao],
) -> Result<alloc::boxed::Box<ancora::area::Area>, &'static str> {
    let atual = valor.checked_sub(1).ok_or("a geracao seguinte e zero")?;
    let area = area_para(vivas, &[atual, valor])?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::AreaDaProximaSelada);
    gravar_a_area(&area, QuedaNoMeio::DaProxima)?;
    Ok(area)
}

/// O G2 da instalação de uma versão (o desenho da R13-I4, §3.3 e §3.5):
/// com o selo medido ativo, depois do registro (G1) confirmado pela âncora,
/// a área com o S1 e o S2 da geração de agora para cada medição de `vivos`
/// — os membros de `L₁`, a candidata com eles —, nas duas cópias relidas,
/// antes de o controle apontar para a tentativa (G3). Uma escrita que falha
/// deixa a persistência indisponível: o controle não aponta para a
/// tentativa ([`crate::slots::depois_da_gravacao`]), e o boot seguinte, na
/// versão de antes, refaz a área pelo passo R e completa o controle pela
/// reconciliação.
fn crescer_a_area(
    vivos: &[crate::selo::Membro],
    configuracoes: Option<&crate::slots::Configuracoes>,
) {
    if crate::selo::ativo().is_none() {
        return;
    }
    let r = (|| -> Result<(), &'static str> {
        let valor = geracao_da_selagem()?;
        let vivas = crate::selo::medicoes_de(vivos, configuracoes)?;
        let area = area_para(&vivas, &[valor])?;
        #[cfg(feature = "quedas")]
        crate::quedas::aqui(crate::quedas::Ponto::AreaDaProximaSelada);
        gravar_a_area(&area, QuedaNoMeio::DaProxima)?;
        #[cfg(feature = "quedas")]
        crate::quedas::aqui(crate::quedas::Ponto::AreaAntesDoControle);
        Ok(())
    })();
    if let Err(m) = r {
        rebaixar_a_indisponivel(
            "a area do selo nao recebeu a versao nova: o proximo boot completa",
        );
        crate::log_error!(
            "persistencia",
            "a area do selo nao recebeu a versao nova, e o controle nao aponta para ela: {}",
            m
        );
    }
}

/// O A6: a `area` do A2 só com os S1 e os S2 de `valor`, nas duas cópias.
/// Os selados são os que o A2 fez: nada se sela de novo.
fn limpar_a_area(area: &ancora::area::Area, valor: u64) -> Result<(), &'static str> {
    use ancora::area::Tipo;
    let mut limpa = area_vazia(area.sequencia.wrapping_add(1), area.ek, area.publica);
    for e in area
        .entradas()
        .filter(|e| e.tipo() == Tipo::S1 || e.geracao() == valor)
    {
        limpa
            .incluir(e.clone())
            .map_err(|_| "a area do selo nao tem lugar")?;
    }
    gravar_a_area(&limpa, QuedaNoMeio::DaLimpeza)
}

/// Se a área do disco é a que o conjunto vivo `vivas` pede na geração
/// `valor`: as duas cópias inteiras e iguais, com a EK da âncora e a
/// pública em uso, e as entradas exatamente um S1 e um S2 de `valor` por
/// medição, pelas políticas. A política é só um índice: o selado forjado
/// com a política certa não se vê aqui — a abertura o conta como
/// descartado, e o [`crate::selo::Ativo`] pede o passo R.
fn a_area_confere(vivas: &[ancora::medida::Medicao], valor: u64) -> bool {
    use ancora::area::{Leitura, Tipo};
    use ancora::estagios::{politica_s1, politica_s2};
    let Ok(copias) = ler_a_area_da_identidade() else {
        return false;
    };
    let (Leitura::Valida(a), Leitura::Valida(b)) = (&copias[0], &copias[1]) else {
        return false;
    };
    let ek = com(|p| p.aberta.as_ref().map(|x| x.ancora.ponto_do_tpm()));
    if a != b || Some(a.ek) != ek || Some(a.publica) != crate::identidade::publica_do_duke() {
        return false;
    }
    let mut esperadas = Vec::with_capacity(2 * vivas.len());
    for mu in vivas {
        let (Ok(d2), Ok(d3)) = (politica_s1(mu), politica_s2(mu, INDICE_DA_GERACAO, valor)) else {
            return false;
        };
        esperadas.push((Tipo::S1, 0, d2));
        esperadas.push((Tipo::S2, valor, d3));
    }
    let mut achadas: Vec<_> = a
        .entradas()
        .map(|e| (e.tipo(), e.geracao(), *e.selado().politica()))
        .collect();
    let ordem = |x: &(Tipo, u64, [u8; 32])| (x.0 == Tipo::S2, x.1, x.2);
    achadas.sort_by_key(ordem);
    esperadas.sort_by_key(ordem);
    achadas == esperadas
}

/// O passo R antes de completar um avanço (o desenho, §2.4), com o selo
/// medido ativo, nesta ordem (o adversário da I5.1):
///
/// - o boot fora do conjunto vivo anotado logo que se sabe: se o A3 ou a
///   área falham daqui em diante, a chave sai da memória do mesmo jeito, e
///   o boot não sobe (ver [`abrir_em_ordem`]);
/// - o A3: o controle de boot diz o journal antes de a área perder o S2 de
///   `atual` das medições que saem — uma queda entre os dois não deixa o
///   controle numa medição sem selo;
/// - a área reconstruída a partir do conjunto vivo e do journal — o S1 e os
///   S2 de `atual` e de `pendente` —, nas duas cópias relidas. Uma queda
///   pode ter deixado o A2 pela metade, ou nem começado: sem isto, o avanço
///   mataria o único S2 que abre.
///
/// Devolve a área gravada e se este boot está fora, ou `None` sem o selo
/// ativo. Uma falha é o boot sem avançar.
#[allow(clippy::type_complexity)]
fn passo_r_antes_do_avanco(
    atual: u64,
    pendente: u64,
) -> Result<Option<(alloc::boxed::Box<ancora::area::Area>, bool)>, &'static str> {
    let Some(ativo) = crate::selo::ativo() else {
        return Ok(None);
    };
    let nao_reconstruiu = |m: &str| {
        crate::log_error!(
            "persistencia",
            "o passo R nao reconstruiu a area do selo: {} — a geracao nao avanca",
            m
        );
        "o passo R nao reconstruiu a area do selo: a geracao nao avancou"
    };
    let (vivas, fora) = vivas_do_passo_r(&ativo).map_err(nao_reconstruiu)?;
    if fora {
        crate::selo::ficar_fora(&conjunto_vivo_do_journal());
    }
    crate::slots::controle_do_passo_r().map_err(|m| {
        crate::log_error!(
            "persistencia",
            "o passo R nao fez o controle de boot dizer o journal: {} — a geracao nao avanca",
            m
        );
        "o passo R nao fez o controle de boot dizer o journal: a geracao nao avancou"
    })?;
    let area = area_para(&vivas, &[atual, pendente])
        .and_then(|area| gravar_a_area(&area, QuedaNoMeio::DaProxima).map(|()| area))
        .map_err(|m| {
            // A área por refazer, como na falha do passo R depois do avanço:
            // o boot fora do conjunto vivo, que ainda grava o controle na
            // reconciliação, não aponta para uma tentativa sem ela (a revisão
            // adversarial das correções do lote da troca, o resto do B-5).
            crate::selo::area_nao_refeita();
            nao_reconstruiu(m)
        })?;
    crate::selo::auditar_o_passo_r(&alloc::format!(
        "o passo R: a area do selo reconstruida do journal nas geracoes {atual} e {pendente}"
    ));
    Ok(Some((area, fora)))
}

/// O conjunto vivo do passo R, e se a medição deste boot está fora dele —
/// não é nenhuma das que o journal aprova —, com o aviso (A4 (d)). O que o
/// boot fora do conjunto vivo deixa de fazer — abrir as sementes, ficar no
/// ar — é de quem chama ([`abrir_a_selagem`], A4 (b)).
fn vivas_do_passo_r(
    ativo: &crate::selo::Ativo,
) -> Result<(Vec<ancora::medida::Medicao>, bool), &'static str> {
    let vivas = crate::selo::medicoes_vivas()?;
    let fora = !vivas.contains(&ativo.medicao);
    if fora {
        crate::selo::auditar_o_passo_r("o passo R: a medicao deste boot fora do conjunto vivo");
    }
    Ok((vivas, fora))
}

/// O passo R com a geração em `valor`: a área do passo de antes do avanço
/// (`refeita`) limpa (A6); ou, sem ela, a área do disco conferida com o
/// conjunto vivo, e reconstruída se não é a que ele pede — a sobra de uma
/// queda entre o A5 e o A6, uma cópia estragada, uma candidata que não
/// abriu. Uma falha aqui não impede o boot: a identidade abriu, e o
/// próximo tenta de novo. Devolve se, sem avanço a completar, a medição
/// deste boot está fora do conjunto vivo (A4 (b)).
fn passo_r_depois_do_avanco(
    valor: u64,
    refeita: Option<alloc::boxed::Box<ancora::area::Area>>,
) -> bool {
    let Some(ativo) = crate::selo::ativo() else {
        return false;
    };
    let mut fora = false;
    let r = match refeita {
        Some(area) => limpar_a_area(&area, valor),
        None => (|| -> Result<(), &'static str> {
            let (vivas, f) = vivas_do_passo_r(&ativo)?;
            fora = f;
            if !ativo.refazer && a_area_confere(&vivas, valor) {
                return Ok(());
            }
            let area = area_para(&vivas, &[valor])?;
            gravar_a_area(&area, QuedaNoMeio::DaLimpeza)?;
            crate::selo::auditar_o_passo_r(&alloc::format!(
                "o passo R: a area do selo reconstruida do journal na geracao {valor}"
            ));
            Ok(())
        })(),
    };
    match r {
        Ok(()) => crate::selo::area_refeita(),
        Err(m) => {
            // A reconciliação deste boot não aponta o controle para uma
            // tentativa sem a área (a revisão adversarial do lote da troca,
            // B-5).
            crate::selo::area_nao_refeita();
            crate::log_warn!(
                "persistencia",
                "o passo R nao refez a area do selo: {} — o proximo boot tenta de novo",
                m
            );
            crate::selo::auditar_o_passo_r(
                "o passo R: a area do selo nao foi refeita — o proximo boot tenta de novo",
            );
        }
    }
    fora
}

/// Se a partição de estado tem journal: alguma região começa por um
/// registro. Sem a chave não se sabe se ele é autêntico — só que existe, e
/// que o que ele guarda depende da identidade de quando foi escrito. Um
/// começo de região que o disco não lê conta como journal: não saber não
/// autoriza uma identidade nova. Sem partição de estado, não há journal.
pub(crate) fn ha_journal() -> Result<bool, &'static str> {
    let Ok(mut j) = janela() else {
        return Ok(false);
    };
    for (inicio, _) in diario::regioes(j.setores, None) {
        let mut b = [0u8; diario::TAM_SETOR];
        match j.ler(inicio, &mut b) {
            Ok(()) if !diario::comeca_um_registro(&b) => {}
            _ => return Ok(true),
        }
    }
    Ok(false)
}

/// Se a partição de estado tem um journal **desta** identidade `chave`:
/// alguma região começa por um registro que abre com a cifra que ela dá.
/// [`ha_journal`] diz só que há a magia de um registro, que qualquer um
/// escreve; o journal de outra identidade — o de antes, que quem injeta uma
/// deixa no disco (a C-ORIGEM, o desenho da R13-I4, §8.6) — não abre com
/// ela, e a persistência começaria um journal novo por cima dele. É o "a
/// persistência não acha journal" do aviso da abertura sem estado anterior
/// (A2 (b)). Um disco que não lê conta como sem: o aviso só sinaliza.
pub(crate) fn ha_journal_desta_identidade(chave: &[u8; 32]) -> bool {
    let mut cifra = cifra_do_journal(chave);
    let achou = regioes().is_ok_and(|mut regioes| {
        regioes.iter_mut().any(|r| {
            // O primeiro registro que abre basta: a parada é o "achou".
            matches!(
                diario::percorrer(r, &cifra, |_| Err::<(), ()>(())),
                Err(diario::Interrompido::Recusado { .. })
            )
        })
    });
    sigilo::zeroize::Zeroize::zeroize(&mut cifra);
    achou
}

/// Um passo com o TPM, que sai com erro se não há TPM.
fn no_tpm<R>(
    f: impl FnOnce(&mut crate::tpm::Interface) -> Result<R, ancora::Erro>,
) -> Result<R, ancora::Erro> {
    crate::tpm::com_o_tpm(f).ok_or(ancora::Erro::Transporte("sem TPM"))?
}

/// A conexão da identidade com o TPM: a EK — conferida com `esperada`
/// antes de qualquer sessão — e o primário do cofre recriado, que saem do
/// TPM em qualquer saída (o primário antes da sessão). Ela não toca a
/// âncora da persistência: a senha da âncora deriva da identidade, e esta
/// conexão leva uma zerada que nenhum comando usa.
struct ConexaoDaIdentidade {
    cofre: CofreAberto,
    conectada: Conectada,
}

impl ConexaoDaIdentidade {
    /// A EK do TPM desta conexão.
    fn ek(&self) -> [u8; 64] {
        self.conectada
            .0
            .as_ref()
            .expect("posta na conexao")
            .ponto_do_tpm()
    }

    /// Um passo com a âncora, o primário e o TPM.
    fn passo<R>(
        &mut self,
        f: impl FnOnce(
            &mut ancora::Ancora,
            &ancora::cofre::Cofre,
            &mut crate::tpm::Interface,
        ) -> Result<R, ancora::Erro>,
    ) -> Result<R, ancora::Erro> {
        let a = self.conectada.0.as_mut().expect("posta na conexao");
        let c = self.cofre.0.as_ref().expect("posto na conexao");
        no_tpm(|t| f(a, c, t))
    }
}

/// Conecta a identidade ao TPM, com a EK conferida com `esperada`.
fn conectar_a_identidade(esperada: Option<&[u8; 64]>) -> Result<ConexaoDaIdentidade, ancora::Erro> {
    let mut conectada = Conectada(Some(no_tpm(|t| {
        ancora::Ancora::conectar(t, INDICE_DA_ANCORA, [0; 32], esperada)
    })?));
    let a = conectada.0.as_mut().expect("posta acima");
    let cofre = CofreAberto(Some(no_tpm(|t| a.abrir_cofre(t, &[], &mut Sorteio))?));
    Ok(ConexaoDaIdentidade { cofre, conectada })
}

/// Um passo com uma âncora: a da persistência aberta, se houver — a EK dela
/// conferida com a fixada no journal, e a sessão salgada de pé —, ou uma
/// conectada só para ele, sem EK fixada, que sai do TPM no fim. É por aqui
/// que o fecho estende o PCR 8 e que a conferência do registro de eventos
/// lê os PCR: o extend e a leitura autenticada da âncora, e nenhum outro
/// caminho até o TPM.
///
/// No pânico e na falha fatal, quem chama já destravou a persistência e o
/// TPM.
pub(crate) fn com_uma_ancora<R>(
    f: impl FnOnce(&mut ancora::Ancora, &mut crate::tpm::Interface) -> Result<R, ancora::Erro>,
) -> Result<R, ancora::Erro> {
    if com(|p| p.aberta.is_some()) {
        return com_a_ancora(f);
    }
    com_uma_ancora_nova(None, f)
}

/// A EK da âncora da persistência aberta — a conferida, na abertura, com a
/// fixada no journal —, ou `None` com ela fechada.
pub(crate) fn ek_fixada() -> Option<[u8; 64]> {
    #[allow(unused_mut)]
    let mut ek = com(|p| p.aberta.as_ref().map(|a| a.ancora.ponto_do_tpm()));
    #[cfg(feature = "modo-teste")]
    if EK_DO_RECUO_TROCADA.load(Ordering::Acquire)
        && let Some(e) = ek.as_mut()
    {
        e[63] ^= 1;
    }
    ek
}

#[cfg(feature = "modo-teste")]
static EK_DO_RECUO_TROCADA: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Só para a suíte: [`ek_fixada`] passa a dar outra EK que a do TPM — o
/// barramento que responde com uma chave que não é a da persistência.
#[cfg(feature = "modo-teste")]
pub fn trocar_a_ek_do_recuo_de_teste(trocar: bool) {
    EK_DO_RECUO_TROCADA.store(trocar, Ordering::Release);
}

/// [`com_uma_ancora`] sempre com uma âncora conectada só para o passo: o
/// recuo do fecho, quando a da persistência falhou. A EK é conferida com
/// `esperada` antes de qualquer sessão, se vier uma — a da persistência
/// aberta, [`ek_fixada`] —, ou aceita como vier, sem ela.
pub(crate) fn com_uma_ancora_nova<R>(
    esperada: Option<&[u8; 64]>,
    f: impl FnOnce(&mut ancora::Ancora, &mut crate::tpm::Interface) -> Result<R, ancora::Erro>,
) -> Result<R, ancora::Erro> {
    let mut conectada = Conectada(Some(no_tpm(|t| {
        ancora::Ancora::conectar(t, INDICE_DA_ANCORA, [0; 32], esperada)
    })?));
    let a = conectada.0.as_mut().expect("posta acima");
    no_tpm(|t| f(a, t))
}

/// Só para a suíte: [`com_uma_ancora`] com o primário do cofre recriado,
/// que sai do TPM no fim — para selar e abrir um segredo descartável pela
/// política medida.
#[cfg(feature = "modo-teste")]
pub(crate) fn com_a_ancora_e_o_cofre_de_teste<R>(
    f: impl FnOnce(
        &mut ancora::Ancora,
        &ancora::cofre::Cofre,
        &mut crate::tpm::Interface,
    ) -> Result<R, ancora::Erro>,
) -> Result<R, ancora::Erro> {
    com_uma_ancora(|a, t| {
        let cofre = a.abrir_cofre(t, &[], &mut Sorteio)?;
        let r = f(a, &cofre, t);
        cofre.fechar(t);
        r
    })
}

/// Se o TPM tem algum índice do Duke — a âncora, o nascimento, a geração:
/// estado de uma instalação, que depende da identidade dela. O
/// `TPM2_NV_ReadPublic` não pede autorização.
///
/// Com a hierarquia do dono desligada (`shEnable`), o TPM diz que nenhum
/// índice do dono existe, e "ausente" não é um TPM limpo: é erro, e a
/// decisão não chega a `Nascer` — o nascimento lê o registro de eventos
/// antes do fecho, e só pode fazê-lo sem índice do Duke no TPM (o desenho
/// da R13-I6, §1.9; o adversário da I6.1).
pub(crate) fn indices_do_duke_no_tpm() -> Result<bool, ancora::Erro> {
    no_tpm(|t| {
        ancora::iniciar(t)?;
        if !ancora::hierarquia_do_dono_ligada(t)? {
            return Err(ancora::Erro::HierarquiaDoDonoDesligada);
        }
        for indice in [INDICE_DA_ANCORA, INDICE_DO_NASCIMENTO, INDICE_DA_GERACAO] {
            if ancora::ler_publico(t, indice)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

/// A senha do índice de geração que a identidade `chave` dá: a mesma
/// derivação de [`senha_da_geracao`], de uma chave que ainda não está em
/// uso — a que o selo abre, ou a que nasce.
fn senha_da_geracao_de(chave: &[u8; 32]) -> [u8; 32] {
    sigilo::resumo::hkdf_rfc5869(
        b"Duke persistencia v1",
        chave,
        &[b"cofre: senha da geracao"],
    )
}

/// Por que o selo medido não deu uma identidade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FalhaDoSelo {
    /// Antes das candidatas: o motivo.
    Motivo(&'static str),
    /// Um erro que interrompeu a ordem das candidatas: o motivo, e as
    /// descartadas antes dele (o B4 da revisão da I4.3).
    Interrompida(&'static str, ancora::area::Descartadas),
    /// Todas as candidatas tentadas, e nenhuma abriu: a recusa e as contas.
    Candidatas(ancora::area::RecusaDasCandidatas),
}

/// O motivo de um erro do TPM na abertura ou no nascimento do selo.
fn motivo_do_selo(e: ancora::Erro) -> &'static str {
    match e {
        ancora::Erro::ChaveDoTpmTrocada => {
            "o TPM nao e o do nascimento da identidade: outra chave de endosso"
        }
        outro => outro.motivo(),
    }
}

/// Se a identidade aberta `i` confere (§2.3, passo 5): a pública dela é a
/// da área, e a senha que ela dá é a `P'` do S1 que abriu. A segunda prende
/// `I` à `P` do S1, e pega o S2 forjado com outra identidade e a `P`
/// verdadeira; nenhuma das duas prova que a identidade nasceu aqui (a
/// C-ORIGEM, para o dono).
fn a_identidade_confere(
    i: &ancora::cofre::Semente,
    publica: &[u8; 32],
    geracao: &ancora::cofre::Geracao,
) -> bool {
    if sigilo::publica_de(i.como_bytes()) != *publica {
        return false;
    }
    let mut p = senha_da_geracao_de(i.como_bytes());
    let confere = geracao.tem_a_senha(&p);
    sigilo::zeroize::Zeroize::zeroize(&mut p);
    confere
}

/// A abertura do selo medido no boot (o desenho da R13-I4, §2.3, passos 2 a
/// 6): a conexão com a EK da `uniao`, o que o selo `exigir` com ela, a
/// medição de agora lida pela âncora na `selecao`, e as candidatas na ordem de
/// [`ancora::area::abrir_pelas_candidatas`] — cada S1 com o `d₂` de agora
/// abre e lê o índice `indice` com a senha que saiu; cada S2 da geração lida
/// abre com ela, e a identidade passa pelas duas conferências
/// ([`a_identidade_confere`]).
///
/// **A vida de `P'`**: a senha de cada S1 vive dentro da tentativa dele e
/// da ordem, e se apaga ao sair ([`ancora::cofre::Geracao`]) — também
/// depois da conferência que a usa. Nenhuma cópia dela sai daqui: a
/// persistência deriva a dela da identidade, quando a abre.
///
/// Só a recusa da candidata a descarta; um erro que não é dela interrompe,
/// com o motivo dele (o B2 da revisão da I4.2), e com as descartadas antes
/// dele (o B4 da revisão da I4.3).
///
/// Devolve também a medição lida — a `μ_boot` deste boot, que o passo R e a
/// geração com a identidade usam (a I4.4).
pub(crate) fn abrir_o_selo_medido(
    uniao: &ancora::area::Uniao,
    selecao: ancora::medida::Selecao,
    indice: u32,
    exigir: impl FnOnce() -> Result<(), &'static str>,
) -> Result<
    (
        ancora::area::Aberta<ancora::cofre::Semente>,
        ancora::medida::Medicao,
    ),
    FalhaDoSelo,
> {
    use ancora::area::{self, FalhaDasCandidatas};
    use ancora::estagios::{politica_s1, politica_s2};
    let motivo = |e: ancora::Erro| FalhaDoSelo::Motivo(motivo_do_selo(e));
    let mut conexao = conectar_a_identidade(Some(uniao.ek)).map_err(motivo)?;
    // Com a EK conferida, o que o selo exige antes da medição — o `ev(C)`
    // deste boot estendido (o I1).
    exigir().map_err(FalhaDoSelo::Motivo)?;
    let mu = conexao
        .passo(|a, _, t| a.ler_pcrs(t, selecao, &mut Sorteio))
        .map_err(motivo)?;
    let d2 = politica_s1(&mu).map_err(motivo)?;
    let conexao = core::cell::RefCell::new(conexao);
    let aberta = area::abrir_pelas_candidatas(
        uniao,
        &d2,
        |g| politica_s2(&mu, indice, g).ok(),
        |s1| {
            let mut c = conexao.borrow_mut();
            let Some(mut g) = area::descartar(c.passo(|a, cofre, t| {
                a.abrir_s1(t, cofre, &mu, s1.selado(), indice, &mut Sorteio)
            }))?
            else {
                return Ok(None);
            };
            let k = area::descartar(c.passo(|a, _, t| a.ler_geracao(t, &mut g, &mut Sorteio)))?;
            Ok(k.map(|k| (g, k)))
        },
        |s2, g| {
            let mut c = conexao.borrow_mut();
            let Some(i) = area::descartar(c.passo(|a, cofre, t| {
                a.abrir_s2(t, cofre, &mu, g, s2.geracao(), s2.selado(), &mut Sorteio)
            }))?
            else {
                return Ok(None);
            };
            Ok(a_identidade_confere(&i, uniao.publica, g).then_some(i))
        },
    )
    .map_err(|f| match f {
        FalhaDasCandidatas::Recusa(r) => FalhaDoSelo::Candidatas(r),
        FalhaDasCandidatas::Interrompida(e, contas) => {
            FalhaDoSelo::Interrompida(motivo_do_selo(e), contas)
        }
    })?;
    Ok((aberta, mu))
}

/// O nascimento medido no TPM (o desenho da R13-I4, §2.5, passos 2 a 4),
/// para a identidade `chave` já sorteada:
///
/// 1. a conexão, com a EK conferida com `ek` — a deste boot, fixada na
///    medição da configuração (o I1);
/// 2. a medição `μ₀` lida pela âncora na `selecao`, e os PCR 0–7 numa
///    segunda leitura autenticada (o TPM dá oito resumos por leitura), e
///    `conferir(μ₀, PCR 0–7)` — o gancho da C-4, com a (g), e a fórmula do
///    PCR 8, que o selo dá — antes de qualquer escrita no TPM;
/// 3. o índice de geração `indice` **definido aqui**, com a senha
///    `P = HKDF(I)`, avançado e lido: `k₀`. O `PolicyNV` precisa do índice
///    escrito — o nome dele com `ESCRITO` — e do valor; um contador novo
///    nasce no maior valor que o TPM já viu, que não se prevê. A
///    persistência acha depois o índice definido e o journal sem geração, e
///    segue sem mudança;
/// 4. o `S1(μ₀; P)` e o `S2(μ₀, k₀; I)`, e os dois abertos de volta: o S1
///    dá a `P` e lê `k₀`, o S2 dá a `I`.
///
/// Devolve a área com as duas entradas, que o selo grava, e a `μ₀`. Uma
/// queda depois do passo 3 e antes da primeira cópia deixa o índice sem
/// área e sem journal: o boot seguinte recusa, "reinstale" (§8.3).
pub(crate) fn nascer_no_selo_medido(
    chave: &[u8; 32],
    selecao: ancora::medida::Selecao,
    indice: u32,
    ek: &[u8; 64],
    conferir: impl FnOnce(
        &ancora::medida::Medicao,
        &ancora::medida::Medicao,
    ) -> Result<(), &'static str>,
) -> Result<(ancora::area::Area, ancora::medida::Medicao), &'static str> {
    use ancora::area::{Area, Entrada};
    let mut conexao = conectar_a_identidade(Some(ek)).map_err(motivo_do_selo)?;
    let mu0 = conexao
        .passo(|a, _, t| a.ler_pcrs(t, selecao, &mut Sorteio))
        .map_err(motivo_do_selo)?;
    let do_firmware = ancora::medida::Selecao::nova(&crate::boot_medido::PCRS_DA_CADEIA)
        .ok_or("a selecao dos PCR 0 a 7")?;
    let oito = conexao
        .passo(|a, _, t| a.ler_pcrs(t, do_firmware, &mut Sorteio))
        .map_err(motivo_do_selo)?;
    conferir(&mu0, &oito)?;
    let mut g = ancora::cofre::Geracao::nova(indice, senha_da_geracao_de(chave));
    if conexao
        .passo(|a, _, t| a.geracao_existe(t, &mut g))
        .map_err(motivo_do_selo)?
    {
        return Err("o indice de geracao ja existe no TPM: o nascimento nao o define de novo");
    }
    let k0 = conexao
        .passo(|a, _, t| {
            a.definir_geracao(t, &mut g, &[], &mut Sorteio)?;
            a.valor_da_geracao(t, &mut g, &mut Sorteio)
        })
        .map_err(motivo_do_selo)?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::IndiceDefinido);
    let s1 = conexao
        .passo(|a, c, t| a.selar_s1(t, c, &mu0, &g, &mut Sorteio))
        .map_err(motivo_do_selo)?;
    let s2 = conexao
        .passo(|a, c, t| a.selar_s2(t, c, &mu0, indice, k0, chave, &mut Sorteio))
        .map_err(motivo_do_selo)?;
    // De volta: o S1 dá a `P` e lê `k₀`; o S2, com ela, dá a `I`. O selo que
    // o disco vai guardar abre esta identidade nesta medição.
    let mut de_volta = conexao
        .passo(|a, c, t| a.abrir_s1(t, c, &mu0, &s1, indice, &mut Sorteio))
        .map_err(motivo_do_selo)?;
    let lido = conexao
        .passo(|a, _, t| a.ler_geracao(t, &mut de_volta, &mut Sorteio))
        .map_err(motivo_do_selo)?;
    let i = conexao
        .passo(|a, c, t| a.abrir_s2(t, c, &mu0, &mut de_volta, k0, &s2, &mut Sorteio))
        .map_err(motivo_do_selo)?;
    let mut p = senha_da_geracao_de(chave);
    let conferiu = lido == k0 && de_volta.tem_a_senha(&p) && i.como_bytes() == chave;
    sigilo::zeroize::Zeroize::zeroize(&mut p);
    drop((i, de_volta, g));
    if !conferiu {
        return Err("o selo da identidade nascida nao abriu de volta o que selou");
    }
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::SelosFeitos);
    let mut area = Area::nova(1, conexao.ek(), sigilo::publica_de(chave));
    area.incluir(Entrada::s1(s1))
        .and_then(|()| area.incluir(Entrada::s2(k0, s2)))
        .map_err(|_| "a area nova nao tem lugar para os dois selos")?;
    Ok((area, mu0))
}

/// Só para a suíte: o índice de geração `indice` sai do TPM — o de um
/// nascimento de teste —, pela conexão da identidade. Só os testes apagam.
#[cfg(feature = "modo-teste")]
pub(crate) fn apagar_o_indice_de_teste(indice: u32) -> Result<(), ancora::Erro> {
    no_tpm(|t| ancora::apagar(t, indice, &[]))
}

/// Na bancada: o plano de quedas, lido antes do selo da identidade — que
/// tem pontos dele —, e não só na abertura do journal.
#[cfg(feature = "quedas")]
pub(crate) fn carregar_o_plano_de_quedas() {
    if let Ok(mut j) = janela() {
        crate::quedas::carregar(&mut j);
    }
}

// ---------------------------------------------------------------------------
// As operações de autoridade
// ---------------------------------------------------------------------------

/// Se o journal foi recusado, por quê.
///
/// Um journal recusado é um disco anterior ao que a âncora confirmou, ou
/// estragado, ou trocado: o que se perdeu dele pode ser uma revogação — de
/// um agente da imagem, de uma pessoa — que o kernel agora não conhece. É
/// a mesma razão do portão administrativo, e o mesmo desfecho: nenhuma
/// credencial é aceita enquanto não se sabe quais foram revogadas. A
/// serial e o `sistema` não têm credencial a revogar, e continuam.
///
/// A persistência só **indisponível** — sem TPM, sem disco durável — não
/// é isso: ali não há prova de que algo se perdeu, e as credenciais
/// continuam, com as mensagens só em memória.
pub fn revogacoes_desconhecidas() -> Option<&'static str> {
    match estado() {
        Estado::Recusada(motivo) => Some(motivo),
        _ => None,
    }
}

/// Uma operação de autoridade pode começar? Só com a persistência
/// disponível — e com a autoridade do boot: um kernel que a atualização
/// A/B recusou, ou uma versão nova que ainda não se confirmou, não decide
/// nada, mesmo com o journal de pé (ver [`crate::slots::exigir`]). Não há
/// exceção: nem para o `sistema`, nem para a serial.
pub fn exigir() -> Result<(), &'static str> {
    exigir_o_journal()?;
    crate::slots::exigir()
}

/// Só a persistência disponível, sem a autoridade do boot: para o que não
/// decide nada — a auditoria.
fn exigir_o_journal() -> Result<(), &'static str> {
    match estado() {
        Estado::Disponivel => Ok(()),
        outro => Err(outro.motivo()),
    }
}

/// O rebaixamento de uma persistência que falhou: de `Disponivel` a
/// `Indisponivel(motivo)`, e **só** dali. Uma `Recusada` — o journal que não
/// confere com a âncora — nunca é rebaixada: a recusa é a que fecha as
/// credenciais ([`revogacoes_desconhecidas`] só a vê nela), e um
/// `Indisponivel` por cima a reabriria sem que ninguém soubesse quais
/// revogações o disco perdeu. Uma `Indisponivel` já posta também fica com o
/// primeiro motivo, e uma `Fechada` — o boot ainda não abriu — não é
/// persistência que tenha falhado. Toda falha de gravação, de compactação ou
/// de montagem de uma operação passa por aqui; as outras atribuições de
/// `Indisponivel` são a abertura do boot, que decide o estado e não rebaixa
/// nenhum, e os `Err` que a levam até ela.
fn rebaixar_a_indisponivel(motivo: &'static str) {
    com(|p| {
        if p.estado == Estado::Disponivel {
            p.estado = Estado::Indisponivel(motivo);
        }
    });
}

/// O estado de autoridade antes de uma operação: o que ela pode mudar, para
/// gravar a diferença — e desfazer, se a gravação falhar.
pub struct Foto {
    agentes: Vec<crate::identidade::Agente>,
    revogados: Vec<[u8; 32]>,
    politica: String,
    pessoas: Vec<sigilo::pessoas::Pessoa>,
    /// O dono, o nome e o estado de cada chave de assinatura: a operação
    /// pode anular as de uma identidade — `key.revoke`, a revogação do
    /// dono.
    chaves: Vec<(String, String, crate::chaves::Estado)>,
    /// As relações dos dispositivos e as lápides deles.
    dispositivos: Vec<([u8; 32], String, crate::dispositivos::Relacao)>,
    lapides_de_dispositivos: Vec<[u8; 32]>,
}

impl Foto {
    pub fn tirar() -> Foto {
        Foto {
            agentes: crate::identidade::agentes(),
            revogados: crate::identidade::administradores_revogados(),
            politica: crate::autorizacao::com_politica(|p| p.texto()),
            pessoas: crate::pessoas::todas(),
            chaves: crate::chaves::estados(),
            dispositivos: crate::dispositivos::relacoes(),
            lapides_de_dispositivos: crate::dispositivos::lapides(),
        }
    }

    /// Volta o estado de autoridade ao da foto: o que a operação concedeu
    /// sai. Só para operações que concedem — ver [`concluir`]: numa que
    /// tira, a foto teria de volta o que foi tirado.
    fn restaurar_concessoes(&self) {
        crate::identidade::restaurar_agentes(&self.agentes);
        if let Ok(p) = politica::arquivo::Politica::ler(&self.politica) {
            crate::autorizacao::restaurar_politica(p);
        }
        crate::pessoas::restaurar(&self.pessoas);
        crate::dispositivos::restaurar(&self.dispositivos);
    }
}

/// Grava o que uma operação de autoridade mudou, comparando com a foto de
/// antes dela. `nome` é a operação e `recurso` o que ela disse ter
/// alcançado — vão juntos, para o journal contar o que houve mesmo quando
/// a mudança não deixa rastro no estado (o encerramento de uma sessão).
///
/// Se a gravação falha, o que a operação **concedeu** é desfeito — um
/// agente registrado sai, a política volta — e o que ela **tirou** fica:
/// uma revogação que não ficou gravada continua valendo até o boot, e a
/// persistência indisponível impede que qualquer outra coisa mude até lá.
/// Vale para toda falha antes de o registro ir ao disco, e não só para a do
/// disco: a das entradas que não se montam ([`diferenca`]), a da selagem das
/// vivas e a do conteúdo do registro caem no mesmo caminho
/// ([`falhou_antes_da_gravacao`]) — a persistência fica indisponível, os
/// pendentes das mensagens são zerados, a execução vai para a auditoria, e
/// o que a operação concedeu volta, em qualquer um deles.
///
/// `execucao` registra a execução na auditoria — o que foi feito da
/// decisão, citando-a ([`crate::autorizacao::auditar_execucao`]), ou o
/// desfecho de quem decide com a ordem na mão — e devolve o número dela. É
/// chamada aqui, **com a ordem das gravações na mão**, depois de as
/// entradas estarem prontas e de a selagem das vivas, se a operação mata
/// uma chave, ter acabado — logo antes da gravação ([`gravar_com_as_mortes`]);
/// e a execução vai no mesmo registro do journal que a mudança
/// ([`gravar_sozinho`]): uma mudança de autoridade nunca fica no disco sem
/// a execução que cita a decisão. A decisão do gate vai junto ou antes,
/// nunca depois. Zero, ou uma execução que já foi ao journal, é recusado: a
/// gravação falha, e a mudança não vai calada. Quem já tem o número —
/// registrado antes, com a ordem — o devolve (`|| execucao`): vale para
/// quem não mata chave nenhuma; quem pode matar registra aqui dentro. A
/// execução é chamada no máximo uma vez, em todo caminho — com a gravação
/// feita, ou com ela falhando em qualquer ponto.
pub fn concluir(
    foto: &Foto,
    nome: &str,
    recurso: &str,
    desfazer: bool,
    execucao: impl FnOnce() -> u64,
) -> Result<(), &'static str> {
    em_ordem(|| {
        let mut entradas = match diferenca(foto, nome, recurso) {
            Ok(e) => e,
            Err(m) => {
                falhou_antes_da_gravacao(
                    "as entradas do registro da operacao nao se montaram",
                    m,
                    &mut [],
                    execucao,
                );
                if desfazer {
                    foto.restaurar_concessoes();
                }
                return Err(m);
            }
        };
        // O que a operação fez às mensagens — a revogação de um titular
        // anula as dele — vai no mesmo registro: uma operação, um registro.
        entradas.extend(tirar_pendentes());
        let gravado = gravar_com_as_mortes(&mut entradas, execucao);
        if gravado.is_err() && desfazer {
            foto.restaurar_concessoes();
        }
        gravado
    })
}

/// Grava as entradas de uma operação num registro, com a execução — e, se
/// elas matam alguma chave, os três passos da geração: os selados das vivas
/// para a geração seguinte no mesmo registro, o avanço do índice, e a
/// confirmação. As entradas são zeradas depois.
///
/// Toda falha antes de o registro ir ao disco é uma gravação que falhou: a
/// selagem que falha, uma entrada que não se monta, o conteúdo do registro
/// que não se monta. A persistência fica indisponível, e a morte fica até o
/// boot, como toda revogação que não ficou gravada — ver
/// [`falhou_antes_da_gravacao`].
///
/// A execução é registrada (`execucao`) **depois** da selagem, e logo
/// antes da gravação: a selagem sela no TPM cada viva — 63, com a tabela
/// cheia, centenas de milissegundos na bancada e mais num TPM de verdade —,
/// e, com a execução registrada antes dela, os registros que a auditoria
/// recebesse nesse meio — as recusas de um processo pelo caminho das
/// chamadas de sistema, que não passa pela taxa do papel — a tiravam do
/// anel antes da gravação, que a recusava: a lápide não ia ao disco, e a
/// chave destruída voltava no boot (a I2 do adversário da AUD-JUNTO).
///
/// Uma falha antes do registro também registra a execução, uma vez: a morte
/// vale até o boot — nenhuma é desfeita —, e a auditoria diz o que foi
/// feito, como quando é o disco que recusa a gravação; com a persistência
/// indisponível, a execução não chega ao journal sem a mudança. A geração
/// seguinte já selada, se houve morte e o conteúdo não se montou, é
/// descartada: nada dela foi para o journal.
fn gravar_com_as_mortes(
    entradas: &mut Vec<Vec<u8>>,
    execucao: impl FnOnce() -> u64,
) -> Result<(), &'static str> {
    let proxima = match selar_para_a_proxima(entradas) {
        Ok(p) => p,
        Err(m) => {
            falhou_antes_da_gravacao(
                "a selagem das chaves vivas para a geracao seguinte falhou",
                m,
                entradas,
                execucao,
            );
            return Err(m);
        }
    };
    #[cfg(feature = "modo-teste")]
    if !matches!(proxima, Transicao::Avanco(_)) {
        // Sem morte, a selagem não rodou o gancho de teste do fim dela: a
        // mesma janela — a preparação acabou, e a execução ainda não foi
        // registrada — existe para toda operação.
        rodar_o_gancho_do_fim_da_selagem();
    }
    let conteudo = falha_de_montagem_de_teste(PONTO_DO_CONTEUDO)
        .and_then(|()| estado::campos(&entradas.iter().map(Vec::as_slice).collect::<Vec<_>>()));
    let mut conteudo = match conteudo {
        Ok(c) => c,
        Err(m) => {
            // A geração seguinte já selada, se houve morte, é descartada
            // com `proxima`: nada dela foi para o journal nem para a tabela.
            falhou_antes_da_gravacao(
                "o conteudo do registro da operacao nao se montou",
                m,
                entradas,
                execucao,
            );
            return Err(m);
        }
    };
    // A execução, com a fotografia tirada no anexo dela: nenhuma janela
    // entre o registro e o que a gravação leva — ver
    // [`FotografiaNaExecucao`].
    let (execucao, fotografia) = registrar_com_a_fotografia(execucao);
    #[cfg(feature = "modo-teste")]
    rodar_o_gancho_depois_da_execucao();
    let resultado =
        gravar_com_a_execucao_e_a_fotografia(tipo::OPERACAO, &conteudo, execucao, fotografia);
    politica::sigiloso::zerar_bloco(&mut conteudo);
    for e in entradas.iter_mut() {
        politica::sigiloso::zerar_bloco(e);
    }
    resultado?;
    proxima.concluir();
    Ok(())
}

/// Uma operação que não chegou a ser gravada — a selagem das vivas falhou,
/// ou uma entrada, ou o conteúdo do registro não se montou — antes de o
/// registro ir ao disco: o mesmo desfecho de uma gravação que o disco
/// recusa. A persistência fica indisponível com `indisponivel`; a mudança já
/// feita em memória — uma morte de chave, uma revogação — vale até o boot,
/// e nenhuma é desfeita aqui; e a execução vai para a auditoria
/// (`execucao`, no máximo uma vez), que diz o que foi feito da decisão:
/// com a persistência indisponível, ela não chega ao journal sem a mudança.
///
/// As `entradas` já montadas e os pendentes da fila das mensagens — o que
/// uma operação de mensagem anotou e a que falhou não levou — são tirados e
/// zerados. Com a persistência indisponível, [`gravar_mensagens`] e
/// [`confirmar_armazem`] já recusam, e nada leva uma entrada anotada ao
/// disco: o zeramento é a segunda rede — uma entrada de atualização A/B que
/// ficasse na fila iria, num registro sem execução, quando a persistência
/// voltasse. A fila vazia depois é conferida pela suíte; o zeramento da
/// memória das entradas e dos pendentes é higiene que nenhum caso cobre — a
/// suíte não olha a memória que foi liberada.
///
/// Uma persistência `Recusada` não é rebaixada ([`rebaixar_a_indisponivel`]):
/// a falha antes da gravação, ali, devolve o erro e registra a execução do
/// mesmo jeito, e as credenciais continuam fechadas.
fn falhou_antes_da_gravacao(
    indisponivel: &'static str,
    causa: &'static str,
    entradas: &mut [Vec<u8>],
    execucao: impl FnOnce() -> u64,
) {
    rebaixar_a_indisponivel(indisponivel);
    crate::log_error!(
        "persistencia",
        "a operacao nao chegou ao journal ({}): {}",
        indisponivel,
        causa
    );
    for e in entradas.iter_mut() {
        politica::sigiloso::zerar_bloco(e);
    }
    for mut e in tirar_pendentes() {
        politica::sigiloso::zerar_bloco(&mut e);
    }
    // A morte vale até o boot: a execução dela vai para a auditoria, e não
    // para o journal, que está indisponível.
    execucao();
}

/// A operação que o dono de uma chave fez, cuja entrada — a lápide, ou a
/// vista que a monta — não se montou **depois** de a morte já valer em
/// memória: a mesma falha antes da gravação de [`gravar_operacao`]
/// ([`falhou_antes_da_gravacao`]) — a persistência indisponível, a morte
/// valendo até o boot, os pendentes tirados — e a execução na auditoria, uma
/// vez. Com a ordem das gravações na mão; sem entradas a zerar, porque
/// nenhuma se montou.
pub fn falhou_a_montagem_da_operacao(causa: &'static str, execucao: impl FnOnce() -> u64) {
    em_ordem(|| {
        falhou_antes_da_gravacao(
            "as entradas do registro da operacao nao se montaram",
            causa,
            &mut [],
            execucao,
        )
    });
}

/// A lápide de uma chave: `[dono, nome, estado, domínio, criada em ms,
/// pública]` — tudo o que é público, e nada da privada.
pub fn entrada_da_chave_morta(g: &crate::chaves::Gravavel) -> Result<Vec<u8>, &'static str> {
    falha_de_montagem_de_teste(PONTO_DA_LAPIDE)?;
    entrada(
        tipo::CHAVE_MORTA,
        &[
            g.dono.as_bytes(),
            g.nome.as_bytes(),
            &[g.estado.codigo()],
            g.dominio.as_bytes(),
            &g.criada_ms.to_le_bytes(),
            &g.publica,
        ],
    )
}

/// Grava uma operação que não passa pela foto — a de uma chave, pelo dono
/// dela —: o marcador `[operação, recurso]`, as `entradas`, e a execução
/// que `execucao` registra no mesmo registro, com as mesmas regras de
/// [`concluir`] — registrada aqui, com a ordem na mão, depois da selagem e
/// logo antes da gravação, citando a decisão; zero, ou já no journal, é
/// recusado — e com os três passos da geração, se uma delas é uma lápide.
/// As entradas são tiradas de quem chama, e zeradas depois — também quando a
/// operação não chega ao disco: uma falha antes do registro, a do marcador
/// que não se monta inclusive, deixa a persistência indisponível e registra
/// a execução, como em [`concluir`].
pub fn gravar_operacao(
    nome: &str,
    recurso: &str,
    entradas: &mut [Vec<u8>],
    execucao: impl FnOnce() -> u64,
) -> Result<(), &'static str> {
    em_ordem(|| {
        let marcador = falha_de_montagem_de_teste(PONTO_DAS_ENTRADAS)
            .and_then(|()| entrada(tipo::OPERACAO, &[nome.as_bytes(), recurso.as_bytes()]));
        let marcador = match marcador {
            Ok(m) => m,
            Err(m) => {
                for e in entradas.iter_mut() {
                    politica::sigiloso::zerar_bloco(e);
                }
                falhou_antes_da_gravacao(
                    "as entradas do registro da operacao nao se montaram",
                    m,
                    &mut [],
                    execucao,
                );
                return Err(m);
            }
        };
        let mut todas = Vec::with_capacity(entradas.len() + 1);
        todas.push(marcador);
        todas.extend(entradas.iter_mut().map(core::mem::take));
        gravar_com_as_mortes(&mut todas, execucao)
    })
}

/// A entrada do estado da atualização A/B: a ativa e a candidata, como
/// [`crate::slots::campos`] as codifica, o motivo da mudança, e as
/// configurações aprovadas — o `C_a` e o `C_c` (R13-I4, §8.1), de
/// [`crate::slots::campo_das_configuracoes`]: só para selar.
pub fn entrada_da_atualizacao(
    ativo: &[u8],
    candidato: &[u8],
    motivo: &str,
) -> Result<Vec<u8>, &'static str> {
    entrada_da_atualizacao_com(
        ativo,
        candidato,
        motivo,
        &crate::slots::campo_das_configuracoes(),
    )
}

/// A entrada do estado da atualização com o campo das configurações
/// `configuracoes` dado — o da operação que arma, confirma ou cancela uma
/// configuração nova (R13-I4, I5.2) —, e não o do journal.
pub fn entrada_da_atualizacao_com(
    ativo: &[u8],
    candidato: &[u8],
    motivo: &str,
    configuracoes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    entrada(
        tipo::ATUALIZACAO_ESTADO,
        &[ativo, candidato, motivo.as_bytes(), configuracoes],
    )
}

/// Grava um desfecho da atualização A/B que não é uma operação — a linha de
/// base, a confirmação, o desfazimento —, num registro próprio, que avança
/// a âncora e não a geração administrativa, com o registro `execucao` da
/// auditoria no mesmo registro — o desfecho que o kernel registrou com a
/// ordem das gravações na mão (`slots::registrar_no_journal`), com as
/// mesmas regras de [`concluir`]: zero, ou já no journal, é recusado.
///
/// A confirmação e a volta encolhem o conjunto vivo (o desenho da R13-I4,
/// §3.3 e §8.4): como uma morte de chave, o registro leva as vivas seladas
/// para a geração seguinte e `SELAGEM_PENDENTE` (A1), e depois dele vêm o
/// A2–A6 ([`concluir_a_proxima`]) — o A3 com a vez do slot que quem chama
/// tomou antes da ordem. Uma falha da selagem, antes do registro, não muda
/// nada: nada foi para o journal, e o estado em memória só muda gravado.
pub fn gravar_atualizacao(
    ativo: &[u8],
    candidato: &[u8],
    motivo: &str,
    execucao: u64,
) -> Result<(), &'static str> {
    em_ordem(|| {
        let mut entradas = alloc::vec![entrada_da_atualizacao(ativo, candidato, motivo)?];
        let transicao = selar_para_a_proxima(&mut entradas);
        let gravado = transicao.as_ref().map_err(|m| *m).and_then(|_| {
            let dados = estado::campos(&entradas.iter().map(Vec::as_slice).collect::<Vec<_>>())?;
            gravar_com_a_execucao(tipo::ATUALIZACAO, &dados, execucao)
        });
        for e in entradas.iter_mut() {
            politica::sigiloso::zerar_bloco(e);
        }
        gravado?;
        transicao?.concluir();
        Ok(())
    })
}

/// Uma entrada do registro de uma operação: o tipo e os campos.
fn entrada(t: u16, campos: &[&[u8]]) -> Result<Vec<u8>, &'static str> {
    let mut todos: Vec<&[u8]> = Vec::with_capacity(campos.len() + 1);
    let t = t.to_le_bytes();
    todos.push(&t);
    todos.extend_from_slice(campos);
    estado::campos(&todos)
}

/// O que mudou entre a foto e agora, como entradas do registro. Uma entrada
/// que não se monta zera as que já estavam prontas: nada fica pela metade.
fn diferenca(foto: &Foto, nome: &str, recurso: &str) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut v = Vec::new();
    match montar_a_diferenca(foto, nome, recurso, &mut v) {
        Ok(()) => Ok(v),
        Err(m) => {
            for e in v.iter_mut() {
                politica::sigiloso::zerar_bloco(e);
            }
            Err(m)
        }
    }
}

fn montar_a_diferenca(
    foto: &Foto,
    nome: &str,
    recurso: &str,
    v: &mut Vec<Vec<u8>>,
) -> Result<(), &'static str> {
    falha_de_montagem_de_teste(PONTO_DAS_ENTRADAS)?;
    v.push(entrada(
        tipo::OPERACAO,
        &[nome.as_bytes(), recurso.as_bytes()],
    )?);

    // As chaves que a operação matou, logo depois do marcador — antes da
    // revogação que as matou: reposta, a lápide vem primeiro, e a revogação
    // reposta não acha chave viva para anular de novo, nem grava a
    // anulação de novo a cada boot.
    use crate::chaves::Estado;
    for g in crate::chaves::gravaveis() {
        let viva_antes = foto
            .chaves
            .iter()
            .any(|(d, n, e)| *d == g.dono && *n == g.nome && *e == Estado::Ativa);
        if viva_antes && g.estado != Estado::Ativa {
            v.push(entrada_da_chave_morta(&g)?);
        }
    }

    let agora = crate::identidade::agentes();
    for a in &agora {
        match foto.agentes.iter().find(|b| b.chave == a.chave) {
            None => {
                let linha = sigilo::registro::linha(&a.chave, &a.nome, a.papel.as_deref());
                v.push(entrada(tipo::AGENTE_REGISTRADO, &[linha.as_bytes()])?);
            }
            Some(b) if b.papel != a.papel => {
                let papel = a.papel.as_deref().unwrap_or("");
                v.push(entrada(
                    tipo::PAPEL_ATRIBUIDO,
                    &[a.nome.as_bytes(), papel.as_bytes()],
                )?);
            }
            Some(_) => {}
        }
    }
    for b in &foto.agentes {
        if !agora.iter().any(|a| a.chave == b.chave) {
            v.push(entrada(tipo::AGENTE_REVOGADO, &[&b.chave])?);
        }
    }

    for chave in crate::identidade::administradores_revogados() {
        if !foto.revogados.contains(&chave) {
            let assinatura = crate::identidade::assinatura_do_administrador(&chave);
            v.push(entrada(
                tipo::LAPIDE,
                &[&chave, assinatura.as_ref().map_or(&[][..], |a| &a[..])],
            )?);
        }
    }

    let politica = crate::autorizacao::com_politica(|p| p.texto());
    if politica != foto.politica {
        v.push(entrada(tipo::POLITICA, &[politica.as_bytes()])?);
    }

    for p in crate::pessoas::todas() {
        match foto.pessoas.iter().find(|q| q.id == p.id) {
            None => {
                let linha = sigilo::pessoas::linha(&p);
                v.push(entrada(tipo::PESSOA_REGISTRADA, &[linha.as_bytes()])?);
            }
            Some(q) if q.estado != p.estado && p.estado == sigilo::pessoas::Estado::Revogada => {
                v.push(entrada(tipo::PESSOA_REVOGADA, &[&p.id.0])?);
            }
            Some(q) if q.credencial != p.credencial => {
                let linha = sigilo::pessoas::linha(&p);
                v.push(entrada(tipo::CREDENCIAL_ROTACIONADA, &[linha.as_bytes()])?);
            }
            Some(_) => {}
        }
    }

    // Os dispositivos: a relação que entrou vai inteira, como a linha; a
    // lápide que nasceu vai pela chave. Uma revogação tira as relações
    // todas do dispositivo, e a lápide basta para tirá-las de novo na
    // reposição. A relação que saiu sem lápide — desfeita pela Pessoa dela
    // — vai pela chave e pelo identificador: só ela sai na reposição.
    let relacoes = crate::dispositivos::relacoes();
    let lapides = crate::dispositivos::lapides();
    for (chave, nome, rel) in &relacoes {
        if !foto.dispositivos.iter().any(|(_, _, r)| r.id == rel.id) {
            let linha = politica::dispositivos::linha(chave, nome, rel);
            v.push(entrada(tipo::DISPOSITIVO_REGISTRADO, &[linha.as_bytes()])?);
        }
    }
    for chave in &lapides {
        if !foto.lapides_de_dispositivos.contains(chave) {
            v.push(entrada(tipo::DISPOSITIVO_REVOGADO, &[chave])?);
        }
    }
    for (chave, _, rel) in &foto.dispositivos {
        let ficou = relacoes.iter().any(|(_, _, r)| r.id == rel.id);
        if !ficou && !lapides.contains(chave) {
            v.push(entrada(tipo::RELACAO_DESFEITA, &[chave, &rel.id])?);
        }
    }
    Ok(())
}

/// Reaplica um registro lido do journal, no boot.
///
/// Com a ordem das gravações na mão, sempre: repor é mudar o estado que vai
/// ao journal, e o coletor de vencimentos muda as mensagens com a ordem —
/// sem ela, ele entraria no meio da reposição e venceria numa tabela pela
/// metade. O boot a tem ([`abrir`]); a suíte também precisa tê-la, e a
/// conferência abaixo o diz na hora, em vez de uma vez em muitas rodadas.
fn reaplicar(r: &diario::Registro) -> Result<(), &'static str> {
    #[cfg(feature = "modo-teste")]
    assert!(
        ordem_na_mao_sem_trava(),
        "reposicao do journal sem a ordem das gravacoes"
    );
    let es = entradas(r)?;
    for e in &es {
        reaplicar_entrada(e)?;
    }
    citar_o_registro(r.tipo, es);
    Ok(())
}

/// As entradas de um registro. A abertura e o boot têm um campo próprio
/// primeiro; o fecho de uma base, só os campos dele; os outros tipos são
/// só entradas. Em todos os que não são da base, a auditoria que o
/// registro levou vem no fim, como entradas.
fn entradas(r: &diario::Registro) -> Result<Vec<&[u8]>, &'static str> {
    entradas_de(r.tipo, &r.conteudo)
}

/// As entradas de um registro do tipo `tipo_do_registro` com o `conteudo`
/// — ver [`entradas`].
fn entradas_de(tipo_do_registro: u16, conteudo: &[u8]) -> Result<Vec<&[u8]>, &'static str> {
    let campos = estado::ler_campos(conteudo)?;
    match tipo_do_registro {
        tipo::ABERTURA | tipo::BOOT => match campos.split_first() {
            Some((_, resto)) => Ok(resto.to_vec()),
            None => Err("registro sem o campo do tipo"),
        },
        tipo::OPERACAO
        | tipo::MENSAGENS
        | tipo::ARMAZEM
        | tipo::AUDITORIA
        | tipo::BASE
        | tipo::SELAGEM
        | tipo::ATUALIZACAO => Ok(campos),
        // O fecho tem só os campos dele — ver [`fecho`].
        tipo::BASE_FIM => fecho(conteudo).map(|_| Vec::new()),
        _ => Err("tipo de registro desconhecido"),
    }
}

/// O primeiro campo de um registro de abertura ou de boot.
fn primeiro_campo(conteudo: &[u8]) -> Option<&[u8]> {
    estado::ler_campos(conteudo).ok()?.first().copied()
}

/// Repõe um registro da auditoria na cadeia que o journal refaz. Fora do
/// boot não há cadeia sendo refeita, e a entrada só é conferida.
///
/// # Com a trava, só a conta
///
/// A trava da cadeia refeita é tomada com as interrupções mascaradas, como
/// toda trava, uma vez por registro do journal — milhares num journal
/// cheio. Com ela, só o que precisa da cadeia: as conferências da
/// reposição, o elo e o lugar no anel. A memória do registro — o `Arc` dele
/// e os textos, que a decodificação já trouxe — é pedida antes
/// ([`politica::auditoria::Lido`]); o que sai pela ponta do anel cheio, ou
/// o lido que a reposição recusa, volta daqui e é solto depois. Era a
/// devolução do que saía pela ponta, com a trava, que fazia a reposição de
/// um journal cheio mascarar as interrupções por mais tempo.
fn repor_lido_na_auditoria(lido: politica::auditoria::Lido) -> Result<(), &'static str> {
    let (r, saiu, recusado) = crate::arch::sem_interrupcoes(|| match REPOSTA.lock().as_mut() {
        Some(c) => match c.repor_lido(lido) {
            Ok(saiu) => (Ok(()), saiu, None),
            Err((motivo, lido)) => (Err(motivo), None, Some(lido)),
        },
        None => (Ok(()), None, Some(lido)),
    });
    drop((saiu, recusado));
    r
}

/// Repõe uma lacuna — ou a marca de uma base — na cadeia que o journal
/// refaz. Fora do boot, a entrada só é conferida.
///
/// A lacuna esvazia o anel, e o anel podia ter um anel inteiro de
/// registros: com a trava, ele só troca de lugar com um vazio, pedido aqui
/// antes, e os registros dele são soltos depois — ver
/// [`politica::auditoria::Cadeia::pular_trocando`].
fn pular_na_auditoria(l: politica::auditoria::Lacuna) -> Result<(), &'static str> {
    let vazio = politica::auditoria::Anel::vazio(crate::autorizacao::CAPACIDADE_DA_AUDITORIA);
    let (r, solto) = crate::arch::sem_interrupcoes(|| match REPOSTA.lock().as_mut() {
        Some(c) => match c.pular_trocando(l, vazio) {
            Ok(velho) => (Ok(()), velho),
            Err((motivo, vazio)) => (Err(motivo), vazio),
        },
        None => (Ok(()), vazio),
    });
    drop(solto);
    r
}

fn texto(b: &[u8]) -> Result<&str, &'static str> {
    core::str::from_utf8(b).map_err(|_| "campo que nao e texto")
}

fn chave(b: &[u8]) -> Result<[u8; 32], &'static str> {
    b.try_into().map_err(|_| "chave que nao tem 32 bytes")
}

fn u64_de(b: &[u8]) -> Result<u64, &'static str> {
    b.try_into()
        .map(u64::from_le_bytes)
        .map_err(|_| "numero que nao tem 8 bytes")
}

fn dono(b: &[u8]) -> Result<politica::mensagens::Dono, &'static str> {
    politica::mensagens::Dono::de_bytes(b).ok_or("titular de mensagem invalido")
}

// ---------------------------------------------------------------------------
// O que o journal sobrepõe à configuração (R13-I4, I5.2)
// ---------------------------------------------------------------------------

/// O que o journal sobrepõe aos arquivos de `/etc/duke` (o desenho da
/// R13-I4, §1.5, a (b1) da A5): as entradas que o replay reaplica por cima
/// da imagem, citadas pela chave, pelo nome ou pelo identificador — e a
/// posição do registro que citou por último, contada a partir do começo da
/// leitura do journal neste boot. A conferência da configuração nova
/// ([`crate::configuracao_nova`]) recusa a mudança que essas entradas
/// desfariam: o `configure` só aceita uma mudança que vigora.
///
/// É uma classificação pura de cada entrada ([`Sobreposicao::citar`]), a
/// mesma no replay ([`reaplicar`]) e na gravação de um registro em tempo de
/// execução: nada de um segundo interpretador — a linha de agente e a de
/// pessoa se leem pelos mesmos leitores do replay. Não decide autoridade, e
/// não muda nada: só diz o que o journal cita.
#[derive(Clone, Debug, Default)]
pub struct Sobreposicao {
    /// A posição da última `POLITICA`: com ela, a política em vigor é a do
    /// journal, e não a do arquivo.
    pub politica: Option<u64>,
    /// As chaves de agente citadas (`AGENTE_REGISTRADO`, `AGENTE_REVOGADO`).
    pub chaves_de_agentes: Vec<([u8; 32], u64)>,
    /// Os nomes de agente citados (`AGENTE_REGISTRADO`, `PAPEL_ATRIBUIDO`).
    pub nomes_de_agentes: Vec<(String, u64)>,
    /// As chaves de administrador com lápide (`LAPIDE`): o R1.
    pub lapides: Vec<[u8; 32]>,
    /// Os identificadores de pessoa citados (`PESSOA_REGISTRADA`,
    /// `CREDENCIAL_ROTACIONADA`, `PESSOA_REVOGADA`).
    pub ids_de_pessoas: Vec<([u8; 8], u64)>,
    /// Os nomes de pessoa citados.
    pub nomes_de_pessoas: Vec<(String, u64)>,
    /// A posição da **primeira** citação de cada identificador de pessoa
    /// (a revisão adversarial das correções do lote da troca). Uma pessoa
    /// que a `C_c` tira nunca foi citada antes do `configure` — ele a teria
    /// recusado —, e a primeira citação dela depois dele, a troca da
    /// credencial, a traz de volta pelo journal, por cima da aprovada.
    pub primeiras_pessoas: Vec<([u8; 8], u64)>,
    /// Os identificadores de pessoa que o journal registrou
    /// (`PESSOA_REGISTRADA`): pessoas só do journal, que nenhum arquivo traz
    /// e que uma configuração nova não tira.
    pub pessoas_registradas: Vec<[u8; 8]>,
    /// A posição do registro que armou a configuração candidata de agora —
    /// o `configure` —, se há uma: a confirmação confere o que o journal
    /// citou **depois** dele.
    pub configure: Option<u64>,
    /// Se a candidata de agora veio de uma parte de base **sem a marca**
    /// [`MOTIVO_NA_ORDEM`] — o journal foi compactado depois do `configure`
    /// por uma versão de antes da C-COMPACTA-ORDEM, ou sem achar o registro
    /// dele (a revisão adversarial da I5.2, M-1). Essa base leva o estado da
    /// atualização no fim, e o que o journal citou entre o `configure` e a
    /// compactação fica, na leitura dela, na posição do `configure` ou
    /// antes: a ordem se perdeu, a confirmação recusa, e o operador
    /// configura de novo. A base de agora leva o estado no lugar do
    /// `configure`, marcado, e a ordem fica.
    pub configure_na_base: bool,
    /// A candidata de agora, para saber quando ela muda.
    candidata: Option<[u8; 32]>,
    /// A posição do próximo registro.
    posicao: u64,
}

/// Anota `x` com a posição `p` em `v`, se ainda não está: a menor fica.
fn citar_a_primeira_em<T: PartialEq>(v: &mut Vec<(T, u64)>, x: T, p: u64) {
    if !v.iter().any(|(y, _)| *y == x) {
        v.push((x, p));
    }
}

/// Anota `x` com a posição `p` em `v`: a maior fica.
fn citar_em<T: PartialEq>(v: &mut Vec<(T, u64)>, x: T, p: u64) {
    match v.iter_mut().find(|(y, _)| *y == x) {
        Some(c) => c.1 = c.1.max(p),
        None => v.push((x, p)),
    }
}

/// Se `v` cita `x` — depois da posição `depois_de`, se dada.
fn cita<T: PartialEq + ?Sized, U: core::borrow::Borrow<T>>(
    v: &[(U, u64)],
    x: &T,
    depois_de: Option<u64>,
) -> bool {
    v.iter()
        .any(|(y, p)| y.borrow() == x && depois_de.is_none_or(|d| *p > d))
}

impl Sobreposicao {
    /// Se o journal cita o agente de chave `chave` ou de nome `nome` —
    /// depois da posição `depois_de`, se dada.
    pub fn cita_o_agente(&self, chave: &[u8; 32], nome: &str, depois_de: Option<u64>) -> bool {
        cita(&self.chaves_de_agentes, chave, depois_de)
            || cita::<str, String>(&self.nomes_de_agentes, nome, depois_de)
    }

    /// Se o journal cita a pessoa de identificador `id` ou de nome `nome`
    /// — depois da posição `depois_de`, se dada.
    pub fn cita_a_pessoa(
        &self,
        id: &sigilo::pessoas::IdPessoa,
        nome: &str,
        depois_de: Option<u64>,
    ) -> bool {
        cita(&self.ids_de_pessoas, &id.0, depois_de)
            || cita::<str, String>(&self.nomes_de_pessoas, nome, depois_de)
    }

    /// Os identificadores de pessoa que o journal citou pela **primeira**
    /// vez depois da posição `depois_de`.
    pub fn pessoas_citadas_primeiro_depois(
        &self,
        depois_de: u64,
    ) -> impl Iterator<Item = [u8; 8]> + '_ {
        self.primeiras_pessoas
            .iter()
            .filter(move |(_, p)| *p > depois_de)
            .map(|(id, _)| *id)
    }

    /// Um registro novo começa: a posição das citações dele.
    fn proximo_registro(&mut self) -> u64 {
        self.posicao += 1;
        self.posicao
    }

    /// Cita a entrada `e`, de um registro na posição `p` — uma parte de
    /// base, com `da_base`. Uma entrada que não se lê não cita nada: o
    /// replay a recusa de todo jeito.
    fn citar(&mut self, e: &[u8], p: u64, da_base: bool) {
        let Ok(campos) = estado::ler_campos(e) else {
            return;
        };
        let Some((t, resto)) = campos.split_first() else {
            return;
        };
        let Ok(t) = <[u8; 2]>::try_from(*t) else {
            return;
        };
        match (u16::from_le_bytes(t), resto) {
            (tipo::AGENTE_REGISTRADO, [linha]) => {
                if let Ok(Some((k, nome, _))) = texto(linha)
                    .map(sigilo::registro::ler_linha)
                    .unwrap_or(Ok(None))
                {
                    citar_em(&mut self.chaves_de_agentes, k, p);
                    citar_em(&mut self.nomes_de_agentes, String::from(nome), p);
                }
            }
            (tipo::AGENTE_REVOGADO, [k]) => {
                if let Ok(k) = chave(k) {
                    citar_em(&mut self.chaves_de_agentes, k, p);
                }
            }
            (tipo::PAPEL_ATRIBUIDO, [nome, _]) => {
                if let Ok(nome) = texto(nome) {
                    citar_em(&mut self.nomes_de_agentes, String::from(nome), p);
                }
            }
            (tipo::POLITICA, [_]) => self.politica = Some(p),
            (de @ (tipo::PESSOA_REGISTRADA | tipo::CREDENCIAL_ROTACIONADA), [linha]) => {
                if let Ok(Some(pessoa)) = texto(linha)
                    .map(sigilo::pessoas::ler_linha)
                    .unwrap_or(Ok(None))
                {
                    citar_em(&mut self.ids_de_pessoas, pessoa.id.0, p);
                    citar_em(&mut self.nomes_de_pessoas, pessoa.nome.clone(), p);
                    citar_a_primeira_em(&mut self.primeiras_pessoas, pessoa.id.0, p);
                    if de == tipo::PESSOA_REGISTRADA
                        && !self.pessoas_registradas.contains(&pessoa.id.0)
                    {
                        self.pessoas_registradas.push(pessoa.id.0);
                    }
                }
            }
            (tipo::PESSOA_REVOGADA, [id]) => {
                if let Ok(id) = <[u8; 8]>::try_from(*id) {
                    citar_em(&mut self.ids_de_pessoas, id, p);
                    citar_a_primeira_em(&mut self.primeiras_pessoas, id, p);
                }
            }
            (tipo::LAPIDE, [k, _]) => {
                if let Ok(k) = chave(k)
                    && !self.lapides.contains(&k)
                {
                    self.lapides.push(k);
                }
            }
            (tipo::ATUALIZACAO_ESTADO, [_, _, motivo, _]) => {
                let candidata = candidata_do_estado(e).flatten();
                if candidata != self.candidata {
                    self.configure = candidata.map(|_| p);
                    // Da base, a posição só vale se a compactação o pôs no
                    // lugar do `configure` (a marca): a base de antes da
                    // C-COMPACTA-ORDEM, ou a que não achou o registro dele,
                    // o leva no fim, e a ordem se perdeu.
                    self.configure_na_base =
                        da_base && candidata.is_some() && *motivo != MOTIVO_NA_ORDEM.as_bytes();
                    self.candidata = candidata;
                }
            }
            _ => {}
        }
    }
}

/// O motivo do estado da atualização que a compactação põe no lugar do
/// `configure` da candidata, na história da base (a C-COMPACTA-ORDEM): a
/// marca de que a posição dele é a do `configure`. Uma versão de antes
/// ignora o motivo e recusa a confirmação, como antes — falha fechada.
pub const MOTIVO_NA_ORDEM: &str = "base no configure";

/// A configuração candidata que uma entrada do estado da atualização com o
/// campo das configurações diz — `Some(None)`, sem candidata —, ou `None`
/// se a entrada não é dessas. A mesma leitura na sobreposição
/// ([`Sobreposicao::citar`]) e na compactação, que leva o estado no lugar do
/// `configure`.
fn candidata_do_estado(e: &[u8]) -> Option<Option<[u8; 32]>> {
    let campos = estado::ler_campos(e).ok()?;
    let (t, resto) = campos.split_first()?;
    if u16::from_le_bytes(<[u8; 2]>::try_from(*t).ok()?) != tipo::ATUALIZACAO_ESTADO {
        return None;
    }
    let [ativo, candidato, _motivo, c] = resto else {
        return None;
    };
    Some(
        crate::slots::ler_dos_campos(ativo, candidato, Some(c))
            .ok()
            .and_then(|(_, c)| c)
            .and_then(|c| c.candidata),
    )
}

/// Se a entrada do estado da atualização leva a marca [`MOTIVO_NA_ORDEM`]:
/// o motivo é o quarto campo, depois do tipo, da ativa e da candidata.
fn marcado_na_ordem(e: &[u8]) -> bool {
    estado::ler_campos(e).ok().and_then(|c| c.get(3).copied()) == Some(MOTIVO_NA_ORDEM.as_bytes())
}

static SOBREPOSICAO: Mutex<Option<Sobreposicao>> = Mutex::new(None);

/// O que o journal sobrepõe à configuração, como está agora.
pub fn sobreposicao() -> Sobreposicao {
    #[cfg(feature = "modo-teste")]
    if let Some(s) = crate::arch::sem_interrupcoes(|| SOBREPOSICAO_DE_TESTE.lock().clone()) {
        return s;
    }
    crate::arch::sem_interrupcoes(|| SOBREPOSICAO.lock().clone()).unwrap_or_default()
}

/// Cita as `entradas` de um registro novo do tipo `tipo_do_registro` — o
/// replay de um registro lido, ou um gravado agora.
fn citar_o_registro<'a>(tipo_do_registro: u16, entradas: impl IntoIterator<Item = &'a [u8]>) {
    let da_base = tipo_do_registro == tipo::BASE;
    crate::arch::sem_interrupcoes(|| {
        let mut g = SOBREPOSICAO.lock();
        let s = g.get_or_insert_with(Sobreposicao::default);
        let p = s.proximo_registro();
        for e in entradas {
            s.citar(e, p, da_base);
        }
    });
}

/// A leitura do journal começa: nada citado, e nenhuma fotografia.
fn esquecer_a_sobreposicao() {
    let velha =
        crate::arch::sem_interrupcoes(|| SOBREPOSICAO.lock().replace(Sobreposicao::default()));
    drop(velha);
    let velha = crate::arch::sem_interrupcoes(|| DO_REPLAY.lock().take());
    drop(velha);
}

/// A sobreposição como o replay a deixou, ou nenhuma, se o journal deste
/// boot não terminou de se ler.
static DO_REPLAY: Mutex<Option<Sobreposicao>> = Mutex::new(None);

/// O replay terminou: guarda a sobreposição dele.
fn fotografar_a_sobreposicao() {
    let agora = crate::arch::sem_interrupcoes(|| SOBREPOSICAO.lock().clone()).unwrap_or_default();
    let velha = crate::arch::sem_interrupcoes(|| DO_REPLAY.lock().replace(agora));
    drop(velha);
}

/// O que o journal sobrepõe à configuração como o **replay** deste boot o
/// deixou — antes de qualquer gravação deste boot —, ou `None`, se o
/// journal deste boot não terminou de se ler (a revisão adversarial do lote
/// da troca, M-1).
///
/// A confirmação da configuração nova confere contra ela, e não contra a
/// de agora ([`sobreposicao`]): ela só roda num boot sob a `C_c`, e o que
/// este boot citou parte do efetivo `f(M, C_c, J)` — não desfaz nenhuma
/// mudança aprovada. A de agora guarda só a **última** posição de cada
/// chave, nome ou política, e uma citação deste boot esconderia, por cima,
/// a de um boot da `C_a` depois do `configure`, que desfaz; a fotografia
/// guarda a posição de toda citação até o fim do replay — a de um boot da
/// `C_a`, mesmo citada de novo depois por um boot sob a `C_c`, fica nela
/// depois do `configure`. Na suíte, a sobreposição de teste
/// (`trocar_a_sobreposicao_de_teste`) vale para as duas.
pub fn sobreposicao_do_replay() -> Option<Sobreposicao> {
    #[cfg(feature = "modo-teste")]
    if let Some(s) = crate::arch::sem_interrupcoes(|| SOBREPOSICAO_DE_TESTE.lock().clone()) {
        return Some(s);
    }
    crate::arch::sem_interrupcoes(|| DO_REPLAY.lock().clone())
}

/// Só para a suíte: o que a conferência lê no lugar da sobreposição do
/// journal ([`sobreposicao`] e [`sobreposicao_do_replay`]), ou nenhum.
#[cfg(feature = "modo-teste")]
static SOBREPOSICAO_DE_TESTE: Mutex<Option<Sobreposicao>> = Mutex::new(None);

/// Só para a suíte: põe `s` no lugar da sobreposição do journal — ou tira —
/// e devolve a de antes.
#[cfg(feature = "modo-teste")]
pub fn trocar_a_sobreposicao_de_teste(s: Option<Sobreposicao>) -> Option<Sobreposicao> {
    crate::arch::sem_interrupcoes(|| core::mem::replace(&mut *SOBREPOSICAO_DE_TESTE.lock(), s))
}

/// Reaplica uma entrada de um registro de operação.
pub(crate) fn reaplicar_entrada(e: &[u8]) -> Result<(), &'static str> {
    let campos = estado::ler_campos(e)?;
    let (t, resto) = campos.split_first().ok_or("entrada vazia")?;
    let t: [u8; 2] = (*t).try_into().map_err(|_| "tipo de entrada invalido")?;
    match (u16::from_le_bytes(t), resto) {
        (tipo::OPERACAO, [_nome, _recurso]) => Ok(()),
        (tipo::CHAVE_DO_TPM, [ponto]) => fixar(ponto_da_chave(ponto)?),
        (tipo::AGENTE_REGISTRADO, [linha]) => {
            let linha = texto(linha)?;
            let (k, nome, papel) = match sigilo::registro::ler_linha(linha) {
                Ok(Some(entrada)) => entrada,
                _ => return Err("linha de agente gravada que nao se le"),
            };
            crate::identidade::restaurar_agente(k, nome, papel);
            Ok(())
        }
        (tipo::AGENTE_REVOGADO, [k]) => {
            // Um agente que a imagem já não traz não é erro: a revogação
            // dele já vale.
            let _ = crate::identidade::revogar(&chave(k)?);
            Ok(())
        }
        (tipo::PAPEL_ATRIBUIDO, [nome, papel]) => {
            let _ = crate::identidade::atribuir(texto(nome)?, texto(papel)?);
            Ok(())
        }
        (tipo::POLITICA, [t]) => {
            let p = politica::arquivo::Politica::ler(texto(t)?)
                .map_err(|_| "a politica gravada nao vale")?;
            crate::autorizacao::restaurar_politica(p);
            Ok(())
        }
        (tipo::PESSOA_REGISTRADA | tipo::CREDENCIAL_ROTACIONADA, [linha]) => {
            let p = match sigilo::pessoas::ler_linha(texto(linha)?) {
                Ok(Some(p)) => p,
                _ => return Err("linha de pessoa gravada que nao se le"),
            };
            crate::pessoas::restaurar_pessoa(p);
            Ok(())
        }
        (tipo::PESSOA_REVOGADA, [id]) => {
            let id: [u8; 8] = (*id)
                .try_into()
                .map_err(|_| "identificador de pessoa invalido")?;
            let _ = crate::pessoas::revogar_pessoa(sigilo::pessoas::IdPessoa(id));
            Ok(())
        }
        (tipo::LAPIDE, [k, _assinatura]) => {
            crate::identidade::aplicar_lapide(&chave(k)?);
            Ok(())
        }
        (tipo::DISPOSITIVO_REGISTRADO, [linha]) => {
            crate::dispositivos::restaurar_linha(texto(linha)?)
        }
        (tipo::DISPOSITIVO_REVOGADO, [k]) => {
            crate::dispositivos::aplicar_lapide(&chave(k)?);
            Ok(())
        }
        (tipo::RELACAO_DESFEITA, [k, id]) => {
            let id: [u8; crate::dispositivos::TAM_ID] = (*id)
                .try_into()
                .map_err(|_| "identificador de relacao invalido")?;
            crate::dispositivos::aplicar_desfeita(&chave(k)?, &id);
            Ok(())
        }
        (tipo::MENSAGEM_CRIADA, [id, de, para, criada, expira, corpo]) => {
            crate::mensagens::restaurar(politica::mensagens::Gravada {
                id: u64_de(id)?,
                de: dono(de)?,
                para: dono(para)?,
                corpo,
                criada_ms: u64_de(criada)?,
                expira_ms: u64_de(expira)?,
            })
        }
        (tipo::MENSAGEM_ESTADO, [id, estado, versao]) => {
            let estado = match estado {
                [c] => politica::mensagens::Estado::de_codigo(*c),
                _ => None,
            }
            .ok_or("estado de mensagem invalido")?;
            crate::mensagens::aplicar(u64_de(id)?, estado, u64_de(versao)?)
        }
        (tipo::AUDITORIA_EVENTO, [r]) => {
            let (seq, evento) = politica::auditoria::decodificar(r)?;
            repor_lido_na_auditoria(politica::auditoria::Lido::novo(seq, evento))
        }
        (tipo::AUDITORIA_COMPACTADA, [primeira, ultima, elo]) => {
            let l = politica::auditoria::Lacuna {
                primeira: u64_de(primeira)?,
                ultima: u64_de(ultima)?,
                elo: chave(elo)?,
            };
            pular_na_auditoria(l)
        }
        (tipo::AUDITORIA_HISTORICA, [r]) => politica::auditoria::decodificar(r).map(|_| ()),
        (tipo::MENSAGEM_LAPIDE, [id, de, para, estado, versao]) => {
            let estado = match estado {
                [c] => politica::mensagens::Estado::de_codigo(*c),
                _ => None,
            }
            .ok_or("estado de mensagem invalido")?;
            crate::mensagens::restaurar_lapide(politica::mensagens::Lapide {
                id: u64_de(id)?,
                de: dono(de)?,
                para: dono(para)?,
                estado,
                versao: u64_de(versao)?,
            })
        }
        (tipo::MENSAGENS_PROXIMO, [n]) => crate::mensagens::fixar_proximo(u64_de(n)?),
        (tipo::CHAVE_CRIADA, [dono, nome, dominio, criada, semente]) => {
            let mut s: [u8; 32] = (*semente)
                .try_into()
                .map_err(|_| "semente de chave que nao tem 32 bytes")?;
            let r = crate::chaves::restaurar_viva(
                texto(dono)?,
                texto(nome)?,
                texto(dominio)?,
                u64_de(criada)?,
                s,
            );
            sigilo::zeroize::Zeroize::zeroize(&mut s);
            crate::arch::sem_interrupcoes(|| SELAGEM_LIDA.lock().antigas += 1);
            r
        }
        (
            tipo::CHAVE_SELADA,
            [
                dono,
                nome,
                dominio,
                criada,
                publica,
                geracao,
                unico,
                privado,
            ],
        ) => {
            let selado = ancora::cofre::Selado::de_partes(u64_de(geracao)?, unico, privado)
                .map_err(|e| e.motivo())?;
            crate::chaves::restaurar_selada(
                texto(dono)?,
                texto(nome)?,
                texto(dominio)?,
                u64_de(criada)?,
                chave(publica)?,
                selado,
            )
        }
        (tipo::SELAGEM_PENDENTE, [g]) => {
            let g = u64_de(g)?;
            crate::arch::sem_interrupcoes(|| SELAGEM_LIDA.lock().pendente = Some(g));
            Ok(())
        }
        (tipo::SELAGEM_CONFIRMADA, [g]) => {
            let g = u64_de(g)?;
            crate::arch::sem_interrupcoes(|| {
                let mut lida = SELAGEM_LIDA.lock();
                lida.confirmada = Some(g);
                if lida.pendente.is_some_and(|p| p <= g) {
                    lida.pendente = None;
                }
            });
            Ok(())
        }
        (tipo::LIMPEZA_PENDENTE, []) => {
            crate::arch::sem_interrupcoes(|| SELAGEM_LIDA.lock().limpeza = true);
            Ok(())
        }
        (tipo::LIMPEZA_FEITA, []) => {
            crate::arch::sem_interrupcoes(|| SELAGEM_LIDA.lock().limpeza = false);
            Ok(())
        }
        (tipo::CHAVE_MORTA, [dono, nome, estado, dominio, criada, publica]) => {
            let estado = match estado {
                [c] => crate::chaves::Estado::de_codigo(*c),
                _ => None,
            }
            .ok_or("estado de chave invalido")?;
            crate::chaves::restaurar_morta(
                texto(dono)?,
                texto(nome)?,
                estado,
                texto(dominio)?,
                u64_de(criada)?,
                chave(publica)?,
            )
        }
        (tipo::ARMAZEM_CONFIRMADO, [id, setores, do_diario, ancora, elo]) => {
            let c = crate::volume::Confirmado {
                geometria: ::armazem::registro::Volume {
                    id: (*id)
                        .try_into()
                        .map_err(|_| "id de volume que nao tem 16 bytes")?,
                    setores: u64_de(setores)?,
                    setores_do_diario: u64_de(do_diario)?,
                },
                ancora: u64_de(ancora)?,
                elo: chave(elo)?,
            };
            crate::arch::sem_interrupcoes(|| *ARMAZEM_LIDO.lock() = Some(c));
            Ok(())
        }
        // O formato em que o conteúdo do armazém morava neste journal: não
        // se escreve mais, e um journal que o tenha é de antes do volume.
        (tipo::ARQUIVO_GRAVADO | tipo::ARQUIVO_APAGADO | tipo::ARMAZEM_PROXIMO, _) => {
            Err("entrada do armazem no formato de antes do volume")
        }
        (tipo::ATUALIZACAO_ESTADO, [ativo, candidato, _motivo]) => {
            crate::slots::restaurar(ativo, candidato, None)
        }
        // Com as configurações aprovadas (R13-I4, §8.1).
        (tipo::ATUALIZACAO_ESTADO, [ativo, candidato, _motivo, configuracoes]) => {
            crate::slots::restaurar(ativo, candidato, Some(*configuracoes))
        }
        (tipo::AUDITORIA_LACUNA, [primeira, ultima, elo]) => {
            let l = politica::auditoria::Lacuna {
                primeira: u64_de(primeira)?,
                ultima: u64_de(ultima)?,
                elo: chave(elo)?,
            };
            crate::log_warn!(
                "persistencia",
                "a auditoria perdeu os registros {} a {} antes de grava-los",
                l.primeira,
                l.ultima
            );
            pular_na_auditoria(l)
        }
        _ => Err("entrada de registro desconhecida, ou com campos errados"),
    }
}

/// Só para a suíte: põe a persistência num estado, e devolve o anterior.
#[cfg(feature = "modo-teste")]
pub fn forcar_estado_de_teste(novo: Estado) -> Estado {
    com(|p| core::mem::replace(&mut p.estado, novo))
}

/// Só para a suíte: faz a próxima gravação falhar (com `true`), como se o
/// disco ou o TPM tivessem falhado no meio dela.
#[cfg(feature = "modo-teste")]
pub fn falhar_a_proxima_gravacao_de_teste(falhar: bool) {
    FALHAR_A_PROXIMA.store(falhar, Ordering::Release);
}

/// Só para a suíte: o valor do contador da âncora, lido do TPM agora.
#[cfg(feature = "modo-teste")]
pub fn ancora_no_tpm_de_teste() -> Result<u64, &'static str> {
    com_a_ancora(|a, t| a.ler(t, &mut Sorteio)).map_err(|e| e.motivo())
}

/// Só para a suíte: uma entrada de registro de operação, como o journal a
/// grava.
#[cfg(feature = "modo-teste")]
pub fn entrada_de_teste(t: u16, campos: &[&[u8]]) -> Vec<u8> {
    entrada(t, campos).unwrap_or_default()
}

/// Só para a suíte: reaplica um registro, como o boot.
#[cfg(feature = "modo-teste")]
pub fn reaplicar_de_teste(r: &diario::Registro) -> Result<(), &'static str> {
    reaplicar(r)
}

/// Só para a suíte: descarta as entradas anotadas e não gravadas.
#[cfg(feature = "modo-teste")]
pub fn esquecer_pendentes_de_teste() {
    for mut e in tirar_pendentes() {
        politica::sigiloso::zerar_bloco(&mut e);
    }
}

/// Só para a suíte: a senha da âncora, para a escuta do barramento
/// conferir que ela não passa.
#[cfg(feature = "modo-teste")]
pub fn senha_da_ancora_de_teste() -> Option<[u8; 32]> {
    segredos().map(|(_, senha)| senha)
}

#[cfg(feature = "modo-teste")]
static EK_TROCADA: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Só para a suíte: a próxima abertura encontra no journal outra EK
/// fixada que a do TPM — o journal levado para outra máquina.
#[cfg(feature = "modo-teste")]
pub fn trocar_a_ek_fixada_de_teste(trocar: bool) {
    EK_TROCADA.store(trocar, Ordering::Release);
}

/// Só para a suíte: o nascimento da âncora guardado no TPM.
#[cfg(feature = "modo-teste")]
pub fn nascimento_de_teste() -> Result<Option<u64>, &'static str> {
    com_a_ancora(|a, t| a.nascimento(t, INDICE_DO_NASCIMENTO, &mut Sorteio)).map_err(|e| e.motivo())
}

/// Só para a suíte: os bytes dos primeiros `setores` setores da partição de
/// estado, como estão no disco — cifrados.
#[cfg(feature = "modo-teste")]
pub fn bytes_do_journal_de_teste(setores: u64) -> Result<Vec<u8>, &'static str> {
    let mut meio = regiao_atual()?;
    let mut v = alloc::vec![0u8; setores as usize * 512];
    meio.ler(0, &mut v)?;
    Ok(v)
}

/// Só na suíte: a próxima compactação vê o contador do TPM num valor que
/// não é o da base.
#[cfg(feature = "modo-teste")]
static CONTADOR_TROCADO: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "modo-teste")]
pub fn trocar_o_contador_da_proxima_compactacao_de_teste(trocar: bool) {
    CONTADOR_TROCADO.store(trocar, Ordering::Release);
}

/// Só na suíte: o elo que a persistência guarda do último registro da
/// auditoria gravado.
#[cfg(feature = "modo-teste")]
pub fn elo_gravado_de_teste() -> [u8; 32] {
    crate::arch::sem_interrupcoes(|| *ELO_GRAVADO.lock())
}

#[cfg(feature = "modo-teste")]
pub fn auditoria_do_journal_de_teste() -> Result<Cadeia, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    let mut c = Cadeia::nova(crate::autorizacao::CAPACIDADE_DA_AUDITORIA);
    diario::percorrer(&mut meio, &chave, |r| repor_de_teste(&mut c, &r)).map_err(|e| match e {
        diario::Interrompido::Meio(m) | diario::Interrompido::Recusado { motivo: m, .. } => m,
    })?;
    Ok(c)
}

#[cfg(feature = "modo-teste")]
fn repor_de_teste(c: &mut Cadeia, r: &diario::Registro) -> Result<(), &'static str> {
    for e in entradas(r)? {
        let campos = estado::ler_campos(e)?;
        match campos.as_slice() {
            [t, ev] if *t == tipo::AUDITORIA_EVENTO.to_le_bytes() => {
                let (seq, evento) = politica::auditoria::decodificar(ev)?;
                c.repor(seq, evento)?;
            }
            [t, primeira, ultima, elo]
                if *t == tipo::AUDITORIA_LACUNA.to_le_bytes()
                    || *t == tipo::AUDITORIA_COMPACTADA.to_le_bytes() =>
            {
                c.pular(politica::auditoria::Lacuna {
                    primeira: u64_de(primeira)?,
                    ultima: u64_de(ultima)?,
                    elo: chave(elo)?,
                })?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Só para a suíte: o que o journal tem da auditoria — um registro, com o
/// número e o evento, ou uma lacuna, com o primeiro e o último que ela
/// pula, ou a marca da base de uma compactação, com o primeiro e o último
/// que ela deixa de fora.
#[cfg(feature = "modo-teste")]
pub enum AuditoriaNoJournal {
    Registro(u64, politica::auditoria::Evento),
    Lacuna(u64, u64),
    Compactada(u64, u64),
}

/// Só para a suíte: a auditoria do journal, na ordem em que está no disco,
/// entregue a `f` um item de cada vez — sem guardar o journal no heap, que
/// não o comporta inteiro.
#[cfg(feature = "modo-teste")]
pub fn percorrer_a_auditoria_de_teste(
    mut f: impl FnMut(AuditoriaNoJournal),
) -> Result<(), &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    diario::percorrer(&mut meio, &chave, |r| {
        for e in entradas(&r)? {
            let campos = estado::ler_campos(e)?;
            match campos.as_slice() {
                [t, ev] if *t == tipo::AUDITORIA_EVENTO.to_le_bytes() => {
                    let (seq, evento) = politica::auditoria::decodificar(ev)?;
                    f(AuditoriaNoJournal::Registro(seq, evento));
                }
                [t, primeira, ultima, _] if *t == tipo::AUDITORIA_LACUNA.to_le_bytes() => {
                    f(AuditoriaNoJournal::Lacuna(
                        u64_de(primeira)?,
                        u64_de(ultima)?,
                    ));
                }
                [t, primeira, ultima, _] if *t == tipo::AUDITORIA_COMPACTADA.to_le_bytes() => {
                    f(AuditoriaNoJournal::Compactada(
                        u64_de(primeira)?,
                        u64_de(ultima)?,
                    ));
                }
                _ => {}
            }
        }
        Ok::<(), &'static str>(())
    })
    .map(|_| ())
    .map_err(|e| match e {
        diario::Interrompido::Meio(m) | diario::Interrompido::Recusado { motivo: m, .. } => m,
    })
}

/// Só para a suíte: a marca da base de uma compactação — a primeira e a
/// última sequência que ela deixa de fora, e o elo de onde a cadeia
/// continua.
#[cfg(feature = "modo-teste")]
pub type MarcaDaBase = (u64, u64, [u8; 32]);

/// Só para a suíte: a marca da base de uma compactação na região atual do
/// journal, se a região tem uma.
#[cfg(feature = "modo-teste")]
pub fn marca_da_base_de_teste() -> Result<Option<MarcaDaBase>, &'static str> {
    let (segredo, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    let mut marca = None;
    diario::percorrer(&mut meio, &segredo, |r| {
        for e in entradas(&r)? {
            let campos = estado::ler_campos(e)?;
            if let [t, primeira, ultima, elo] = campos.as_slice()
                && *t == tipo::AUDITORIA_COMPACTADA.to_le_bytes()
                && marca.is_none()
            {
                marca = Some((u64_de(primeira)?, u64_de(ultima)?, chave(elo)?));
            }
        }
        Ok::<(), &'static str>(())
    })
    .map_err(|e| match e {
        diario::Interrompido::Meio(m) | diario::Interrompido::Recusado { motivo: m, .. } => m,
    })?;
    Ok(marca)
}

/// A região em que o journal mora, para ler.
#[cfg(feature = "modo-teste")]
fn regiao_atual() -> Result<Particao, &'static str> {
    let [a, b] = regioes()?;
    Ok(if com(|p| p.regiao) == 0 { a } else { b })
}

/// Só para a suíte: encolhe as regiões a `setores` (com `None`, o tamanho
/// inteiro). Vale para a região que a próxima compactação criar; a de
/// agora fica com o tamanho com que foi aberta.
#[cfg(feature = "modo-teste")]
pub fn fixar_limite_de_teste(setores: Option<u64>) {
    LIMITE_DE_TESTE.store(setores.unwrap_or(0), Ordering::Release);
}

/// Só para a suíte: reaplica a região atual inteira, como o boot — e, como
/// o boot, abre no cofre cada chave selada reposta, na geração de agora.
#[cfg(feature = "modo-teste")]
pub fn reaplicar_regiao_de_teste() -> Result<u64, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    let p = diario::percorrer(&mut meio, &chave, |r| reaplicar(&r)).map_err(|e| match e {
        diario::Interrompido::Meio(m) | diario::Interrompido::Recusado { motivo: m, .. } => m,
    })?;
    for mut e in tirar_pendentes() {
        politica::sigiloso::zerar_bloco(&mut e);
    }
    abrir_as_seladas(geracao_da_selagem()?)?;
    Ok(p.quantos)
}

/// Só para a suíte: as chaves vivas fechadas e abertas de novo pelo cofre,
/// na geração de agora, como o boot as abre. Devolve quantas abriu.
#[cfg(feature = "modo-teste")]
pub fn reabrir_as_chaves_de_teste() -> Result<usize, &'static str> {
    em_ordem(|| {
        crate::chaves::fechar_as_vivas_de_teste();
        abrir_as_seladas(geracao_da_selagem()?)
    })
}

/// Só para a suíte: troca o nome do primário do boot — o que cada operação
/// do cofre confere ao recriá-lo —, e devolve o de antes: um outro faz o
/// TPM de agora parecer limpo, ou trocado, no meio do caminho.
#[cfg(feature = "modo-teste")]
pub fn trocar_o_primario_de_teste(nome: [u8; 34]) -> Result<[u8; 34], &'static str> {
    com(|p| {
        p.aberta
            .as_mut()
            .and_then(|a| a.selagem.as_mut())
            .map(|s| core::mem::replace(&mut s.primario, nome))
    })
    .ok_or("o cofre nao esta aberto")
}

/// Só para a suíte: quanto custa cada operação do cofre, somada em
/// `vezes`: recriar o primário, selar uma semente e abrir o selado — o
/// `TPM2_Load`, o `TPM2_PolicyNV` e o `TPM2_Unseal`. Os milissegundos de
/// cada uma, nessa ordem.
#[cfg(feature = "modo-teste")]
pub fn medir_o_cofre_de_teste(vezes: u32) -> Result<[u64; 3], &'static str> {
    let semente = [0x5E; 32];
    let valor = geracao_da_selagem()?;
    let t0 = crate::tempo::uptime_ms();
    for _ in 0..vezes {
        drop(abrir_o_cofre().map_err(|e| e.motivo())?);
    }
    let t1 = crate::tempo::uptime_ms();
    let mut cofre = abrir_o_cofre().map_err(|e| e.motivo())?;
    let mut selado = None;
    for _ in 0..vezes {
        let s = com_o_cofre(&mut cofre, |a, c, g, t| {
            a.selar(t, c, g, valor, &semente, &mut Sorteio)
        })
        .map_err(|e| e.motivo())?;
        selado = Some(s);
    }
    let t2 = crate::tempo::uptime_ms();
    let selado = selado.ok_or("nenhuma selagem medida")?;
    for _ in 0..vezes {
        let aberta = com_o_cofre(&mut cofre, |a, c, g, t| {
            a.abrir(t, c, g, &selado, &mut Sorteio)
        })
        .map_err(|e| e.motivo())?;
        if aberta.como_bytes() != &semente {
            return Err("a semente medida nao voltou igual");
        }
    }
    let t3 = crate::tempo::uptime_ms();
    drop(cofre);
    Ok([t1 - t0, t2 - t1, t3 - t2])
}

/// Só para a suíte: a geração em que as chaves vivas estão seladas.
#[cfg(feature = "modo-teste")]
pub fn geracao_da_selagem_de_teste() -> Result<u64, &'static str> {
    geracao_da_selagem()
}

/// Só para a suíte: o valor do índice de geração, lido do TPM agora.
#[cfg(feature = "modo-teste")]
pub fn geracao_no_tpm_de_teste() -> Result<u64, &'static str> {
    com_a_geracao(|a, g, t| a.ler_geracao(t, g, &mut Sorteio)).map_err(|e| e.motivo())
}

/// Só para a suíte: abre no cofre um objeto selado avulso — o de uma cópia
/// antiga do disco, digamos —, como o boot o abriria agora.
#[cfg(feature = "modo-teste")]
pub fn abrir_selado_de_teste(
    selado: &ancora::cofre::Selado,
) -> Result<ancora::cofre::Semente, ancora::Erro> {
    let mut cofre = abrir_o_cofre()?;
    com_o_cofre(&mut cofre, |a, c, g, t| {
        a.abrir(t, c, g, selado, &mut Sorteio)
    })
}

/// Só para a suíte: a migração das chaves do formato de antes do cofre
/// repostas na tabela, como o boot a faz — a selagem, o registro, a
/// compactação e a limpeza.
#[cfg(feature = "modo-teste")]
pub fn migrar_de_teste() -> Result<(), &'static str> {
    em_ordem(|| {
        migrar(
            SelagemLida {
                antigas: 1,
                ..SelagemLida::default()
            },
            false,
        )
        .map_err(|e| e.motivo())
    })
}

/// Só para a suíte: a região atual e onde a escrita dela está — o começo,
/// na partição, e quantos setores estão escritos.
#[cfg(feature = "modo-teste")]
pub fn extensao_do_journal_de_teste() -> Result<(u64, u64), &'static str> {
    let janela = janela()?;
    let atual = regiao_atual()?;
    let usados = com(|p| p.aberta.as_ref().map(|a| a.escritor.ocupacao().0))
        .ok_or("a persistencia nao esta aberta")?;
    Ok((atual.primeiro - janela.primeiro, usados))
}

/// Só para a suíte: os setores `[inicio, inicio + n)` da partição de
/// estado, crus, como estão no disco.
#[cfg(feature = "modo-teste")]
pub fn setores_crus_de_teste(inicio: u64, n: u64) -> Result<Vec<u8>, &'static str> {
    let mut janela = janela()?;
    let mut v = alloc::vec![0u8; n as usize * diario::TAM_SETOR];
    janela.ler(inicio, &mut v)?;
    Ok(v)
}

/// Só para a suíte: quantos setores a partição de estado tem.
#[cfg(feature = "modo-teste")]
pub fn setores_do_estado_de_teste() -> Result<u64, &'static str> {
    Ok(janela()?.setores)
}

/// Só para a suíte: a persistência fechada — a âncora fora do TPM, com a
/// EK e a sessão —, como antes de o boot abri-la, que é quando o selo da
/// identidade fala com o TPM. Quem chama a reabre com [`abrir`], de volta
/// à imagem, como o boot.
#[cfg(feature = "modo-teste")]
pub fn fechar_de_teste() {
    if let Some(velha) = com(|p| p.aberta.take()) {
        crate::tpm::com_o_tpm(|t| velha.ancora.encerrar(t));
    }
    com(|p| p.estado = Estado::Fechada);
}

/// Só para a suíte: o que a abertura decide sem a identidade do Duke, com
/// o disco de agora.
#[cfg(feature = "modo-teste")]
pub fn sem_identidade_de_teste() -> Result<Estado, &'static str> {
    sem_identidade()
}

/// Só para a suíte: reaplica só os primeiros `k` registros da região atual
/// — o que um boot reporia se o journal acabasse logo depois do registro
/// `k`, numa queda. Devolve quantos reaplicou.
#[cfg(feature = "modo-teste")]
pub fn reaplicar_prefixo_de_teste(k: u64) -> Result<u64, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    let mut feitos = 0u64;
    let r = diario::percorrer(&mut meio, &chave, |r| {
        if feitos >= k {
            return Err(None);
        }
        reaplicar(&r).map_err(Some)?;
        feitos += 1;
        Ok(())
    });
    for mut e in tirar_pendentes() {
        politica::sigiloso::zerar_bloco(&mut e);
    }
    match r {
        Ok(_) | Err(diario::Interrompido::Recusado { motivo: None, .. }) => Ok(feitos),
        Err(diario::Interrompido::Recusado {
            motivo: Some(m), ..
        })
        | Err(diario::Interrompido::Meio(m)) => Err(m),
    }
}

/// Só para a suíte: a região atual percorrida com um byte trocado no setor
/// `alvo`, como um disco que estragou ali. Nada é reaplicado; devolve o
/// percurso — quantos registros abriram, e onde parou.
#[cfg(feature = "modo-teste")]
pub fn percorrer_estragado_de_teste(alvo: u64) -> Result<diario::Percorrido, &'static str> {
    struct Estragado {
        dentro: Particao,
        alvo: u64,
    }
    impl Meio for Estragado {
        fn setores(&self) -> u64 {
            self.dentro.setores()
        }
        fn ler(&mut self, setor: u64, destino: &mut [u8]) -> Result<(), &'static str> {
            self.dentro.ler(setor, destino)?;
            let fim = setor + (destino.len() / diario::TAM_SETOR) as u64;
            if (setor..fim).contains(&self.alvo) {
                let i = (self.alvo - setor) as usize * diario::TAM_SETOR + 100;
                destino[i] ^= 0x5A;
            }
            Ok(())
        }
        fn escrever(&mut self, _: u64, _: &[u8]) -> Result<(), &'static str> {
            Err("so leitura")
        }
        fn descarregar(&mut self) -> Result<(), &'static str> {
            Err("so leitura")
        }
    }
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = Estragado {
        dentro: regiao_atual()?,
        alvo,
    };
    diario::percorrer(&mut meio, &chave, |_| Ok::<(), ()>(())).map_err(|_| "a regiao nao se le")
}

/// Só para a suíte: a região atual percorrida, sem reaplicar nada.
#[cfg(feature = "modo-teste")]
pub fn percorrida_atual_de_teste() -> Result<diario::Percorrido, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    diario::percorrer(&mut meio, &chave, |_| Ok::<(), ()>(())).map_err(|_| "a regiao nao se le")
}

/// Só para a suíte: a região `i` percorrida, sem reaplicar nada.
#[cfg(feature = "modo-teste")]
pub fn percorrida_de_teste(i: usize) -> Result<diario::Percorrido, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let [a, b] = regioes()?;
    let mut meio = if i == 0 { a } else { b };
    diario::percorrer(&mut meio, &chave, |_| Ok::<(), ()>(())).map_err(|_| "a regiao nao se le")
}

/// Só para a suíte: compacta agora, como o coletor compactaria.
#[cfg(feature = "modo-teste")]
pub fn compactar_de_teste() -> Result<(), &'static str> {
    em_ordem(compactar)
}

/// Só para a suíte: a compactação escreve a base na ordem de antes da
/// C-COMPACTA-ORDEM — o estado da atualização no fim, sem a marca —, como
/// a base que uma versão de antes deixou.
#[cfg(feature = "modo-teste")]
static NA_ORDEM_DE_ANTES: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Só para a suíte: compacta como uma versão de antes da C-COMPACTA-ORDEM
/// ([`NA_ORDEM_DE_ANTES`]).
#[cfg(feature = "modo-teste")]
pub fn compactar_na_ordem_de_antes_de_teste() -> Result<(), &'static str> {
    NA_ORDEM_DE_ANTES.store(true, Ordering::Release);
    let r = compactar_de_teste();
    NA_ORDEM_DE_ANTES.store(false, Ordering::Release);
    r
}

/// Só para a suíte: a próxima compactação vê a segunda leitura do journal
/// com um registro a menos que a primeira (1), ou as duas com um a menos que
/// o gravado (2), como um disco que devolve outra coisa numa leitura (a
/// revisão adversarial da C-COMPACTA-ORDEM, A2).
#[cfg(feature = "modo-teste")]
static DIVERGIR: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Só para a suíte: compacta com as duas leituras diferentes ([`DIVERGIR`])
/// — ou, `as_duas`, com as duas iguais e um registro a menos que o gravado.
#[cfg(feature = "modo-teste")]
pub fn compactar_com_as_leituras_diferentes_de_teste(as_duas: bool) -> Result<(), &'static str> {
    DIVERGIR.store(if as_duas { 2 } else { 1 }, Ordering::Release);
    let r = compactar_de_teste();
    DIVERGIR.store(0, Ordering::Release);
    r
}

/// Só para a suíte: pausa ou solta a compactação do coletor.
#[cfg(feature = "modo-teste")]
pub fn pausar_a_compactacao_de_teste(pausada: bool) {
    COMPACTACAO_PAUSADA.store(pausada, Ordering::Release);
}

/// Só na suíte: se o boot ou o coletor compactariam agora.
#[cfg(feature = "modo-teste")]
pub fn precisa_compactar_de_teste() -> bool {
    precisa_compactar()
}

/// Só na suíte: os setores da base da última compactação desde a abertura,
/// e o crescimento do journal depois dela que faz a próxima adiantar.
#[cfg(feature = "modo-teste")]
pub fn base_e_ganho_de_teste() -> Option<(u64, u64)> {
    com(|p| {
        let a = p.aberta.as_ref()?;
        let base = a.base?;
        Some((base, ganho_que_adianta(base, a.escritor.ocupacao().1)))
    })
}

/// Só na suíte: o termo do ganho de `precisa_compactar`, com os números
/// que o caso escolhe.
#[cfg(feature = "modo-teste")]
pub fn adianta_de_teste(usados: u64, base: Option<u64>, total: u64) -> bool {
    adianta(usados, base, total)
}

/// Só para a suíte: esquece a base que não coube, para o coletor tentar de
/// novo já.
#[cfg(feature = "modo-teste")]
pub fn esquecer_o_que_nao_coube_de_teste() {
    NAO_COUBE_EM.store(u64::MAX, Ordering::Release);
}

/// Só na suíte: a medida da última morte de chave — os milissegundos da
/// selagem das vivas para a geração seguinte ([`selar_para_a_proxima`]),
/// quantas vivas ela selou, e a distância, em registros da auditoria, da
/// execução à cabeça da cadeia quando a gravação copiou o anel
/// ([`gravar_sozinho`]): com o anel de
/// [`crate::autorizacao::CAPACIDADE_DA_AUDITORIA`], a execução se perde
/// quando ela chega a ele.
#[cfg(feature = "modo-teste")]
static MEDIDA_DA_MORTE: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Só na suíte: o que roda no fim da selagem das vivas de uma morte de
/// chave — o fim da janela em que o TPM sela, e o coletor não grava. É onde
/// um caso põe a enxurrada de registros da auditoria "no meio" da morte.
#[cfg(feature = "modo-teste")]
static NO_FIM_DA_SELAGEM: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: ver [`MEDIDA_DA_MORTE`] — `[selagem em ms, vivas
/// seladas, distância da execução no anel]`. A distância é a da última
/// gravação com uma execução.
#[cfg(feature = "modo-teste")]
pub fn medida_da_morte_de_teste() -> [u64; 3] {
    MEDIDA_DA_MORTE
        .each_ref()
        .map(|a| a.load(Ordering::Acquire))
}

/// Só na suíte: o que roda logo depois de a execução de uma operação ser
/// registrada, antes de a gravação copiar o anel — a janela do I1 do
/// adversário da AUD-JUNTO-2, que a fotografia no anexo fecha (ver
/// [`FotografiaNaExecucao`]): uma enxurrada aqui é a preempção do fio com a
/// ordem, feita de propósito.
#[cfg(feature = "modo-teste")]
static DEPOIS_DA_EXECUCAO: Mutex<Option<fn()>> = Mutex::new(None);

/// Só para a suíte: põe (ou tira) o que roda logo depois da execução — ver
/// [`DEPOIS_DA_EXECUCAO`].
#[cfg(feature = "modo-teste")]
pub fn depois_da_execucao_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *DEPOIS_DA_EXECUCAO.lock() = f);
}

/// Roda o que a suíte pôs logo depois da execução.
#[cfg(feature = "modo-teste")]
fn rodar_o_gancho_depois_da_execucao() {
    if let Some(f) = crate::arch::sem_interrupcoes(|| *DEPOIS_DA_EXECUCAO.lock()) {
        f();
    }
}

/// Só para a suíte: põe (ou tira) o que roda no fim da selagem — ver
/// [`NO_FIM_DA_SELAGEM`].
#[cfg(feature = "modo-teste")]
pub fn no_fim_da_selagem_de_teste(f: Option<fn()>) {
    crate::arch::sem_interrupcoes(|| *NO_FIM_DA_SELAGEM.lock() = f);
}

/// Roda o que a suíte pôs no fim da selagem — ver [`NO_FIM_DA_SELAGEM`].
#[cfg(feature = "modo-teste")]
fn rodar_o_gancho_do_fim_da_selagem() {
    if let Some(f) = crate::arch::sem_interrupcoes(|| *NO_FIM_DA_SELAGEM.lock()) {
        f();
    }
}

/// Os pontos em que a suíte faz a montagem de uma operação falhar: o
/// marcador e as entradas dela, o conteúdo do registro, e a lápide.
pub const PONTO_DAS_ENTRADAS: u64 = 1;
pub const PONTO_DO_CONTEUDO: u64 = 2;
/// A lápide de uma chave morta, montada por quem chama antes de entregá-la à
/// gravação — ver [`falhou_a_montagem_da_operacao`].
pub const PONTO_DA_LAPIDE: u64 = 3;

/// Só na suíte: o ponto da montagem que falha na próxima vez, ou zero. Uma
/// entrada de mais de 64 KiB é o que faria a montagem falhar de verdade, e
/// nenhum caminho de hoje a produz: sem o gancho, o caminho de
/// [`falhou_antes_da_gravacao`] por uma falha da montagem não se alcança.
#[cfg(feature = "modo-teste")]
static FALHA_NA_MONTAGEM: AtomicU64 = AtomicU64::new(0);

/// Só para a suíte: a próxima montagem no `ponto` — [`PONTO_DAS_ENTRADAS`],
/// o marcador de uma operação, ou [`PONTO_DO_CONTEUDO`], o conteúdo do
/// registro, já com a selagem feita — falha, uma vez.
#[cfg(feature = "modo-teste")]
pub fn falhar_a_proxima_montagem_de_teste(ponto: u64) {
    FALHA_NA_MONTAGEM.store(ponto, Ordering::Release);
}

/// Só para a suíte: desarma [`falhar_a_proxima_montagem_de_teste`]; devolve
/// se ainda estava armado — a montagem não chegou ao ponto.
#[cfg(feature = "modo-teste")]
pub fn desarmar_a_falha_na_montagem_de_teste() -> bool {
    FALHA_NA_MONTAGEM.swap(0, Ordering::AcqRel) != 0
}

/// Só para a suíte: quantas entradas esperam na fila dos pendentes — o que
/// o próximo registro das mensagens, ou de uma operação, levaria.
#[cfg(feature = "modo-teste")]
pub fn pendentes_de_teste() -> usize {
    crate::arch::sem_interrupcoes(|| PENDENTES.lock().len())
}

/// Só para a suíte: esvazia a fila dos pendentes — o fim de um caso que a
/// anotou de propósito.
#[cfg(feature = "modo-teste")]
pub fn esvaziar_pendentes_de_teste() {
    for mut e in tirar_pendentes() {
        politica::sigiloso::zerar_bloco(&mut e);
    }
}

/// Só na suíte: a montagem no `ponto` falha, se ele é o armado — uma vez.
#[cfg(feature = "modo-teste")]
fn falha_de_montagem_de_teste(ponto: u64) -> Result<(), &'static str> {
    FALHA_NA_MONTAGEM
        .compare_exchange(ponto, 0, Ordering::AcqRel, Ordering::Acquire)
        .map_or(Ok(()), |_| Err("falha de montagem armada pela suite"))
}

/// Fora da suíte, a montagem não falha por gancho.
#[cfg(not(feature = "modo-teste"))]
#[inline(always)]
fn falha_de_montagem_de_teste(_ponto: u64) -> Result<(), &'static str> {
    Ok(())
}

/// Só para a suíte: grava um registro de `tipo` com `dados`, exigindo a
/// `execucao` nele, pelo caminho de toda gravação — com as recusas dele.
#[cfg(feature = "modo-teste")]
pub fn gravar_de_teste(tipo: u16, dados: &[u8], execucao: u64) -> Result<(), &'static str> {
    gravar_com_a_execucao(tipo, dados, execucao)
}

/// Só para a suíte: as entradas de um registro, como o boot as lê.
#[cfg(feature = "modo-teste")]
pub fn entradas_de_teste(r: &diario::Registro) -> Result<Vec<&[u8]>, &'static str> {
    entradas(r)
}

/// Só para a suíte: os registros do journal como estão no disco agora —
/// todos, mas o conteúdo só dos últimos [`CONTEUDOS_DE_TESTE`]: o journal
/// da suíte passa do heap do kernel. Os que fixam a EK — a abertura, os de
/// boot, o fecho de uma base — ficam com o conteúdo, que é pequeno.
#[cfg(feature = "modo-teste")]
pub fn ler_de_teste() -> Result<Vec<diario::Registro>, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    let mut v: Vec<diario::Registro> = Vec::new();
    diario::percorrer(&mut meio, &chave, |r| {
        if let Some(velho) = v
            .len()
            .checked_sub(CONTEUDOS_DE_TESTE)
            .and_then(|i| v.get_mut(i))
            .filter(|r| !matches!(r.tipo, tipo::ABERTURA | tipo::BOOT | tipo::BASE_FIM))
        {
            politica::sigiloso::zerar_bloco(&mut velho.conteudo);
            velho.conteudo = Vec::new();
        }
        v.push(r);
        Ok::<(), ()>(())
    })
    .map_err(|_| "o journal nao se le")?;
    Ok(v)
}

/// Quantos registros, do fim, [`ler_de_teste`] devolve com o conteúdo.
#[cfg(feature = "modo-teste")]
pub const CONTEUDOS_DE_TESTE: usize = 12;

/// Só para a suíte: se algum registro da região atual, decifrado, cumpre
/// `f` — a região inteira, um registro de cada vez, sem guardar os
/// conteúdos: o que [`ler_de_teste`] não devolve inteiro.
#[cfg(feature = "modo-teste")]
pub fn algum_registro_de_teste(
    mut f: impl FnMut(&diario::Registro) -> bool,
) -> Result<bool, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let mut meio = regiao_atual()?;
    let mut achou = false;
    diario::percorrer(&mut meio, &chave, |r| {
        achou |= f(&r);
        Ok::<(), ()>(())
    })
    .map_err(|_| "o journal nao se le")?;
    Ok(achou)
}

/// Só para a suíte: [`algum_registro_de_teste`] na região `i` — a atual ou
/// a outra, inteira até onde ela se lê.
#[cfg(feature = "modo-teste")]
pub fn algum_registro_na_regiao_de_teste(
    i: usize,
    mut f: impl FnMut(&diario::Registro) -> bool,
) -> Result<bool, &'static str> {
    let (chave, _) = segredos().ok_or("sem a chave do Duke")?;
    let [a, b] = regioes()?;
    let mut meio = if i == 0 { a } else { b };
    let mut achou = false;
    let _ = diario::percorrer(&mut meio, &chave, |r| {
        achou |= f(&r);
        Ok::<(), ()>(())
    });
    Ok(achou)
}

/// Destrava as trancas da persistência à força, para uso exclusivo do
/// caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe {
        PERSISTENCIA.force_unlock();
        PENDENTES.force_unlock();
        REPOSTA.force_unlock();
        ELO_GRAVADO.force_unlock();
        ARMAZEM_LIDO.force_unlock();
        SELAGEM_LIDA.force_unlock();
        NA_EXECUCAO.force_unlock();
        SOBREPOSICAO.force_unlock();
        DO_REPLAY.force_unlock();
    }
    NA_EXECUCAO_DE.store(0, Ordering::Release);
    DONO_DA_ORDEM.store(0, Ordering::Release);
}
