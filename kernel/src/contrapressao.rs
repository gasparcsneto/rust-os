//! A contrapressão das chamadas de sistema dos processos (a AUD-INUNDA).
//!
//! # O problema
//!
//! As chamadas de sistema que o gate decide — abrir um arquivo
//! (`fs.open`), executar um programa (`process.exec`), bifurcar
//! (`process.fork`), prender-se ao pseudo-terminal (`terminal.attach`),
//! escutar um nome do sistema (`system.listen`) e pedir o foco
//! (`surface.focus`) — são decididas no núcleo do próprio processo, fora do
//! executor e fora da taxa do papel, e cada uma grava um registro na
//! auditoria. Um processo que as pedia o mais depressa que podia punha
//! perto de 1 430 registros por segundo no anel (medido no lote
//! AUD-JUNTO-2, com fios em três núcleos), mais que o anel inteiro numa
//! operação que segura a ordem das gravações: os registros dos **outros**
//! principais saíam do anel antes do journal (a lacuna, contada em
//! `AUDITORIA_PERDIDA`).
//!
//! # A vez
//!
//! Antes de decidir, a chamada pede a **vez** ([`vez_da_chamada`]): sem
//! trava nenhuma na mão, antes de tudo o que ela muda. Com a vez, ela segue
//! e o gate decide como sempre; sem ela, o fio dorme
//! ([`crate::fios::adormecer_e_reexecutar`]) até o instante em que a vez
//! volta, e a chamada roda de novo — pergunta a vez de novo, e, com ela,
//! passa pelo gate inteiro, com a política, a contenção e a autoridade de
//! então. Nada é decidido, gravado nem recusado por volume: quem espera não
//! ouve `NEGADO`, ouve a resposta da chamada, mais tarde.
//!
//! # As camadas
//!
//! A vez é uma ficha de cada um de três baldes ([`politica::taxa::Balde`]),
//! ou de nenhum — consultados todos antes, e só gastos se os três a têm: a
//! enxurrada de um processo que não tem a dele não gasta a do titular nem a
//! de todos.
//!
//! - **O processo** ([`POR_PROCESSO`]): o fio, pelo identificador — um
//!   processo, um fio.
//! - **O titular** ([`POR_TITULAR`]): a identidade de quem lançou o
//!   processo — [`crate::fios::IdentidadeDaCota`], a mesma da cota de
//!   processos (a COTA-SOMA): o agente pela chave, em todas as sessões
//!   dele; a pessoa pelo identificador, em todos os logins; o outro
//!   dispositivo pela relação; e quem não tem outra identidade, pela
//!   autoridade. Vários processos, ou várias sessões, do mesmo titular
//!   gastam do mesmo balde: bifurcar não dá uma rajada nova ao titular. O
//!   ritmo e a rajada dele são a parte dele em três quartos do balde de
//!   todos, dividida pelos titulares que pedem agora, até [`POR_TITULAR`]
//!   ([`parte_do_titular`]): os que inundam juntos não esgotam o balde de
//!   todos, e quem chega pede sem esperar a vez deles.
//! - **O todo** ([`NO_TODO`]): todas as chamadas de todos os processos.
//!
//! E, acima das três, **a marca do anel**: com o atraso do caminho da
//! auditoria no [`crate::oleoduto::TETO`] — o journal três quartos de anel
//! atrás da cabeça —, toda chamada espera, como os pedidos de dados com
//! `wait` ([`crate::oleoduto::no_teto`]). É a garantia de que o anel não
//! transborda pelas chamadas de sistema, seja qual for o ritmo do journal:
//! uma operação que segura a ordem das gravações por segundos — a selagem
//! de muitas chaves num TPM lento — segura o coletor, o atraso sobe, e as
//! chamadas param na marca até o journal andar. A quarta parte do anel
//! acima do teto fica para quem não espera.
//!
//! # Quem não espera
//!
//! A isenção é de **espera**, nunca de decisão: quem não espera passa pelo
//! gate e vai para a auditoria como todos. Uma lista fechada:
//!
//! - o **kernel** — um fio do kernel ([`crate::autorizacao::Programa::Kernel`])
//!   não faz chamada de sistema; o coletor, que grava a auditoria no
//!   journal, é um deles, e nunca passa por aqui;
//! - os **serviços essenciais** do sistema reconhecidos
//!   ([`crate::fios::ServicoEssencial`]: o servidor de janelas e o
//!   Terminal), pela imagem que o kernel carregou e guardou, com a
//!   autoridade do sistema — e não qualquer processo do titular `sistema`:
//!   outro programa do sistema espera como os outros.
//!
//! # Quem espera não segura nada
//!
//! A vez é pedida antes de a chamada decidir, e o fio dorme na volta da
//! chamada, nos pontos seguros do backend (ver
//! [`crate::fios::terminar_se_pedido`]): nenhuma trava do kernel, nem a
//! ordem das gravações, nem a vez da hora. Na suíte, cada espera o confere
//! (`ordem_das_travas::nada_na_mao`, que só a suíte compila). O coletor — que leva a
//! auditoria ao journal e faz o atraso baixar — e a gravação de quem tem a
//! ordem nunca esperam por quem dorme aqui.
//!
//! # As recusas de quem não tem papel (a C-PEDIR)
//!
//! O pedido nativo de um processo (o PEDIR, que o executor atende) não pede
//! a vez: o executor não espera por um processo. Mas o processo que ficou
//! sem papel — a pessoa que saiu, o agente revogado, com o processo ainda
//! vivo — não tem a taxa do papel, e cada pedido dele era recusado **e
//! gravado**, sem limite. A decisão C-PEDIR (b), de 14/12/2026, põe essas
//! recusas sob os mesmos três baldes ([`teto_sem_papel`]): com a vez, a
//! recusa se grava; sem ela, é a mesma recusa, contada, e a próxima que se
//! grava leva a soma da série. Nada espera, nada é recusado por volume, e
//! nenhum processo é encerrado por isso.
//!
//! # Não é autoridade
//!
//! Este módulo não decide nada sobre ninguém: não lê a política, não
//! recusa, não grava. Diz se a chamada tem a vez agora, e por quanto tempo
//! esperar se não tem; e, de uma recusa que o gate já decidiu, se ela se
//! grava sozinha ou entra na soma da série. As contas ([`contas`]) vão ao `security.metrics`
//! (`budget.syscall_waits`), e a espera não vai à auditoria: ela não é uma
//! decisão, e um registro por espera seria a enxurrada que ela segura.

use core::sync::atomic::{AtomicU64, Ordering};

use politica::arquivo::Taxa;
use politica::taxa::Balde;

use crate::autorizacao::Programa;
use crate::fios::IdentidadeDaCota;
use crate::trava::Mutex;

/// A taxa de cada processo: a rajada e, depois, tantas por segundo — medida
/// nos casos `inunda:`, que a dizem no log: um programa abre os arquivos
/// dele, executa e bifurca algumas vezes no começo, e a rajada os cobre com
/// folga.
pub const POR_PROCESSO: Taxa = Taxa {
    por_segundo: 32,
    rajada: 64,
};

/// A taxa de cada titular, somados todos os processos e todas as sessões
/// dele, quando ele é o único que gasta: o dobro da de um processo — dois
/// processos dele no limite cada um já a esgotam. Com outros gastando ao
/// mesmo tempo, o ritmo é a parte dele ([`parte_do_titular`]); a rajada,
/// esta.
pub const POR_TITULAR: Taxa = Taxa {
    por_segundo: 64,
    rajada: 128,
};

/// A taxa de todos os processos juntos. Os titulares que gastam dividem
/// três quartos dela ([`parte_do_titular`]); a quarta parte é de quem
/// chega, e o balde de todos é o teto de defesa — com as partes, ele não
/// segura ninguém senão no instante em que muitos começam juntos. A rajada
/// fica abaixo do [`crate::oleoduto::PARTILHA`] — uma rajada inteira não
/// leva o caminho à partilha dos pedidos de dados — e o ritmo, bem abaixo
/// do que o journal leva por segundo (medido nos casos `inunda:`: perto de
/// 0,5 ms por registro no emulador, uns dois mil por segundo).
pub const NO_TODO: Taxa = Taxa {
    por_segundo: 256,
    rajada: 384,
};

// A ordem das três, e a rajada de todos abaixo da partilha do caminho.
const _: () = assert!(POR_PROCESSO.por_segundo < POR_TITULAR.por_segundo);
const _: () = assert!(POR_TITULAR.por_segundo < NO_TODO.por_segundo);
const _: () = assert!(POR_PROCESSO.rajada < POR_TITULAR.rajada);
const _: () = assert!(POR_TITULAR.rajada < NO_TODO.rajada);
const _: () = assert!((NO_TODO.rajada as u64) < crate::oleoduto::PARTILHA);
// Um titular sozinho cabe nos três quartos de todos: a parte dele é a taxa
// dele inteira.
const _: () = assert!(POR_TITULAR.por_segundo as u64 <= NO_TODO.por_segundo as u64 * 3 / 4);
const _: () = assert!(POR_TITULAR.rajada as u64 <= NO_TODO.rajada as u64 * 3 / 4);

/// Quanto dorme quem achou o caminho na marca do anel: um tique. O coletor
/// grava a auditoria sem esperar o intervalo bem antes da marca — com meio
/// anel pendente —, e quem dorme pergunta de novo no tique seguinte.
pub const ESPERA_NO_TETO_MS: u64 = 10;

/// Quantos processos têm balde ao mesmo tempo: as vagas de trabalho da
/// tabela dos fios, onde os processos nascem.
const VAGAS_DOS_PROCESSOS: usize = crate::fios::VAGAS_DE_TRABALHO;

/// Quantos titulares têm balde ao mesmo tempo.
const VAGAS_DOS_TITULARES: usize = 16;

/// Por que a chamada espera: a camada que a segurou mais tempo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Camada {
    /// O caminho da auditoria na marca do anel.
    Teto,
    /// O balde do processo.
    Processo,
    /// O balde do titular.
    Titular,
    /// O balde de todos.
    Todo,
}

/// A resposta de [`vez`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vez {
    /// A chamada segue, e o gate decide.
    Agora,
    /// A chamada espera `ms` milissegundos — no mínimo um —, e pergunta de
    /// novo; `camada` diz por quê.
    Depois { ms: u64, camada: Camada },
}

/// O balde de um dono, e quando ele foi usado pela última vez.
#[derive(Clone, Copy)]
struct BaldeDe<K> {
    dono: K,
    balde: Balde,
    uso_ms: u64,
}

/// Os baldes de uma camada: uma vaga por dono, e o balde dividido por quem
/// não achou vaga.
///
/// # Quem sai
///
/// Só sai da vaga quem tem o balde **cheio** ([`Balde::cheio`]): o dono novo
/// ganha um balde cheio, igual ao que o de antes teria se voltasse. Ninguém
/// ganha fichas por sair e voltar. Com todas as vagas de baldes que não
/// estão cheios, o dono novo divide o balde dos sem vaga com os outros
/// nessa situação: mais estreito, nunca mais largo.
struct Tabela<K, const N: usize> {
    vagas: [Option<BaldeDe<K>>; N],
    sem_vaga: Option<Balde>,
    /// Quando o balde dos sem vaga foi usado pela última vez.
    sem_vaga_uso_ms: Option<u64>,
    taxa: Taxa,
}

/// Por quanto tempo depois do último pedido um dono conta entre os que
/// gastam — ver [`Tabela::outros_ativos`].
const ATIVO_MS: u64 = 1_000;

impl<K: Copy + PartialEq, const N: usize> Tabela<K, N> {
    const fn nova(taxa: Taxa) -> Self {
        Tabela {
            vagas: [const { None }; N],
            sem_vaga: None,
            sem_vaga_uso_ms: None,
            taxa,
        }
    }

    /// Quantos donos, além de `dono`, pediram a vez no último segundo
    /// ([`ATIVO_MS`]) — os que dividem o ritmo agora —, e os sem vaga como um
    /// só. Pelo pedido, e não pelo balde: quem espera por outra camada — o
    /// balde de todos, a marca — continua contando, e não deixa a parte dele
    /// para os outros só porque o dele encheu enquanto esperava.
    fn outros_ativos(&self, dono: K, agora_ms: u64) -> u64 {
        let recente = |uso_ms: u64| agora_ms.saturating_sub(uso_ms) < ATIVO_MS;
        let nas_vagas = self
            .vagas
            .iter()
            .flatten()
            .filter(|v| v.dono != dono && recente(v.uso_ms))
            .count() as u64;
        nas_vagas + u64::from(self.sem_vaga_uso_ms.is_some_and(recente))
    }

    /// O balde de `dono` em `agora_ms`: o da vaga dele, o de uma vaga vazia
    /// ou cheia, que passa a ser dele, ou o dos sem vaga.
    fn balde(&mut self, dono: K, agora_ms: u64) -> &mut Balde {
        let i = self
            .vagas
            .iter()
            .position(|v| v.is_some_and(|v| v.dono == dono))
            .or_else(|| self.vagas.iter().position(Option::is_none))
            .or_else(|| {
                (0..N)
                    .filter(|&i| self.vagas[i].is_some_and(|v| v.balde.cheio(agora_ms)))
                    .min_by_key(|&i| self.vagas[i].map_or(0, |v| v.uso_ms))
            });
        let taxa = self.taxa;
        match i {
            Some(i) => {
                let v = match &mut self.vagas[i] {
                    Some(v) if v.dono == dono => v,
                    outra => outra.insert(BaldeDe {
                        dono,
                        balde: Balde::novo(taxa, agora_ms),
                        uso_ms: agora_ms,
                    }),
                };
                v.uso_ms = agora_ms;
                &mut v.balde
            }
            None => {
                self.sem_vaga_uso_ms = Some(agora_ms);
                self.sem_vaga
                    .get_or_insert_with(|| Balde::novo(taxa, agora_ms))
            }
        }
    }
}

/// A parte de cada titular no balde de todos ([`NO_TODO`]), dividida pelos
/// titulares que pediram a vez no último segundo, e nunca mais que
/// [`POR_TITULAR`]:
///
/// - o ritmo: três quartos do de todos;
/// - a rajada: três quartos das fichas que o balde de todos **tem agora**
///   (`no_todo`).
///
/// Os titulares que inundam juntos ficam, somados, em três quartos do ritmo
/// de todos, e não guardam mais que três quartos do que ele tem: a quarta
/// parte é sempre de quem chega — um titular que pede pouco acha a ficha de
/// todos sem esperar a vez dos que inundam. Com o balde de todos vazio, a
/// rajada de cada um é uma ficha: quem espera por todos não junta fichas do
/// titular enquanto espera, e o balde de todos se refaz.
///
/// A parte é recalculada a cada pedido do titular ([`Tabela::outros_ativos`])
/// e trocada sem dar nem tirar fichas ([`Balde::trocar_taxa`]): a rajada
/// menor corta o que passa dela.
fn parte_do_titular(outros_ativos: u64, no_todo: u64) -> Taxa {
    let quantos = outros_ativos + 1;
    let tres_quartos = |de: u64, teto: u32| (de * 3 / 4 / quantos).clamp(1, u64::from(teto)) as u32;
    Taxa {
        por_segundo: tres_quartos(u64::from(NO_TODO.por_segundo), POR_TITULAR.por_segundo),
        rajada: tres_quartos(no_todo, POR_TITULAR.rajada),
    }
}

struct Estado {
    processos: Tabela<u64, VAGAS_DOS_PROCESSOS>,
    titulares: Tabela<IdentidadeDaCota, VAGAS_DOS_TITULARES>,
    todo: Option<Balde>,
    /// As séries de recusas contadas, sem registro, de cada processo sem a
    /// taxa de um papel — ver [`teto_sem_papel`].
    series: [Option<Serie>; VAGAS_DOS_PROCESSOS],
}

impl Estado {
    const fn novo() -> Estado {
        Estado {
            processos: Tabela::nova(POR_PROCESSO),
            titulares: Tabela::nova(POR_TITULAR),
            todo: None,
            series: [const { None }; VAGAS_DOS_PROCESSOS],
        }
    }
}

/// Uma série de recusas de um processo acima do teto de quem não tem papel:
/// quantas se contaram, sem registro, desde a última que se gravou.
#[derive(Clone, Copy)]
struct Serie {
    fio: u64,
    contadas: u64,
    uso_ms: u64,
}

/// O estado da contrapressão: uma trava só dela, tomada com as interrupções
/// mascaradas e solta antes de quem perguntou dormir. O gate a toma só pelo
/// [`teto_sem_papel`], sem outra trava na mão; ela não toma outra: nada aqui
/// pede nem devolve memória.
static ESTADO: Mutex<Estado> = Mutex::new(Estado::novo());

impl Estado {
    /// Uma ficha de cada camada, ou nenhuma: as três consultadas antes, sem
    /// gastar, e gastas só se as três a têm. Sem ela, a camada que segura
    /// mais tempo e por quanto.
    fn tentar(&mut self, fio: u64, titular: IdentidadeDaCota, agora_ms: u64) -> Vez {
        let todo = self
            .todo
            .get_or_insert_with(|| Balde::novo(NO_TODO, agora_ms));
        let processo = self.processos.balde(fio, agora_ms);
        // A parte do titular no ritmo de todos, pelos que gastam agora — ver
        // [`parte_do_titular`].
        let parte = parte_do_titular(
            self.titulares.outros_ativos(titular, agora_ms),
            todo.fichas(agora_ms),
        );
        let titular = self.titulares.balde(titular, agora_ms);
        if titular.taxa() != parte {
            titular.trocar_taxa(parte, agora_ms);
        }
        let (camada, ms) = [
            (Camada::Processo, processo.espera_ms(agora_ms)),
            (Camada::Titular, titular.espera_ms(agora_ms)),
            (Camada::Todo, todo.espera_ms(agora_ms)),
        ]
        .into_iter()
        .max_by_key(|&(_, ms)| ms)
        .unwrap_or((Camada::Todo, 0));
        if ms != 0 {
            return Vez::Depois {
                ms: ms.max(1),
                camada,
            };
        }
        // As três têm a ficha: nenhuma das tentativas falha.
        let gastas = processo.tentar(agora_ms) & titular.tentar(agora_ms) & todo.tentar(agora_ms);
        debug_assert!(gastas, "uma ficha consultada sumiu com a trava na mao");
        Vez::Agora
    }

    /// A recusa de um processo sem papel diante do teto: a vez dos mesmos
    /// três baldes de [`Estado::tentar`] — fora dela na marca do anel
    /// (`no_teto`) —; com a vez, a recusa grava e leva a série contada até
    /// aqui; sem ela, entra na série.
    fn recusa_sem_papel(
        &mut self,
        fio: u64,
        titular: IdentidadeDaCota,
        agora_ms: u64,
        no_teto: bool,
    ) -> Teto {
        let vez = !no_teto && self.tentar(fio, titular, agora_ms) == Vez::Agora;
        let achada = self
            .series
            .iter()
            .position(|s| s.is_some_and(|s| s.fio == fio));
        if vez {
            let contadas = achada
                .and_then(|i| self.series[i].take())
                .map_or(0, |s| s.contadas);
            return Teto::Grava { contadas };
        }
        // A vaga da série: a dele, uma livre, ou a usada há mais tempo — a de
        // um processo que parou de pedir, ou acabou: há uma vaga por processo
        // que pode existir ao mesmo tempo.
        let i = achada
            .or_else(|| self.series.iter().position(Option::is_none))
            .unwrap_or_else(|| {
                (0..self.series.len())
                    .min_by_key(|&i| self.series[i].map_or(0, |s| s.uso_ms))
                    .unwrap_or(0)
            });
        let serie = match &mut self.series[i] {
            Some(s) if s.fio == fio => s,
            outra => {
                // A série de outro processo que sai da vaga — ele parou de
                // pedir, ou acabou — não vira registro: as recusas dela vão à
                // conta das perdidas ([`Contas::sem_papel_perdidas`]), para
                // que nenhuma suma sem rastro.
                if let Some(velha) = outra.take() {
                    SEM_PAPEL_PERDIDAS.fetch_add(velha.contadas, Ordering::Relaxed);
                }
                outra.insert(Serie {
                    fio,
                    contadas: 0,
                    uso_ms: agora_ms,
                })
            }
        };
        serie.contadas += 1;
        serie.uso_ms = agora_ms;
        Teto::Conta
    }
}

/// O que o teto de quem não tem papel diz de uma recusa — ver
/// [`teto_sem_papel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Teto {
    /// Abaixo do teto: a recusa se grava, e diz as `contadas` — as recusas
    /// do mesmo processo que se contaram sem registro desde a última que se
    /// gravou; zero fora de uma série.
    Grava { contadas: u64 },
    /// Acima do teto: a mesma recusa, só contada, na série do processo.
    Conta,
}

/// O teto das recusas do pedido nativo de um processo sem a taxa de um
/// papel — a decisão C-PEDIR (b), de 14/12/2026.
///
/// O processo cuja pessoa saiu, o do agente revogado — com o processo ainda
/// vivo —, não tem papel, e a taxa do papel não se aplica a ele: cada pedido
/// dele é recusado, e cada recusa ia à auditoria, sem limite. Agora a recusa
/// pede a vez dos **mesmos** baldes das chamadas de sistema: o do processo
/// (`fio`), o do titular — a identidade do nascimento, a da COTA-SOMA:
/// vários processos, ou várias sessões, do mesmo titular dividem o dele — e
/// o de todos; e, na marca do anel, nenhuma vez. Quem pede não espera: com
/// a vez, a recusa se grava; sem ela, é a mesma recusa, contada na série do
/// processo, e a próxima que se grava diz quantas foram ([`Teto::Grava`]).
///
/// Não decide nada: a recusa é do gate, a mesma com ou sem a vez. O que
/// muda é só se ela se grava sozinha ou no agregado da série.
pub fn teto_sem_papel(fio: u64, titular: IdentidadeDaCota) -> Teto {
    let no_teto = crate::oleoduto::no_teto() || teto_seco(titular);
    let agora = crate::tempo::uptime_ms();
    let teto = crate::arch::sem_interrupcoes(|| {
        ESTADO.lock().recusa_sem_papel(fio, titular, agora, no_teto)
    });
    if teto == Teto::Conta {
        SEM_PAPEL_CONTADAS.fetch_add(1, Ordering::Relaxed);
    }
    teto
}

/// As recusas de processos sem papel que se contaram sem registro, desde o
/// boot — ver [`teto_sem_papel`].
static SEM_PAPEL_CONTADAS: AtomicU64 = AtomicU64::new(0);

/// Das [`SEM_PAPEL_CONTADAS`], as da série que saiu da vaga sem virar
/// registro — ver [`Estado::recusa_sem_papel`].
static SEM_PAPEL_PERDIDAS: AtomicU64 = AtomicU64::new(0);

/// As contas, desde o boot: as vezes dadas, as dos isentos, e as esperas
/// por camada — `[teto, processo, titular, todo]`.
static PASSARAM: AtomicU64 = AtomicU64::new(0);
static ISENTAS: AtomicU64 = AtomicU64::new(0);
static ESPERAS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

impl Camada {
    fn indice(self) -> usize {
        match self {
            Camada::Teto => 0,
            Camada::Processo => 1,
            Camada::Titular => 2,
            Camada::Todo => 3,
        }
    }
}

/// A vez do fio que executa, sem dormir: o que [`vez_da_chamada`] decide.
///
/// O kernel e os serviços essenciais reconhecidos sempre a têm — ver "Quem
/// não espera", no cabeçalho —; os outros, se o caminho da auditoria não
/// está na marca e os três baldes têm a ficha.
pub fn vez() -> Vez {
    let quem = crate::fios::quem_chama();
    if quem.programa == Programa::Kernel || quem.essencial {
        ISENTAS.fetch_add(1, Ordering::Relaxed);
        return Vez::Agora;
    }
    // O titular de um processo é a identidade da cota dele, a do nascimento
    // (a COTA-SOMA): resolvida pela autoridade de agora, a sessão de pessoa
    // que acabou viraria outro titular — `IdentidadeDaCota::Autoridade` —, e
    // cada sessão encerrada daria aos processos que ficaram um balde novo e
    // mais uma parte do de todos. Um fio do kernel que age como processo — só
    // a suíte — a resolve pela autoridade, fora da trava: o registro das
    // pessoas tem a dele.
    let titular = quem
        .identidade
        .unwrap_or_else(|| IdentidadeDaCota::de(quem.autoridade));
    let vez = if crate::oleoduto::no_teto() {
        Vez::Depois {
            ms: ESPERA_NO_TETO_MS,
            camada: Camada::Teto,
        }
    } else if let Some(ms) = seco(titular) {
        Vez::Depois {
            ms,
            camada: Camada::Titular,
        }
    } else {
        let agora = crate::tempo::uptime_ms();
        crate::arch::sem_interrupcoes(|| ESTADO.lock().tentar(quem.id, titular, agora))
    };
    match vez {
        Vez::Agora => PASSARAM.fetch_add(1, Ordering::Relaxed),
        Vez::Depois { camada, .. } => ESPERAS[camada.indice()].fetch_add(1, Ordering::Relaxed),
    };
    vez
}

/// Só na suíte: o titular cujo balde está seco — ver [`secar_de_teste`].
#[cfg(feature = "modo-teste")]
static SECO: Mutex<Option<IdentidadeDaCota>> = Mutex::new(None);

/// Só na suíte: quantas vezes um fio do titular seco esperou por ele.
#[cfg(feature = "modo-teste")]
static SECAS: AtomicU64 = AtomicU64::new(0);

/// Só na suíte: a espera de quem pede a vez com o balde do titular seco.
#[cfg(feature = "modo-teste")]
const ESPERA_SECA_MS: u64 = 10;

/// A espera pelo titular seco, se `titular` é ele — ver [`secar_de_teste`].
#[cfg(feature = "modo-teste")]
fn seco(titular: IdentidadeDaCota) -> Option<u64> {
    let seco = crate::arch::sem_interrupcoes(|| *SECO.lock());
    (seco == Some(titular)).then(|| {
        SECAS.fetch_add(1, Ordering::SeqCst);
        ESPERA_SECA_MS
    })
}

/// Fora da suíte, nenhum titular é seco.
#[cfg(not(feature = "modo-teste"))]
#[inline(always)]
fn seco(_: IdentidadeDaCota) -> Option<u64> {
    None
}

/// Só na suíte: o balde de `titular` seco até a suíte o soltar (`None`) —
/// todo fio dele que pede a vez espera pelo titular, [`ESPERA_SECA_MS`] de
/// cada vez, pelo mesmo caminho de [`vez_da_chamada`], e conta em
/// [`secas_de_teste`]. É o titular sem fichas sem corrida com o relógio: a
/// suíte confere **quem** espera por ele, e não quanto.
#[cfg(feature = "modo-teste")]
pub fn secar_de_teste(titular: Option<IdentidadeDaCota>) {
    crate::arch::sem_interrupcoes(|| *SECO.lock() = titular);
}

/// Só na suíte: o titular cujas recusas sem papel nunca têm a vez — ver
/// [`secar_teto_de_teste`].
#[cfg(feature = "modo-teste")]
static TETO_SECO: Mutex<Option<IdentidadeDaCota>> = Mutex::new(None);

/// Se as recusas sem papel de `titular` estão sem a vez — ver
/// [`secar_teto_de_teste`].
#[cfg(feature = "modo-teste")]
fn teto_seco(titular: IdentidadeDaCota) -> bool {
    crate::arch::sem_interrupcoes(|| *TETO_SECO.lock() == Some(titular))
}

/// Fora da suíte, nenhum titular tem o teto seco.
#[cfg(not(feature = "modo-teste"))]
#[inline(always)]
fn teto_seco(_: IdentidadeDaCota) -> bool {
    false
}

/// Só na suíte: as recusas sem papel de `titular` sem a vez até a suíte o
/// soltar (`None`) — cada uma entra na série do processo, como na marca do
/// anel ([`teto_sem_papel`]). É o balde do titular seco sem corrida com o
/// relógio, só no teto: o [`secar_de_teste`] segura as chamadas de sistema
/// dos processos do titular, e não as recusas — o caso do nascimento conta
/// as que se gravam com ele posto. Sem o gancho, o caso das vagas secava o
/// balde por pedidos, e o hospedeiro lento o enchia de novo no meio (a CI
/// 637, no ARM: 13 perdidas, contra 16).
#[cfg(feature = "modo-teste")]
pub fn secar_teto_de_teste(titular: Option<IdentidadeDaCota>) {
    crate::arch::sem_interrupcoes(|| *TETO_SECO.lock() = titular);
}

/// Só na suíte: as esperas pelo titular seco, desde o boot.
#[cfg(feature = "modo-teste")]
pub fn secas_de_teste() -> u64 {
    SECAS.load(Ordering::SeqCst)
}

/// A vez da chamada de sistema em curso: `true`, ela segue e o gate decide;
/// `false`, o fio já foi posto para dormir até a vez voltar, e a chamada
/// volta sem ter feito nada — o backend a roda de novo quando ele acordar
/// ([`crate::fios::adormecer_e_reexecutar`]). Quem ouve `false` devolve
/// qualquer valor: ele é descartado.
///
/// Chamada no começo de toda chamada de sistema que o gate decide, antes de
/// tudo o que ela muda — ver o cabeçalho.
pub fn vez_da_chamada() -> bool {
    match vez() {
        Vez::Agora => true,
        Vez::Depois { ms, .. } => {
            // Quem dorme não segura nada — ver o cabeçalho.
            #[cfg(feature = "modo-teste")]
            assert!(
                crate::ordem_das_travas::nada_na_mao(),
                "a contrapressao pos para dormir um fio com uma trava na mao"
            );
            crate::fios::adormecer_e_reexecutar(crate::tempo::uptime_ms().saturating_add(ms));
            false
        }
    }
}

/// Destrava o estado à força, para o caminho de falha fatal.
///
/// # Safety
///
/// Só com os outros núcleos parados — ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    // SAFETY: os outros núcleos estão parados — o contrato de quem chama —,
    // e quem tinha a trava não volta a usá-la.
    unsafe {
        ESTADO.force_unlock();
    }
}

/// As contas da contrapressão, desde o boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Contas {
    /// Vezes dadas a quem não é isento.
    pub passaram: u64,
    /// Vezes dadas ao kernel e aos serviços essenciais.
    pub isentas: u64,
    /// Esperas na marca do anel.
    pub no_teto: u64,
    /// Esperas pelo balde do processo.
    pub do_processo: u64,
    /// Esperas pelo balde do titular.
    pub do_titular: u64,
    /// Esperas pelo balde de todos.
    pub do_todo: u64,
    /// Recusas de processos sem papel contadas sem registro, acima do teto
    /// — ver [`teto_sem_papel`].
    pub sem_papel_contadas: u64,
    /// Das contadas, as de uma série que saiu da vaga — o processo parou de
    /// pedir, ou acabou — sem chegar a um registro agregado.
    pub sem_papel_perdidas: u64,
}

/// As contas de agora.
pub fn contas() -> Contas {
    let e = |c: Camada| ESPERAS[c.indice()].load(Ordering::Relaxed);
    Contas {
        passaram: PASSARAM.load(Ordering::Relaxed),
        isentas: ISENTAS.load(Ordering::Relaxed),
        no_teto: e(Camada::Teto),
        do_processo: e(Camada::Processo),
        do_titular: e(Camada::Titular),
        do_todo: e(Camada::Todo),
        sem_papel_contadas: SEM_PAPEL_CONTADAS.load(Ordering::Relaxed),
        sem_papel_perdidas: SEM_PAPEL_PERDIDAS.load(Ordering::Relaxed),
    }
}

/// Só na suíte: todos os baldes cheios de novo — cada caso começa como se
/// nenhum processo tivesse pedido nada.
#[cfg(feature = "modo-teste")]
pub fn esquecer_de_teste() {
    crate::arch::sem_interrupcoes(|| *ESTADO.lock() = Estado::novo());
    secar_de_teste(None);
    secar_teto_de_teste(None);
}

/// Só na suíte: as três camadas fora da trava e do relógio — um estado
/// novo, só do caso, e o instante dito por ele —, para conferir a conta
/// pura: a rajada e o ritmo de cada camada, a parte de cada titular, as
/// vagas cheias e os sem vaga.
#[cfg(feature = "modo-teste")]
pub struct Simulacao(Estado);

#[cfg(feature = "modo-teste")]
impl Simulacao {
    /// Todos os baldes cheios.
    pub fn nova() -> Simulacao {
        Simulacao(Estado::novo())
    }

    /// A vez de `fio`, de `titular`, em `agora_ms` — a conta de [`vez`], sem
    /// a marca do anel nem os isentos.
    pub fn tentar(&mut self, fio: u64, titular: IdentidadeDaCota, agora_ms: u64) -> Vez {
        self.0.tentar(fio, titular, agora_ms)
    }
}

/// Só na suíte: a chamada de um fio do kernel que age como processo — o
/// mesmo [`vez_da_chamada`] de uma chamada de sistema, e, sem a vez, a
/// mesma espera, feita aqui: o fio dorme até o prazo
/// ([`crate::fios::adormecer_e_reexecutar`]), cede, e pergunta de novo —
/// o que o backend faz com o processo ao voltar da chamada. Devolve
/// quantas vezes esperou antes de `f` rodar.
#[cfg(feature = "modo-teste")]
pub fn chamada_de_teste<R>(f: impl FnOnce() -> R) -> (R, u64) {
    let mut esperas = 0;
    while !vez_da_chamada() {
        esperas += 1;
        crate::fios::ceder();
        // Um fio do kernel não volta de uma chamada de sistema: o pedido
        // de repetição, que o backend tiraria, sai aqui.
        crate::fios::tirar_reexecucao();
    }
    (f(), esperas)
}
