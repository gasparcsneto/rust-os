//! Quedas de energia em pontos exatos, só na compilação da bancada.
//!
//! # Para que serve
//!
//! A bancada de persistência corta a energia com `SIGKILL`, e um corte no
//! instante certo — entre a descarga do disco e o avanço do contador do
//! TPM, digamos — é questão de sorte: a janela tem milissegundos. Esta
//! compilação põe a sorte de lado. Ela lê um plano no último setor da
//! partição de estado — em que ponto, e em que gravação desde o boot —, e
//! quando chega lá avisa pelo canal do agente e congela a máquina. A
//! bancada vê o aviso e corta a energia: o disco e o TPM ficam exatamente
//! como estavam naquele ponto.
//!
//! # Por que só ali
//!
//! O módulo só existe com a feature `quedas`, que só a bancada pede — o
//! `cargo xtask invariantes` confere. Num kernel de produção não há plano a
//! ler, nem ponto em que congelar.
//!
//! # O plano
//!
//! ```text
//!   0  "DUKEQUED"   a magia
//!   8  ponto  u8    ver [`Ponto`]
//!   9  reservado
//!  12  gravação u32 LE   a n-ésima gravação desde o boot (1 é a primeira),
//!                        para os pontos de dentro de uma gravação
//!  16  tipo u16 LE       se não zero, só contam as gravações de registros
//!                        desse tipo
//!  18  limite u64 LE     se não zero, o tamanho de cada região do journal,
//!                        em setores — para encher uma depressa
//!  26  bandeiras u8      bit 0: o coletor não compacta; bit 1: o boot
//!                        não compacta; bit 2: a criação do journal
//!                        espera, cedendo, antes de gravar a abertura;
//!                        bit 3: o contador anda uma vez "de fora" no
//!                        boot, antes de ser lido; bit 4: as chaves no
//!                        formato de antes do cofre — ver
//!                        [`chaves_antigas`]; bit 5: no ponto
//!                        [`Ponto::AntesDaConfirmacao`], o pânico em vez de
//!                        congelar; bit 6: com o 5, um núcleo secundário
//!                        com a trava dos dormentes na mão quando a parada
//!                        o pega — ver [`armar_o_segurador`]; bit 7: com o
//!                        6, a trava das tabelas de páginas no lugar da dos
//!                        dormentes (só no x86)
//! ```
//!
//! O limite e as bandeiras servem à compactação: a bancada enche uma
//! região pequena, e escolhe onde a compactação acontece — no boot, para a
//! queda nela ser certa, ou em lugar nenhum, para ver o que o boot
//! seguinte encontra.
//!
//! O tipo existe por causa da auditoria: o coletor grava registros só de
//! auditoria quando quer, e a n-ésima gravação de qualquer tipo deixaria
//! de ser a mesma de uma corrida para outra. A n-ésima operação continua.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering};

/// A magia do setor do plano.
const MAGIA: [u8; 8] = *b"DUKEQUED";

/// Onde a energia pode cair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Ponto {
    /// O contador da âncora definido no TPM, e nunca avançado.
    AncoraDefinida = 1,
    /// O contador avançado uma vez, e o nascimento ainda não guardado.
    AncoraAvancada = 2,
    /// O nascimento guardado, e a abertura ainda não gravada.
    NascimentoGuardado = 3,
    /// Uma gravação montada, e nada escrito.
    AntesDaEscrita = 10,
    /// O registro escrito, e não descarregado.
    DepoisDaEscrita = 11,
    /// O registro descarregado, e o contador ainda não avançado.
    DepoisDaDescarga = 12,
    /// O contador avançado, e a gravação ainda não confirmada — nem a
    /// operação respondida.
    DepoisDoContador = 13,
    /// Na compactação: a primeira parte da base escrita, e nada mais.
    DepoisDaPrimeiraParte = 14,
    /// O incremento do contador respondido, e a leitura de volta ainda não
    /// feita.
    DepoisDoIncremento = 15,
    /// No boot: a EK conferida com a fixada, e o contador ainda não lido.
    DepoisDaChave = 16,
    /// Um lote do armazém inteiro no volume — os blocos e o registro do
    /// journal dele, descarregados —, e a confirmação ainda não começada no
    /// journal de estado. Conta como da gravação de estado que viria a
    /// seguir: a n-ésima do tipo do plano.
    LoteNoVolume = 17,
    /// Uma morte de chave: o registro da operação — a lápide, os selados
    /// das vivas para a geração seguinte, a geração pendente — confirmado
    /// pela âncora, e o índice de geração ainda não avançado. Conta como da
    /// gravação da operação.
    GeracaoPendente = 18,
    /// O índice de geração avançado, e a confirmação ainda não gravada.
    /// Conta como da gravação da operação.
    GeracaoAvancada = 19,
    /// No boot: as chaves do formato de antes do cofre seladas no TPM, e o
    /// registro da migração ainda não gravado.
    AntigasSeladas = 20,
    /// No boot: a compactação da limpeza feita, e nada zerado ainda.
    LimpezaComecou = 21,
    /// No boot: o primeiro pedaço de fora do journal zerado, e o resto não.
    LimpezaNoMeio = 22,
    /// No boot: a partição zerada fora do journal, e o registro do fim da
    /// limpeza ainda não gravado.
    LimpezaTerminada = 23,
    /// A atualização A/B: o controle de boot gravado pela n-ésima vez desde
    /// o boot — a gravação do plano —, uma cópia descarregada, e nada
    /// depois.
    ControleGravado = 24,
    /// A atualização A/B: no boot de uma tentativa, a versão nova
    /// conferida, e a confirmação ainda não gravada. Com a bandeira 5, em
    /// vez de congelar a máquina entra em pânico — a versão nova que cai de
    /// verdade, e reinicia sozinha.
    AntesDaConfirmacao = 25,
    /// A atualização A/B: o n-ésimo pedaço da versão nova escrito no slot
    /// inativo e descarregado — a gravação do plano —, e nada depois.
    NoMeioDaEncenacao = 26,
    // Os números 27, 28 e 29 eram os do nascimento da identidade sem
    // medição (a área v1), que saiu na R13-I4 (I4.3): os do nascimento
    // medido são os 41 a 44. Nenhum número volta a ser usado.
    /// A troca da própria senha: as três senhas digitadas, e nada
    /// conferido ainda — nem a sessão, nem a atual, nem a nova.
    TrocaDigitada = 30,
    /// A troca da própria senha: a atual conferida, a nova aceita e a
    /// credencial nova calculada, e a decisão ainda não refeita com a
    /// ordem das gravações na mão.
    SenhaConferida = 31,
    /// A troca da própria senha: a decisão feita, a credencial nova em
    /// memória e a decisão na cadeia da auditoria — e nada no journal.
    TrocaAutorizada = 32,
    /// A troca da própria senha: o registro dela confirmado pela âncora, e
    /// a resposta à pessoa ainda não dada.
    TrocaGravada = 33,
    /// A cópia de segurança: o setor em claro e a primeira parte dela no
    /// rascunho, e o resto não.
    CopiaNoMeio = 34,
    /// A restauração: a cópia lida e conferida inteira, o conteúdo dela em
    /// blocos livres do volume — que nenhum metadado aponta —, e nada
    /// preparado.
    RestauracaoConferida = 35,
    /// A restauração: a primeira parte da base com o armazém restaurado
    /// escrita na outra região do journal dos metadados, e nada mais.
    RestauracaoNaPrimeiraParte = 36,
    /// A restauração: a base inteira escrita e descarregada, e a
    /// confirmação ainda não começada no journal de estado.
    RestauracaoNaBase = 37,
    /// A restauração: confirmada pela âncora e em vigor em memória, e a
    /// resposta ainda não dada.
    RestauracaoGravada = 38,
    /// No boot: a persistência aberta — com qualquer desfecho —, e o fecho
    /// do PCR 8 ainda não feito. Em vez de congelar, o pânico: o fecho tem
    /// de vir pelo pânico (R13-BOOT, I3).
    PanicoAntesDoFecho = 39,
    /// O mesmo ponto, com a falha fatal no lugar do pânico: o fecho vem pela
    /// falha fatal, antes do post-mortem.
    FatalAntesDoFecho = 40,
    /// O nascimento medido da identidade (R13-I4, I4.3): o índice de
    /// geração definido no TPM e avançado, e nenhum selo feito. O boot
    /// seguinte acha o índice sem área e sem journal, e recusa: reinstale.
    IndiceDefinido = 41,
    /// O nascimento medido: o S1 e o S2 selados e abertos de volta, e
    /// nenhuma cópia da área escrita.
    SelosFeitos = 42,
    /// O nascimento medido: a cópia 0 da área escrita, descarregada e
    /// relida, e a 1 não.
    PrimeiraCopiaV2 = 43,
    /// O nascimento medido: as duas cópias escritas, e a chave ainda não em
    /// uso — a persistência nem começou.
    SegundaCopiaV2 = 44,
    /// Um avanço da geração com o selo medido (R13-I4, I4.4): o registro do
    /// A1 confirmado pela âncora, os S2 da geração seguinte selados, e
    /// nenhuma cópia da área escrita — a queda entre o A1 e o A2. Também
    /// no G2 da instalação de uma versão (a I5.1): o registro do G1
    /// confirmado, os selos da candidata feitos, e nenhuma cópia. Conta
    /// como da gravação da operação.
    AreaDaProximaSelada = 45,
    /// O A2 pela metade: a cópia 0 da área com a geração seguinte escrita,
    /// descarregada e relida, e a 1 não. Também no passo R do boot e no G2
    /// da instalação de uma versão. Conta
    /// como da última gravação.
    AreaDaProximaNaCopia0 = 46,
    /// O avanço confirmado (A5), e a área ainda com a geração de antes —
    /// a queda entre o A5 e o A6. Conta como da gravação da confirmação.
    AreaAntesDaLimpeza = 47,
    /// O A6 pela metade: a cópia 0 limpa, e a 1 não. Também no passo R do
    /// boot. Conta como da última gravação.
    AreaLimpaNaCopia0 = 48,
    /// A (b1) da versão (R13-I4, I5.1): na instalação de uma versão, a área
    /// gravada nas duas cópias (o G2) e o controle de boot (o G3) não; num
    /// avanço com o selo, nem o controle (o A3) nem a área (o A2) — o
    /// controle vem antes da área nas transições que encolhem o conjunto
    /// vivo (o adversário da I5.1). Conta como da gravação do registro (o
    /// A1 ou o G1).
    AreaAntesDoControle = 49,
}

static PONTO: AtomicU8 = AtomicU8::new(0);
static GRAVACAO: AtomicU32 = AtomicU32::new(0);
static TIPO: AtomicU16 = AtomicU16::new(0);
static LIMITE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static BANDEIRAS: AtomicU8 = AtomicU8::new(0);
static GRAVACOES: AtomicU32 = AtomicU32::new(0);
/// Quantas vezes o controle de boot foi gravado desde o boot.
static CONTROLES: AtomicU32 = AtomicU32::new(0);
/// Quantos pedaços da versão nova foram escritos desde o boot.
static PEDACOS: AtomicU32 = AtomicU32::new(0);

/// Lê o plano do último setor da partição de estado, se houver um.
pub fn carregar<M: diario::Meio>(meio: &mut M) {
    let total = meio.setores();
    if total == 0 {
        return;
    }
    let mut setor = [0u8; 512];
    if meio.ler(total - 1, &mut setor).is_err() || setor[..8] != MAGIA {
        return;
    }
    let gravacao = u32::from_le_bytes([setor[12], setor[13], setor[14], setor[15]]);
    let tipo = u16::from_le_bytes([setor[16], setor[17]]);
    let mut limite = [0u8; 8];
    limite.copy_from_slice(&setor[18..26]);
    LIMITE.store(u64::from_le_bytes(limite), Ordering::Relaxed);
    BANDEIRAS.store(setor[26], Ordering::Relaxed);
    PONTO.store(setor[8], Ordering::Relaxed);
    GRAVACAO.store(gravacao, Ordering::Relaxed);
    TIPO.store(tipo, Ordering::Relaxed);
    crate::log_warn!(
        "quedas",
        "plano da bancada: a energia cai no ponto {} da gravacao {} (tipo {})",
        setor[8],
        gravacao,
        tipo
    );
}

/// O tamanho das regiões que o plano pede, se pede um.
pub fn limite() -> Option<u64> {
    match LIMITE.load(Ordering::Relaxed) {
        0 => None,
        l => Some(l),
    }
}

/// Se o plano tira a compactação do coletor.
pub fn coletor_nao_compacta() -> bool {
    BANDEIRAS.load(Ordering::Relaxed) & 1 != 0
}

/// Se o plano tira a compactação do boot.
pub fn boot_nao_compacta() -> bool {
    BANDEIRAS.load(Ordering::Relaxed) & 2 != 0
}

/// Se o plano faz o contador andar uma vez "de fora" no boot, antes de
/// ser lido: o que alguém com a senha do contador faria entre dois boots.
pub fn contador_de_fora() -> bool {
    BANDEIRAS.load(Ordering::Relaxed) & 8 != 0
}

/// Se o plano põe o kernel no formato de antes do cofre: a criação grava a
/// semente no journal, o boot não abre o cofre e não migra, e uma morte de
/// chave não avança a geração. É o kernel de antes, para a bancada da
/// migração ter um journal antigo de verdade — e só aqui.
pub fn chaves_antigas() -> bool {
    BANDEIRAS.load(Ordering::Relaxed) & 16 != 0
}

/// Se o plano faz a criação do journal esperar antes da abertura, com a
/// persistência já disponível: tempo para o coletor passar — e ele não
/// pode gravar nada antes da abertura.
pub fn esperar_na_abertura() -> bool {
    BANDEIRAS.load(Ordering::Relaxed) & 4 != 0
}

/// Uma gravação de um registro do `tipo` começou: conta, para os pontos
/// de dentro dela. Com um tipo no plano, só as desse tipo contam; as
/// outras não caem.
pub fn gravacao_comecou(tipo: u16) {
    let do_plano = TIPO.load(Ordering::Relaxed);
    if do_plano == 0 || do_plano == tipo {
        GRAVACOES.fetch_add(1, Ordering::Relaxed);
        DA_CONTA.store(true, Ordering::Relaxed);
    } else {
        DA_CONTA.store(false, Ordering::Relaxed);
    }
}

/// Se a gravação em curso é uma das que o plano conta.
static DA_CONTA: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Se o plano manda a energia cair aqui, ela cai: o aviso sai pelo canal
/// do agente, e a máquina congela com as interrupções desligadas. Nada
/// mais roda — nenhum outro fio, nenhuma escrita, nenhuma resposta.
pub fn aqui(p: Ponto) {
    if PONTO.load(Ordering::Relaxed) != p as u8 {
        return;
    }
    // Os pontos de dentro de uma gravação contam gravações; os do boot e
    // os da criação, não.
    let de_gravacao = !matches!(
        p,
        Ponto::AncoraDefinida
            | Ponto::AncoraAvancada
            | Ponto::NascimentoGuardado
            | Ponto::DepoisDaChave
            | Ponto::AntigasSeladas
            | Ponto::LimpezaComecou
            | Ponto::LimpezaNoMeio
            | Ponto::LimpezaTerminada
            | Ponto::IndiceDefinido
            | Ponto::SelosFeitos
            | Ponto::PrimeiraCopiaV2
            | Ponto::SegundaCopiaV2
            | Ponto::TrocaDigitada
            | Ponto::SenhaConferida
            | Ponto::TrocaAutorizada
            | Ponto::TrocaGravada
            | Ponto::CopiaNoMeio
            | Ponto::RestauracaoConferida
            | Ponto::RestauracaoNaPrimeiraParte
            | Ponto::RestauracaoNaBase
            | Ponto::RestauracaoGravada
    );
    if p == Ponto::LoteNoVolume {
        // A gravação de estado que confirmaria o lote ainda não começou: a
        // conta é a dela, a próxima.
        let tipo = TIPO.load(Ordering::Relaxed);
        if (tipo != 0 && tipo != diario::estado::tipo::ARMAZEM)
            || GRAVACOES.load(Ordering::Relaxed) + 1 != GRAVACAO.load(Ordering::Relaxed)
        {
            return;
        }
    } else if de_gravacao
        && (!DA_CONTA.load(Ordering::Relaxed)
            || GRAVACOES.load(Ordering::Relaxed) != GRAVACAO.load(Ordering::Relaxed))
    {
        return;
    }
    cair(p)
}

/// A n-ésima gravação de uma conta própria — a do controle, a dos pedaços
/// da versão nova —: cai no ponto `p` se o plano é ele e a conta chegou à
/// gravação do plano.
fn contar_e_cair(p: Ponto, conta: &AtomicU32) {
    let n = conta.fetch_add(1, Ordering::Relaxed) + 1;
    if PONTO.load(Ordering::Relaxed) == p as u8 && n == GRAVACAO.load(Ordering::Relaxed) {
        cair(p)
    }
}

/// O controle de boot acabou de ser gravado: o ponto
/// [`Ponto::ControleGravado`].
pub fn controle_gravado() {
    contar_e_cair(Ponto::ControleGravado, &CONTROLES);
}

/// Um pedaço da versão nova acabou de ser escrito: o ponto
/// [`Ponto::NoMeioDaEncenacao`].
pub fn encenacao_gravada() {
    contar_e_cair(Ponto::NoMeioDaEncenacao, &PEDACOS);
}

/// A versão nova vai se confirmar: o ponto [`Ponto::AntesDaConfirmacao`] —
/// congelar, ou, com a bandeira 5, o pânico.
pub fn antes_da_confirmacao() {
    if PONTO.load(Ordering::Relaxed) != Ponto::AntesDaConfirmacao as u8 {
        return;
    }
    if BANDEIRAS.load(Ordering::Relaxed) & 32 != 0 {
        if BANDEIRAS.load(Ordering::Relaxed) & 64 != 0 {
            armar_o_segurador();
        }
        panic!("queda: a versao nova cai antes de se confirmar");
    }
    cair(Ponto::AntesDaConfirmacao)
}

/// O boot vai fechar o PCR 8: os pontos [`Ponto::PanicoAntesDoFecho`] e
/// [`Ponto::FatalAntesDoFecho`]. Em vez de congelar, a máquina cai de
/// verdade — pelo pânico, ou por uma falha fatal —, para a bancada ver o
/// fecho vir pelo caminho do fim: a serial do pânico, e o `system.info` do
/// post-mortem.
pub fn antes_do_fecho() {
    let ponto = PONTO.load(Ordering::Relaxed);
    if ponto == Ponto::PanicoAntesDoFecho as u8 {
        crate::log_warn!("quedas", "o panico antes do fecho, como o plano manda");
        panic!("queda: o panico antes do fecho");
    }
    if ponto == Ponto::FatalAntesDoFecho as u8 {
        crate::log_warn!("quedas", "a falha fatal antes do fecho, como o plano manda");
        crate::arch::disparar_falha_fatal();
    }
}

/// O núcleo em que o segurador da bandeira 6 roda: o primeiro secundário.
const NUCLEO_DO_SEGURADOR: usize = 1;

/// Quanto o pânico espera o segurador estar com a trava na mão, em tiques:
/// cinco segundos.
const ESPERA_PELO_SEGURADOR: u64 = 500;

/// O segurador já teve a trava dele na mão.
static SEGURANDO: AtomicBool = AtomicBool::new(false);

/// As travas que o segurador pode segurar: o argumento do fio dele.
const DOS_DORMENTES: u64 = 0;
const DA_PAGINACAO: u64 = 1;

/// A bandeira 6: antes do pânico do ponto da confirmação, um fio fixo no
/// núcleo 1 passa a segurar a trava dos dormentes — a que o tique do
/// núcleo dos dispositivos toma a cada tique —, com as interrupções
/// mascaradas, e a segura de vez quando o pânico reivindica o fim: no x86,
/// a parada por NMI o pega com ela na mão; no ARM, mascarado, ele não ouve
/// a SGI de parada e fica com ela, sem parar. É a sequência que se
/// atribuía à CI 492 — um núcleo secundário parado no meio de uma seção
/// crítica —, sem depender de a NMI cair nela por acaso. O que a bancada
/// confere é o que o pânico faz depois disso: relata e reinicia, sem
/// esperar por uma trava presa — a da serial e a da paginação, ele as
/// destrava antes de tomar —, ver o handler, em `main.rs`.
///
/// Com a bandeira 7, a trava é a das tabelas de páginas, que o reinício do
/// x86 toma — a ACPI acha o registrador de reinício pela tabela de
/// páginas —: a parada pega o segurador com ela, e o pânico chega ao
/// reinício. No ARM, o reinício é pela PSCI, sem a tabela de páginas, e a
/// bandeira 7 não arma nada.
///
/// Sem o núcleo 1 ligado, o fio fica esperando ele ligar: o pânico espera
/// [`ESPERA_PELO_SEGURADOR`] e vem sem ele, dizendo isso.
fn armar_o_segurador() {
    let (qual, nome) = if BANDEIRAS.load(Ordering::Relaxed) & 128 != 0 {
        (DA_PAGINACAO, "da paginacao")
    } else {
        (DOS_DORMENTES, "dos dormentes")
    };
    if qual == DA_PAGINACAO && cfg!(not(target_arch = "x86_64")) {
        crate::log_warn!("quedas", "a trava da paginacao so se segura no x86");
        return;
    }
    if let Err(motivo) =
        crate::fios::criar_no_nucleo("segurador", segurador, qual, NUCLEO_DO_SEGURADOR)
    {
        crate::log_warn!("quedas", "o segurador nao nasceu: {}", motivo);
        return;
    }
    let ate = crate::tempo::ticks() + ESPERA_PELO_SEGURADOR;
    while !SEGURANDO.load(Ordering::Acquire) && crate::tempo::ticks() < ate {
        core::hint::spin_loop();
    }
    if SEGURANDO.load(Ordering::Acquire) {
        crate::log_warn!(
            "quedas",
            "o nucleo {} segura a trava {}: o panico vem agora",
            NUCLEO_DO_SEGURADOR,
            nome
        );
    } else {
        crate::log_warn!(
            "quedas",
            "o segurador nao pegou a trava {}: o panico vem sem ele",
            nome
        );
    }
}

/// O fio do segurador, com a trava `qual` — ver [`armar_o_segurador`].
extern "C" fn segurador(qual: u64) -> ! {
    #[cfg(target_arch = "x86_64")]
    if qual == DA_PAGINACAO {
        crate::arch::x86_64::paginacao::segurar_ate_o_fim(&SEGURANDO)
    }
    let _ = qual;
    crate::tarefas::relogio::segurar_ate_o_fim(&SEGURANDO)
}

/// Quanto [`cair`] espera, no máximo, o dono da trava da serial terminar a
/// resposta que escreve — ver lá. É o teto de uma linha inteira, com folga
/// grande: no aarch64, onde o canal é a PL011 emulada, um `audit.tail` de
/// 128 registros — perto de quinhentos bytes cada, uns 60 KB — leva de 0,31
/// a 0,34 s para sair, na mediana, com o atendimento — e até 1,09 s com
/// este processador girando aqui ao lado, medido na queda no meio da coleta
/// da auditoria sob carga, em 11/11/2026. O teto de antes, meio segundo, era menos que essa
/// resposta: o aviso saía no meio dela, e nem um nem outro se lia.
const ESPERA_PELA_SERIAL_NS: u64 = 10_000_000_000;

/// O teto de voltas da mesma espera, só enquanto a régua do tempo ainda não
/// anda — uma queda planejada no começo do boot, antes de o canal atender.
/// Com a régua andando, vale só o tempo: as voltas de um processador rápido
/// acabariam antes dele.
const VOLTAS_PELA_SERIAL: u64 = 50_000_000;

/// A energia cai aqui: o aviso sai pelo canal do agente, e este
/// processador congela com as interrupções desligadas.
fn cair(p: Ponto) -> ! {
    crate::arch::sem_interrupcoes(|| {
        // Os outros processadores continuam: o canal do agente, noutro
        // núcleo, pode estar no meio de uma resposta, com a trava da serial
        // na mão. Escrever o aviso por cima dela misturaria os bytes dos
        // dois — e nem o aviso nem a resposta se leriam (a bancada da
        // queda no meio da coleta da auditoria sob carga, com a serial
        // pedindo sem parar, o pegou). Por isso, primeiro, a vez: o dono
        // solta a trava no fim da linha dele, e o aviso sai inteiro, numa
        // linha só.
        // A régua do tempo só existe com o relógio andando — a conta de
        // `metricas::nanos` precisa da janela das contas acima de zero
        // milissegundo: antes disso, a conta das voltas é o teto; depois, o
        // tempo.
        let inicio = crate::arch::ciclos();
        let mut voltas = 0u64;
        let mut guarda = loop {
            if let Some(g) = crate::serial::AGENT_LINK.try_lock() {
                break Some(g);
            }
            voltas += 1;
            let esgotou = if crate::metricas::janela_ms() > 0 {
                crate::metricas::nanos(crate::metricas::desde(inicio)) >= ESPERA_PELA_SERIAL_NS
            } else {
                voltas >= VOLTAS_PELA_SERIAL
            };
            if esgotou {
                break None;
            }
            core::hint::spin_loop();
        };
        // Sem a vez no prazo — dez segundos, muitas vezes o de uma
        // resposta —, a trava está na mão deste mesmo processador — no modo
        // post-mortem a resposta se escreve enquanto o handler executa —, ou
        // na de quem parou com ela: soltá-la à força não corre o risco de
        // ninguém. O `\n` do começo separa o aviso de uma resposta escrita
        // pela metade.
        if guarda.is_none() {
            // SAFETY: este processador congela logo abaixo, com as
            // interrupções desligadas; o dono da trava, se é ele, não volta
            // a usá-la, e, se é outro, não a soltou em dez segundos.
            unsafe { crate::serial::AGENT_LINK.force_unlock() };
            guarda = crate::serial::AGENT_LINK.try_lock();
        }
        if let Some(mut guarda) = guarda
            && let Some(porta) = guarda.as_mut()
        {
            let mut aviso = *b"\n{\"queda\":000}\n";
            let n = p as u8;
            aviso[10] = b'0' + n / 100;
            aviso[11] = b'0' + n / 10 % 10;
            aviso[12] = b'0' + n % 10;
            porta.write_bytes(&aviso);
        }
        loop {
            crate::arch::esperar_interrupcao();
        }
    });
    // O laço de cima não volta; este existe para o tipo.
    loop {
        crate::arch::esperar_interrupcao();
    }
}
