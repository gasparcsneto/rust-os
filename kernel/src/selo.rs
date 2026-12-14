//! O selo da identidade: a chave do Duke deste boot — da imagem (só nas
//! compilações de bancada), do selo medido no TPM, ou nascida numa
//! instalação nova.
//!
//! Não é o selo de código dos editores (`sigilo::codigo`): este é o par de
//! objetos selados no TPM que guarda a chave privada da identidade, em dois
//! estágios — ver `ancora::estagios` e `ancora::area` (R13-BOOT, a C-2 (b');
//! o desenho da R13-I4, §2; a I4.3).
//!
//! # De onde vem a chave
//!
//! - **Da imagem**, se a raiz traz `/etc/duke/privado/chave`, só numa
//!   compilação de bancada ([`crate::boot_medido::DE_BANCADA`]). Na de
//!   produção o arquivo presente é recusa, antes do selo e do nascimento —
//!   ver [`crate::identidade::decidir_a_chave`]. A área do selo fica sem uso.
//! - **Do selo medido**, sem o arquivo: a área v2 no começo da reserva do
//!   fim da partição de estado. As duas cópias se unem; a EK da área é
//!   conferida na conexão; o S1 de cada medição de agora dá a senha `P'` do
//!   índice de geração, e o S2 da geração lida dá a identidade, conferida
//!   pela pública da área e pela derivação de `P'` — ver
//!   [`crate::persistencia::abrir_o_selo_medido`].
//! - **Nascida**, numa instalação nova — nenhum selo, nenhum journal, nenhum
//!   índice do Duke no TPM —, só com o gancho da C-4 aprovado
//!   ([`crate::boot_medido`]): sorteada aqui, o índice de geração definido,
//!   o S1 e o S2 selados para a medição deste boot e abertos de volta, e
//!   gravada nas duas cópias antes de entrar em uso. Na compilação de
//!   produção, nada nasce até a (g).
//!
//! O que decide é `ancora::area::decidir`, testado no hospedeiro com a
//! tabela inteira. Uma área `DUKEIDT1`, do formato sem medição, é recusa:
//! "reinstale" (a (e2)). A origem é a presença do arquivo na lista da
//! instantânea medida, e não a marca da imagem: a marca só diz.
//!
//! # A EK deste boot (o I1)
//!
//! Antes da medição da configuração, [`fixar_a_ek_do_boot`] lê a área e
//! fixa a EK dela: o `ev(C)` se estende numa sessão salgada para essa EK, e
//! não para a que responder. Sem área (o nascimento), a EK que respondeu à
//! medição fica fixada, e o nascimento conecta com ela. A abertura e o
//! nascimento exigem o `ev(C)` estendido neste boot.
//!
//! # A ordem no boot
//!
//! Depois da raiz montada, da janela da partição de estado, da medição, do
//! TPM e do gerador; antes da persistência, que deriva da chave a cifra do
//! journal, a senha da âncora, a do índice de geração e as do armazém. Sem
//! identidade, a persistência não abre — recusada, se a partição tem
//! journal —, e as portas dos agentes recusam o aperto. A serial continua,
//! com o papel dela: o motivo está no `system.info`.
//!
//! # A conexão com o TPM
//!
//! A da identidade é própria e curta, e tudo sai do TPM antes de a
//! persistência conectar a dela. Quem fala com o TPM e com o cofre é a
//! persistência; este módulo decide e pede.
//!
//! # As quedas
//!
//! O nascimento é: o índice definido (`IndiceDefinido`), os dois selos
//! feitos e conferidos (`SelosFeitos`), a cópia 0 gravada, descarregada e
//! relida (`PrimeiraCopiaV2`), e a 1 (`SegundaCopiaV2`). Uma queda depois do
//! índice e antes da cópia 0 deixa o índice sem área e sem journal: o boot
//! seguinte recusa, "reinstale" (o desenho, §8.3). Uma queda depois da cópia
//! 0 deixa uma cópia inteira, que o boot seguinte abre pela união. A área
//! **não se repara aqui**: reparar é reconstruí-la do journal, depois de a
//! persistência abrir — o passo R (a I4.4, abaixo).
//!
//! # A geração com a identidade (a I4.4)
//!
//! A identidade que veio do selo deixa aqui o [`Ativo`]: onde ela mede e
//! sela, a medição deste boot e se a área pede o passo R. Com ele, toda
//! transição que avança o índice de geração — a morte de uma chave, ou o
//! conjunto vivo que encolhe — grava antes do avanço o S2 da identidade na
//! geração seguinte, para cada medição do conjunto vivo, nas duas cópias
//! (a ordem A1–A6 do desenho da R13-I4, §2.4, em
//! `persistencia::concluir_a_proxima`). O conjunto vivo vem do journal — o
//! estado da atualização e as configurações aprovadas — e da previsão do
//! PCR 8 ([`conjunto_vivo`], [`medicoes_vivas`]); **a área nunca é a fonte
//! dele** (§3.1). A área sela o produto inteiro `{M_a, M_c?} × {C_a, C_c?}`
//! ([`selados`]): a (b1) da versão (a I5.1) — a instalação sela para a
//! candidata (o G2) e a confirmação, a volta e o cancelamento avançam a
//! geração — e a da configuração (a I5.2) — o `configure` sela para a
//! `C_c`, e a confirmação e o cancelamento dela avançam. Sem o [`Ativo`] — a
//! chave da imagem —, a geração anda sem a área, como antes.
//!
//! # O boot fora do conjunto vivo (a I5.1)
//!
//! Uma medição deste boot que o journal não aprova — o conjunto vivo
//! encolheu e o avanço que a revogava não se completou, com o controle ou a
//! raiz reescritos por quem tem o disco — abre a identidade só até o passo
//! R completar o avanço, neste boot, sem abrir as sementes (A4 (b)). Depois
//! a persistência fica indisponível com [`FORA_DO_CONJUNTO_VIVO`], a chave
//! sai da memória, e o boot não sobe: na dimensão da versão, ele reinicia
//! para o que o controle diz — já o conjunto vivo ([`Dimensao`]). O
//! `cancel` da versão em que se está rodando faz o mesmo depois do A5
//! (A4 (c)). O estado é o do log, o da auditoria (no registro do A5) e o do
//! `system.info` (`outside_live_set`), distinto do journal recusado.
//!
//! # A auditoria
//!
//! O nascimento ("nascida neste boot"), a abertura sem estado anterior
//! ("reinstalação ou injeção", A2 (b)), as candidatas descartadas (o tipo e o
//! número), a área que precisa de reparo e a recusa vão para a auditoria,
//! pelo kernel, como `system.identity`, depois do `policy.load` do boot. A
//! abertura de um boot comum não: a persistência aberta já diz que a
//! identidade abriu. O aviso não é autoridade e não decide nada: a detecção
//! que vale é a pública da identidade, que os agentes fixaram.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU8, Ordering};

use alloc::vec::Vec;

use ancora::area::{self, Decisao, Leitura};
use ancora::medida::Medicao;
use politica::Codigo;
use sigilo::zeroize::Zeroize;

use crate::identidade::{self, OrigemDaChave, SituacaoDaChave};
use crate::persistencia::{self, FalhaDoSelo};
use crate::trava::Mutex;

/// O método da auditoria.
const METODO: &str = "system.identity";

/// Os PCR dos selos medidos da R13-I4 (o desenho, §2.1): o código do
/// firmware (0), o das opções (2), o do carregador (4), o Secure Boot (7) e
/// o PCR do Duke (8), onde o iniciador mede o `M`, o kernel a configuração e
/// o fecho fecha.
///
/// **Uma constante, e a única seleção fora da suíte** (A14). Uma seleção
/// com um PCR reiniciável da localidade 0 — o 16 ou o 23 — tornaria o selo
/// trivial: qualquer código no boot o reinicia e o estende com o que o selo
/// espera. A {23} só existe na suíte (`testes/boots_simulados.rs`), com o
/// `ancora::Ancora::reiniciar_pcr`, que só a feature `modo-teste` compila. O
/// `cargo xtask invariantes` confere o texto desta linha e que nenhum outro
/// lugar do kernel monta uma seleção para selar.
pub const PCRS_DOS_SELOS: [u32; 5] = [0, 2, 4, 7, 8];

/// A seleção dos selos medidos: [`PCRS_DOS_SELOS`], sempre.
pub fn selecao_dos_selos() -> ancora::medida::Selecao {
    ancora::medida::Selecao::nova(&PCRS_DOS_SELOS).expect("os PCR dos selos sao dos 24")
}

/// Onde o selo mede e sela: a seleção dos PCR e o índice de geração. No
/// boot, sempre [`PCRS_DOS_SELOS`] e o índice de geração do cofre; a suíte usa o PCR
/// dos boots simulados e um índice dela.
#[derive(Clone, Copy)]
pub struct Onde {
    selecao: ancora::medida::Selecao,
    indice: u32,
}

/// O lugar do boot.
fn do_boot() -> Onde {
    Onde {
        selecao: selecao_dos_selos(),
        indice: persistencia::INDICE_DA_GERACAO,
    }
}

// ---------------------------------------------------------------------------
// A EK deste boot (o I1)
// ---------------------------------------------------------------------------

/// A EK deste boot: a da área, fixada antes da medição da configuração, ou
/// a que respondeu à medição, sem área.
static EK_DO_BOOT: Mutex<Option<[u8; 64]>> = Mutex::new(None);

/// Fixa a EK deste boot pela área do selo, se ela tem uma cópia inteira —
/// as duas inteiras concordam, ou a decisão as recusará. No boot, antes de
/// [`crate::configuracao::medir`], para o `ev(C)` se estender numa sessão
/// salgada para a EK do nascimento da identidade, e não para a que
/// responder (o I1 do adversário do lote 1 da R13-I4).
///
/// Com a chave da imagem, a EK que a área diz pode não ser a deste TPM: a
/// medição falha, e nada depende dela — o fecho e a conferência do registro
/// não usam esta EK.
pub fn fixar_a_ek_do_boot() {
    let Ok(copias) = persistencia::ler_a_area_da_identidade() else {
        return;
    };
    if let Some(u) = area::unir(&copias) {
        let ek = *u.ek;
        crate::arch::sem_interrupcoes(|| *EK_DO_BOOT.lock() = Some(ek));
        crate::log_info!(
            "identidade",
            "a EK do TPM fixada pela area do selo antes da medicao: {}...",
            sigilo::hex_de(&ek[..8])
        );
    }
}

/// Solta a trava deste módulo, para a falha fatal. Ver `traps::fatal`.
///
/// # Safety
///
/// Só no caminho da falha fatal, com os outros núcleos parados: quem tinha
/// a trava não volta a usá-la.
pub unsafe fn destravar() {
    unsafe {
        EK_DO_BOOT.force_unlock();
        ATIVO.force_unlock();
        A_ESCREVER.force_unlock();
    }
}

/// A EK deste boot, se já há uma — ver [`fixar_a_ek_do_boot`].
pub fn ek_do_boot() -> Option<[u8; 64]> {
    crate::arch::sem_interrupcoes(|| *EK_DO_BOOT.lock())
}

/// Só para a suíte: a EK deste boot passa a ser `ek`; devolve a de antes.
#[cfg(feature = "modo-teste")]
pub fn trocar_a_ek_do_boot_de_teste(ek: Option<[u8; 64]>) -> Option<[u8; 64]> {
    crate::arch::sem_interrupcoes(|| core::mem::replace(&mut *EK_DO_BOOT.lock(), ek))
}

/// A EK que respondeu à medição da configuração: fica fixada se nenhuma
/// estava. Só a medição chama.
pub(crate) fn anotar_a_ek_vista(ek: [u8; 64]) {
    crate::arch::sem_interrupcoes(|| {
        let mut fixada = EK_DO_BOOT.lock();
        if fixada.is_none() {
            *fixada = Some(ek);
        }
    });
}

// ---------------------------------------------------------------------------
// O que o boot diz
// ---------------------------------------------------------------------------

/// O que a identidade deste boot diz, para o `system.info`: nada; aberta
/// com o journal; aberta sem ele; nascida.
static COMO_VEIO: AtomicU8 = AtomicU8::new(0);
const ABERTA_COM_ESTADO: u8 = 1;
const ABERTA_SEM_ESTADO: u8 = 2;
const NASCIDA: u8 = 3;

/// O aviso da abertura sem estado anterior (A2 (b)).
pub const SEM_ESTADO_ANTERIOR: &str = "aberta sem estado anterior: reinstalacao ou injecao";

/// O aviso do nascimento.
pub const NASCIDA_NESTE_BOOT: &str = "nascida neste boot";

/// Se a identidade aberta do selo achou estado anterior — o journal —, ou
/// `None` se ela não veio do selo neste boot.
pub fn estado_anterior() -> Option<bool> {
    match COMO_VEIO.load(Ordering::Acquire) {
        ABERTA_COM_ESTADO => Some(true),
        ABERTA_SEM_ESTADO => Some(false),
        _ => None,
    }
}

/// O aviso deste boot sobre a identidade: [`NASCIDA_NESTE_BOOT`] ou
/// [`SEM_ESTADO_ANTERIOR`]. Só sinaliza, e não decide nada.
pub fn aviso() -> Option<&'static str> {
    match COMO_VEIO.load(Ordering::Acquire) {
        ABERTA_SEM_ESTADO => Some(SEM_ESTADO_ANTERIOR),
        NASCIDA => Some(NASCIDA_NESTE_BOOT),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// O boot
// ---------------------------------------------------------------------------

/// A identidade estabelecida pelo selo.
struct Estabelecida {
    chave: [u8; 32],
    origem: OrigemDaChave,
    /// Aberta, e a partição não tinha journal desta identidade — nenhum, ou
    /// só o de outra, que não abre com ela (A2 (b)).
    sem_estado_anterior: bool,
    /// As candidatas descartadas: os S1 e os S2.
    descartadas: (usize, usize),
    /// As duas cópias não são inteiras e iguais.
    reparar: bool,
    /// A medição deste boot: a que abriu, ou a do nascimento (`μ_boot`).
    medicao: Medicao,
}

impl Drop for Estabelecida {
    fn drop(&mut self) {
        self.chave.zeroize();
    }
}

/// Por que o selo não deu uma identidade: o motivo, que o `system.info`
/// diz, e o detalhe da auditoria, com as contas quando há.
struct Recusado {
    motivo: &'static str,
    detalhe: Option<String>,
}

impl From<&'static str> for Recusado {
    fn from(motivo: &'static str) -> Recusado {
        Recusado {
            motivo,
            detalhe: None,
        }
    }
}

impl From<FalhaDoSelo> for Recusado {
    fn from(f: FalhaDoSelo) -> Recusado {
        match f {
            FalhaDoSelo::Motivo(m) => m.into(),
            // A ordem interrompida leva as contas de antes do erro (o B4 da
            // revisão da I4.3).
            FalhaDoSelo::Interrompida(m, d) => Recusado {
                motivo: m,
                detalhe: Some(format!(
                    "{m}; descartadas antes do erro: s1 {}, s2 {}",
                    d.s1, d.s2
                )),
            },
            FalhaDoSelo::Candidatas(r) => {
                let (s1, s2) = match r {
                    area::RecusaDasCandidatas::NenhumS1 { s1_descartados } => (s1_descartados, 0),
                    area::RecusaDasCandidatas::NenhumS2 {
                        s1_descartados,
                        s2_descartados,
                        ..
                    } => (s1_descartados, s2_descartados),
                };
                Recusado {
                    motivo: r.motivo(),
                    detalhe: Some(format!("{}; descartadas: s1 {s1}, s2 {s2}", r.motivo())),
                }
            }
        }
    }
}

/// Estabelece a identidade do Duke deste boot — ver o cabeçalho do módulo.
/// No boot, antes da persistência, e uma vez.
pub fn estabelecer() {
    match identidade::situacao_da_chave() {
        SituacaoDaChave::Em(OrigemDaChave::Imagem) => {
            if let Some(p) = identidade::publica_do_duke() {
                crate::log_info!(
                    "identidade",
                    "identidade do Duke {}: a chave da imagem",
                    sigilo::hex(&p)
                );
            }
            // Um selo inteiro ao lado da chave da imagem é um disco que já
            // teve uma identidade nascida aqui: a chave da imagem vence, e
            // o journal daquela, se houver, não abre com ela.
            if let Ok(copias) = persistencia::ler_a_area_da_identidade()
                && copias.iter().any(|c| matches!(c, Leitura::Valida(_)))
            {
                crate::log_warn!(
                    "identidade",
                    "a imagem traz a chave do Duke, e o disco tem um selo de identidade: o selo fica sem uso"
                );
            }
            return;
        }
        SituacaoDaChave::Em(_) => return,
        SituacaoDaChave::Sem(motivo) => {
            recusar(motivo.into());
            return;
        }
        SituacaoDaChave::Pendente => {}
    }
    #[cfg(feature = "quedas")]
    persistencia::carregar_o_plano_de_quedas();
    let inicio = crate::tempo::uptime_ms();
    let e = match pelo_selo(&do_boot(), None) {
        Ok(e) => e,
        Err(r) => {
            recusar(r);
            return;
        }
    };
    let ms = crate::tempo::uptime_ms().saturating_sub(inicio);
    let publica = sigilo::hex(&sigilo::publica_de(&e.chave));
    if let Err(motivo) = identidade::adotar_a_chave(e.chave, e.origem) {
        recusar(motivo.into());
        return;
    }
    // A identidade é a do selo: a geração anda com a área (a I4.4).
    ativar(Ativo {
        onde: do_boot(),
        medicao: e.medicao.clone(),
        refazer: e.reparar || e.descartadas != (0, 0),
        #[cfg(feature = "modo-teste")]
        vivas: None,
    });
    anunciar(&e, &publica, ms);
}

/// O log, a auditoria e o `system.info` de uma identidade estabelecida.
fn anunciar(e: &Estabelecida, publica: &str, ms: u64) {
    let auditar = |detalhe: &str| {
        crate::autorizacao::auditar_do_kernel(METODO, publica, Codigo::Allow, detalhe);
    };
    match e.origem {
        OrigemDaChave::Nascida => {
            COMO_VEIO.store(NASCIDA, Ordering::Release);
            crate::log_warn!(
                "identidade",
                "identidade do Duke {}: {}, selada no TPM pela medicao, em {} ms",
                publica,
                NASCIDA_NESTE_BOOT,
                ms
            );
            auditar(
                "nascida neste boot: selada no TPM pela medicao, as duas copias da area gravadas",
            );
        }
        _ => {
            crate::log_info!(
                "identidade",
                "identidade do Duke {}: aberta do selo medido no TPM em {} ms",
                publica,
                ms
            );
            if e.sem_estado_anterior {
                COMO_VEIO.store(ABERTA_SEM_ESTADO, Ordering::Release);
                crate::log_warn!("identidade", "{}", SEM_ESTADO_ANTERIOR);
                auditar(SEM_ESTADO_ANTERIOR);
            } else {
                COMO_VEIO.store(ABERTA_COM_ESTADO, Ordering::Release);
            }
        }
    }
    let (s1, s2) = e.descartadas;
    if s1 + s2 > 0 {
        let detalhe = format!("aberta do selo; candidatas descartadas: s1 {s1}, s2 {s2}");
        crate::log_warn!("identidade", "{}", detalhe);
        auditar(&detalhe);
    }
    if e.reparar {
        let detalhe =
            "as duas copias da area do selo nao sao inteiras e iguais: o reparo vem do journal";
        crate::log_warn!("identidade", "{}", detalhe);
        auditar(detalhe);
    }
}

/// Nenhuma identidade neste boot: o log, a auditoria, e o motivo, que a
/// persistência e o `system.info` dizem.
fn recusar(r: Recusado) {
    identidade::ficar_sem_chave(r.motivo);
    let detalhe = r.detalhe.as_deref().unwrap_or(r.motivo);
    crate::log_error!(
        "identidade",
        "sem identidade do Duke: {} — a persistencia nao abre, e as portas dos agentes recusam o aperto",
        detalhe
    );
    crate::autorizacao::auditar_do_kernel(METODO, "", Codigo::Error, detalhe);
}

/// A identidade pelo selo: a área, o journal e o TPM, a decisão, e o que
/// ela manda. `journal`, só na suíte, põe a resposta de "a partição tem
/// journal" no lugar da do disco.
fn pelo_selo(onde: &Onde, journal: Option<bool>) -> Result<Estabelecida, Recusado> {
    let copias = persistencia::ler_a_area_da_identidade()?;
    let journal = match journal {
        Some(j) => j,
        None => persistencia::ha_journal()?,
    };
    let tpm = if crate::tpm::presente() {
        Some(persistencia::indices_do_duke_no_tpm().map_err(|e| e.motivo())?)
    } else {
        None
    };
    match area::decidir(&copias, journal, tpm) {
        Decisao::Recusar(r) => Err(r.motivo().into()),
        Decisao::Abrir { reparar } => abrir(onde, &copias, reparar),
        // O nascimento — e só ele — lê o registro de eventos antes do fecho
        // (a (g), em `boot_medido`): depois desta decisão, sem índice do
        // Duke no TPM, nenhum selo de identidade existente abre.
        Decisao::Nascer => {
            let (chave, medicao) = nascer(onde).map_err(|motivo| Recusado {
                motivo,
                detalhe: crate::boot_medido::detalhe_da_recusa(motivo),
            })?;
            Ok(Estabelecida {
                chave,
                origem: OrigemDaChave::Nascida,
                sem_estado_anterior: false,
                descartadas: (0, 0),
                reparar: false,
                medicao,
            })
        }
    }
}

/// Abre o selo medido das cópias unidas (o desenho, §2.3). A área não se
/// repara aqui.
fn abrir(onde: &Onde, copias: &[Leitura; 2], reparar: bool) -> Result<Estabelecida, Recusado> {
    let uniao = area::unir(copias).ok_or("a decisao abriu sem uma copia inteira")?;
    let (aberta, medicao) = persistencia::abrir_o_selo_medido(
        &uniao,
        onde.selecao,
        onde.indice,
        || {
            // O I1: a abertura exige o `ev(C)` deste boot estendido, numa
            // sessão salgada para a EK da área. Sem ele, o PCR 8 não diz a
            // configuração que o selo exige.
            if crate::boot_medido::configuracao_estendida() {
                Ok(())
            } else {
                Err(
                    "o evento da configuracao nao foi estendido no PCR 8 neste boot: o selo nao abre",
                )
            }
        },
    )?;
    // A2 (b): o journal desta identidade, e não a magia de um registro, que
    // o journal de antes deixado no disco por quem injeta uma também tem.
    let com_estado = persistencia::ha_journal_desta_identidade(aberta.identidade.como_bytes());
    Ok(Estabelecida {
        chave: *aberta.identidade.como_bytes(),
        origem: OrigemDaChave::Selada,
        sem_estado_anterior: !com_estado,
        descartadas: (aberta.s1_descartados, aberta.s2_descartados),
        reparar,
        medicao,
    })
}

/// A recusa do nascimento com uma configuração no estado 2 (A11).
pub const NASCER_COM_ESTADO_2: &str =
    "a configuracao medida tem uma entrada ilegivel (estado 2): conserte o disco e reinicie";

/// Uma instalação nova (o desenho, §2.5): a configuração sem estado 2, a
/// EK deste boot, a chave sorteada, os selos no TPM pela persistência — com
/// o gancho da C-4 e a fórmula do PCR 8 antes de qualquer escrita —, e as
/// duas cópias gravadas, cada uma descarregada e relida antes da seguinte.
/// A chave só volta depois da primeira cópia durável, com a `μ₀`.
fn nascer(onde: &Onde) -> Result<([u8; 32], Medicao), &'static str> {
    if crate::configuracao::tem_estado_2() {
        return Err(NASCER_COM_ESTADO_2);
    }
    let ek = ek_do_boot()
        .ok_or("a EK do TPM nao foi fixada na medicao da configuracao: a identidade nao nasce")?;
    let mut chave =
        crate::aleatorio::chave().map_err(|_| "sem entropia: a identidade nao nasce")?;
    let r = gravar_o_nascimento(onde, &ek, &chave);
    if r.is_err() {
        chave.zeroize();
    }
    r.map(|mu0| (chave, mu0))
}

fn gravar_o_nascimento(
    onde: &Onde,
    ek: &[u8; 64],
    chave: &[u8; 32],
) -> Result<Medicao, &'static str> {
    let (nova, mu0) =
        persistencia::nascer_no_selo_medido(chave, onde.selecao, onde.indice, ek, |mu0, oito| {
            crate::boot_medido::conferir_para_nascer(mu0, oito)?;
            crate::boot_medido::pcr8_do_nascimento(mu0)
        })?;
    let mut bytes = alloc::vec![0u8; area::TAM_COPIA];
    let copia: &mut [u8; area::TAM_COPIA] = bytes
        .as_mut_slice()
        .try_into()
        .map_err(|_| "o tamanho da copia da area")?;
    nova.escrever(copia);
    let copia: &[u8; area::TAM_COPIA] = copia;
    persistencia::gravar_a_area_da_identidade(0, copia).inspect_err(|m| {
        crate::log_error!(
            "identidade",
            "a primeira copia da area do selo nao foi gravada ({}): a identidade nao nasce",
            m
        );
    })?;
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::PrimeiraCopiaV2);
    // A primeira cópia é durável: a identidade existe. Sem a segunda, o
    // boot seguinte abre a primeira pela união.
    if let Err(m) = persistencia::gravar_a_area_da_identidade(1, copia) {
        crate::log_error!(
            "identidade",
            "a segunda copia da area do selo nao foi gravada ({}): o proximo boot abre pela primeira",
            m
        );
    }
    #[cfg(feature = "quedas")]
    crate::quedas::aqui(crate::quedas::Ponto::SegundaCopiaV2);
    Ok(mu0)
}

// ---------------------------------------------------------------------------
// A geração com a identidade (a I4.4)
// ---------------------------------------------------------------------------

/// O selo medido deste boot, quando a identidade veio dele — aberta ou
/// nascida: onde ela mede e sela, a medição deste boot (`μ_boot`), e se a
/// área pede o passo R mesmo inteira (as cópias diferentes, ou candidatas
/// descartadas, que um S1 ou um S2 que não abre deixa na área). Com a chave
/// da imagem, nenhum: a geração anda sem a área.
#[derive(Clone)]
pub(crate) struct Ativo {
    pub(crate) onde: Onde,
    pub(crate) medicao: Medicao,
    pub(crate) refazer: bool,
    /// Só na suíte: o conjunto vivo, no lugar da previsão — os boots
    /// simulados medem o PCR 23, e a previsão é do PCR 8.
    #[cfg(feature = "modo-teste")]
    vivas: Option<Vec<Medicao>>,
}

static ATIVO: Mutex<Option<Ativo>> = Mutex::new(None);

fn ativar(a: Ativo) {
    crate::arch::sem_interrupcoes(|| *ATIVO.lock() = Some(a));
}

/// O selo medido deste boot, se a identidade veio dele.
pub(crate) fn ativo() -> Option<Ativo> {
    crate::arch::sem_interrupcoes(|| ATIVO.lock().clone())
}

/// O passo R refez a área: ela não pede mais nada neste boot.
pub(crate) fn area_refeita() {
    crate::arch::sem_interrupcoes(|| {
        if let Some(a) = ATIVO.lock().as_mut() {
            a.refazer = false;
        }
    });
}

/// O passo R deste boot não refez a área para o conjunto vivo do journal
/// (a revisão adversarial do lote da troca, B-5): ela ainda pede o passo R,
/// e a reconciliação não aponta o controle para uma tentativa nova
/// ([`area_por_refazer`]). O boot seguinte tenta de novo.
pub(crate) fn area_nao_refeita() {
    crate::arch::sem_interrupcoes(|| {
        if let Some(a) = ATIVO.lock().as_mut() {
            a.refazer = true;
        }
    });
}

/// Se a área deste boot ainda pede o passo R: o selo medido ativo, e a
/// área que não confere com o conjunto vivo do journal — ou com candidatas
/// descartadas — sem o passo R a ter refeito. Sem o selo, nenhuma área: a
/// geração anda sem ela.
pub(crate) fn area_por_refazer() -> bool {
    ativo().is_some_and(|a| a.refazer)
}

/// Um membro do conjunto vivo `L` (o desenho da R13-I4, §3.1): a versão —
/// o resumo do manifesto — e a configuração aprovada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Membro {
    pub versao: [u8; 32],
    pub configuracao: [u8; 32],
}

/// As versões de `L`: o `M_a` e o `M_c` do estado da atualização no
/// journal; sem estado, a versão deste boot — a linha de base, como a do
/// `C_a` ([`crate::slots::campo_das_configuracoes`]).
fn versoes_de(estado: Option<&atualizacao::estado::Estado>) -> Vec<[u8; 32]> {
    match estado {
        Some(e) => core::iter::once(e.ativo.manifesto)
            .chain(e.candidato.map(|c| c.manifesto))
            .collect(),
        None => crate::slots::arranque()
            .map(|a| a.manifesto)
            .into_iter()
            .collect(),
    }
}

/// As configurações de `L`: o `C_a` e o `C_c` do journal; sem elas, o `C`
/// medido neste boot.
fn configuracoes_de(c: Option<&crate::slots::Configuracoes>) -> Vec<[u8; 32]> {
    match c {
        Some(c) => core::iter::once(c.ativa).chain(c.candidata).collect(),
        None => crate::configuracao::medida()
            .map(|m| m.c)
            .into_iter()
            .collect(),
    }
}

/// O conjunto vivo `L = {M_a, M_c?} × {C_a, C_c?}` de um estado da
/// atualização e das configurações aprovadas, como o journal os diz (§3.1).
/// **A área nunca é a fonte de `L`**: ela é escrita por quem tem o disco, e
/// selar para o que ela diz seria entregar a identidade a quem escolhe a
/// medição.
pub fn conjunto_vivo(
    estado: Option<&atualizacao::estado::Estado>,
    configuracoes: Option<&crate::slots::Configuracoes>,
) -> Vec<Membro> {
    let cs = configuracoes_de(configuracoes);
    versoes_de(estado)
        .into_iter()
        .flat_map(|versao| {
            cs.iter().map(move |&configuracao| Membro {
                versao,
                configuracao,
            })
        })
        .collect()
}

/// Se `L` encolhe de `antes` para `depois`: algum membro de antes não está
/// depois. É o gatilho do avanço da geração fora da morte de chave (§8.4):
/// a transição do estado, e não o tipo da entrada. Crescer não avança.
pub fn encolhe(antes: &[Membro], depois: &[Membro]) -> bool {
    antes.iter().any(|m| !depois.contains(m))
}

/// Os membros de `L` que a área sela: o produto inteiro
/// `{M_a, M_c?} × {C_a, C_c?}` — a versão ativa e a candidata (a (b1) da
/// versão, a I5.1), em cada configuração aprovada, a ativa e a candidata (a
/// (b1) da configuração, a I5.2; o desenho, §3.4: a raiz é uma só para os
/// dois slots, e cada componente de cada par foi aprovado pelo quórum).
pub fn selados(
    estado: Option<&atualizacao::estado::Estado>,
    configuracoes: Option<&crate::slots::Configuracoes>,
) -> Vec<Membro> {
    selados_de(&conjunto_vivo(estado, configuracoes))
}

/// Os membros do conjunto vivo `l` que a área sela — ver [`selados`]:
/// todos. **A área nunca é a fonte de `L`**: `l` vem do journal
/// ([`conjunto_vivo`]).
pub fn selados_de(l: &[Membro]) -> Vec<Membro> {
    l.to_vec()
}

/// Se a área de `depois` sela algum membro que a de `antes` não sela: o
/// crescimento (G1–G3, o desenho, §3.5) — a instalação de uma versão nova,
/// o `configure` de uma configuração nova, ou as duas juntas.
pub fn cresce(antes: &[Membro], depois: &[Membro]) -> bool {
    let (a, d) = (selados_de(antes), selados_de(depois));
    d.iter().any(|m| !a.contains(m))
}

/// O PCR do iniciador, que a plataforma prevista pode trocar (a C-3 (p)).
const PCR_DO_INICIADOR: u32 = 4;
/// O PCR das variáveis do Secure Boot, que a plataforma prevista troca (a
/// I6.4).
const PCR_DAS_VARIAVEIS: u32 = 7;

/// A previsão da medição de `m` (§3.1): os PCR do firmware lidos `agora`,
/// menos o PCR 4 e o PCR 7 que a plataforma prevista de `m.configuracao`
/// nas `configuracoes` aprovadas diz (a C-3 (p): o iniciador aprovado pela
/// configuração, a I6.3, e as variáveis do Secure Boot, a I6.4) — sem ela,
/// os de agora, a linha de base —, e o PCR 8 pela fórmula do nascimento,
/// `E(E(0, H(ev(M))), H(ev(C)))`, com a arquitetura deste kernel
/// ([`crate::boot_medido::pcr8_esperado`]).
///
/// Por isso o passo R num boot sob a `C_c` sela os membros da `C_a` com o
/// PCR 4 e o PCR 7 **de antes**, e o inverso. Uma seleção sem o PCR — a dos
/// boots simulados da suíte, no PCR 23 — não tem o que trocar. O PCR 0 e o
/// 2 são sempre os de agora: nenhuma janela os prevê (a C-3).
pub fn prever(
    m: &Membro,
    agora: &Medicao,
    configuracoes: Option<&crate::slots::Configuracoes>,
) -> Result<Medicao, &'static str> {
    let ev_m = crate::registro_tcg::evento_do_manifesto(&m.versao);
    let ev_c = crate::configuracao::evento_de(&m.configuracao);
    let mut mu = agora.clone();
    let plataforma = configuracoes.map_or(crate::slots::Plataforma::DE_AGORA, |c| {
        c.plataforma_de(&m.configuracao)
    });
    if let Some(pcr4) = plataforma.pcr4
        && mu.selecao().contem(PCR_DO_INICIADOR)
        && !mu.definir(PCR_DO_INICIADOR, &pcr4)
    {
        return Err("a selecao dos selos nao aceitou o PCR 4 previsto");
    }
    if let Some(pcr7) = plataforma.pcr7
        && mu.selecao().contem(PCR_DAS_VARIAVEIS)
        && !mu.definir(PCR_DAS_VARIAVEIS, &pcr7)
    {
        return Err("a selecao dos selos nao aceitou o PCR 7 previsto");
    }
    if !mu.definir(8, &crate::boot_medido::pcr8_esperado(&ev_m, &ev_c)) {
        return Err("a selecao dos selos nao tem o PCR 8");
    }
    Ok(mu)
}

/// As medições do conjunto vivo que a área sela ([`selados`]), previstas a
/// partir do journal — o estado da atualização e as configurações
/// aprovadas, com a plataforma de cada uma — e dos PCR do firmware lidos
/// agora pela âncora. Sem nenhum membro, a recusa: nada se sela, e nada
/// avança.
pub(crate) fn medicoes_vivas() -> Result<Vec<Medicao>, &'static str> {
    let configuracoes = crate::slots::configuracoes_do_journal();
    medicoes_de(
        &selados(
            crate::slots::estado_do_journal().as_ref(),
            configuracoes.as_ref(),
        ),
        configuracoes.as_ref(),
    )
}

/// As medições de `membros`, previstas dos PCR do firmware lidos agora pela
/// âncora, da plataforma de cada configuração em `configuracoes` e do PCR 8
/// pela fórmula ([`prever`]). O A2 de um avanço as pede para os membros de
/// `L₁` — o conjunto vivo depois do registro, com as configurações que ele
/// grava —, e o passo R para os do journal ([`medicoes_vivas`]). Sem nenhum
/// membro, a recusa: nada se sela, e nada avança.
pub(crate) fn medicoes_de(
    membros: &[Membro],
    configuracoes: Option<&crate::slots::Configuracoes>,
) -> Result<Vec<Medicao>, &'static str> {
    let a = ativo().ok_or("a identidade deste boot nao veio do selo")?;
    #[cfg(feature = "modo-teste")]
    if let Some(v) = a.vivas {
        return Ok(v);
    }
    if membros.is_empty() {
        return Err("o conjunto vivo nao se calcula: sem a versao ou sem a configuracao");
    }
    let agora = persistencia::ler_os_pcrs(a.onde.selecao).map_err(|e| e.motivo())?;
    membros
        .iter()
        .map(|m| prever(m, &agora, configuracoes))
        .collect()
}

/// A auditoria do passo R (A15): como `system.identity`, em nome do kernel,
/// e no registro do A5 — o de boot, que leva a auditoria que falta gravar.
pub(crate) fn auditar_o_passo_r(detalhe: &str) {
    let publica = identidade::publica_do_duke()
        .map(|p| sigilo::hex(&p))
        .unwrap_or_default();
    crate::log_warn!("identidade", "{}", detalhe);
    crate::autorizacao::auditar_do_kernel(METODO, &publica, Codigo::Allow, detalhe);
}

// ---------------------------------------------------------------------------
// O boot fora do conjunto vivo (a I5.1)
// ---------------------------------------------------------------------------

/// O motivo do boot fora do conjunto vivo: o da persistência, o da
/// identidade e o da autoridade — distinto do journal recusado.
pub const FORA_DO_CONJUNTO_VIVO: &str = "a medicao deste boot esta fora do conjunto vivo: o avanco se completou sem abrir as sementes, e o boot nao sobe";

/// Por que este boot está fora do conjunto vivo: a versão dele saiu (a
/// dimensão M — o controle apontava para ela), a configuração da raiz saiu
/// (a dimensão C, a I5.2), ou não se sabe — um boot que não veio de um slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dimensao {
    /// A versão deste boot não é nenhuma das de `L₁`: o controle já diz
    /// `L₁` (o A3), e o boot reinicia.
    Versao,
    /// A versão está em `L₁`, e a configuração medida não, com ela: a raiz
    /// é a configuração que saiu. O passo R para, com o motivo — "escreva
    /// C = …" ([`configuracao_a_escrever`]) —, e o operador escreve a raiz
    /// e reinicia (A4 (b)); o `cancel` dela neste boot reinicia (A4 (c)).
    Configuracao,
    /// Não se sabe: a máquina para, sem reiniciar.
    Outra,
}

/// A dimensão do boot fora de `l` (o `L₁`), pela versão deste boot — o
/// manifesto que o iniciador mediu — e pela configuração medida: a versão
/// que saiu; a versão que ficou, com a configuração que saiu; ou nenhuma
/// que se saiba, fora de um slot ou sem medição.
pub fn dimensao_de(
    versao_do_boot: Option<[u8; 32]>,
    configuracao_do_boot: Option<[u8; 32]>,
    l: &[Membro],
) -> Dimensao {
    match (versao_do_boot, configuracao_do_boot) {
        (Some(v), _) if !l.iter().any(|m| m.versao == v) => Dimensao::Versao,
        (Some(v), Some(c)) if !l.iter().any(|m| m.versao == v && m.configuracao == c) => {
            Dimensao::Configuracao
        }
        _ => Dimensao::Outra,
    }
}

/// O boot fora do conjunto vivo: nenhum (0), na versão (1), outro (2), na
/// configuração (3).
static FORA: AtomicU8 = AtomicU8::new(0);

/// Na dimensão da configuração, o `C` que a raiz tem de ter — o do `L₁`
/// para a versão deste boot —, para o motivo da parada.
static A_ESCREVER: Mutex<Option<[u8; 32]>> = Mutex::new(None);

/// Se este boot está fora do conjunto vivo, e em que dimensão.
pub fn fora() -> Option<Dimensao> {
    match FORA.load(Ordering::Acquire) {
        1 => Some(Dimensao::Versao),
        2 => Some(Dimensao::Outra),
        3 => Some(Dimensao::Configuracao),
        _ => None,
    }
}

/// Num boot fora do conjunto vivo na dimensão da configuração: o `C` que o
/// operador escreve na raiz — o aprovado do journal (o desenho, §2.4, A4
/// (b)). A ferramenta do `xtask` (`cargo xtask configuracao`) confere os
/// arquivos contra ele antes de escrevê-los.
pub fn configuracao_a_escrever() -> Option<[u8; 32]> {
    crate::arch::sem_interrupcoes(|| *A_ESCREVER.lock())
}

/// O motivo da parada na dimensão da configuração, com o `C` a escrever —
/// e, se este boot mediu a plataforma de outra configuração, o que mais
/// volta com ele ([`a_voltar_neste_boot`]).
pub fn motivo_da_configuracao(c: &[u8; 32]) -> String {
    alloc::format!(
        "a configuracao da raiz nao e a aprovada: escreva C = {} (cargo xtask configuracao escrever){} e reinicie",
        sigilo::hex(c),
        texto_a_voltar(a_voltar_neste_boot())
    )
}

/// A plataforma de antes que também volta, num boot que roda fora do
/// conjunto vivo na dimensão da configuração — o boot seguinte a um
/// `cancel` da `C_c` dado num boot sob ela (A4 (c)): o iniciador, se o PCR
/// 4 deste boot não é o que o journal guarda para a configuração que
/// ficou, e as variáveis do Secure Boot, se o PCR 7 não é. Só diagnóstico:
/// nada abre, nem recusa, por ele.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AVoltar {
    /// O iniciador de antes (o PCR 4).
    pub iniciador: bool,
    /// As variáveis do Secure Boot de antes (o PCR 7).
    pub variaveis: bool,
}

/// O que volta, pela plataforma que o journal guarda para a configuração
/// que ficou e pelos PCR 4 e 7 deste boot. Um PCR que o journal não guarda
/// (`None`, o de agora) ou que este boot não mediu não pede nada: o
/// diagnóstico só afirma o que sabe.
pub fn a_voltar(
    ativa: &crate::slots::Plataforma,
    pcr4: Option<[u8; 32]>,
    pcr7: Option<[u8; 32]>,
) -> AVoltar {
    let difere = |guardado: Option<[u8; 32]>, medido: Option<[u8; 32]>| matches!((guardado, medido), (Some(g), Some(m)) if g != m);
    AVoltar {
        iniciador: difere(ativa.pcr4, pcr4),
        variaveis: difere(ativa.pcr7, pcr7),
    }
}

/// O que volta, pelas configurações do journal e pela medição com que a
/// identidade deste boot abriu: o que [`ficar_fora`] anota. Sem uma das
/// duas, nada.
pub fn o_que_volta(
    conf: Option<&crate::slots::Configuracoes>,
    medicao: Option<&Medicao>,
) -> AVoltar {
    let medido = |pcr: u32| medicao.and_then(|m| m.valor(pcr).copied());
    conf.map_or(AVoltar::default(), |c| {
        a_voltar(&c.plataformas.ativa, medido(4), medido(7))
    })
}

/// O complemento do motivo da parada: vazio se nada da plataforma volta.
/// Sem acento, como todo texto do log.
pub fn texto_a_voltar(v: AVoltar) -> &'static str {
    match (v.iniciador, v.variaveis) {
        (false, false) => "",
        (true, false) => {
            ", volte o iniciador de antes (cargo xtask plataforma escrever, com o .efi guardado na ESP)"
        }
        (false, true) => {
            ", volte as variaveis do Secure Boot de antes pelo firmware (o kernel nao as grava: sem elas a identidade nao abre mais)"
        }
        (true, true) => {
            ", volte o iniciador de antes (cargo xtask plataforma escrever, com o .efi guardado na ESP) e as variaveis do Secure Boot de antes pelo firmware (o kernel nao as grava: sem elas a identidade nao abre mais)"
        }
    }
}

/// O que volta neste boot (bit 0, o iniciador; bit 1, as variáveis), que
/// [`ficar_fora`] anota na dimensão da configuração.
static A_VOLTAR: AtomicU8 = AtomicU8::new(0);

/// Anota o que volta além da raiz, para o motivo da parada: a plataforma
/// guardada no journal para a configuração que ficou contra os PCR 4 e 7
/// da medição com que a identidade deste boot abriu. Não lê a medida da
/// configuração (a raiz): as aprovadas só servem para selar (o desenho da
/// R13-I4, §8.1), e aqui nada se decide — é o texto da parada.
fn anotar_o_que_volta() {
    let v = o_que_volta(
        crate::slots::configuracoes_do_journal().as_ref(),
        ativo().as_ref().map(|a| &a.medicao),
    );
    A_VOLTAR.store(
        u8::from(v.iniciador) | (u8::from(v.variaveis) << 1),
        Ordering::Release,
    );
}

/// O que [`ficar_fora`] anotou que volta, além da raiz.
pub fn a_voltar_neste_boot() -> AVoltar {
    let b = A_VOLTAR.load(Ordering::Acquire);
    AVoltar {
        iniciador: b & 1 != 0,
        variaveis: b & 2 != 0,
    }
}

/// Este boot está fora do conjunto vivo `l` — o `L₁` do journal —: o
/// passo R (A4 (b)) ou o avanço de um `cancel` da medição em que se está
/// rodando (A4 (c)) o anotam, antes de o avanço se completar; a
/// persistência, depois do A5, fica indisponível e larga a chave
/// ([`largar_a_chave_fora`]). Devolve a dimensão.
pub(crate) fn ficar_fora(l: &[Membro]) -> Dimensao {
    let versao = crate::slots::arranque().map(|a| a.manifesto);
    let d = dimensao_de(versao, crate::configuracao::medida().map(|m| m.c), l);
    if d == Dimensao::Configuracao {
        let c = l
            .iter()
            .find(|m| Some(m.versao) == versao)
            .map(|m| m.configuracao);
        crate::arch::sem_interrupcoes(|| *A_ESCREVER.lock() = c);
        anotar_o_que_volta();
    }
    FORA.store(
        match d {
            Dimensao::Versao => 1,
            Dimensao::Outra => 2,
            Dimensao::Configuracao => 3,
        },
        Ordering::Release,
    );
    match d {
        Dimensao::Versao => crate::log_error!(
            "identidade",
            "{} (a versao deste boot saiu: reinicia para o que o controle diz)",
            FORA_DO_CONJUNTO_VIVO
        ),
        Dimensao::Configuracao => crate::log_error!(
            "identidade",
            "{} ({})",
            FORA_DO_CONJUNTO_VIVO,
            configuracao_a_escrever().map_or_else(
                || String::from("a configuracao da raiz saiu"),
                |c| motivo_da_configuracao(&c)
            )
        ),
        Dimensao::Outra => {
            crate::log_error!("identidade", "{} (a maquina para)", FORA_DO_CONJUNTO_VIVO)
        }
    }
    d
}

/// A chave da identidade sai da memória num boot fora do conjunto vivo,
/// depois do A5: nada sobe com ela. Na suíte, com o conjunto vivo dela no
/// lugar da previsão (`ativar_de_teste`), a chave é a da imagem, de todos
/// os casos: fica.
pub(crate) fn largar_a_chave_fora() {
    #[cfg(feature = "modo-teste")]
    if ativo().is_some_and(|a| a.vivas.is_some()) {
        return;
    }
    identidade::largar_a_chave(FORA_DO_CONJUNTO_VIVO);
}

/// Só para a suíte: o boot deixa de estar fora do conjunto vivo, e devolve
/// em que dimensão estava.
#[cfg(feature = "modo-teste")]
pub fn sair_de_fora_de_teste() -> Option<Dimensao> {
    let d = fora();
    FORA.store(0, Ordering::Release);
    crate::arch::sem_interrupcoes(|| *A_ESCREVER.lock() = None);
    d
}

// ---------------------------------------------------------------------------
// A suíte
// ---------------------------------------------------------------------------

/// Só para a suíte: o lugar dos boots simulados — a `selecao` (o PCR 23) e
/// um `indice` de geração da suíte, que ela apaga no fim.
#[cfg(feature = "modo-teste")]
pub fn onde_de_teste(selecao: ancora::medida::Selecao, indice: u32) -> Onde {
    Onde { selecao, indice }
}

/// Só para a suíte: o que o caminho do selo deu, sem a chave.
#[cfg(feature = "modo-teste")]
#[derive(Debug, PartialEq, Eq)]
pub struct DeTeste {
    /// A pública da identidade.
    pub publica: [u8; 32],
    pub origem: OrigemDaChave,
    pub sem_estado_anterior: bool,
    pub descartadas: (usize, usize),
    pub reparar: bool,
}

/// Só para a suíte: o caminho do selo inteiro em `onde` — a área, o journal
/// (ou `journal`, no lugar do do disco) e o TPM, a decisão, a abertura ou o
/// nascimento —, sem adotar a chave. A recusa: o motivo, e o detalhe da
/// auditoria.
#[cfg(feature = "modo-teste")]
pub fn pelo_selo_de_teste(
    onde: &Onde,
    journal: Option<bool>,
) -> Result<DeTeste, (&'static str, Option<String>)> {
    match pelo_selo(onde, journal) {
        Ok(e) => Ok(DeTeste {
            publica: sigilo::publica_de(&e.chave),
            origem: e.origem,
            sem_estado_anterior: e.sem_estado_anterior,
            descartadas: e.descartadas,
            reparar: e.reparar,
        }),
        Err(r) => Err((r.motivo, r.detalhe)),
    }
}

/// Só para a suíte: o nascimento em `onde` fora da decisão — a chave
/// sorteada, selada, conferida e gravada nas duas cópias —, sem adotá-la. A
/// pública dela.
#[cfg(feature = "modo-teste")]
pub fn nascer_de_teste(onde: &Onde) -> Result<[u8; 32], &'static str> {
    let (mut chave, _) = nascer(onde)?;
    let publica = sigilo::publica_de(&chave);
    chave.zeroize();
    Ok(publica)
}

/// Só para a suíte: o nascimento em `onde` com a `chave` dada — a que a
/// escuta do barramento procura —, pelo mesmo caminho, gravado nas duas
/// cópias, sem adotá-la.
#[cfg(feature = "modo-teste")]
pub fn nascer_de_teste_com(onde: &Onde, chave: &[u8; 32]) -> Result<(), &'static str> {
    let ek = ek_do_boot().ok_or("a EK do TPM nao foi fixada na medicao da configuracao")?;
    gravar_o_nascimento(onde, &ek, chave).map(|_| ())
}

/// Só para a suíte: o selo medido deste boot passa a ser `onde`, com a
/// medição `medicao` e o conjunto vivo `vivas` no lugar da previsão — ou
/// nenhum —, e devolve o de antes. A identidade é a da suíte, a da imagem:
/// com ele, a geração anda com a área, como num boot pelo selo.
#[cfg(feature = "modo-teste")]
pub fn ativar_de_teste(ativo: Option<(Onde, Medicao, Vec<Medicao>)>) -> Option<(Onde, Medicao)> {
    let novo = ativo.map(|(onde, medicao, vivas)| Ativo {
        onde,
        medicao,
        refazer: false,
        vivas: Some(vivas),
    });
    crate::arch::sem_interrupcoes(|| core::mem::replace(&mut *ATIVO.lock(), novo))
        .map(|a| (a.onde, a.medicao))
}

/// Só para a suíte: o caminho do selo inteiro em `onde`, como
/// [`pelo_selo_de_teste`], e o que o boot anuncia — o log e a auditoria
/// (o B4 da revisão da I4.3: um caso lê o registro das descartadas). O
/// `system.info` volta a dizer o que dizia.
#[cfg(feature = "modo-teste")]
pub fn anunciar_de_teste(onde: &Onde, journal: Option<bool>) -> Result<DeTeste, &'static str> {
    let e = pelo_selo(onde, journal).map_err(|r| r.motivo)?;
    let publica = sigilo::hex(&sigilo::publica_de(&e.chave));
    let como_veio = COMO_VEIO.load(Ordering::Acquire);
    anunciar(&e, &publica, 0);
    COMO_VEIO.store(como_veio, Ordering::Release);
    Ok(DeTeste {
        publica: sigilo::publica_de(&e.chave),
        origem: e.origem,
        sem_estado_anterior: e.sem_estado_anterior,
        descartadas: e.descartadas,
        reparar: e.reparar,
    })
}
