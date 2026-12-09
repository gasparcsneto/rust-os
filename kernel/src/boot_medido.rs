//! O gancho da C-4 (f1)+(g) no nascimento da identidade (R13-BOOT; o
//! desenho da R13-I4, §5 e §2.5; a I4.3).
//!
//! # A compilação decide, e nunca o disco
//!
//! A **compilação de produção** é a que não tem `modo-teste`, `quedas` nem
//! `imagem-de-bancada`: só ela se publica (`cargo xtask publicar`). As
//! outras três são as **de bancada** ([`DE_BANCADA`]). A decisão vem da
//! compilação, medida em `M`; a marca `/etc/duke/imagem` é escrita por quem
//! tem o disco e só diz ([`crate::imagem`]).
//!
//! # O que se confere antes de nascer
//!
//! - **Na produção, nada nasce** até o lote da C-4 trazer a (g) — a
//!   condição de plataforma, o registro de eventos conferido antes do fecho,
//!   os separadores, o evento do iniciador e o Secure Boot por classe. Sem
//!   ela, [`conferir_para_nascer`] recusa sempre ([`SEM_A_G`]). Sem
//!   instalação a preservar (a (e2)), o custo é nenhum.
//! - **Nas compilações de bancada**, o mínimo da I4 ([`minimo`]): o `ev(C)`
//!   estendido neste boot, e os PCR 0, 2, 4 e 7 diferentes de zero. O TPM
//!   presente é o que deu a medição. O byte `estado` da entrega é a palavra
//!   do iniciador e não entra na conta.
//! - **Em toda compilação**, a fórmula do PCR 8 ([`pcr8_do_nascimento`]): o
//!   valor lido é `E(E(0, H(ev(M))), H(ev(C)))`, com o `M` que o kernel
//!   conferiu no slot e o `C` medido neste boot. Uma medição fora da fórmula
//!   não seria prevista pela (b1) nenhuma, e trancaria a identidade na
//!   primeira atualização.
//!
//! # O mínimo não é a (f1)+(g)
//!
//! Num firmware que não mede com o TPM acessível, um programa EFI estende os
//! PCR 0, 2, 4 e 7 com valores diferentes de zero e o 8 com o `ev(M)`, e
//! encadeia o iniciador legítimo: o mínimo passa, e a identidade nasce
//! selada para valores que o programa repete. Por isso a produção não
//! nasce com ele. A abertura tem o mesmo limite (um firmware que repete as
//! medições abre todo selo); o documento das classes da C-4 (a) o escreve.
//!
//! # A suíte
//!
//! A suíte simula boots no PCR 23 (`testes/boots_simulados.rs`), sem o PCR 8
//! de um boot de verdade: ela injeta os dois vereditos (`injetar_de_teste`,
//! só na suíte) e confere as funções puras com medições sintéticas.

use ancora::medida::{self, Medicao};
use atualizacao::medicao::Evento;

/// Se esta é uma compilação de bancada: com `modo-teste`, `quedas` ou
/// `imagem-de-bancada`. A de produção é a sem as três.
pub const DE_BANCADA: bool = cfg!(any(
    feature = "modo-teste",
    feature = "quedas",
    feature = "imagem-de-bancada"
));

/// A recusa de todo nascimento na compilação de produção, até a (g).
pub const SEM_A_G: &str =
    "a conferencia do boot medido nao existe nesta versao: a identidade nao nasce";

/// Os PCR do firmware que o mínimo exige diferentes de zero.
const PCRS_DO_FIRMWARE: [u32; 4] = [0, 2, 4, 7];

/// O PCR do Duke.
const PCR_DO_DUKE: u32 = 8;

/// O gancho da C-4 antes do nascimento (§5), com a medição `mu0` lida neste
/// boot. Na produção, a recusa; nas de bancada, o [`minimo`].
pub fn conferir_para_nascer(mu0: &Medicao) -> Result<(), &'static str> {
    #[cfg(feature = "modo-teste")]
    if let Some((gancho, _)) = injetado() {
        return gancho;
    }
    if !DE_BANCADA {
        return Err(SEM_A_G);
    }
    minimo(mu0, configuracao_estendida())
}

/// O mínimo da I4, das compilações de bancada: o `ev(C)` estendido neste
/// boot (`estendido`), e os PCR 0, 2, 4 e 7 da medição diferentes de zero —
/// um firmware que mediu alguma coisa. Uma medição sem algum deles não
/// passa.
pub fn minimo(mu0: &Medicao, estendido: bool) -> Result<(), &'static str> {
    if !estendido {
        return Err("o evento da configuracao nao foi estendido no PCR 8 neste boot");
    }
    for pcr in PCRS_DO_FIRMWARE {
        match mu0.valor(pcr) {
            Some(v) if *v != [0; 32] => {}
            Some(_) => {
                return Err("um PCR do firmware (0, 2, 4 ou 7) e zero: o firmware nao mediu");
            }
            None => return Err("a medicao nao tem os PCR do firmware (0, 2, 4 e 7)"),
        }
    }
    Ok(())
}

/// Se o `ev(C)` deste boot foi estendido no PCR 8 e conferido.
pub fn configuracao_estendida() -> bool {
    matches!(
        crate::configuracao::medida().map(|m| m.evento),
        Some(crate::configuracao::Evento::Estendido { .. })
    )
}

/// A fórmula do PCR 8 no nascimento (§2.5, passo 2), com o `M` do slot e o
/// `C` medidos neste boot.
pub fn pcr8_do_nascimento(mu0: &Medicao) -> Result<(), &'static str> {
    #[cfg(feature = "modo-teste")]
    if let Some((_, formula)) = injetado() {
        return formula;
    }
    // O `ev(M)` do slot, calculado só para conferir, pelo mesmo caminho da
    // conferência do registro (A16: o kernel não o estende).
    let ev_m = crate::registro_tcg::evento_esperado();
    pcr8_pela_formula(
        mu0,
        ev_m.as_ref(),
        crate::configuracao::evento_medido().as_ref(),
    )
}

/// O PCR 8 que a fórmula dá: `E(E(0, H(ev_m)), H(ev_c))`. É a conta do
/// nascimento e a da previsão do conjunto vivo (o desenho da R13-I4, §3.1):
/// uma só.
pub fn pcr8_esperado(ev_m: &Evento, ev_c: &Evento) -> [u8; 32] {
    let depois_de_m = medida::estendido(&[0; 32], &medida::resumo_do_evento(ev_m.bytes()));
    medida::estendido(&depois_de_m, &medida::resumo_do_evento(ev_c.bytes()))
}

/// O PCR 8 de `mu0` contra `E(E(0, H(ev_m)), H(ev_c))`. Sem o `M` de um
/// slot, ou sem a medição da configuração, nada é esperado, e não passa.
pub fn pcr8_pela_formula(
    mu0: &Medicao,
    ev_m: Option<&Evento>,
    ev_c: Option<&Evento>,
) -> Result<(), &'static str> {
    let ev_m = ev_m.ok_or("o kernel nao veio de um slot conferido: nenhum M para o PCR 8")?;
    let ev_c = ev_c.ok_or("a configuracao nao foi medida neste boot")?;
    let esperado = pcr8_esperado(ev_m, ev_c);
    match mu0.valor(PCR_DO_DUKE) {
        Some(v) if *v == esperado => Ok(()),
        Some(_) => Err("o PCR 8 nao e E(E(0, ev(M)), ev(C)) com o M do slot e o C deste boot"),
        None => Err("a medicao nao tem o PCR 8"),
    }
}

/// Os vereditos injetados pela suíte: o do gancho e o da fórmula.
#[cfg(feature = "modo-teste")]
type Vereditos = (Result<(), &'static str>, Result<(), &'static str>);

#[cfg(feature = "modo-teste")]
static INJETADOS: crate::trava::Mutex<Option<Vereditos>> = crate::trava::Mutex::new(None);

/// Solta a trava deste módulo, para a falha fatal. Ver `traps::fatal`.
///
/// # Safety
///
/// Só no caminho da falha fatal, com os outros núcleos parados: quem tinha
/// a trava não volta a usá-la.
pub unsafe fn destravar() {
    #[cfg(feature = "modo-teste")]
    unsafe {
        INJETADOS.force_unlock()
    }
}

#[cfg(feature = "modo-teste")]
fn injetado() -> Option<Vereditos> {
    crate::arch::sem_interrupcoes(|| *INJETADOS.lock())
}

/// Só para a suíte: o veredito do gancho e o da fórmula do PCR 8 no lugar
/// das conferências — a suíte simula boots no PCR 23, sem o PCR 8 de um
/// boot. `None` volta às conferências de verdade. Devolve os de antes.
#[cfg(feature = "modo-teste")]
pub fn injetar_de_teste(v: Option<Vereditos>) -> Option<Vereditos> {
    crate::arch::sem_interrupcoes(|| core::mem::replace(&mut *INJETADOS.lock(), v))
}
