//! O gancho da C-4 (f1)+(g) no nascimento da identidade (R13-BOOT; o
//! desenho da R13-I4, §5 e §2.5; a I4.3; a (g) e a (f1) da R13-I6, I6.1).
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
//! - **A (g), em toda compilação** ([`avaliar_a_cadeia`]): o registro de
//!   eventos, lido **antes do fecho** e só aqui
//!   ([`crate::registro_tcg::avaliar_para_nascer`]), contra os PCR 0–7 da
//!   leitura autenticada do nascimento, pela regra pura
//!   `atualizacao::cadeia_tcg` — a partida medida em hardware (o
//!   `StartupLocality` 3 ou 4 como primeiro evento, e o PCR 0 que se
//!   reproduz a partir dela), um separador conferido em cada PCR de 0 a 7,
//!   uma imagem só no PCR 4, nada opaco no PCR 7, o registro que reproduz os
//!   PCR —, o PCR 8 do registro só com o `ev(M)`, e a imagem do PCR 4 que é
//!   o iniciador declarado em `/etc/duke/plataforma/iniciador`. O byte
//!   `estado` da entrega é a palavra do iniciador e não entra na conta.
//! - **Na produção, a (f1)**: sem a (g) válida, [`conferir_para_nascer`]
//!   recusa ([`INVALIDO`]), antes de qualquer escrita no TPM ou na área, e
//!   o detalhe da auditoria leva **todos** os critérios que falharam
//!   ([`detalhe_da_recusa`]).
//! - **Nas compilações de bancada**, o mínimo da I4 ([`minimo`]) decide: o
//!   `ev(C)` estendido neste boot, e os PCR 0, 2, 4 e 7 diferentes de zero.
//!   A (g) roda e só se relata — o QEMU parte da localidade 0, e nenhuma
//!   bancada que nasce passa a recusar.
//!
//! # Por que a leitura antes do fecho só aqui
//!
//! O registro vem do firmware e do disco, e um defeito explorável do leitor
//! com os PCR ainda bons abriria um selo medido. O nascimento só existe
//! depois da decisão `Nascer` — nenhum índice do Duke no TPM —, e então
//! nenhum S2 e nenhuma semente abre: o leitor fica fora da TCB das
//! identidades que já existem. A avaliação roda dentro do nascimento, que
//! roda depois da decisão; o `cargo xtask invariantes` confere que só este
//! módulo chama a leitura antes do fecho, e a suíte, que fora do nascimento
//! ninguém a faz.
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
//! nasce com ele, e sim com a (g). A abertura tem o mesmo limite (um
//! firmware que repete as medições abre todo selo), menos o PCR 0: uma
//! identidade nascida sob a (g) partiu da localidade 3 ou 4, e uma partida
//! da localidade 0 não chega ao mesmo PCR 0. O documento das classes da C-4
//! (a) o escreve.
//!
//! # A (p) do PCR 4: a troca do iniciador prevista (a C-3, a I6.3)
//!
//! O `configure` que troca o `plataforma/iniciador` prevê o PCR 4 da `C_c`
//! pelo registro deste boot **conferido depois do fecho** — a cadeia que
//! [`crate::registro_tcg::conferir`] guardou, sem leitura nova —, com a
//! imagem trocada pelo Authenticode novo ([`prever_o_pcr4`]); a
//! confirmação confere a imagem e o PCR 4 do boot sob a `C_c`
//! ([`conferir_a_plataforma_nova`]). Na produção, as duas pedem a (g) deste
//! boot válida; nas de bancada, não, como no nascimento. As funções puras
//! recebem a compilação, e a suíte as confere nos dois sentidos.
//!
//! # A (p) do PCR 7: as variáveis do Secure Boot previstas (a C-3, a I6.4)
//!
//! O `configure` que declara `plataforma/variaveis/<PK|KEK|db|dbx>` prevê o
//! PCR 7 da `C_c` pela mesma cadeia de depois do fecho, com o evento de cada
//! variável declarada trocado pelo dos bytes novos, na forma que o evento
//! de agora usa ([`prever_o_pcr7`]); a confirmação confere o PCR 7 do boot
//! sob a `C_c` ([`conferir_o_pcr7_novo`]). Mudar o `SecureBoot` recusa: as
//! autoridades não se preveem (a C-c). O kernel não escreve variável
//! nenhuma (a C-e).
//!
//! # A suíte
//!
//! A suíte simula boots no PCR 23 (`testes/boots_simulados.rs`), sem o PCR 8
//! de um boot de verdade: ela injeta os dois vereditos (`injetar_de_teste`,
//! só na suíte) e confere as funções puras com medições sintéticas.

use alloc::boxed::Box;
use alloc::string::String;

use ancora::medida::{self, Medicao};
use atualizacao::cadeia_tcg::PCRS_AVALIADOS;
use atualizacao::medicao::Evento;

use crate::registro_tcg::{Cadeia, Declarado};

/// Se esta é uma compilação de bancada: com `modo-teste`, `quedas` ou
/// `imagem-de-bancada`. A de produção é a sem as três.
pub const DE_BANCADA: bool = cfg!(any(
    feature = "modo-teste",
    feature = "quedas",
    feature = "imagem-de-bancada"
));

/// A recusa do nascimento na compilação de produção sem a (g) válida (a
/// (f1)). O detalhe da auditoria começa por ela e leva cada critério que
/// falhou: ver [`detalhe_da_recusa`].
pub const INVALIDO: &str = "o boot medido nao e valido: a identidade nao nasce";

/// A leitura dos PCR 0–7 do nascimento que não dá, nos PCR da medição
/// `μ₀`, os mesmos valores: entre as duas leituras autenticadas, alguém
/// estendeu um PCR do firmware.
pub const LEITURAS_DIFERENTES: &str =
    "a leitura dos PCR 0 a 7 do nascimento nao e a da medicao do selo";

/// Os PCR que a (g) avalia: os 0–7, lidos no nascimento numa leitura
/// autenticada só deles — só para ler, nunca para selar.
pub const PCRS_DA_CADEIA: [u32; PCRS_AVALIADOS] = [0, 1, 2, 3, 4, 5, 6, 7];

/// Os PCR do firmware que o mínimo exige diferentes de zero.
const PCRS_DO_FIRMWARE: [u32; 4] = [0, 2, 4, 7];

/// O PCR do Duke.
const PCR_DO_DUKE: u32 = 8;

/// O gancho da C-4 antes do nascimento (§5), com a medição `mu0` do selo e
/// os PCR 0–7 `oito`, das leituras autenticadas do nascimento: a (g) em
/// toda compilação, guardada para o `system.info` e escrita no log; na
/// produção, ela decide (a (f1)); nas de bancada, o [`minimo`].
pub fn conferir_para_nascer(mu0: &Medicao, oito: &Medicao) -> Result<(), &'static str> {
    #[cfg(feature = "modo-teste")]
    if let Some((gancho, _)) = injetado() {
        return gancho;
    }
    let cadeia = avaliar_a_cadeia(mu0, oito);
    let valida = cadeia.valida();
    crate::registro_tcg::relatar_a_cadeia_no_log(&cadeia);
    crate::registro_tcg::guardar_a_do_nascimento(cadeia);
    decidir(valida, mu0, configuracao_estendida())
}

/// A decisão do gancho, pura: na produção, a (g); nas de bancada, o
/// [`minimo`], com a (g) só relatada.
pub fn decidir(cadeia_valida: bool, mu0: &Medicao, estendido: bool) -> Result<(), &'static str> {
    if DE_BANCADA {
        return minimo(mu0, estendido);
    }
    if cadeia_valida { Ok(()) } else { Err(INVALIDO) }
}

/// A (g) do nascimento: a leitura do registro antes do fecho contra os PCR
/// 0–7 `oito`, a coerência deles com a `mu0`, e o iniciador declarado na
/// configuração medida. Chamada só por [`conferir_para_nascer`], dentro do
/// nascimento — depois da decisão `Nascer`.
fn avaliar_a_cadeia(mu0: &Medicao, oito: &Medicao) -> Box<Cadeia> {
    let lidos: [[u8; 32]; PCRS_AVALIADOS] =
        core::array::from_fn(|i| oito.valor(i as u32).copied().unwrap_or([0; 32]));
    let mut c = crate::registro_tcg::avaliar_para_nascer(&lidos);
    c.leitura = coerencia(mu0, oito);
    c.exigir_o_declarado(iniciador_declarado());
    c
}

/// Os PCR 0–7 de `oito`, todos lidos, e os que a `mu0` também tem, iguais
/// aos dela.
pub fn coerencia(mu0: &Medicao, oito: &Medicao) -> Option<&'static str> {
    for pcr in 0..PCRS_AVALIADOS as u32 {
        match (oito.valor(pcr), mu0.valor(pcr)) {
            (None, _) => return Some("a leitura dos PCR 0 a 7 do nascimento nao tem todos"),
            (Some(a), Some(b)) if a != b => return Some(LEITURAS_DIFERENTES),
            _ => {}
        }
    }
    None
}

/// O iniciador que a configuração medida declara.
pub fn iniciador_declarado() -> Declarado {
    use crate::configuracao::{self, Arquivo, Presenca};
    match configuracao::presenca(Arquivo::Iniciador) {
        Presenca::Ausente => Declarado::Ausente,
        Presenca::Ilegivel => Declarado::Ilegivel,
        Presenca::Listada => match configuracao::bytes(Arquivo::Iniciador) {
            Ok(b) => ler_o_declarado(&b),
            Err(_) => Declarado::Ilegivel,
        },
    }
}

/// O Authenticode de `/etc/duke/plataforma/iniciador`: 64 dígitos
/// hexadecimais minúsculos e uma quebra de linha — a grafia única do
/// `cargo xtask plataforma`, que entra no `C`. Qualquer outra é ilegível.
pub fn ler_o_declarado(bytes: &[u8]) -> Declarado {
    bytes
        .strip_suffix(b"\n")
        .and_then(|h| core::str::from_utf8(h).ok())
        .and_then(atualizacao::resumo_do_hex)
        .map_or(Declarado::Ilegivel, Declarado::Lido)
}

/// O começo do detalhe da recusa da (f1) na auditoria.
pub const PREFIXO_DO_DETALHE: &str = "boot medido invalido: ";

/// O detalhe da recusa `motivo` para a auditoria: com a [`INVALIDO`], os
/// critérios que falharam na (g) deste nascimento — **todos**, em ordem, na
/// forma curta ([`detalhe_de`]); com outra, nada a acrescentar.
pub fn detalhe_da_recusa(motivo: &str) -> Option<String> {
    if motivo != INVALIDO {
        return None;
    }
    crate::registro_tcg::falhas_do_nascimento().map(|(_, codigos)| detalhe_de(&codigos))
}

/// O detalhe com os `codigos` das falhas, em ordem, separados por "; ",
/// depois de [`PREFIXO_DO_DETALHE`]. O detalhe da auditoria tem teto
/// (`politica::auditoria::MAIOR_DETALHE`): os que não cabem viram "+n" no
/// fim — quantos ficaram de fora —, e nunca um corte no meio de um. A lista
/// inteira, com os textos, vai ao log e ao `system.info`
/// (`measured_boot.chain_at_birth`).
pub fn detalhe_de(codigos: &[String]) -> String {
    const TETO: usize = politica::auditoria::MAIOR_DETALHE;
    let mut d = String::from(PREFIXO_DO_DETALHE);
    for (i, c) in codigos.iter().enumerate() {
        let sep = if i == 0 { "" } else { "; " };
        let restam = codigos.len() - i - 1;
        // O que este ocupa, e o "; +n" dos que viriam depois, se viessem.
        let marca = if restam == 0 {
            0
        } else {
            alloc::format!("; +{restam}").len()
        };
        if d.len() + sep.len() + c.len() + marca > TETO {
            d.push_str(&alloc::format!("{sep}+{}", codigos.len() - i));
            return d;
        }
        d.push_str(sep);
        d.push_str(c);
    }
    d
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

// ---------------------------------------------------------------------------
// A (p) do PCR 4: a troca do iniciador prevista (a C-3, a I6.3)
// ---------------------------------------------------------------------------

/// Sem o registro conferido depois do fecho neste boot — o `-kernel`, o
/// firmware sem TCG2, o registro recusado —, a plataforma nova não se
/// prevê.
pub const SEM_REGISTRO_CONFERIDO: &str =
    "sem o registro de eventos conferido neste boot: a plataforma nova nao se preve";
/// Na produção, sem a (g) deste boot válida.
pub const SEM_A_G: &str =
    "o boot medido deste boot nao e valido (a (g)): a plataforma nova nao se preve";
/// O PCR 4 sem exatamente uma imagem.
pub const IMAGENS_NO_PCR4: &str =
    "o PCR 4 deste boot nao tem exatamente uma imagem: a plataforma nova nao se preve";
/// O registro que não reproduz o PCR 4 (ou um PCR 4 fora das regras).
pub const PCR4_NAO_REPRODUZ: &str =
    "o registro deste boot nao reproduz o PCR 4: a plataforma nova nao se preve";
/// A imagem do PCR 4 que não é o iniciador declarado da `C_a`.
pub const NAO_E_A_DECLARADA: &str = "a plataforma de agora nao e a declarada: a imagem do PCR 4 nao e o plataforma/iniciador da configuracao ativa";
/// Na confirmação, a imagem do PCR 4 que não é a da `C_c`.
pub const NAO_E_A_APROVADA: &str =
    "a imagem do PCR 4 deste boot nao e o plataforma/iniciador da configuracao nova";
/// Na confirmação, o PCR 4 lido que não é o previsto.
pub const NAO_E_O_PREVISTO: &str = "o PCR 4 deste boot nao e o previsto para a configuracao nova";

/// O PCR 4 deste boot e o previsto com o iniciador novo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pcr4Previsto {
    /// O de agora, reproduzido pelo registro conferido: o lido.
    pub agora: [u8; 32],
    /// O previsto: os mesmos eventos, com a imagem trocada.
    pub previsto: [u8; 32],
}

/// O resumo do PCR 4 de um registro conferido, com as recusas comuns à
/// previsão e à confirmação: sem registro; na `producao`, sem a (g); sem
/// exatamente uma imagem; sem reproduzir.
fn resumo4_conferido(
    p: Option<&crate::registro_tcg::ResumoDaPlataforma>,
    producao: bool,
) -> Result<&atualizacao::cadeia_tcg::Resumo4, &'static str> {
    let p = p.filter(|p| p.avaliada).ok_or(SEM_REGISTRO_CONFERIDO)?;
    if producao && !p.valida {
        return Err(SEM_A_G);
    }
    if p.imagens != 1 {
        return Err(IMAGENS_NO_PCR4);
    }
    p.resumo4.as_ref().ok_or(PCR4_NAO_REPRODUZ)
}

/// A (p) do PCR 4, pura (o desenho da I6, §3.2): do resumo `p` do registro
/// deste boot conferido depois do fecho, o PCR 4 de agora e o que o
/// iniciador de Authenticode `novo` daria no lugar da imagem
/// (`atualizacao::cadeia_tcg::prever_pcr4`). Recusa sem o registro
/// conferido, na `producao` sem a (g) válida, sem exatamente uma imagem no
/// PCR 4, com o registro que não o reproduz, e com a imagem que não é o
/// iniciador `declarado` da `C_a` — a linha de base declarada —, menos
/// quando `novo` é a própria imagem: o conserto da declaração.
///
/// A declaração que não é a imagem deste boot — ausente, ilegível ou de
/// outro iniciador: a de uma versão de antes da (p), que aprovava o
/// arquivo sem o ler, ou a do nascimento de bancada — se conserta pelo
/// quórum declarando o iniciador deste boot, e o previsto é o de agora:
/// nenhum selo passa a aceitar outro iniciador (o adversário da I6.3). Sem
/// isso, nenhuma troca se preveria nela, e a ilegível herdada recusaria a
/// confirmação de toda configuração.
pub fn prever_o_pcr4(
    p: Option<&crate::registro_tcg::ResumoDaPlataforma>,
    declarado: Declarado,
    novo: &[u8; 32],
    producao: bool,
) -> Result<Pcr4Previsto, &'static str> {
    let r = resumo4_conferido(p, producao)?;
    if declarado != Declarado::Lido(*r.imagem()) && novo != r.imagem() {
        return Err(NAO_E_A_DECLARADA);
    }
    Ok(Pcr4Previsto {
        agora: atualizacao::cadeia_tcg::prever_pcr4(r, r.imagem(), medida::estendido),
        previsto: atualizacao::cadeia_tcg::prever_pcr4(r, novo, medida::estendido),
    })
}

/// A conferência da plataforma nova na confirmação, pura: do resumo `p` do
/// registro deste boot — que roda sob a `C_c` —, a imagem do PCR 4 tem de
/// ser o iniciador `declarado` da `C_c`, e o PCR 4 que o registro reproduz
/// — o lido —, o `previsto` no `configure`. É defesa: o S2 da `C_c` só
/// abriu com ele. Com as recusas de [`prever_o_pcr4`] para o registro.
pub fn conferir_a_plataforma_nova(
    p: Option<&crate::registro_tcg::ResumoDaPlataforma>,
    declarado: Declarado,
    previsto: &[u8; 32],
    producao: bool,
) -> Result<(), &'static str> {
    let r = resumo4_conferido(p, producao)?;
    if declarado != Declarado::Lido(*r.imagem()) {
        return Err(NAO_E_A_APROVADA);
    }
    if atualizacao::cadeia_tcg::prever_pcr4(r, r.imagem(), medida::estendido) != *previsto {
        return Err(NAO_E_O_PREVISTO);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A (p) do PCR 7: as variáveis do Secure Boot previstas (a C-3, a I6.4)
// ---------------------------------------------------------------------------

/// O registro que não reproduz o PCR 7, ou um PCR 7 fora das regras da
/// avaliação: um evento opaco — o de uma variável sem a forma do resumo que
/// se detecta —, uma variável fora da lista, **ausente** (sem o evento no
/// registro deste boot) ou repetida, um evento que não é permitido ali. A
/// regra pura exige o evento de cada uma de `PK`, `KEK`, `db` e `dbx`: um
/// resumo do PCR 7 só existe com todas, e a variável sem evento recusa aqui.
pub const PCR7_NAO_REPRODUZ: &str = "o registro deste boot nao reproduz o PCR 7, ou o PCR 7 nao passa nas regras (um evento sem a forma conferida, uma variavel sem evento ou repetida): as variaveis novas nao se preveem";
/// Na confirmação, o PCR 7 lido que não é o previsto.
pub const NAO_E_O_PREVISTO7: &str = "o PCR 7 deste boot nao e o previsto para a configuracao nova";
/// A linha de base do PCR 7 (o adversário da I6.4): uma variável que a
/// configuração ativa declara, e a nova herda sem trocar, que não é a do
/// evento deste boot.
pub const VARIAVEL_NAO_E_A_DECLARADA: &str = "a plataforma de agora nao e a declarada: uma variavel que a configuracao ativa declara, e a nova herda sem trocar, nao e a deste boot; declare a de agora ou tire a declaracao";

/// O PCR 7 deste boot e o previsto com as variáveis novas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pcr7Previsto {
    /// O de agora, reproduzido pelo registro conferido: o lido.
    pub agora: [u8; 32],
    /// O previsto: os mesmos eventos, com o resumo de cada variável
    /// declarada trocado.
    pub previsto: [u8; 32],
}

/// Por que a (p) do PCR 7 recusa: o registro deste boot, ou a previsão pura
/// (`atualizacao::cadeia_tcg::ErroDaPrevisao`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecusaDoPcr7 {
    /// Sem o registro conferido, sem a (g) na produção, ou o PCR 7 que não
    /// se reproduz: [`SEM_REGISTRO_CONFERIDO`], [`SEM_A_G`],
    /// [`PCR7_NAO_REPRODUZ`].
    Registro(&'static str),
    /// A previsão recusou: mudar o `SecureBoot`, a variável sem evento no
    /// PCR 7 deste boot, a repetida.
    Previsao(atualizacao::cadeia_tcg::ErroDaPrevisao),
}

impl core::fmt::Display for RecusaDoPcr7 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use atualizacao::cadeia_tcg::ErroDaPrevisao;
        match self {
            RecusaDoPcr7::Registro(m) => f.write_str(m),
            RecusaDoPcr7::Previsao(
                e @ (ErroDaPrevisao::SemEvento(v) | ErroDaPrevisao::Repetida(v)),
            ) => write!(f, "{}: {}", v.nome(), e.motivo()),
            RecusaDoPcr7::Previsao(e) => f.write_str(e.motivo()),
        }
    }
}

/// O resumo do PCR 7 de um registro conferido, com as recusas comuns à
/// previsão e à confirmação: sem registro; na `producao`, sem a (g); sem
/// reproduzir.
fn resumo7_conferido(
    p: Option<&crate::registro_tcg::ResumoDaPlataforma>,
    producao: bool,
) -> Result<&atualizacao::cadeia_tcg::Resumo7, &'static str> {
    let p = p.filter(|p| p.avaliada).ok_or(SEM_REGISTRO_CONFERIDO)?;
    if producao && !p.valida {
        return Err(SEM_A_G);
    }
    p.resumo7.as_deref().ok_or(PCR7_NAO_REPRODUZ)
}

/// O PCR 7 que os eventos de `r` reproduzem, com `novas` no lugar das
/// variáveis delas (`atualizacao::cadeia_tcg::prever_pcr7`).
fn pcr7_com(
    r: &atualizacao::cadeia_tcg::Resumo7,
    novas: &[(atualizacao::cadeia_tcg::Variavel, &[u8])],
) -> Result<[u8; 32], atualizacao::cadeia_tcg::ErroDaPrevisao> {
    atualizacao::cadeia_tcg::prever_pcr7(r, novas, medida::resumo_das_partes, medida::estendido)
}

/// A (p) do PCR 7, pura (o desenho da I6, §3.2): do resumo `p` do registro
/// deste boot conferido depois do fecho, o PCR 7 de agora e o que as
/// variáveis `novas` dariam — os eventos do PCR 7 com o `DRIVER_CONFIG` de
/// cada uma trocado pelo resumo da `UEFI_VARIABLE_DATA` com os bytes novos,
/// na forma que o evento de agora usa; as `AUTHORITY` e as variáveis que
/// não se declaram ficam como estão (`atualizacao::cadeia_tcg::prever_pcr7`).
/// Recusa sem o registro conferido, na `producao` sem a (g) válida, com o
/// PCR 7 que não se reproduz ou tem um evento sem a forma conferida, ao
/// mudar o `SecureBoot`, e com uma variável sem evento no PCR 7 deste boot.
pub fn prever_o_pcr7(
    p: Option<&crate::registro_tcg::ResumoDaPlataforma>,
    novas: &[(atualizacao::cadeia_tcg::Variavel, &[u8])],
    producao: bool,
) -> Result<Pcr7Previsto, RecusaDoPcr7> {
    let r = resumo7_conferido(p, producao).map_err(RecusaDoPcr7::Registro)?;
    let previsto = pcr7_com(r, novas).map_err(RecusaDoPcr7::Previsao)?;
    let agora = pcr7_com(r, &[]).map_err(RecusaDoPcr7::Previsao)?;
    Ok(Pcr7Previsto { agora, previsto })
}

/// A conferência do PCR 7 na confirmação, pura: do resumo `p` do registro
/// deste boot — que roda sob a `C_c` —, o PCR 7 que o registro reproduz — o
/// lido — tem de ser o `previsto` no `configure`. É defesa: o S2 da `C_c` só
/// abriu com ele. Com as recusas de [`prever_o_pcr7`] para o registro.
pub fn conferir_o_pcr7_novo(
    p: Option<&crate::registro_tcg::ResumoDaPlataforma>,
    previsto: &[u8; 32],
    producao: bool,
) -> Result<(), &'static str> {
    let r = resumo7_conferido(p, producao)?;
    if pcr7_com(r, &[]).ok() != Some(*previsto) {
        return Err(NAO_E_O_PREVISTO7);
    }
    Ok(())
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
