//! A área v2 do selo da identidade: os selados em dois estágios no disco, a
//! decisão do boot com eles, e a ordem em que se tentam (R13-BOOT, a C-2
//! (b'), I4.2).
//!
//! É a área do boot desde a I4.3 (`kernel/src/selo.rs`). A v1
//! ([`crate::identidade`]) só se reconhece, para a recusa "reinstale".
//!
//! # A área
//!
//! Duas cópias de 16 setores (8 KiB) no começo da reserva do fim da
//! partição de estado: os setores `base..base+16` e `base+16..base+32`.
//! Cada cópia:
//!
//! ```text
//!    0  "DUKEIDT2"
//!    8  versão u16 LE = 2
//!   10  n u16 LE                     entradas, de 1 a 16
//!   12  sequência u32 LE             só diagnóstico; não decide
//!   16  ek [64]                      o ponto da EK do TPM: x ‖ y
//!   80  pública [32]                 a chave pública da identidade
//!  112  n entradas, do tamanho que a versão diz (352 bytes na 2):
//!         tipo u8 (1 = S1, 2 = S2) ‖ reservado [7] ‖ geração u64 LE (0 no S1)
//!         ‖ política [32]            o d₂ (S1) ou o d₃ (S2) esperado: só um índice
//!         ‖ único [32] ‖ tamanho u16 LE ‖ privado [256] ‖ zeros
//!       zeros até 8160
//! 8160  SHA-256 [32]                 dos bytes 0..8160
//! ```
//!
//! **O formato é aberto a uma extensão.** O tamanho de cada entrada sai da
//! versão do cabeçalho ([`tamanho_da_entrada`]), e não de uma constante no
//! meio do código: uma versão nova com um campo a mais na entrada é uma
//! linha da tabela e a leitura dele. Uma versão que esta leitura não conhece
//! é uma cópia estragada.
//!
//! O resumo pega o setor estragado, não o mexido de propósito. Contra este a
//! defesa é o TPM: o campo `política` é só um índice para a busca, o
//! `TPM2_Load` refaz a parte pública a partir da política **esperada**, e
//! uma entrada mexida não carrega.
//!
//! # A decisão
//!
//! [`decidir`] é a tabela da v1 com duas mudanças:
//!
//! - as cópias inteiras se **unem** ([`unir`]): as entradas das duas valem
//!   como candidatas. Duas cópias inteiras com a EK ou a pública diferentes
//!   são recusa. A união é segura porque nenhuma entrada decide nada: só o
//!   TPM abre, pela política — por isso a cópia nova e a velha, no meio de
//!   uma gravação, convivem sem um estado "qual é a certa";
//! - uma área `DUKEIDT1`, o formato sem medição, é recusa: reinstalar, não
//!   migrar (a (e2)). Ela não abre e não nasce de novo, porque há journal e
//!   índices.
//!
//! O resto fica: nascer só sem área, sem journal e sem índice do Duke.
//!
//! # As candidatas
//!
//! [`abrir_pelas_candidatas`] é a ordem do boot (A12), como função pura
//! sobre o resultado de cada tentativa — quem chama faz o TPM: para cada S1
//! com a política da medição de agora, na ordem da união, a tentativa dá a
//! senha `P'` e a geração `g` lida com ela; para cada S2 de `g` com a
//! política de `g`, a tentativa dá a identidade `I'` conferida. Uma
//! tentativa recusada descarta só aquela candidata, e a recusa vem só
//! depois de todas — no máximo 32, 16 por cópia. Uma candidata forjada posta
//! na frente não esconde a verdadeira. Um erro que não é da candidata
//! ([`da_candidata`]) — o índice que sumiu, o TPM ocupado, o transporte —
//! interrompe a ordem com ele.

use crate::Erro;
use crate::cripto::{self, TAM};
use crate::medida::SeladoMedido;

/// Quantos setores tem uma cópia.
pub const SETORES_DA_COPIA: usize = 16;
/// O tamanho de uma cópia: 16 setores de 512 bytes.
pub const TAM_COPIA: usize = SETORES_DA_COPIA * 512;
/// Quantas entradas cabem numa cópia.
pub const MAIOR_ENTRADAS: usize = 16;
/// Quantas candidatas a união tem, no máximo: as de duas cópias.
pub const MAIOR_CANDIDATAS: usize = 2 * MAIOR_ENTRADAS;
/// A versão que [`Area::em_bytes`] escreve.
pub const VERSAO: u16 = 2;

/// O começo de toda cópia.
const MAGIA: [u8; 8] = *b"DUKEIDT2";
/// O começo de uma cópia da v1, o formato sem medição.
const MAGIA_V1: [u8; 8] = *b"DUKEIDT1";
/// Onde cada campo do cabeçalho começa.
const N: usize = 10;
const SEQUENCIA: usize = 12;
const EK: usize = 16;
const PUBLICA: usize = 80;
const ENTRADAS: usize = 112;
/// Onde o resumo começa: tudo antes dele é resumido.
const RESUMO: usize = TAM_COPIA - TAM;

/// Onde cada campo de uma entrada começa, a partir do começo dela.
const E_TIPO: usize = 0;
const E_RESERVADO: usize = 1;
const E_GERACAO: usize = 8;
const E_POLITICA: usize = 16;
const E_UNICO: usize = 48;
const E_TAMANHO: usize = 80;
const E_PRIVADO: usize = 82;
/// Onde terminam os campos que a versão 2 conhece.
const E_FIM_V2: usize = E_PRIVADO + crate::cofre::MAIOR_PRIVADO;

/// O tamanho de uma entrada na `versao` do formato; `None` numa versão que
/// esta leitura não conhece. É o ponto de extensão do formato: uma versão
/// nova entra aqui, e a leitura e a escrita a seguem.
pub const fn tamanho_da_entrada(versao: u16) -> Option<usize> {
    match versao {
        2 => Some(352),
        _ => None,
    }
}

/// O tamanho de uma entrada na [`VERSAO`] que se escreve.
const TAM_ENTRADA: usize = match tamanho_da_entrada(VERSAO) {
    Some(t) => t,
    None => panic!("a versao escrita nao tem tamanho de entrada"),
};
// A entrada cabe os campos, e as entradas cabem antes do resumo.
const _: () = assert!(TAM_ENTRADA >= E_FIM_V2);
const _: () = assert!(ENTRADAS + MAIOR_ENTRADAS * TAM_ENTRADA <= RESUMO);

/// O estágio de uma entrada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tipo {
    /// A senha do índice de geração, só na medição.
    S1,
    /// A identidade, na medição e numa geração.
    S2,
}

/// Um selado da área: o estágio, a geração (do S2) e o selado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entrada {
    tipo: Tipo,
    geracao: u64,
    selado: SeladoMedido,
}

impl Entrada {
    /// Um S1: sem geração.
    pub fn s1(selado: SeladoMedido) -> Entrada {
        Entrada {
            tipo: Tipo::S1,
            geracao: 0,
            selado,
        }
    }

    /// Um S2 da geração `geracao`.
    pub fn s2(geracao: u64, selado: SeladoMedido) -> Entrada {
        Entrada {
            tipo: Tipo::S2,
            geracao,
            selado,
        }
    }

    /// O estágio.
    pub fn tipo(&self) -> Tipo {
        self.tipo
    }

    /// A geração do S2 — a escrita ao lado, que só o TPM confirma; zero no S1.
    pub fn geracao(&self) -> u64 {
        self.geracao
    }

    /// O selado.
    pub fn selado(&self) -> &SeladoMedido {
        &self.selado
    }
}

/// A área já tem as [`MAIOR_ENTRADAS`] entradas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AreaCheia;

/// O que uma cópia guarda.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Area {
    /// Um número que cresce a cada gravação: só diagnóstico, não decide.
    pub sequencia: u32,
    /// O ponto da EK do TPM em que a identidade nasceu: `x ‖ y`.
    pub ek: [u8; 2 * TAM],
    /// A chave pública da identidade.
    pub publica: [u8; TAM],
    entradas: [Option<Entrada>; MAIOR_ENTRADAS],
}

impl Area {
    /// Uma área sem entradas.
    pub fn nova(sequencia: u32, ek: [u8; 2 * TAM], publica: [u8; TAM]) -> Area {
        Area {
            sequencia,
            ek,
            publica,
            entradas: [const { None }; MAIOR_ENTRADAS],
        }
    }

    /// Acrescenta uma entrada no fim; [`AreaCheia`] com as
    /// [`MAIOR_ENTRADAS`] já postas.
    pub fn incluir(&mut self, entrada: Entrada) -> Result<(), AreaCheia> {
        match self.entradas.iter_mut().find(|e| e.is_none()) {
            Some(vaga) => {
                *vaga = Some(entrada);
                Ok(())
            }
            None => Err(AreaCheia),
        }
    }

    /// As entradas, na ordem.
    pub fn entradas(&self) -> impl Iterator<Item = &Entrada> {
        self.entradas.iter().flatten()
    }

    /// Quantas entradas.
    pub fn quantas(&self) -> usize {
        self.entradas().count()
    }

    /// A cópia como vai para o disco, na [`VERSAO`].
    pub fn em_bytes(&self) -> [u8; TAM_COPIA] {
        let mut b = [0u8; TAM_COPIA];
        self.escrever(&mut b);
        b
    }

    /// [`Area::em_bytes`] em `b`, sem uma cópia de 8 KiB na pilha de quem
    /// chama — o kernel a escreve num bloco do heap.
    pub fn escrever(&self, b: &mut [u8; TAM_COPIA]) {
        b.fill(0);
        let tam = TAM_ENTRADA;
        b[..8].copy_from_slice(&MAGIA);
        b[8..N].copy_from_slice(&VERSAO.to_le_bytes());
        b[N..SEQUENCIA].copy_from_slice(&(self.quantas() as u16).to_le_bytes());
        b[SEQUENCIA..EK].copy_from_slice(&self.sequencia.to_le_bytes());
        b[EK..PUBLICA].copy_from_slice(&self.ek);
        b[PUBLICA..ENTRADAS].copy_from_slice(&self.publica);
        for (i, e) in self.entradas().enumerate() {
            let x = &mut b[ENTRADAS + i * tam..ENTRADAS + (i + 1) * tam];
            x[E_TIPO] = match e.tipo {
                Tipo::S1 => 1,
                Tipo::S2 => 2,
            };
            x[E_GERACAO..E_POLITICA].copy_from_slice(&e.geracao.to_le_bytes());
            x[E_POLITICA..E_UNICO].copy_from_slice(e.selado.politica());
            x[E_UNICO..E_TAMANHO].copy_from_slice(e.selado.unico());
            let privado = e.selado.privado();
            x[E_TAMANHO..E_PRIVADO].copy_from_slice(&(privado.len() as u16).to_le_bytes());
            x[E_PRIVADO..E_PRIVADO + privado.len()].copy_from_slice(privado);
        }
        let resumo = cripto::resumo(&[&b[..RESUMO]]);
        b[RESUMO..].copy_from_slice(&resumo);
    }
}

/// O que uma cópia diz.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Leitura {
    /// Inteira: o formato e o resumo conferem.
    Valida(Area),
    /// Zerada: nada foi escrito ali.
    Vazia,
    /// Escrita, e estragada: a magia, a versão, um tamanho, um byte que
    /// devia ser zero, ou o resumo.
    Estragada,
    /// O disco não leu a cópia.
    Ilegivel,
    /// Uma área `DUKEIDT1`, do formato sem medição, num dos dois setores
    /// em que a v1 mora — os dois primeiros da primeira cópia.
    SemMedicao,
}

/// Lê uma cópia.
pub fn ler(b: &[u8; TAM_COPIA]) -> Leitura {
    if b.iter().all(|&x| x == 0) {
        return Leitura::Vazia;
    }
    if b[..8] != MAGIA {
        if b[..8] == MAGIA_V1 || b[512..520] == MAGIA_V1 {
            return Leitura::SemMedicao;
        }
        return Leitura::Estragada;
    }
    match ler_v2(b) {
        Some(area) => Leitura::Valida(area),
        None => Leitura::Estragada,
    }
}

/// O corpo de uma cópia de magia `DUKEIDT2`; `None` se não confere.
fn ler_v2(b: &[u8; TAM_COPIA]) -> Option<Area> {
    if !cripto::iguais(&cripto::resumo(&[&b[..RESUMO]]), &b[RESUMO..]) {
        return None;
    }
    let tam = tamanho_da_entrada(u16::from_le_bytes([b[8], b[9]]))?;
    let n = u16::from_le_bytes([b[N], b[N + 1]]) as usize;
    let fim = ENTRADAS + n * tam;
    if n == 0 || n > MAIOR_ENTRADAS || fim > RESUMO || b[fim..RESUMO].iter().any(|&x| x != 0) {
        return None;
    }
    let mut ek = [0u8; 2 * TAM];
    ek.copy_from_slice(&b[EK..PUBLICA]);
    let mut publica = [0u8; TAM];
    publica.copy_from_slice(&b[PUBLICA..ENTRADAS]);
    let sequencia = u32::from_le_bytes(b[SEQUENCIA..EK].try_into().ok()?);
    let mut area = Area::nova(sequencia, ek, publica);
    for i in 0..n {
        let e = ler_entrada(&b[ENTRADAS + i * tam..ENTRADAS + (i + 1) * tam])?;
        area.incluir(e).ok()?;
    }
    Some(area)
}

/// Uma entrada; `None` se não confere.
fn ler_entrada(x: &[u8]) -> Option<Entrada> {
    if x.len() < E_FIM_V2 || x[E_RESERVADO..E_GERACAO].iter().any(|&v| v != 0) {
        return None;
    }
    let geracao = u64::from_le_bytes(x[E_GERACAO..E_POLITICA].try_into().ok()?);
    let tamanho = u16::from_le_bytes([x[E_TAMANHO], x[E_TAMANHO + 1]]) as usize;
    if tamanho == 0
        || tamanho > crate::cofre::MAIOR_PRIVADO
        || x[E_PRIVADO + tamanho..].iter().any(|&v| v != 0)
    {
        return None;
    }
    let selado = SeladoMedido::de_partes(
        &x[E_POLITICA..E_UNICO],
        &x[E_UNICO..E_TAMANHO],
        &x[E_PRIVADO..E_PRIVADO + tamanho],
    )
    .ok()?;
    match (x[E_TIPO], geracao) {
        (1, 0) => Some(Entrada::s1(selado)),
        (2, g) => Some(Entrada::s2(g, selado)),
        _ => None,
    }
}

/// Se duas cópias inteiras são da mesma identidade: a mesma EK e a mesma
/// pública. As entradas e a sequência podem diferir — a união as junta.
fn concordam(a: &Area, b: &Area) -> bool {
    a.ek == b.ek && a.publica == b.publica
}

/// O que o boot faz com a identidade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decisao {
    /// Abrir pelas candidatas da [`unir`]. Com `reparar`, as duas cópias não
    /// são inteiras e iguais; reparar é reconstruir a área do journal, depois
    /// de aberto, e não aqui.
    Abrir { reparar: bool },
    /// Uma instalação nova.
    Nascer,
    /// Nenhuma identidade neste boot.
    Recusar(Recusa),
}

/// Por que o boot fica sem identidade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recusa {
    /// Duas cópias inteiras de identidades diferentes — outra EK, ou outra
    /// pública.
    CopiasDivergem,
    /// Nenhuma cópia inteira, e uma o disco não leu.
    AreaIlegivel,
    /// Nenhuma cópia inteira, e a partição tem journal.
    SemSelo,
    /// Sem TPM.
    SemTpm,
    /// Nenhuma cópia inteira, e o TPM tem índices do Duke.
    TpmDeOutraInstalacao,
    /// Uma área `DUKEIDT1`: a identidade é do formato sem medição.
    SemMedicao,
}

impl Recusa {
    /// Uma frase para o log, a auditoria e o `system.info`, que cabe no
    /// detalhe de um registro da auditoria (96 bytes).
    pub fn motivo(self) -> &'static str {
        match self {
            Recusa::CopiasDivergem => "as duas copias do selo da identidade divergem",
            Recusa::AreaIlegivel => "o disco nao leu a area do selo da identidade",
            Recusa::SemSelo => {
                "a particao de estado tem journal e nenhum selo: a identidade de que ele depende se perdeu"
            }
            Recusa::SemTpm => "sem TPM: a identidade selada nao abre, nem nasce",
            Recusa::TpmDeOutraInstalacao => {
                "o TPM guarda o estado de outra instalacao: reinstalar exige o TPM limpo"
            }
            Recusa::SemMedicao => {
                "a identidade e do formato sem medicao: reinstale (o TPM limpo e a particao zerada)"
            }
        }
    }
}

/// A decisão — ver o cabeçalho do módulo. `journal` diz se a partição de
/// estado tem journal; `tpm`, `None` sem TPM, e com ele se algum índice de
/// NV do Duke existe.
pub fn decidir(copias: &[Leitura; 2], journal: bool, tpm: Option<bool>) -> Decisao {
    if copias.contains(&Leitura::SemMedicao) {
        return Decisao::Recusar(Recusa::SemMedicao);
    }
    if let [Leitura::Valida(a), Leitura::Valida(b)] = copias
        && !concordam(a, b)
    {
        return Decisao::Recusar(Recusa::CopiasDivergem);
    }
    if copias.iter().any(|c| matches!(c, Leitura::Valida(_))) {
        if tpm.is_none() {
            return Decisao::Recusar(Recusa::SemTpm);
        }
        let iguais = matches!(copias, [Leitura::Valida(a), Leitura::Valida(b)] if a == b);
        return Decisao::Abrir { reparar: !iguais };
    }
    if copias.contains(&Leitura::Ilegivel) {
        return Decisao::Recusar(Recusa::AreaIlegivel);
    }
    if journal {
        return Decisao::Recusar(Recusa::SemSelo);
    }
    match tpm {
        None => Decisao::Recusar(Recusa::SemTpm),
        Some(true) => Decisao::Recusar(Recusa::TpmDeOutraInstalacao),
        Some(false) => Decisao::Nascer,
    }
}

/// As candidatas das cópias inteiras, unidas: as da primeira cópia, na
/// ordem, e depois as da segunda que não estão na primeira.
#[derive(Debug)]
pub struct Uniao<'a> {
    /// A EK das cópias.
    pub ek: &'a [u8; 2 * TAM],
    /// A pública das cópias: a da identidade que tem de abrir.
    pub publica: &'a [u8; TAM],
    entradas: [Option<&'a Entrada>; MAIOR_CANDIDATAS],
}

impl<'a> Uniao<'a> {
    /// As candidatas, na ordem.
    pub fn entradas(&self) -> impl Iterator<Item = &'a Entrada> + '_ {
        self.entradas.iter().flatten().copied()
    }
}

/// Une as cópias inteiras. `None` sem cópia inteira, ou com duas que não
/// concordam — o que [`decidir`] já recusou.
pub fn unir(copias: &[Leitura; 2]) -> Option<Uniao<'_>> {
    let mut inteiras = copias.iter().filter_map(|c| match c {
        Leitura::Valida(a) => Some(a),
        _ => None,
    });
    let primeira = inteiras.next()?;
    let segunda = inteiras.next();
    if let Some(s) = segunda
        && !concordam(primeira, s)
    {
        return None;
    }
    let mut u = Uniao {
        ek: &primeira.ek,
        publica: &primeira.publica,
        entradas: [None; MAIOR_CANDIDATAS],
    };
    let mut n = 0;
    for e in primeira
        .entradas()
        .chain(segunda.into_iter().flat_map(|s| s.entradas()))
    {
        if u.entradas[..n].iter().flatten().any(|&x| x == e) {
            continue;
        }
        u.entradas[n] = Some(e);
        n += 1;
    }
    Some(u)
}

/// A identidade aberta, e quantas candidatas ficaram pelo caminho — para a
/// auditoria do boot (o tipo e o número).
///
/// O `Debug` mostra só as contas: a identidade não sai num `{:?}` nem num
/// `unwrap_err`.
pub struct Aberta<I> {
    pub identidade: I,
    /// Os S1 da medição de agora que não abriram, ou cuja senha não leu o
    /// índice.
    pub s1_descartados: usize,
    /// Os S2 da geração e da medição de agora que não abriram, ou cuja
    /// identidade não conferiu — cada candidata uma vez, por mais S1 que
    /// abram.
    pub s2_descartados: usize,
}

impl<I> core::fmt::Debug for Aberta<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aberta")
            .field("s1_descartados", &self.s1_descartados)
            .field("s2_descartados", &self.s2_descartados)
            .finish_non_exhaustive()
    }
}

/// Por que nenhuma candidata abriu — só depois de todas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecusaDasCandidatas {
    /// Nenhum S1 da medição de agora abriu, ou nenhum leu o índice.
    NenhumS1 { s1_descartados: usize },
    /// Algum S1 abriu, e nenhum S2 conferiu. Os S1 que não abriram antes
    /// dos que abriram também contam (o B4 da revisão da I4.3).
    NenhumS2 {
        s1_abertos: usize,
        s1_descartados: usize,
        s2_descartados: usize,
    },
}

/// As candidatas descartadas até um ponto da ordem: os S1 e os S2. Vão
/// para a auditoria do boot também numa ordem interrompida (o B4 da revisão
/// da I4.3): o que se descartou antes do erro é diagnóstico dele.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Descartadas {
    pub s1: usize,
    pub s2: usize,
}

impl RecusaDasCandidatas {
    /// Uma frase para o log, a auditoria e o `system.info` (até 96 bytes).
    pub fn motivo(self) -> &'static str {
        match self {
            RecusaDasCandidatas::NenhumS1 { .. } => {
                "a versao ou a configuracao nao sao as aprovadas para este selo"
            }
            RecusaDasCandidatas::NenhumS2 { .. } => "nenhum selo da identidade confere",
        }
    }
}

/// A ordem da abertura no boot (A12): todas as candidatas, e a recusa só
/// depois de todas.
///
/// - `politica_s1`: o `d₂` da medição de agora. Só os S1 com ela se tentam.
/// - `politica_s2`: o `d₃` da medição de agora para uma geração. Só os S2
///   da geração `g` com o `d₃` de `g` se tentam.
/// - `tentar_s1`: abre um S1 e lê o índice com a senha que saiu — o par
///   `(P', g)` —, `Ok(None)` quando a recusa é da candidata, ou o erro que
///   interrompe a ordem. A `P'` de uma tentativa que não termina com uma
///   identidade sai de uso (e da memória, se o tipo a apaga ao sair) antes
///   do S1 seguinte.
/// - `tentar_s2`: abre um S2 com a `P'` e confere a identidade — a pública
///   da área e a derivação de `P'` —, `Ok(None)` quando a recusa é da
///   candidata (as duas conferências inclusive), ou o erro que interrompe.
///
/// **Só a recusa da candidata a descarta** (o B2 da revisão da I4.2): uma
/// senha errada, uma política que não confere, outra medição, um bloco que
/// não carrega, o selado estranho e as conferências ([`da_candidata`],
/// [`descartar`]). O índice que sumiu, o TPM ocupado, a memória dele e o
/// transporte não dizem nada da candidata: interrompem a ordem com o erro
/// deles ([`FalhaDasCandidatas::Interrompida`]), e não viram "a versão ou a
/// configuração não são as aprovadas".
///
/// Cada S2 se tenta uma vez só, pelo primeiro S1 que abre e lê a geração
/// dele. Todo S1 que lê o índice dá a mesma senha — a do índice —, e a
/// mesma geração — o valor dele —, e um S2 que não abriu com elas não abre
/// de novo: tentar outra vez só gastaria o TPM e contaria a mesma candidata
/// duas vezes na auditoria.
pub fn abrir_pelas_candidatas<G, I, E>(
    uniao: &Uniao,
    politica_s1: &[u8; TAM],
    mut politica_s2: impl FnMut(u64) -> Option<[u8; TAM]>,
    mut tentar_s1: impl FnMut(&Entrada) -> Result<Option<(G, u64)>, E>,
    mut tentar_s2: impl FnMut(&Entrada, &mut G) -> Result<Option<I>, E>,
) -> Result<Aberta<I>, FalhaDasCandidatas<E>> {
    let mut s1_descartados = 0;
    let mut s1_abertos = 0;
    let mut s2_descartados = 0;
    // As posições dos S2 já tentados, um bit por candidata da união.
    let mut tentados: u64 = 0;
    const _: () = assert!(MAIOR_CANDIDATAS <= 64);
    for s1 in uniao.entradas() {
        if s1.tipo != Tipo::S1 || s1.selado.politica() != politica_s1 {
            continue;
        }
        let ate_aqui = Descartadas {
            s1: s1_descartados,
            s2: s2_descartados,
        };
        let Some((mut senha, g)) =
            tentar_s1(s1).map_err(|e| FalhaDasCandidatas::Interrompida(e, ate_aqui))?
        else {
            s1_descartados += 1;
            continue;
        };
        s1_abertos += 1;
        let Some(d3) = politica_s2(g) else {
            continue;
        };
        for (posicao, s2) in uniao.entradas().enumerate() {
            if s2.tipo != Tipo::S2 || s2.geracao != g || s2.selado.politica() != &d3 {
                continue;
            }
            if tentados & (1 << posicao) != 0 {
                continue;
            }
            tentados |= 1 << posicao;
            let ate_aqui = Descartadas {
                s1: s1_descartados,
                s2: s2_descartados,
            };
            match tentar_s2(s2, &mut senha)
                .map_err(|e| FalhaDasCandidatas::Interrompida(e, ate_aqui))?
            {
                Some(identidade) => {
                    return Ok(Aberta {
                        identidade,
                        s1_descartados,
                        s2_descartados,
                    });
                }
                None => s2_descartados += 1,
            }
        }
    }
    Err(FalhaDasCandidatas::Recusa(if s1_abertos == 0 {
        RecusaDasCandidatas::NenhumS1 { s1_descartados }
    } else {
        RecusaDasCandidatas::NenhumS2 {
            s1_abertos,
            s1_descartados,
            s2_descartados,
        }
    }))
}

/// Por que a ordem das candidatas não deu uma identidade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FalhaDasCandidatas<E> {
    /// Todas tentadas, e nenhuma abriu: a recusa, com as contas.
    Recusa(RecusaDasCandidatas),
    /// Uma tentativa deu um erro que não é da candidata — o índice que
    /// sumiu, o TPM ocupado ou sem memória, o transporte —, e a ordem parou
    /// nele.
    Interrompida(E, Descartadas),
}

/// Se o erro de uma tentativa é a recusa da candidata — ela não abre, e a
/// seguinte se tenta —, e não um erro que interrompe a ordem (o B2 da
/// revisão da I4.2).
///
/// São da candidata, pelo código base da resposta (sem o número do
/// parâmetro, do handle ou da sessão):
///
/// - `TPM_RC_BAD_AUTH` (`0x0A2`): a senha do S1 forjado não lê o índice, ou
///   não autoriza o `PolicyNV` do S2;
/// - `TPM_RC_POLICY` (`0x126`): o `PolicyNV` com outra geração;
/// - `TPM_RC_VALUE` (`0x084`): o `PolicyPCR` com outra medição;
/// - `TPM_RC_INTEGRITY` (`0x09F`): o `TPM2_Load` de um bloco mexido, de
///   outro TPM, ou com outra política escrita ao lado;
/// - [`Erro::SeladoEstranho`]: o objeto não é o que o Duke cria.
///
/// Todo o resto interrompe: `TPM_RC_HANDLE` do índice apagado, os avisos
/// (`TPM_RC_RETRY`, a memória do TPM), o transporte, a resposta que não
/// autentica, a malformada, a EK trocada.
pub fn da_candidata(e: &Erro) -> bool {
    match *e {
        Erro::SeladoEstranho => true,
        Erro::Codigo(rc) => {
            // O formato 1 (bit 7) leva o número do parâmetro, do handle ou
            // da sessão nos bits 6 e 8 a 11: o erro é o dos bits 0 a 5. O
            // formato 0 não tem número: os avisos (bit 11) ficam de fora.
            let base = if rc & 0x080 != 0 {
                0x080 | (rc & 0x03F)
            } else {
                rc
            };
            matches!(base, 0x0A2 | 0x126 | 0x084 | 0x09F)
        }
        _ => false,
    }
}

/// O resultado de uma operação de uma tentativa, para
/// [`abrir_pelas_candidatas`]: o valor; `Ok(None)` com a recusa da
/// candidata ([`da_candidata`]); ou o erro que interrompe.
pub fn descartar<T>(r: Result<T, Erro>) -> Result<Option<T>, Erro> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if da_candidata(&e) => Ok(None),
        Err(e) => Err(e),
    }
}
