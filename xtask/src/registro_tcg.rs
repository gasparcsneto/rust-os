//! O leitor do registro de eventos do TCG, e a conta que o reproduz nos PCR.
//!
//! # Para que serve (R13-BOOT, I0)
//!
//! O firmware (OVMF, AAVMF) mede o boot no TPM e guarda um **registro de
//! eventos**: uma lista do que foi estendido em cada PCR. O iniciador o
//! relata na serial (`iniciador/src/tcg2.rs`), com os PCR lidos do TPM, e a
//! bancada (`cargo xtask medicao`) confere do lado de fora que o registro
//! **reproduz** os PCR: o resumo de cada PCR é a cadeia de extensões dos
//! eventos dele. Um registro que não fecha com os PCR não vale como prova de
//! nada.
//!
//! # O formato
//!
//! O do *TCG PC Client Platform Firmware Profile* (o "crypto-agile"):
//!
//! - o primeiro evento é o `TCG_PCR_EVENT` antigo — PCR 0, tipo
//!   `EV_NO_ACTION`, um resumo SHA-1 zerado —, e o dado dele é o evento
//!   **Spec ID** (`Spec ID Event03`): a versão, o tamanho do `UINTN`, e quais
//!   algoritmos o registro carrega, cada um com o tamanho do resumo;
//! - os outros são `TCG_PCR_EVENT2`: o PCR, o tipo, a lista de resumos — a
//!   conta, e cada algoritmo com o resumo dele —, o tamanho do dado e o dado.
//!
//! # As recusas
//!
//! O leitor recebe bytes de fora — a serial de uma máquina, no futuro o
//! firmware de uma máquina que não é de confiança — e **nunca entra em
//! pânico**: um tamanho que mente, um registro cortado, um algoritmo que o
//! cabeçalho não declara, um resumo repetido, um PCR fora da faixa, e bytes
//! que sobram no fim são [`Erro`]s. Toda conta de deslocamento é conferida
//! (sem estouro), e nenhuma alocação vem de um tamanho que o registro não
//! comprove: um dado de 4 GiB num registro de 100 bytes é "cortado", e não
//! uma alocação de 4 GiB.

use sha2::{Digest, Sha256, Sha384, Sha512};

/// O tipo de evento que não é medido: não estende PCR nenhum.
pub(crate) const EV_NO_ACTION: u32 = 0x0000_0003;
/// O separador que fecha a fase de um PCR (`0x00000000` no dado, em
/// geral): só os testes o usam, para montar registros.
#[cfg(test)]
pub(crate) const EV_SEPARATOR: u32 = 0x0000_0004;

/// `EV_EFI_BOOT_SERVICES_APPLICATION`: o firmware mediu uma imagem que ele
/// carregou (o iniciador), pelo resumo PE/COFF Authenticode dela.
pub(crate) const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;

/// Os algoritmos do TPM que o registro nomeia.
pub(crate) const ALG_SHA1: u16 = 0x0004;
pub(crate) const ALG_SHA256: u16 = 0x000B;
pub(crate) const ALG_SHA384: u16 = 0x000C;
pub(crate) const ALG_SHA512: u16 = 0x000D;
pub(crate) const ALG_SM3: u16 = 0x0012;

/// Quantos PCR o TPM do PC tem.
pub(crate) const PCRS: usize = 24;

/// O maior registro que o leitor aceita: um mebibyte. O do OVMF reserva
/// 64 KiB, e um registro maior que isto, aqui, é um engano ou um ataque.
pub(crate) const MAIOR_REGISTRO: usize = 1 << 20;

/// Quantos algoritmos o Spec ID pode declarar (e quantos resumos um evento
/// pode ter): o TPM tem poucos bancos, e um número alto é lixo.
pub(crate) const MAIOR_NUMERO_DE_ALGORITMOS: u32 = 16;

/// O maior resumo: 64 bytes, o SHA-512.
pub(crate) const MAIOR_RESUMO: u16 = 64;

/// A assinatura do evento Spec ID da versão crypto-agile.
const ASSINATURA_DO_SPEC_ID: &[u8; 16] = b"Spec ID Event03\0";

/// O tamanho que o TPM dá ao resumo de `alg`, se o leitor conhece o
/// algoritmo.
pub(crate) fn tamanho_conhecido(alg: u16) -> Option<u16> {
    match alg {
        ALG_SHA1 => Some(20),
        ALG_SHA256 | ALG_SM3 => Some(32),
        ALG_SHA384 => Some(48),
        ALG_SHA512 => Some(64),
        _ => None,
    }
}

/// O nome de um algoritmo, para o texto.
pub(crate) fn nome_do_algoritmo(alg: u16) -> String {
    match alg {
        ALG_SHA1 => "sha1".into(),
        ALG_SHA256 => "sha256".into(),
        ALG_SHA384 => "sha384".into(),
        ALG_SHA512 => "sha512".into(),
        ALG_SM3 => "sm3".into(),
        outro => format!("alg{outro:#06x}"),
    }
}

/// Por que o leitor recusou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Erro {
    /// Nenhum byte.
    Vazio,
    /// Maior que o teto do leitor.
    MuitoGrande(usize),
    /// O registro acaba antes do que o evento diz que tem: `em` é o
    /// deslocamento onde faltou, `precisa` quantos bytes eram necessários.
    Truncado { em: usize, precisa: usize },
    /// O primeiro evento não é o `TCG_PCR_EVENT` antigo do Spec ID: o
    /// registro não é crypto-agile.
    PrimeiroEventoInvalido(&'static str),
    /// O Spec ID está mal formado.
    SpecIdInvalido(&'static str),
    /// O evento de deslocamento `em` traz um resumo de um algoritmo que o
    /// Spec ID não declarou.
    AlgoritmoNaoDeclarado { em: usize, alg: u16 },
    /// O evento de deslocamento `em` repete um algoritmo.
    ResumoRepetido { em: usize, alg: u16 },
    /// A conta de resumos do evento de deslocamento `em` é zero ou maior que
    /// a do Spec ID.
    ContaInvalida { em: usize, conta: u32 },
    /// Um evento medido (que não é `EV_NO_ACTION`) num PCR fora da faixa.
    PcrForaDaFaixa { em: usize, pcr: u32 },
    /// A reprodução pede um algoritmo que o leitor não calcula (SHA-1, SM3).
    SemHash(u16),
    /// A reprodução pede um algoritmo que o Spec ID não declara.
    BancoNaoDeclarado(u16),
    /// Um evento medido não traz o resumo do banco que se reproduz.
    SemResumoNoBanco { em: usize, alg: u16 },
}

impl std::fmt::Display for Erro {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Erro::Vazio => write!(f, "registro vazio"),
            Erro::MuitoGrande(n) => write!(
                f,
                "registro de {n} bytes, acima do teto de {MAIOR_REGISTRO}"
            ),
            Erro::Truncado { em, precisa } => {
                write!(f, "registro cortado: faltam {precisa} bytes em {em}")
            }
            Erro::PrimeiroEventoInvalido(m) => write!(f, "primeiro evento inválido: {m}"),
            Erro::SpecIdInvalido(m) => write!(f, "Spec ID inválido: {m}"),
            Erro::AlgoritmoNaoDeclarado { em, alg } => write!(
                f,
                "o evento em {em} traz o algoritmo {} que o Spec ID não declara",
                nome_do_algoritmo(*alg)
            ),
            Erro::ResumoRepetido { em, alg } => write!(
                f,
                "o evento em {em} repete o algoritmo {}",
                nome_do_algoritmo(*alg)
            ),
            Erro::ContaInvalida { em, conta } => {
                write!(f, "o evento em {em} diz ter {conta} resumos")
            }
            Erro::PcrForaDaFaixa { em, pcr } => {
                write!(
                    f,
                    "o evento medido em {em} é do PCR {pcr}, fora de 0..{PCRS}"
                )
            }
            Erro::SemHash(alg) => write!(
                f,
                "o leitor não calcula o banco {}",
                nome_do_algoritmo(*alg)
            ),
            Erro::BancoNaoDeclarado(alg) => write!(
                f,
                "o Spec ID não declara o banco {}",
                nome_do_algoritmo(*alg)
            ),
            Erro::SemResumoNoBanco { em, alg } => write!(
                f,
                "o evento medido em {em} não traz o resumo do banco {}",
                nome_do_algoritmo(*alg)
            ),
        }
    }
}

/// O evento Spec ID: o que o registro declara de si.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpecId {
    pub classe_da_plataforma: u32,
    pub menor: u8,
    pub maior: u8,
    pub errata: u8,
    /// O tamanho do `UINTN` do firmware, em múltiplos de 4 bytes (2 = 64
    /// bits).
    pub tamanho_do_uintn: u8,
    /// Os algoritmos do registro e o tamanho do resumo de cada um.
    pub algoritmos: Vec<(u16, u16)>,
    pub fabricante: Vec<u8>,
}

impl SpecId {
    /// O tamanho do resumo que o registro declara para `alg`.
    pub(crate) fn tamanho_de(&self, alg: u16) -> Option<u16> {
        self.algoritmos
            .iter()
            .find(|(a, _)| *a == alg)
            .map(|(_, t)| *t)
    }
}

/// Um evento do registro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Evento {
    /// Onde o evento começa no registro.
    pub deslocamento: usize,
    pub pcr: u32,
    pub tipo: u32,
    /// Os resumos: o algoritmo e os bytes.
    pub resumos: Vec<(u16, Vec<u8>)>,
    pub dado: Vec<u8>,
}

impl Evento {
    /// O resumo do banco `alg`, se o evento o traz.
    pub(crate) fn resumo(&self, alg: u16) -> Option<&[u8]> {
        self.resumos
            .iter()
            .find(|(a, _)| *a == alg)
            .map(|(_, r)| r.as_slice())
    }
}

/// O registro inteiro: o Spec ID e todos os eventos, o primeiro (o do
/// Spec ID, `EV_NO_ACTION`) incluído.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registro {
    pub spec: SpecId,
    pub eventos: Vec<Evento>,
}

/// Um cursor sobre os bytes, com toda leitura conferida.
struct Cursor<'a> {
    bytes: &'a [u8],
    em: usize,
}

impl<'a> Cursor<'a> {
    fn tomar(&mut self, n: usize) -> Result<&'a [u8], Erro> {
        let fim = self.em.checked_add(n).ok_or(Erro::Truncado {
            em: self.em,
            precisa: n,
        })?;
        let pedaco = self.bytes.get(self.em..fim).ok_or(Erro::Truncado {
            em: self.em,
            precisa: n,
        })?;
        self.em = fim;
        Ok(pedaco)
    }

    fn u8(&mut self) -> Result<u8, Erro> {
        Ok(self.tomar(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Erro> {
        let b = self.tomar(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, Erro> {
        let b = self.tomar(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn restante(&self) -> usize {
        self.bytes.len() - self.em
    }
}

/// Lê o evento Spec ID do dado do primeiro evento.
fn ler_spec_id(dado: &[u8]) -> Result<SpecId, Erro> {
    let mut c = Cursor { bytes: dado, em: 0 };
    let invalido = |m| Erro::SpecIdInvalido(m);
    let assinatura = c
        .tomar(16)
        .map_err(|_| invalido("menor que a assinatura"))?;
    if assinatura != ASSINATURA_DO_SPEC_ID {
        return Err(Erro::PrimeiroEventoInvalido(
            "a assinatura não é `Spec ID Event03` (o registro não é crypto-agile)",
        ));
    }
    let cabecalho = |c: &mut Cursor| -> Result<(u32, u8, u8, u8, u8, u32), Erro> {
        Ok((c.u32()?, c.u8()?, c.u8()?, c.u8()?, c.u8()?, c.u32()?))
    };
    let (classe, menor, maior, errata, uintn, n) =
        cabecalho(&mut c).map_err(|_| invalido("cortado no cabeçalho"))?;
    if maior != 2 {
        return Err(invalido("a versão maior não é a 2"));
    }
    if n == 0 || n > MAIOR_NUMERO_DE_ALGORITMOS {
        return Err(invalido("o número de algoritmos é zero ou absurdo"));
    }
    let mut algoritmos: Vec<(u16, u16)> = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let alg = c.u16().map_err(|_| invalido("cortado nos algoritmos"))?;
        let tam = c.u16().map_err(|_| invalido("cortado nos algoritmos"))?;
        if tam == 0 || tam > MAIOR_RESUMO {
            return Err(invalido("um resumo de tamanho zero ou absurdo"));
        }
        if let Some(esperado) = tamanho_conhecido(alg)
            && esperado != tam
        {
            return Err(invalido(
                "o tamanho do resumo não é o do algoritmo que se declara",
            ));
        }
        if algoritmos.iter().any(|(a, _)| *a == alg) {
            return Err(invalido("um algoritmo declarado duas vezes"));
        }
        algoritmos.push((alg, tam));
    }
    let tam_fabricante = c
        .u8()
        .map_err(|_| invalido("cortado antes do fabricante"))?;
    let fabricante = c
        .tomar(tam_fabricante as usize)
        .map_err(|_| invalido("o fabricante passa do evento"))?
        .to_vec();
    if c.restante() != 0 {
        return Err(invalido("sobram bytes depois do fabricante"));
    }
    Ok(SpecId {
        classe_da_plataforma: classe,
        menor,
        maior,
        errata,
        tamanho_do_uintn: uintn,
        algoritmos,
        fabricante,
    })
}

/// Lê um registro inteiro. Estrito: o registro tem de acabar exatamente no
/// último evento.
pub(crate) fn ler(bytes: &[u8]) -> Result<Registro, Erro> {
    if bytes.is_empty() {
        return Err(Erro::Vazio);
    }
    if bytes.len() > MAIOR_REGISTRO {
        return Err(Erro::MuitoGrande(bytes.len()));
    }
    let mut c = Cursor { bytes, em: 0 };

    // O primeiro evento, no formato antigo: PCR, tipo, SHA-1, tamanho, dado.
    let pcr = c.u32()?;
    let tipo = c.u32()?;
    let sha1 = c.tomar(20)?.to_vec();
    let tam = c.u32()? as usize;
    let dado = c.tomar(tam)?.to_vec();
    if pcr != 0 {
        return Err(Erro::PrimeiroEventoInvalido("o PCR não é o 0"));
    }
    if tipo != EV_NO_ACTION {
        return Err(Erro::PrimeiroEventoInvalido("o tipo não é EV_NO_ACTION"));
    }
    if sha1.iter().any(|b| *b != 0) {
        return Err(Erro::PrimeiroEventoInvalido("o resumo SHA-1 não é zero"));
    }
    let spec = ler_spec_id(&dado)?;
    let mut eventos = vec![Evento {
        deslocamento: 0,
        pcr,
        tipo,
        resumos: vec![(ALG_SHA1, sha1)],
        dado,
    }];

    // Os outros, em `TCG_PCR_EVENT2`.
    while c.restante() > 0 {
        let inicio = c.em;
        let pcr = c.u32()?;
        let tipo = c.u32()?;
        let conta = c.u32()?;
        if conta == 0 || conta as usize > spec.algoritmos.len() {
            return Err(Erro::ContaInvalida { em: inicio, conta });
        }
        let mut resumos: Vec<(u16, Vec<u8>)> = Vec::with_capacity(conta as usize);
        for _ in 0..conta {
            let alg = c.u16()?;
            let Some(tam) = spec.tamanho_de(alg) else {
                return Err(Erro::AlgoritmoNaoDeclarado { em: inicio, alg });
            };
            if resumos.iter().any(|(a, _)| *a == alg) {
                return Err(Erro::ResumoRepetido { em: inicio, alg });
            }
            resumos.push((alg, c.tomar(tam as usize)?.to_vec()));
        }
        let tam = c.u32()? as usize;
        let dado = c.tomar(tam)?.to_vec();
        if tipo != EV_NO_ACTION && pcr as usize >= PCRS {
            return Err(Erro::PcrForaDaFaixa { em: inicio, pcr });
        }
        eventos.push(Evento {
            deslocamento: inicio,
            pcr,
            tipo,
            resumos,
            dado,
        });
    }
    Ok(Registro { spec, eventos })
}

/// O resumo de `dados` no algoritmo `alg`, para os que o leitor calcula.
pub(crate) fn resumir(alg: u16, partes: &[&[u8]]) -> Result<Vec<u8>, Erro> {
    fn com<D: Digest>(partes: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in partes {
            h.update(p);
        }
        h.finalize().to_vec()
    }
    match alg {
        ALG_SHA256 => Ok(com::<Sha256>(partes)),
        ALG_SHA384 => Ok(com::<Sha384>(partes)),
        ALG_SHA512 => Ok(com::<Sha512>(partes)),
        outro => Err(Erro::SemHash(outro)),
    }
}

/// Os PCR do banco `alg`, reproduzidos do registro: cada um parte do zero e
/// leva, em ordem, a extensão `H(PCR ‖ resumo)` de cada evento medido dele.
///
/// Os `EV_NO_ACTION` não estendem nada — com uma exceção: o
/// `StartupLocality` da localidade 3, que faz o PCR 0 nascer com o valor 3
/// no último byte, e não zero.
pub(crate) fn reproduzir(registro: &Registro, alg: u16) -> Result<Vec<Vec<u8>>, Erro> {
    let tam = registro
        .spec
        .tamanho_de(alg)
        .ok_or(Erro::BancoNaoDeclarado(alg))? as usize;
    // Falha cedo, e com o motivo certo, num banco que o leitor não calcula.
    resumir(alg, &[])?;
    let mut pcrs = vec![vec![0u8; tam]; PCRS];
    for e in &registro.eventos {
        if e.tipo == EV_NO_ACTION {
            if e.dado.len() >= 17 && &e.dado[..16] == b"StartupLocality\0" && e.dado[16] == 3 {
                let ultimo = tam - 1;
                pcrs[0][ultimo] = 3;
            }
            continue;
        }
        let Some(resumo) = e.resumo(alg) else {
            return Err(Erro::SemResumoNoBanco {
                em: e.deslocamento,
                alg,
            });
        };
        let Some(atual) = pcrs.get(e.pcr as usize) else {
            return Err(Erro::PcrForaDaFaixa {
                em: e.deslocamento,
                pcr: e.pcr,
            });
        };
        let novo = resumir(alg, &[atual, resumo])?;
        pcrs[e.pcr as usize] = novo;
    }
    Ok(pcrs)
}

/// A resposta de um `TPM2_PCR_Read`: o banco e os PCR lidos, cada um com o
/// número e o valor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeituraDePcr {
    pub banco: u16,
    pub pcrs: Vec<(u32, Vec<u8>)>,
}

/// Lê a resposta crua de um `TPM2_PCR_Read` — big-endian, o formato do TPM.
/// Uma resposta com código de erro, com o tamanho que mente ou com um
/// número de resumos que não bate com a seleção é recusada.
pub(crate) fn ler_resposta_de_pcr(bytes: &[u8]) -> Result<LeituraDePcr, String> {
    fn tomar<'a>(b: &'a [u8], em: &mut usize, n: usize) -> Result<&'a [u8], String> {
        let fim = em
            .checked_add(n)
            .ok_or_else(|| "estouro na resposta".to_string())?;
        let p = b
            .get(*em..fim)
            .ok_or_else(|| format!("resposta cortada em {em}"))?;
        *em = fim;
        Ok(p)
    }
    let mut em = 0;
    let cab = tomar(bytes, &mut em, 10)?;
    let tag = u16::from_be_bytes([cab[0], cab[1]]);
    let tamanho = u32::from_be_bytes([cab[2], cab[3], cab[4], cab[5]]) as usize;
    let codigo = u32::from_be_bytes([cab[6], cab[7], cab[8], cab[9]]);
    if tag != 0x8001 {
        return Err(format!("a etiqueta da resposta é {tag:#06x}, não a 0x8001"));
    }
    if codigo != 0 {
        return Err(format!("o TPM respondeu o erro {codigo:#010x}"));
    }
    if tamanho != bytes.len() {
        return Err(format!(
            "a resposta diz ter {tamanho} bytes e tem {}",
            bytes.len()
        ));
    }
    tomar(bytes, &mut em, 4)?; // o contador de atualização dos PCR
    let n = u32::from_be_bytes(tomar(bytes, &mut em, 4)?.try_into().unwrap_or([0; 4]));
    if n != 1 {
        return Err(format!("a seleção devolvida tem {n} bancos, não 1"));
    }
    let h = tomar(bytes, &mut em, 3)?;
    let banco = u16::from_be_bytes([h[0], h[1]]);
    let tam_mascara = h[2] as usize;
    let mascara = tomar(bytes, &mut em, tam_mascara)?.to_vec();
    let mut selecionados = Vec::new();
    for (i, byte) in mascara.iter().enumerate() {
        for bit in 0..8 {
            if byte & (1 << bit) != 0 {
                selecionados.push((i * 8 + bit) as u32);
            }
        }
    }
    let n = u32::from_be_bytes(tomar(bytes, &mut em, 4)?.try_into().unwrap_or([0; 4])) as usize;
    if n != selecionados.len() {
        return Err(format!(
            "o TPM devolveu {n} resumos para {} PCR selecionados",
            selecionados.len()
        ));
    }
    let mut pcrs = Vec::with_capacity(n);
    for pcr in selecionados {
        let t = tomar(bytes, &mut em, 2)?;
        let tam = u16::from_be_bytes([t[0], t[1]]) as usize;
        pcrs.push((pcr, tomar(bytes, &mut em, tam)?.to_vec()));
    }
    if em != bytes.len() {
        return Err(format!("sobram {} bytes na resposta", bytes.len() - em));
    }
    Ok(LeituraDePcr { banco, pcrs })
}

/// O nome de um tipo de evento, para o texto.
pub(crate) fn nome_do_tipo(tipo: u32) -> String {
    let nome = match tipo {
        0x0 => "EV_PREBOOT_CERT",
        0x1 => "EV_POST_CODE",
        0x3 => "EV_NO_ACTION",
        0x4 => "EV_SEPARATOR",
        0x5 => "EV_ACTION",
        0x6 => "EV_EVENT_TAG",
        0x7 => "EV_S_CRTM_CONTENTS",
        0x8 => "EV_S_CRTM_VERSION",
        0x9 => "EV_CPU_MICROCODE",
        0xA => "EV_PLATFORM_CONFIG_FLAGS",
        0xB => "EV_TABLE_OF_DEVICES",
        0xC => "EV_COMPACT_HASH",
        0xD => "EV_IPL",
        0xE => "EV_IPL_PARTITION_DATA",
        0xF => "EV_NONHOST_CODE",
        0x10 => "EV_NONHOST_CONFIG",
        0x11 => "EV_NONHOST_INFO",
        0x12 => "EV_OMIT_BOOT_DEVICE_EVENTS",
        0x8000_0001 => "EV_EFI_VARIABLE_DRIVER_CONFIG",
        0x8000_0002 => "EV_EFI_VARIABLE_BOOT",
        EV_EFI_BOOT_SERVICES_APPLICATION => "EV_EFI_BOOT_SERVICES_APPLICATION",
        0x8000_0004 => "EV_EFI_BOOT_SERVICES_DRIVER",
        0x8000_0005 => "EV_EFI_RUNTIME_SERVICES_DRIVER",
        0x8000_0006 => "EV_EFI_GPT_EVENT",
        0x8000_0007 => "EV_EFI_ACTION",
        0x8000_0008 => "EV_EFI_PLATFORM_FIRMWARE_BLOB",
        0x8000_0009 => "EV_EFI_HANDOFF_TABLES",
        0x8000_000A => "EV_EFI_PLATFORM_FIRMWARE_BLOB2",
        0x8000_000B => "EV_EFI_HANDOFF_TABLES2",
        0x8000_000C => "EV_EFI_VARIABLE_BOOT2",
        0x8000_0010 => "EV_EFI_HCRTM_EVENT",
        0x8000_00E0 => "EV_EFI_VARIABLE_AUTHORITY",
        outro => return format!("{outro:#010x}"),
    };
    nome.into()
}

/// O dado do evento, em texto, quando é legível: ASCII imprimível, UTF-16LE
/// imprimível, ou o nome de uma variável UEFI (`UEFI_VARIABLE_DATA`: o GUID,
/// os dois tamanhos e o nome em UTF-16). Senão, só o tamanho.
pub(crate) fn dado_legivel(tipo: u32, dado: &[u8]) -> String {
    fn ascii(d: &[u8]) -> Option<String> {
        let d = d.strip_suffix(&[0]).unwrap_or(d);
        (!d.is_empty() && d.iter().all(|b| (0x20..0x7F).contains(b)))
            .then(|| String::from_utf8_lossy(d).into_owned())
    }
    fn utf16(d: &[u8]) -> Option<String> {
        if d.len() < 2 || d.len() % 2 != 0 {
            return None;
        }
        let u: Vec<u16> = d
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_le_bytes(*p))
            .collect();
        let u = u.strip_suffix(&[0]).unwrap_or(&u);
        (!u.is_empty() && u.iter().all(|c| (0x20..0x7F).contains(c)))
            .then(|| u.iter().map(|c| *c as u8 as char).collect())
    }
    if matches!(tipo, 0x8000_0001 | 0x8000_0002 | 0x8000_000C | 0x8000_00E0) && dado.len() >= 32 {
        let nome_chars = u64::from_le_bytes(dado[16..24].try_into().unwrap_or([0; 8])) as usize;
        let dados = u64::from_le_bytes(dado[24..32].try_into().unwrap_or([0; 8]));
        if let Some(fim) = nome_chars
            .checked_mul(2)
            .and_then(|b| b.checked_add(32))
            .filter(|f| *f <= dado.len())
            && let Some(nome) = utf16(&dado[32..fim])
        {
            return format!("variavel `{nome}` ({dados} bytes de valor)");
        }
    }
    ascii(dado)
        .or_else(|| utf16(dado))
        .unwrap_or_else(|| format!("{} bytes", dado.len()))
}

/// O hexadecimal de `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// De hexadecimal para bytes: `None` se tem tamanho ímpar ou um caractere
/// que não é dígito.
pub(crate) fn de_hex(texto: &str) -> Option<Vec<u8>> {
    let t = texto.as_bytes();
    if t.len() % 2 != 0 {
        return None;
    }
    let digito = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    t.as_chunks::<2>()
        .0
        .iter()
        .map(|p| Some(digito(p[0])? << 4 | digito(p[1])?))
        .collect()
}

#[cfg(test)]
mod testes {
    use super::*;

    /// O Spec ID de um registro com SHA-1, SHA-256 e SHA-384.
    fn spec_id(algs: &[(u16, u16)], fabricante: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(ASSINATURA_DO_SPEC_ID);
        d.extend_from_slice(&0u32.to_le_bytes()); // classe
        d.extend_from_slice(&[0, 2, 0, 2]); // menor, maior, errata, uintn
        d.extend_from_slice(&(algs.len() as u32).to_le_bytes());
        for (a, t) in algs {
            d.extend_from_slice(&a.to_le_bytes());
            d.extend_from_slice(&t.to_le_bytes());
        }
        d.push(fabricante.len() as u8);
        d.extend_from_slice(fabricante);
        d
    }

    /// O primeiro evento, no formato antigo, com `dado` por dado.
    fn primeiro(dado: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        e.extend_from_slice(&[0u8; 20]);
        e.extend_from_slice(&(dado.len() as u32).to_le_bytes());
        e.extend_from_slice(dado);
        e
    }

    /// Um evento crypto-agile, com os resumos dados.
    fn evento(pcr: u32, tipo: u32, resumos: &[(u16, Vec<u8>)], dado: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&pcr.to_le_bytes());
        e.extend_from_slice(&tipo.to_le_bytes());
        e.extend_from_slice(&(resumos.len() as u32).to_le_bytes());
        for (a, r) in resumos {
            e.extend_from_slice(&a.to_le_bytes());
            e.extend_from_slice(r);
        }
        e.extend_from_slice(&(dado.len() as u32).to_le_bytes());
        e.extend_from_slice(dado);
        e
    }

    fn sha256(d: &[u8]) -> Vec<u8> {
        Sha256::digest(d).to_vec()
    }

    /// Um registro de três eventos com os algoritmos SHA-1 e SHA-256.
    fn registro_simples() -> Vec<u8> {
        let mut r = primeiro(&spec_id(&[(ALG_SHA1, 20), (ALG_SHA256, 32)], b""));
        r.extend(evento(
            1,
            0x8000_0007,
            &[(ALG_SHA1, vec![7; 20]), (ALG_SHA256, sha256(b"a"))],
            b"acao",
        ));
        r.extend(evento(
            1,
            EV_SEPARATOR,
            &[(ALG_SHA1, vec![8; 20]), (ALG_SHA256, sha256(b"b"))],
            &[0, 0, 0, 0],
        ));
        r
    }

    #[test]
    fn le_o_registro_crypto_agil() {
        let r = ler(&registro_simples()).expect("o registro vale");
        assert_eq!(r.spec.maior, 2);
        assert_eq!(r.spec.algoritmos, vec![(ALG_SHA1, 20), (ALG_SHA256, 32)]);
        assert_eq!(r.eventos.len(), 3);
        assert_eq!(r.eventos[1].pcr, 1);
        assert_eq!(r.eventos[1].tipo, 0x8000_0007);
        assert_eq!(r.eventos[1].dado, b"acao");
        assert_eq!(r.eventos[1].resumo(ALG_SHA256), Some(&sha256(b"a")[..]));
        // O segundo evento começa onde o primeiro e o primeiro crypto-agile
        // acabam: o PCR, o tipo, a conta, os dois resumos, o tamanho e o dado.
        let primeiro_tam = primeiro(&spec_id(&[(ALG_SHA1, 20), (ALG_SHA256, 32)], b"")).len();
        assert_eq!(r.eventos[1].deslocamento, primeiro_tam);
        assert_eq!(
            r.eventos[2].deslocamento,
            primeiro_tam + 4 + 4 + 4 + (2 + 20) + (2 + 32) + 4 + 4
        );
    }

    #[test]
    fn reproduz_os_pcr_pela_cadeia_de_extensoes() {
        let r = ler(&registro_simples()).unwrap();
        let pcrs = reproduzir(&r, ALG_SHA256).unwrap();
        // PCR 1 = H(H(0 ‖ a) ‖ b).
        let um = sha256(&[&[0u8; 32][..], &sha256(b"a")].concat());
        let dois = sha256(&[&um[..], &sha256(b"b")].concat());
        assert_eq!(pcrs[1], dois);
        // Os outros ficam em zero.
        assert_eq!(pcrs[0], vec![0; 32]);
        assert_eq!(pcrs[8], vec![0; 32]);
        assert_eq!(pcrs.len(), PCRS);
    }

    #[test]
    fn a_reproducao_ignora_o_que_nao_e_medido_e_honra_a_localidade_3() {
        let mut dado = b"StartupLocality\0".to_vec();
        dado.push(3);
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        r.extend(evento(0, EV_NO_ACTION, &[(ALG_SHA256, vec![0; 32])], &dado));
        let lido = ler(&r).unwrap();
        let pcrs = reproduzir(&lido, ALG_SHA256).unwrap();
        let mut esperado = vec![0u8; 32];
        esperado[31] = 3;
        assert_eq!(pcrs[0], esperado);
        assert_eq!(pcrs[1], vec![0; 32]);
    }

    #[test]
    fn a_reproducao_recusa_um_banco_que_nao_calcula_ou_nao_declarado() {
        let r = ler(&registro_simples()).unwrap();
        assert_eq!(reproduzir(&r, ALG_SHA1), Err(Erro::SemHash(ALG_SHA1)));
        assert_eq!(
            reproduzir(&r, ALG_SHA384),
            Err(Erro::BancoNaoDeclarado(ALG_SHA384))
        );
    }

    #[test]
    fn a_reproducao_recusa_o_evento_sem_o_resumo_do_banco() {
        let mut r = primeiro(&spec_id(&[(ALG_SHA1, 20), (ALG_SHA256, 32)], b""));
        r.extend(evento(2, 1, &[(ALG_SHA1, vec![1; 20])], b""));
        let lido = ler(&r).unwrap();
        assert!(matches!(
            reproduzir(&lido, ALG_SHA256),
            Err(Erro::SemResumoNoBanco {
                alg: ALG_SHA256,
                ..
            })
        ));
    }

    // As entradas hostis.

    #[test]
    fn recusa_vazio_e_grande_demais() {
        assert_eq!(ler(&[]), Err(Erro::Vazio));
        assert!(matches!(
            ler(&vec![0; MAIOR_REGISTRO + 1]),
            Err(Erro::MuitoGrande(_))
        ));
        // No teto exato o leitor lê (e recusa o conteúdo, que é zero), mas
        // não por ser grande.
        assert!(!matches!(
            ler(&vec![0; MAIOR_REGISTRO]),
            Err(Erro::MuitoGrande(_))
        ));
    }

    #[test]
    fn recusa_o_registro_truncado_em_todo_ponto_sem_panico() {
        let r = registro_simples();
        for n in 0..r.len() {
            let corte = &r[..n];
            // Nenhum prefixo pânico; os que cortam um evento no meio
            // recusam, e os que cortam entre eventos são registros válidos
            // menores.
            let _ = ler(corte);
        }
        // O corte no meio do último evento recusa.
        assert!(matches!(ler(&r[..r.len() - 1]), Err(Erro::Truncado { .. })));
    }

    #[test]
    fn recusa_o_tamanho_do_dado_que_mente() {
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        let mut e = evento(1, 1, &[(ALG_SHA256, vec![0; 32])], b"xy");
        // O tamanho do dado, no fim do evento: 4 GiB - 1.
        let n = e.len();
        e[n - 6..n - 2].copy_from_slice(&u32::MAX.to_le_bytes());
        r.extend(e);
        assert!(matches!(ler(&r), Err(Erro::Truncado { .. })));
    }

    #[test]
    fn recusa_o_tamanho_do_primeiro_evento_que_mente() {
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        r[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(ler(&r), Err(Erro::Truncado { .. })));
    }

    #[test]
    fn recusa_um_algoritmo_que_o_spec_id_nao_declara() {
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        r.extend(evento(1, 1, &[(ALG_SHA384, vec![0; 48])], b""));
        assert_eq!(
            ler(&r),
            Err(Erro::AlgoritmoNaoDeclarado {
                em: primeiro(&spec_id(&[(ALG_SHA256, 32)], b"")).len(),
                alg: ALG_SHA384
            })
        );
        // E um algoritmo que nem existe.
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        r.extend(evento(1, 1, &[(0x7777, vec![0; 32])], b""));
        assert!(matches!(
            ler(&r),
            Err(Erro::AlgoritmoNaoDeclarado { alg: 0x7777, .. })
        ));
    }

    #[test]
    fn recusa_o_resumo_repetido_e_a_conta_invalida() {
        let mut r = primeiro(&spec_id(&[(ALG_SHA1, 20), (ALG_SHA256, 32)], b""));
        r.extend(evento(
            1,
            1,
            &[(ALG_SHA256, vec![0; 32]), (ALG_SHA256, vec![1; 32])],
            b"",
        ));
        assert!(matches!(ler(&r), Err(Erro::ResumoRepetido { .. })));

        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        r.extend(evento(1, 1, &[], b""));
        assert!(matches!(ler(&r), Err(Erro::ContaInvalida { conta: 0, .. })));

        // Mais resumos do que o Spec ID declara.
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        let mut e = evento(1, 1, &[(ALG_SHA256, vec![0; 32])], b"");
        e[8..12].copy_from_slice(&9u32.to_le_bytes());
        r.extend(e);
        assert!(matches!(ler(&r), Err(Erro::ContaInvalida { conta: 9, .. })));
    }

    #[test]
    fn recusa_o_pcr_fora_da_faixa_mas_nao_no_evento_nao_medido() {
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        r.extend(evento(24, 1, &[(ALG_SHA256, vec![0; 32])], b""));
        assert!(matches!(ler(&r), Err(Erro::PcrForaDaFaixa { pcr: 24, .. })));
        // EV_NO_ACTION não é medido: o PCR dele não conta.
        let mut r = primeiro(&spec_id(&[(ALG_SHA256, 32)], b""));
        r.extend(evento(
            0xFFFF_FFFF,
            EV_NO_ACTION,
            &[(ALG_SHA256, vec![0; 32])],
            b"",
        ));
        assert!(ler(&r).is_ok());
    }

    #[test]
    fn recusa_o_que_sobra_no_fim() {
        let mut r = registro_simples();
        r.extend_from_slice(&[0, 0, 0]);
        assert!(matches!(ler(&r), Err(Erro::Truncado { .. })));
    }

    #[test]
    fn recusa_o_primeiro_evento_que_nao_e_o_spec_id() {
        // PCR errado, tipo errado, SHA-1 não zerado.
        let spec = spec_id(&[(ALG_SHA256, 32)], b"");
        let mut r = primeiro(&spec);
        r[0] = 1;
        assert!(matches!(ler(&r), Err(Erro::PrimeiroEventoInvalido(_))));
        let mut r = primeiro(&spec);
        r[4] = 5;
        assert!(matches!(ler(&r), Err(Erro::PrimeiroEventoInvalido(_))));
        let mut r = primeiro(&spec);
        r[10] = 1;
        assert!(matches!(ler(&r), Err(Erro::PrimeiroEventoInvalido(_))));
        // Um registro no formato antigo (TCG 1.2): sem a assinatura.
        let r = primeiro(b"outra coisa, mas com mais de dezesseis bytes");
        assert!(matches!(ler(&r), Err(Erro::PrimeiroEventoInvalido(_))));
    }

    #[test]
    fn recusa_o_spec_id_mal_formado() {
        let bom = spec_id(&[(ALG_SHA256, 32)], b"vendor");
        assert!(ler(&primeiro(&bom)).is_ok());
        // Cada corte do dado do Spec ID recusa, sem pânico.
        for n in 0..bom.len() {
            assert!(ler(&primeiro(&bom[..n])).is_err(), "corte em {n}");
        }
        // Sobra no fim do Spec ID.
        let mut longo = bom.clone();
        longo.push(0);
        assert!(matches!(
            ler(&primeiro(&longo)),
            Err(Erro::SpecIdInvalido(_))
        ));
        // Versão maior diferente de 2.
        let mut v = bom.clone();
        v[21] = 1;
        assert!(matches!(ler(&primeiro(&v)), Err(Erro::SpecIdInvalido(_))));
        // Zero algoritmos, e algoritmos demais.
        let mut z = bom.clone();
        z[24..28].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(ler(&primeiro(&z)), Err(Erro::SpecIdInvalido(_))));
        let mut z = bom.clone();
        z[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(ler(&primeiro(&z)), Err(Erro::SpecIdInvalido(_))));
        // Um número de algoritmos acima do teto de dezesseis, mas que cabe
        // num número razoável.
        let mut z = bom.clone();
        z[24..28].copy_from_slice(&(MAIOR_NUMERO_DE_ALGORITMOS + 1).to_le_bytes());
        assert!(matches!(ler(&primeiro(&z)), Err(Erro::SpecIdInvalido(_))));
        // Dezessete algoritmos distintos, todos bem formados: o teto é de
        // dezesseis, e o que o recusa é o teto, não o corte do dado.
        let muitos: Vec<(u16, u16)> = (0..=MAIOR_NUMERO_DE_ALGORITMOS as u16)
            .map(|i| (0x7000 + i, 16))
            .collect();
        assert!(matches!(
            ler(&primeiro(&spec_id(&muitos, b""))),
            Err(Erro::SpecIdInvalido(m)) if m.contains("absurdo")
        ));
        // E dezesseis valem.
        assert!(ler(&primeiro(&spec_id(&muitos[..16], b""))).is_ok());
        // O tamanho do resumo que não é o do algoritmo (SHA-256 com 20), o
        // zero, o absurdo e o algoritmo repetido.
        assert!(ler(&primeiro(&spec_id(&[(ALG_SHA256, 20)], b""))).is_err());
        assert!(ler(&primeiro(&spec_id(&[(0x7777, 0)], b""))).is_err());
        assert!(ler(&primeiro(&spec_id(&[(0x7777, 65)], b""))).is_err());
        assert!(
            ler(&primeiro(&spec_id(
                &[(ALG_SHA256, 32), (ALG_SHA256, 32)],
                b""
            )))
            .is_err()
        );
        // Um algoritmo que o leitor não conhece, mas que o cabeçalho declara
        // com tamanho plausível, vale: o tamanho vem do Spec ID.
        let mut r = primeiro(&spec_id(&[(0x7777, 40), (ALG_SHA256, 32)], b""));
        r.extend(evento(
            3,
            1,
            &[(0x7777, vec![1; 40]), (ALG_SHA256, vec![2; 32])],
            b"",
        ));
        assert!(ler(&r).is_ok());
    }

    #[test]
    fn nenhum_byte_aleatorio_faz_o_leitor_entrar_em_panico() {
        // Um gerador congruencial: sem dependência, e determinístico.
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut prox = || {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 33) as u32
        };
        let base = registro_simples();
        for _ in 0..4000 {
            let mut r = base.clone();
            for _ in 0..(1 + prox() % 4) {
                let i = prox() as usize % r.len();
                r[i] = prox() as u8;
            }
            let _ = ler(&r);
            let n = prox() as usize % r.len();
            let _ = ler(&r[..n]);
        }
        for _ in 0..2000 {
            let n = prox() as usize % 200;
            let lixo: Vec<u8> = (0..n).map(|_| prox() as u8).collect();
            let _ = ler(&lixo);
        }
    }

    // A resposta do TPM.

    /// Uma resposta de `TPM2_PCR_Read` do banco SHA-256, dos PCR 0 e 2.
    fn resposta() -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&[0x80, 0x01]);
        r.extend_from_slice(&[0; 4]); // o tamanho, ao fim
        r.extend_from_slice(&[0; 4]); // rc
        r.extend_from_slice(&7u32.to_be_bytes()); // o contador
        r.extend_from_slice(&1u32.to_be_bytes());
        r.extend_from_slice(&ALG_SHA256.to_be_bytes());
        r.extend_from_slice(&[3, 0b101, 0, 0]);
        r.extend_from_slice(&2u32.to_be_bytes());
        for v in [1u8, 2] {
            r.extend_from_slice(&32u16.to_be_bytes());
            r.extend_from_slice(&[v; 32]);
        }
        let n = r.len() as u32;
        r[2..6].copy_from_slice(&n.to_be_bytes());
        r
    }

    #[test]
    fn le_a_resposta_do_pcr_read() {
        let l = ler_resposta_de_pcr(&resposta()).unwrap();
        assert_eq!(l.banco, ALG_SHA256);
        assert_eq!(l.pcrs, vec![(0, vec![1; 32]), (2, vec![2; 32])]);
    }

    #[test]
    fn recusa_a_resposta_do_pcr_read_estragada_sem_panico() {
        let boa = resposta();
        for n in 0..boa.len() {
            assert!(ler_resposta_de_pcr(&boa[..n]).is_err(), "corte em {n}");
        }
        let mut m = boa.clone();
        m[9] = 1; // um código de erro
        assert!(ler_resposta_de_pcr(&m).unwrap_err().contains("erro"));
        let mut m = boa.clone();
        m[0] = 0x80;
        m[1] = 0x02;
        assert!(ler_resposta_de_pcr(&m).is_err());
        let mut m = boa.clone();
        m[2..6].copy_from_slice(&9999u32.to_be_bytes());
        assert!(ler_resposta_de_pcr(&m).is_err());
        // A contagem de resumos que não bate com a seleção.
        let mut m = boa.clone();
        m[24..28].copy_from_slice(&1u32.to_be_bytes());
        assert!(ler_resposta_de_pcr(&m).is_err());
        let mut longa = boa.clone();
        longa.push(0);
        assert!(ler_resposta_de_pcr(&longa).is_err());
    }

    #[test]
    fn hex_ida_e_volta() {
        assert_eq!(hex(&[0, 0xAB, 0xFF]), "00abff");
        assert_eq!(de_hex("00abFF"), Some(vec![0, 0xAB, 0xFF]));
        assert_eq!(de_hex("0"), None);
        assert_eq!(de_hex("0g"), None);
        assert_eq!(de_hex(""), Some(vec![]));
    }

    #[test]
    fn o_dado_legivel_diz_o_que_da() {
        assert_eq!(
            dado_legivel(0x8000_0007, b"Calling EFI Application\0"),
            "Calling EFI Application"
        );
        assert_eq!(dado_legivel(1, &[0, 0, 0, 0]), "4 bytes");
        let utf: Vec<u8> = "Boot0001\0"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        assert_eq!(dado_legivel(5, &utf), "Boot0001");
        // Uma variável: o GUID, o número de caracteres do nome, o do
        // valor, o nome em UTF-16 e o valor.
        let mut v = vec![0u8; 16];
        v.extend_from_slice(&10u64.to_le_bytes());
        v.extend_from_slice(&1u64.to_le_bytes());
        v.extend("SecureBoot".encode_utf16().flat_map(|c| c.to_le_bytes()));
        v.push(0);
        assert_eq!(
            dado_legivel(0x8000_0001, &v),
            "variavel `SecureBoot` (1 bytes de valor)"
        );
        // O tamanho do nome que mente não paniqua.
        let mut m = v.clone();
        m[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = dado_legivel(0x8000_0001, &m);
    }
}
