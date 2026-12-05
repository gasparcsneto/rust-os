//! O leitor do registro de eventos do TCG que o kernel confere (R13-BOOT,
//! I3): `no_std`, sem alocação, e sem pânico com bytes de fora.
//!
//! # O que é, e quando roda
//!
//! O iniciador copia o registro de eventos do firmware e a tabela dos eventos
//! finais, e entrega ao kernel o endereço de uma e de outra, mais o da tabela
//! **viva** — ver `protocolo::RegistroTcg`. O kernel copia os bytes e os lê
//! aqui, para reproduzir os PCR e compará-los com os que o TPM devolve pela
//! leitura autenticada.
//!
//! Os bytes são do firmware e do disco: o `Boot####` no PCR 1 e os nomes das
//! partições no PCR 5 são escritos por quem escreve o disco. Por isso o
//! kernel só os lê **depois do fecho** — o leitor não é TCB enquanto um selo
//! medido ainda abre —, e o resultado é informação, e nunca decisão: um
//! registro que não fecha com os PCR é um registro que mente, e nada mais.
//!
//! # O formato
//!
//! O do *TCG PC Client Platform Firmware Profile* ("crypto-agile"), o mesmo
//! que `xtask/src/registro_tcg.rs` lê no hospedeiro:
//!
//! - o primeiro evento é o `TCG_PCR_EVENT` antigo — o PCR 0, o tipo
//!   `EV_NO_ACTION`, um SHA-1 zerado, o tamanho e o dado —, e o dado é o
//!   **Spec ID** (`Spec ID Event03`), que declara os algoritmos e o tamanho
//!   do resumo de cada um;
//! - os outros são `TCG_PCR_EVENT2`: o PCR, o tipo, a conta de resumos, cada
//!   resumo com o algoritmo, o tamanho do dado e o dado.
//!
//! A tabela dos eventos finais (`EFI_TCG2_FINAL_EVENTS_TABLE`) tem um
//! cabeçalho de dezesseis bytes — a versão e a contagem, dois `u64` — e os
//! eventos, todos `TCG_PCR_EVENT2`, delimitados pelo Spec ID do registro.
//!
//! # A junção sem dobrar
//!
//! O firmware põe na tabela dos finais todo evento medido depois da primeira
//! chamada ao `GetEventLog`. O iniciador copia o registro e a tabela no
//! mesmo instante, depois de medir: o evento do Duke está **nas duas
//! cópias**. A tabela viva recebe, além disso, os eventos do próprio
//! `ExitBootServices` (no PCR 5). O registro inteiro é, então, o registro
//! copiado mais os eventos da tabela viva **a partir da contagem da cópia** —
//! [`juntar`] — e a tabela viva tem de começar, byte a byte, pelos eventos
//! da cópia: uma que não começa é recusada, em vez de somada.
//!
//! # As recusas
//!
//! Um tamanho que mente, um registro cortado, um algoritmo que o Spec ID não
//! declara, um resumo repetido, uma conta de resumos zero ou maior que a do
//! Spec ID, um PCR fora da faixa num evento medido, um evento medido sem o
//! resumo SHA-256, bytes que sobram, uma contagem de finais que não fecha:
//! cada um é um [`Erro`]. Toda conta de deslocamento é conferida, e nenhuma
//! leitura vai além da fatia recebida.

/// O tipo de evento que não estende PCR nenhum.
pub const EV_NO_ACTION: u32 = 0x0000_0003;

/// O banco que o kernel reproduz: o SHA-256, o da leitura autenticada.
pub const ALG_SHA256: u16 = 0x000B;

/// Quantos PCR o TPM do PC tem.
pub const PCRS: usize = 24;

/// Quantos algoritmos o Spec ID pode declarar — e quantos resumos um evento
/// pode ter: o TPM tem poucos bancos, e um número alto é lixo. O mesmo teto
/// de [`crate::medicao::fim_declarado`], que mede a tabela viva.
pub const MAIOR_NUMERO_DE_ALGORITMOS: usize = 8;

/// O maior resumo: 64 bytes, o SHA-512.
const MAIOR_RESUMO: u16 = 64;

/// A assinatura do Spec ID da versão crypto-agile.
const ASSINATURA_DO_SPEC_ID: &[u8; 16] = b"Spec ID Event03\0";

/// O dado do `EV_NO_ACTION` que diz em que localidade o TPM partiu: o PCR 0
/// nasce com ela no último byte.
const LOCALIDADE_DE_PARTIDA: &[u8; 16] = b"StartupLocality\0";

/// Por que o leitor recusou. Cada um tem um texto fixo, para o log e o
/// `system.info`: [`Erro::motivo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Erro {
    /// Nenhum byte.
    Vazio,
    /// Maior que [`crate::medicao::MAIOR_REGISTRO`].
    MuitoGrande,
    /// O registro acaba antes do que o evento em `em` diz ter.
    Truncado { em: usize },
    /// O primeiro evento não é o do Spec ID: o registro não é crypto-agile.
    PrimeiroEventoInvalido(&'static str),
    /// O Spec ID está mal formado.
    SpecIdInvalido(&'static str),
    /// O evento em `em` traz um algoritmo que o Spec ID não declara.
    AlgoritmoNaoDeclarado { em: usize, alg: u16 },
    /// O evento em `em` repete um algoritmo.
    ResumoRepetido { em: usize, alg: u16 },
    /// A conta de resumos do evento em `em` é zero ou maior que a do Spec ID.
    ContaInvalida { em: usize, conta: u32 },
    /// Um evento medido num PCR fora de `0..24`.
    PcrForaDaFaixa { em: usize, pcr: u32 },
    /// O Spec ID não declara o SHA-256: não há o que reproduzir.
    SemSha256,
    /// Um evento medido sem o resumo SHA-256.
    SemResumoNoBanco { em: usize },
    /// A tabela dos eventos finais não fecha: o motivo.
    Finais(&'static str),
}

impl Erro {
    /// O texto do erro, sem os números.
    pub const fn motivo(&self) -> &'static str {
        match self {
            Erro::Vazio => "o registro esta vazio",
            Erro::MuitoGrande => "o registro passa do teto do leitor",
            Erro::Truncado { .. } => "o registro acaba antes do que um evento declara",
            Erro::PrimeiroEventoInvalido(m) | Erro::SpecIdInvalido(m) | Erro::Finais(m) => m,
            Erro::AlgoritmoNaoDeclarado { .. } => {
                "um evento traz um algoritmo que o Spec ID nao declara"
            }
            Erro::ResumoRepetido { .. } => "um evento repete um algoritmo",
            Erro::ContaInvalida { .. } => "um evento tem zero resumos ou mais que o Spec ID",
            Erro::PcrForaDaFaixa { .. } => "um evento medido e de um PCR fora da faixa",
            Erro::SemSha256 => "o Spec ID nao declara o SHA-256",
            Erro::SemResumoNoBanco { .. } => "um evento medido nao traz o resumo SHA-256",
        }
    }
}

/// O que o Spec ID declara: os algoritmos do registro, cada um com o
/// tamanho do resumo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    algoritmos: [(u16, u16); MAIOR_NUMERO_DE_ALGORITMOS],
    quantos: usize,
}

impl Spec {
    /// O tamanho do resumo que o registro declara para `alg`.
    pub fn tamanho_de(&self, alg: u16) -> Option<u16> {
        self.algoritmos[..self.quantos]
            .iter()
            .find(|(a, _)| *a == alg)
            .map(|(_, t)| *t)
    }

    /// Quantos algoritmos o Spec ID declara.
    pub fn quantos(&self) -> usize {
        self.quantos
    }
}

/// Um evento `TCG_PCR_EVENT2`, emprestado dos bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evento<'a> {
    /// Onde o evento começa, na fatia lida.
    pub deslocamento: usize,
    pub pcr: u32,
    pub tipo: u32,
    /// O resumo SHA-256, se o evento o traz.
    pub sha256: Option<&'a [u8; 32]>,
    pub dado: &'a [u8],
}

/// Um cursor com toda leitura conferida.
struct Cursor<'a> {
    bytes: &'a [u8],
    em: usize,
}

impl<'a> Cursor<'a> {
    fn tomar(&mut self, n: usize) -> Result<&'a [u8], Erro> {
        let truncado = Erro::Truncado { em: self.em };
        let fim = self.em.checked_add(n).ok_or(truncado)?;
        let pedaco = self.bytes.get(self.em..fim).ok_or(truncado)?;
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

    fn u64(&mut self) -> Result<u64, Erro> {
        let b = self.tomar(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
}

/// Lê o Spec ID do dado do primeiro evento.
fn ler_spec_id(dado: &[u8]) -> Result<Spec, Erro> {
    let mut c = Cursor { bytes: dado, em: 0 };
    let cortado = Erro::SpecIdInvalido("o Spec ID acaba antes do que declara");
    let assinatura = c.tomar(16).map_err(|_| cortado)?;
    if assinatura != ASSINATURA_DO_SPEC_ID {
        return Err(Erro::PrimeiroEventoInvalido(
            "o primeiro evento nao e o Spec ID crypto-agile",
        ));
    }
    // A classe da plataforma, as versões e o tamanho do UINTN.
    let _classe = c.u32().map_err(|_| cortado)?;
    let _menor = c.u8().map_err(|_| cortado)?;
    let maior = c.u8().map_err(|_| cortado)?;
    let _errata = c.u8().map_err(|_| cortado)?;
    let _uintn = c.u8().map_err(|_| cortado)?;
    if maior != 2 {
        return Err(Erro::SpecIdInvalido("o Spec ID nao e da versao 2"));
    }
    let n = c.u32().map_err(|_| cortado)? as usize;
    if n == 0 || n > MAIOR_NUMERO_DE_ALGORITMOS {
        return Err(Erro::SpecIdInvalido(
            "o Spec ID declara zero algoritmos, ou demais",
        ));
    }
    let mut spec = Spec {
        algoritmos: [(0, 0); MAIOR_NUMERO_DE_ALGORITMOS],
        quantos: 0,
    };
    for _ in 0..n {
        let alg = c.u16().map_err(|_| cortado)?;
        let tam = c.u16().map_err(|_| cortado)?;
        if tam == 0 || tam > MAIOR_RESUMO {
            return Err(Erro::SpecIdInvalido(
                "o Spec ID declara um resumo de tamanho zero ou absurdo",
            ));
        }
        if let Some(conhecido) = crate::medicao::tamanho_do_resumo(alg)
            && conhecido != tam as usize
        {
            return Err(Erro::SpecIdInvalido(
                "o Spec ID declara um tamanho que nao e o do algoritmo",
            ));
        }
        if spec.tamanho_de(alg).is_some() {
            return Err(Erro::SpecIdInvalido(
                "o Spec ID declara um algoritmo duas vezes",
            ));
        }
        spec.algoritmos[spec.quantos] = (alg, tam);
        spec.quantos += 1;
    }
    let tam_fabricante = c.u8().map_err(|_| cortado)?;
    c.tomar(tam_fabricante as usize).map_err(|_| cortado)?;
    if c.em != dado.len() {
        return Err(Erro::SpecIdInvalido("sobram bytes no Spec ID"));
    }
    Ok(spec)
}

/// Os eventos `TCG_PCR_EVENT2` de uma fatia, em ordem. Depois do primeiro
/// erro, não dá mais nada.
pub struct Eventos<'a> {
    c: Cursor<'a>,
    spec: Spec,
    /// Quantos eventos ainda se esperam, quando a contagem é conhecida (a
    /// tabela dos finais); `None` lê até o fim da fatia (o registro).
    restam: Option<u64>,
    parou: bool,
}

impl<'a> Eventos<'a> {
    /// O Spec ID do registro de onde os eventos vêm.
    pub fn spec(&self) -> &Spec {
        &self.spec
    }

    fn proximo(&mut self) -> Result<Evento<'a>, Erro> {
        let c = &mut self.c;
        let inicio = c.em;
        let pcr = c.u32()?;
        let tipo = c.u32()?;
        let conta = c.u32()?;
        if conta == 0 || conta as usize > self.spec.quantos {
            return Err(Erro::ContaInvalida { em: inicio, conta });
        }
        let mut vistos = [0u16; MAIOR_NUMERO_DE_ALGORITMOS];
        let mut sha256 = None;
        for i in 0..conta as usize {
            let alg = c.u16()?;
            let Some(tam) = self.spec.tamanho_de(alg) else {
                return Err(Erro::AlgoritmoNaoDeclarado { em: inicio, alg });
            };
            if vistos[..i].contains(&alg) {
                return Err(Erro::ResumoRepetido { em: inicio, alg });
            }
            vistos[i] = alg;
            let resumo = c.tomar(tam as usize)?;
            if alg == ALG_SHA256 {
                // O Spec ID confere que o SHA-256 declarado tem 32 bytes.
                sha256 = resumo.try_into().ok();
            }
        }
        let tam = c.u32()? as usize;
        let dado = c.tomar(tam)?;
        if tipo != EV_NO_ACTION && pcr as usize >= PCRS {
            return Err(Erro::PcrForaDaFaixa { em: inicio, pcr });
        }
        Ok(Evento {
            deslocamento: inicio,
            pcr,
            tipo,
            sha256,
            dado,
        })
    }
}

impl<'a> Iterator for Eventos<'a> {
    type Item = Result<Evento<'a>, Erro>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.parou {
            return None;
        }
        let acabou = match self.restam {
            Some(0) => {
                // A contagem chegou: a tabela tem de acabar aqui.
                if self.c.em != self.c.bytes.len() {
                    self.parou = true;
                    return Some(Err(Erro::Finais(
                        "sobram bytes depois dos eventos que a tabela conta",
                    )));
                }
                true
            }
            Some(_) => false,
            None => self.c.em == self.c.bytes.len(),
        };
        if acabou {
            self.parou = true;
            return None;
        }
        let r = self.proximo();
        match &r {
            Ok(_) => {
                if let Some(n) = self.restam.as_mut() {
                    *n -= 1;
                }
            }
            Err(_) => self.parou = true,
        }
        Some(r)
    }
}

/// O cabeçalho do registro — o primeiro evento, com o Spec ID —, e os
/// eventos que o seguem.
pub fn ler(registro: &[u8]) -> Result<Eventos<'_>, Erro> {
    if registro.is_empty() {
        return Err(Erro::Vazio);
    }
    if registro.len() > crate::medicao::MAIOR_REGISTRO {
        return Err(Erro::MuitoGrande);
    }
    let mut c = Cursor {
        bytes: registro,
        em: 0,
    };
    let pcr = c.u32()?;
    let tipo = c.u32()?;
    let sha1 = c.tomar(20)?;
    let tam = c.u32()? as usize;
    let dado = c.tomar(tam)?;
    if pcr != 0 || tipo != EV_NO_ACTION || sha1.iter().any(|b| *b != 0) {
        return Err(Erro::PrimeiroEventoInvalido(
            "o primeiro evento nao e o EV_NO_ACTION do PCR 0 com o SHA-1 zerado",
        ));
    }
    let spec = ler_spec_id(dado)?;
    Ok(Eventos {
        c,
        spec,
        restam: None,
        parou: false,
    })
}

/// A versão e a contagem do cabeçalho de uma tabela de eventos finais.
fn cabecalho_dos_finais(tabela: &[u8]) -> Result<(u64, u64), Erro> {
    let mut c = Cursor {
        bytes: tabela,
        em: 0,
    };
    let versao = c
        .u64()
        .map_err(|_| Erro::Finais("a tabela dos finais acaba no cabecalho"))?;
    let contagem = c
        .u64()
        .map_err(|_| Erro::Finais("a tabela dos finais acaba no cabecalho"))?;
    if versao != 1 {
        return Err(Erro::Finais("a tabela dos finais nao e da versao 1"));
    }
    Ok((versao, contagem))
}

/// Os eventos de uma tabela de eventos finais, delimitados pelo `spec` do
/// registro. A tabela tem de ter exatamente a contagem do cabeçalho, e nada
/// depois.
pub fn finais<'a>(tabela: &'a [u8], spec: &Spec) -> Result<(u64, Eventos<'a>), Erro> {
    if tabela.len() > crate::medicao::MAIOR_REGISTRO {
        return Err(Erro::MuitoGrande);
    }
    let (_, contagem) = cabecalho_dos_finais(tabela)?;
    Ok((
        contagem,
        Eventos {
            c: Cursor {
                bytes: tabela,
                em: 16,
            },
            spec: *spec,
            restam: Some(contagem),
            parou: false,
        },
    ))
}

/// Onde acabam, em `tabela`, os primeiros `n` eventos — todos lidos e
/// conferidos.
fn fim_dos_primeiros(tabela: &[u8], spec: &Spec, n: u64) -> Result<usize, Erro> {
    let mut eventos = Eventos {
        c: Cursor {
            bytes: tabela,
            em: 16,
        },
        spec: *spec,
        restam: None,
        parou: false,
    };
    for _ in 0..n {
        match eventos.next() {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(e),
            None => return Err(Erro::Finais("a tabela dos finais acaba antes da contagem")),
        }
    }
    Ok(eventos.c.em)
}

/// Junta a cópia da tabela dos finais com a tabela viva, sem dobrar: devolve
/// os eventos da viva que **não** estão na cópia — os de depois da cópia,
/// os do `ExitBootServices` — para somar ao registro copiado.
///
/// A viva tem de ser a continuação da cópia: a mesma versão, uma contagem
/// pelo menos igual, e os eventos da cópia como os primeiros dela, byte a
/// byte. As duas são lidas por inteiro, cada uma com a contagem dela.
pub fn juntar<'a>(copia: &[u8], viva: &'a [u8], spec: &Spec) -> Result<Eventos<'a>, Erro> {
    let (n_copia, eventos_da_copia) = finais(copia, spec)?;
    // A cópia inteira lida: a contagem dela fecha.
    for e in eventos_da_copia {
        e?;
    }
    let (n_viva, eventos_da_viva) = finais(viva, spec)?;
    for e in eventos_da_viva {
        e?;
    }
    if n_viva < n_copia {
        return Err(Erro::Finais("a tabela viva tem menos eventos que a copia"));
    }
    let fim_na_copia = fim_dos_primeiros(copia, spec, n_copia)?;
    let fim_na_viva = fim_dos_primeiros(viva, spec, n_copia)?;
    if copia.get(16..fim_na_copia) != viva.get(16..fim_na_viva) {
        return Err(Erro::Finais(
            "a tabela viva nao comeca pelos eventos da copia",
        ));
    }
    Ok(Eventos {
        c: Cursor {
            bytes: viva,
            em: fim_na_viva,
        },
        spec: *spec,
        restam: Some(n_viva - n_copia),
        parou: false,
    })
}

/// Os PCR do banco SHA-256 reproduzidos dos `eventos`, em ordem: cada um
/// parte do zero — o PCR 0, do `StartupLocality` se houver — e leva, por
/// `estender`, `H(PCR ‖ resumo)` de cada evento medido dele. `ver` recebe
/// cada evento medido, na ordem, para quem quer conferir um deles.
///
/// `pcrs` vem de quem chama — zerado, para um registro do começo — e pode
/// receber mais de uma sequência: o registro copiado, e depois os eventos
/// da junção.
pub fn reproduzir<'a>(
    eventos: impl Iterator<Item = Result<Evento<'a>, Erro>>,
    pcrs: &mut [[u8; 32]; PCRS],
    mut estender: impl FnMut(&[u8; 32], &[u8; 32]) -> [u8; 32],
    mut ver: impl FnMut(&Evento<'a>),
) -> Result<(), Erro> {
    for e in eventos {
        let e = e?;
        if e.tipo == EV_NO_ACTION {
            if e.pcr == 0
                && e.dado.len() == 17
                && e.dado[..16] == LOCALIDADE_DE_PARTIDA[..]
                && pcrs[0] == [0; 32]
            {
                pcrs[0][31] = e.dado[16];
            }
            continue;
        }
        let Some(resumo) = e.sha256 else {
            return Err(Erro::SemResumoNoBanco { em: e.deslocamento });
        };
        let Some(atual) = pcrs.get_mut(e.pcr as usize) else {
            return Err(Erro::PcrForaDaFaixa {
                em: e.deslocamento,
                pcr: e.pcr,
            });
        };
        *atual = estender(atual, resumo);
        ver(&e);
    }
    Ok(())
}

#[cfg(test)]
mod testes {
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use sha2::{Digest, Sha256};

    fn h(partes: &[&[u8]]) -> [u8; 32] {
        let mut s = Sha256::new();
        for p in partes {
            s.update(p);
        }
        s.finalize().into()
    }

    fn estender(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        h(&[a, b])
    }

    /// O Spec ID com SHA-1 e SHA-256.
    fn spec_id() -> Vec<u8> {
        let mut d = ASSINATURA_DO_SPEC_ID.to_vec();
        d.extend_from_slice(&0u32.to_le_bytes()); // classe
        d.extend_from_slice(&[0, 2, 0, 2]); // menor, maior, errata, UINTN
        d.extend_from_slice(&2u32.to_le_bytes());
        d.extend_from_slice(&0x0004u16.to_le_bytes());
        d.extend_from_slice(&20u16.to_le_bytes());
        d.extend_from_slice(&ALG_SHA256.to_le_bytes());
        d.extend_from_slice(&32u16.to_le_bytes());
        d.push(0); // fabricante
        d
    }

    fn primeiro() -> Vec<u8> {
        let d = spec_id();
        let mut r = Vec::new();
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        r.extend_from_slice(&[0; 20]);
        r.extend_from_slice(&(d.len() as u32).to_le_bytes());
        r.extend_from_slice(&d);
        r
    }

    /// Um `TCG_PCR_EVENT2` com SHA-1 (de mentira) e o SHA-256 do dado.
    fn evento(pcr: u32, tipo: u32, dado: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&pcr.to_le_bytes());
        r.extend_from_slice(&tipo.to_le_bytes());
        r.extend_from_slice(&2u32.to_le_bytes());
        r.extend_from_slice(&0x0004u16.to_le_bytes());
        r.extend_from_slice(&[0x11; 20]);
        r.extend_from_slice(&ALG_SHA256.to_le_bytes());
        r.extend_from_slice(&h(&[dado]));
        r.extend_from_slice(&(dado.len() as u32).to_le_bytes());
        r.extend_from_slice(dado);
        r
    }

    fn tabela(eventos: &[&[u8]]) -> Vec<u8> {
        let mut t = 1u64.to_le_bytes().to_vec();
        t.extend_from_slice(&(eventos.len() as u64).to_le_bytes());
        for e in eventos {
            t.extend_from_slice(e);
        }
        t
    }

    const EV_IPL: u32 = 0x0D;
    const EV_SEPARADOR: u32 = 0x04;

    /// O registro de um boot: o firmware no 0 e no 7, o separador, o Duke
    /// no 8.
    fn registro() -> Vec<u8> {
        let mut r = primeiro();
        r.extend(evento(0, 0x08, b"firmware"));
        r.extend(evento(7, EV_SEPARADOR, &[0; 4]));
        r.extend(evento(8, EV_IPL, b"Duke manifesto v1 e o resto"));
        r
    }

    fn pcrs_de(r: &[u8]) -> Result<[[u8; 32]; PCRS], Erro> {
        let mut p = [[0u8; 32]; PCRS];
        reproduzir(ler(r)?, &mut p, estender, |_| {})?;
        Ok(p)
    }

    #[test]
    fn reproduz_os_pcr_pela_cadeia() {
        let p = pcrs_de(&registro()).unwrap();
        assert_eq!(p[0], h(&[&[0; 32], &h(&[b"firmware"])]));
        assert_eq!(p[7], h(&[&[0; 32], &h(&[&[0u8; 4]])]));
        assert_eq!(p[8], h(&[&[0; 32], &h(&[b"Duke manifesto v1 e o resto"])]));
        assert_eq!(p[1], [0; 32]);
    }

    #[test]
    fn a_localidade_de_partida_entra_no_pcr_0() {
        let mut r = primeiro();
        let mut dado = LOCALIDADE_DE_PARTIDA.to_vec();
        dado.push(3);
        r.extend(evento(0, EV_NO_ACTION, &dado));
        r.extend(evento(0, 0x08, b"firmware"));
        let mut zero_e_3 = [0u8; 32];
        zero_e_3[31] = 3;
        assert_eq!(pcrs_de(&r).unwrap()[0], h(&[&zero_e_3, &h(&[b"firmware"])]));
    }

    #[test]
    fn ver_recebe_os_eventos_medidos_em_ordem() {
        let mut vistos = Vec::new();
        let mut p = [[0u8; 32]; PCRS];
        reproduzir(ler(&registro()).unwrap(), &mut p, estender, |e| {
            vistos.push((e.pcr, e.tipo))
        })
        .unwrap();
        assert_eq!(vistos, vec![(0, 0x08), (7, EV_SEPARADOR), (8, EV_IPL)]);
    }

    #[test]
    fn recusa_vazio_e_grande_demais() {
        assert_eq!(ler(&[]).err(), Some(Erro::Vazio));
        let grande = vec![0u8; crate::medicao::MAIOR_REGISTRO + 1];
        assert_eq!(ler(&grande).err(), Some(Erro::MuitoGrande));
    }

    #[test]
    fn recusa_o_registro_truncado_em_todo_ponto_sem_panico() {
        let r = registro();
        for corte in 1..r.len() {
            let parte = &r[..corte];
            let resultado = ler(parte).and_then(|eventos| {
                for e in eventos {
                    e?;
                }
                Ok(())
            });
            // Cortar exatamente entre dois eventos é um registro mais curto,
            // e não um erro: os outros cortes recusam.
            let entre = [
                primeiro().len(),
                primeiro().len() + evento(0, 0x08, b"firmware").len(),
                primeiro().len()
                    + evento(0, 0x08, b"firmware").len()
                    + evento(7, EV_SEPARADOR, &[0; 4]).len(),
            ];
            if entre.contains(&corte) {
                assert!(resultado.is_ok(), "corte {corte}");
            } else {
                assert!(resultado.is_err(), "corte {corte}");
            }
        }
    }

    #[test]
    fn recusa_o_tamanho_do_dado_que_mente() {
        let mut r = registro();
        // O tamanho do dado do último evento: 4 bytes antes do dado.
        let dado = b"Duke manifesto v1 e o resto".len();
        let em = r.len() - dado - 4;
        r[em..em + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(pcrs_de(&r), Err(Erro::Truncado { .. })));
        r[em..em + 4].copy_from_slice(&((dado + 1) as u32).to_le_bytes());
        assert!(matches!(pcrs_de(&r), Err(Erro::Truncado { .. })));
    }

    #[test]
    fn recusa_o_spec_id_que_mente_no_tamanho() {
        let mut r = registro();
        // O tamanho do dado do primeiro evento, no deslocamento 28.
        r[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(ler(&r).err(), Some(Erro::Truncado { .. })));
    }

    #[test]
    fn recusa_um_algoritmo_desconhecido_ou_nao_declarado() {
        let mut r = primeiro();
        let mut e = evento(4, 0x0D, b"x");
        // O primeiro algoritmo do evento, no deslocamento 12, vira o SM3.
        e[12..14].copy_from_slice(&0x0012u16.to_le_bytes());
        r.extend(e);
        assert!(matches!(
            pcrs_de(&r),
            Err(Erro::AlgoritmoNaoDeclarado { alg: 0x0012, .. })
        ));
        // E um Spec ID que declara um tamanho errado para o SHA-256.
        let mut r = primeiro();
        let fim_do_sha256 = 32 + 16 + 4 + 4 + 4 + 4 + 2;
        r[fim_do_sha256..fim_do_sha256 + 2].copy_from_slice(&20u16.to_le_bytes());
        assert!(matches!(ler(&r).err(), Some(Erro::SpecIdInvalido(_))));
    }

    #[test]
    fn recusa_a_conta_de_resumos_que_estoura() {
        for conta in [0u32, 3, 9, u32::MAX] {
            let mut r = primeiro();
            let mut e = evento(4, 0x0D, b"x");
            e[8..12].copy_from_slice(&conta.to_le_bytes());
            r.extend(e);
            assert!(
                matches!(pcrs_de(&r), Err(Erro::ContaInvalida { .. })),
                "conta {conta}"
            );
        }
    }

    #[test]
    fn recusa_o_resumo_repetido_e_o_pcr_fora_da_faixa() {
        let mut r = primeiro();
        let mut e = evento(4, 0x0D, b"x");
        // O segundo algoritmo, depois do SHA-1, vira o SHA-1 de novo — com o
        // tamanho do SHA-256, que o leitor nem chega a ler.
        e[12 + 2 + 20..12 + 2 + 20 + 2].copy_from_slice(&0x0004u16.to_le_bytes());
        r.extend(e);
        assert!(matches!(pcrs_de(&r), Err(Erro::ResumoRepetido { .. })));
        let mut r = primeiro();
        r.extend(evento(24, 0x0D, b"x"));
        assert!(matches!(
            pcrs_de(&r),
            Err(Erro::PcrForaDaFaixa { pcr: 24, .. })
        ));
        // O EV_NO_ACTION num PCR fora da faixa não estende nada.
        let mut r = primeiro();
        r.extend(evento(0xFFFF_FFFF, EV_NO_ACTION, b"x"));
        assert!(pcrs_de(&r).is_ok());
    }

    #[test]
    fn recusa_o_evento_medido_sem_o_sha256() {
        let mut d = ASSINATURA_DO_SPEC_ID.to_vec();
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&[0, 2, 0, 2]);
        d.extend_from_slice(&1u32.to_le_bytes());
        d.extend_from_slice(&0x0004u16.to_le_bytes());
        d.extend_from_slice(&20u16.to_le_bytes());
        d.push(0);
        let mut r = Vec::new();
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        r.extend_from_slice(&[0; 20]);
        r.extend_from_slice(&(d.len() as u32).to_le_bytes());
        r.extend_from_slice(&d);
        let mut e = Vec::new();
        e.extend_from_slice(&8u32.to_le_bytes());
        e.extend_from_slice(&0x0Du32.to_le_bytes());
        e.extend_from_slice(&1u32.to_le_bytes());
        e.extend_from_slice(&0x0004u16.to_le_bytes());
        e.extend_from_slice(&[0; 20]);
        e.extend_from_slice(&0u32.to_le_bytes());
        r.extend(e);
        assert!(matches!(pcrs_de(&r), Err(Erro::SemResumoNoBanco { .. })));
    }

    #[test]
    fn recusa_o_primeiro_evento_que_nao_e_o_spec_id() {
        let mut r = registro();
        r[0] = 1;
        assert!(matches!(
            ler(&r).err(),
            Some(Erro::PrimeiroEventoInvalido(_))
        ));
        let mut r = registro();
        r[32] ^= 1; // a assinatura
        assert!(matches!(
            ler(&r).err(),
            Some(Erro::PrimeiroEventoInvalido(_))
        ));
    }

    #[test]
    fn juntar_soma_so_os_eventos_de_depois_da_copia() {
        let duke = evento(8, EV_IPL, b"Duke");
        let ebs1 = evento(5, 0x80000007, b"Exit Boot Services Invocation");
        let ebs2 = evento(5, 0x80000007, b"Exit Boot Services Returned");
        let copia = tabela(&[&duke]);
        let viva = tabela(&[&duke, &ebs1, &ebs2]);
        let spec = *ler(&registro()).unwrap().spec();
        let novos: Vec<_> = juntar(&copia, &viva, &spec)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        assert_eq!(novos.len(), 2);
        assert!(novos.iter().all(|e| e.pcr == 5));
        // O registro mais os novos: o Duke entra uma vez só no PCR 8.
        let mut r = primeiro();
        r.extend(duke.clone());
        let mut p = [[0u8; 32]; PCRS];
        reproduzir(ler(&r).unwrap(), &mut p, estender, |_| {}).unwrap();
        reproduzir(
            juntar(&copia, &viva, &spec).unwrap(),
            &mut p,
            estender,
            |_| {},
        )
        .unwrap();
        assert_eq!(p[8], h(&[&[0; 32], &h(&[b"Duke"])]));
        let pcr5 = h(&[
            &h(&[&[0; 32], &h(&[b"Exit Boot Services Invocation"])]),
            &h(&[b"Exit Boot Services Returned"]),
        ]);
        assert_eq!(p[5], pcr5);
        // A cópia vazia e a viva igual a ela: nada a somar.
        let vazia = tabela(&[]);
        assert_eq!(juntar(&vazia, &vazia, &spec).unwrap().count(), 0);
        assert_eq!(juntar(&copia, &copia, &spec).unwrap().count(), 0);
    }

    #[test]
    fn juntar_recusa_a_viva_que_nao_continua_a_copia() {
        let spec = *ler(&registro()).unwrap().spec();
        let duke = evento(8, EV_IPL, b"Duke");
        let outro = evento(8, EV_IPL, b"Outro");
        let copia = tabela(&[&duke]);
        // Outro primeiro evento.
        assert!(juntar(&copia, &tabela(&[&outro]), &spec).is_err());
        // Menos eventos que a cópia.
        assert!(juntar(&copia, &tabela(&[]), &spec).is_err());
        // A versão errada.
        let mut v = tabela(&[&duke]);
        v[0] = 2;
        assert!(juntar(&copia, &v, &spec).is_err());
        // Bytes depois da contagem, na viva e na cópia.
        let mut v = tabela(&[&duke]);
        v.push(0);
        assert!(juntar(&copia, &v, &spec).is_err());
        let mut c = copia.clone();
        c.push(0);
        assert!(juntar(&c, &tabela(&[&duke]), &spec).is_err());
        // Uma contagem que estoura, na viva e na cópia: acaba na primeira
        // leitura fora, sem varrer.
        let mut v = tabela(&[&duke]);
        v[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(juntar(&copia, &v, &spec).is_err());
        let mut c = copia.clone();
        c[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(juntar(&c, &tabela(&[&duke]), &spec).is_err());
        // O cabeçalho cortado.
        assert!(juntar(&[1, 0, 0], &copia, &spec).is_err());
    }

    /// Nenhum byte aleatório faz o leitor ou a junção entrarem em pânico:
    /// registros e tabelas estragados byte a byte, e cortados.
    #[test]
    fn nenhum_byte_aleatorio_faz_o_leitor_entrar_em_panico() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut sorteio = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let base = registro();
        let duke = evento(8, EV_IPL, b"Duke");
        let copia = tabela(&[&duke]);
        let viva = tabela(&[&duke, &evento(5, 7, b"ebs")]);
        let spec = *ler(&base).unwrap().spec();
        for _ in 0..20_000 {
            let mut r = base.clone();
            let mut v = viva.clone();
            for _ in 0..(sorteio() % 4 + 1) {
                let i = (sorteio() as usize) % r.len();
                r[i] = sorteio() as u8;
                let j = (sorteio() as usize) % v.len();
                v[j] = sorteio() as u8;
            }
            let corte = (sorteio() as usize) % (r.len() + 1);
            let _ = pcrs_de(&r[..corte]);
            let _ = pcrs_de(&r);
            let corte = (sorteio() as usize) % (v.len() + 1);
            if let Ok(e) = juntar(&copia, &v[..corte], &spec) {
                for _ in e {}
            }
            if let Ok(e) = juntar(&v, &viva, &spec) {
                for _ in e {}
            }
        }
    }
}
