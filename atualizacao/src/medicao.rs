//! O evento que o iniciador mede no PCR 8 (R13-BOOT, I2): a codificação,
//! uma função pura, a mesma no iniciador e no kernel.
//!
//! # O que é
//!
//! Depois de conferir o kernel que vai rodar — o resumo dele contra o do
//! manifesto, e a forma do ELF —, o iniciador estende o PCR 8 do TPM com um
//! evento que diz **qual código** conferiu. O kernel e as ferramentas
//! recalculam o mesmo evento a partir do manifesto que conhecem, sem
//! consultar o registro de eventos: a forma é fixa.
//!
//! O evento é a concatenação, sem separador nem prefixo de tamanho:
//!
//! ```text
//! domínio ‖ arquitetura (1 byte) ‖ resumo (32 bytes)
//! ```
//!
//! - **o domínio** separa os dois usos, para que o resumo de um nunca valha
//!   pelo do outro: `Duke manifesto v1` para o kernel de um slot, em que o
//!   resumo é o **M** — o BLAKE2s-256 do manifesto —, e `Duke kernel da ESP
//!   v1` para o disco sem os slots, em que o resumo é o do ELF lido da ESP.
//!   Nenhum domínio é prefixo do outro, e os dois eventos têm tamanhos
//!   diferentes: não há dois pares (origem, resumo) com os mesmos bytes;
//! - **a arquitetura** — 1 o x86_64, 2 o aarch64 — entra para que o mesmo M
//!   de uma imagem de outra máquina não valha nesta;
//! - **o resumo** é o do manifesto, e nunca o do controle de boot: o
//!   controle é um aviso do disco, e quem o escreve não prova o kernel.
//!
//! O TPM estende o PCR com o hash **destes mesmos bytes** (o iniciador os
//! passa ao `HashLogExtendEvent` como o dado a medir e como o dado do
//! evento), de modo que o registro de eventos se confere sozinho: o resumo
//! do evento é o hash do dado dele.
//!
//! # O que não é
//!
//! Nem uma política, nem uma autoridade: é um dado que o iniciador mede, e
//! quem decide o que fazer com ele é outro (o selo, no incremento seguinte).
//! A conta do PCR esperado — o hash estendido sobre zero — fica para quem
//! tem o SHA-2; este crate só tem o BLAKE2s.

use crate::{Arquitetura, TAM_RESUMO};

/// O PCR em que o Duke mede.
pub const PCR: u32 = 8;

/// O tipo do evento no registro do TCG: `EV_IPL`, o carregador inicial —
/// o tipo que o PCR 8 já usa nas plataformas com um carregador.
pub const TIPO_DO_EVENTO: u32 = 0x0000_000D;

/// O domínio do evento de um kernel de slot: o resumo que segue é o M.
pub const DOMINIO_DO_MANIFESTO: &[u8] = b"Duke manifesto v1";

/// O domínio do evento de um kernel lido da ESP, num disco sem os slots: o
/// resumo que segue é o BLAKE2s-256 do ELF.
pub const DOMINIO_DA_ESP: &[u8] = b"Duke kernel da ESP v1";

/// O maior evento: o domínio mais longo, a arquitetura e o resumo.
pub const TAM_MAXIMO: usize = DOMINIO_DA_ESP.len() + 1 + TAM_RESUMO;

/// De onde vem o kernel que o evento diz ter conferido.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origem {
    /// Um slot da atualização A/B: o resumo é o do manifesto, o M.
    Manifesto,
    /// A ESP, num disco sem os slots: o resumo é o do ELF inteiro.
    Esp,
}

impl Origem {
    /// O domínio do evento desta origem.
    pub const fn dominio(self) -> &'static [u8] {
        match self {
            Origem::Manifesto => DOMINIO_DO_MANIFESTO,
            Origem::Esp => DOMINIO_DA_ESP,
        }
    }
}

/// O byte da arquitetura no evento: 1 o x86_64, 2 o aarch64.
pub const fn byte_da_arquitetura(a: Arquitetura) -> u8 {
    match a {
        Arquitetura::X86_64 => 1,
        Arquitetura::Aarch64 => 2,
    }
}

/// O evento montado: os bytes e quantos valem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evento {
    bytes: [u8; TAM_MAXIMO],
    tamanho: usize,
}

impl Evento {
    /// Os bytes do evento, do domínio ao último byte do resumo.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.tamanho]
    }
}

/// O evento que diz que o iniciador conferiu o kernel `resumo`, de `origem`,
/// para a arquitetura `arq`.
pub fn evento(origem: Origem, arq: Arquitetura, resumo: &[u8; TAM_RESUMO]) -> Evento {
    let dominio = origem.dominio();
    let mut bytes = [0u8; TAM_MAXIMO];
    bytes[..dominio.len()].copy_from_slice(dominio);
    bytes[dominio.len()] = byte_da_arquitetura(arq);
    bytes[dominio.len() + 1..dominio.len() + 1 + TAM_RESUMO].copy_from_slice(resumo);
    Evento {
        bytes,
        tamanho: dominio.len() + 1 + TAM_RESUMO,
    }
}

// ---------------------------------------------------------------------
// A configuração (R13-I4, C-1, I4.1).
// ---------------------------------------------------------------------

/// O domínio do evento da configuração: o resumo que segue é o `C`, a
/// forma canônica de `/etc/duke` ([`crate::configuracao`]).
pub const DOMINIO_DA_CONFIGURACAO: &[u8] = b"Duke configuracao v1";

/// O que o **kernel** mede no PCR 8 com um resumo. Um tipo à parte de
/// [`Origem`], que é o do iniciador: o iniciador não constrói este, e o
/// `cargo xtask invariantes` confere que ele não o nomeia (A16). No PCR 8
/// o kernel só estende dois domínios — este e o [`FECHO`] —, e nunca o de
/// um kernel: um PCR 8 sem o `ev(M)` não se "conserta" por ele.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrigemDoKernel {
    /// A configuração de confiança lida antes de qualquer selo: o resumo é
    /// o `C`.
    Configuracao,
}

impl OrigemDoKernel {
    /// O domínio do evento desta origem.
    pub const fn dominio(self) -> &'static [u8] {
        match self {
            OrigemDoKernel::Configuracao => DOMINIO_DA_CONFIGURACAO,
        }
    }
}

/// O evento que o kernel estende no PCR 8: `domínio ‖ arquitetura ‖
/// resumo`, a mesma forma do evento do iniciador. O da configuração tem
/// `20 + 1 + 32 = 53` bytes, um tamanho que nenhum outro evento do PCR 8 tem
/// (50, 54 e 13).
pub fn evento_do_kernel(
    origem: OrigemDoKernel,
    arq: Arquitetura,
    resumo: &[u8; TAM_RESUMO],
) -> Evento {
    let dominio = origem.dominio();
    let mut bytes = [0u8; TAM_MAXIMO];
    bytes[..dominio.len()].copy_from_slice(dominio);
    bytes[dominio.len()] = byte_da_arquitetura(arq);
    bytes[dominio.len() + 1..dominio.len() + 1 + TAM_RESUMO].copy_from_slice(resumo);
    Evento {
        bytes,
        tamanho: dominio.len() + 1 + TAM_RESUMO,
    }
}

// ---------------------------------------------------------------------
// O fecho (R13-BOOT, I3).
// ---------------------------------------------------------------------

/// O evento do **fecho**: o kernel estende o PCR 8 com ele depois da última
/// abertura — as sementes —, em todo caminho do boot, a recusa, o pânico e
/// a falha fatal inclusive, e uma vez só por boot.
///
/// É fixo, e não depende de nada do boot: o fecho só afasta o PCR 8 de todo
/// valor que uma política medida espere, até o próximo reset do TPM. O
/// domínio é próprio — nenhum dos outros dois é prefixo dele, nem ele de um
/// deles —, e o tamanho difere dos dois eventos de kernel, que levam a
/// arquitetura e um resumo.
///
/// O kernel o estende pelo `TPM2_PCR_Extend` com o SHA-256 destes bytes, sem
/// registro de eventos: depois do `ExitBootServices` não há a quem pedir
/// um. Quem confere o PCR 8 calcula, a partir do M, `E(E(0, H(ev(M))),
/// H(FECHO))`, com `E(a, b) = H(a ‖ b)` no banco SHA-256.
pub const FECHO: &[u8] = b"Duke fecho v1";

// ---------------------------------------------------------------------
// O registro de eventos: quanto mede um evento, e a tabela dos finais.
// ---------------------------------------------------------------------

/// O maior registro, ou tabela de eventos finais, que o iniciador copia e o
/// kernel lê: 64 KiB, o que o OVMF reserva.
pub const MAIOR_REGISTRO: usize = 64 * 1024;

/// O tamanho em bytes de um resumo do algoritmo `alg` do TPM, para os que o
/// Duke sabe delimitar: SHA-1, SHA-256, SM3-256, SHA-384 e SHA-512. `None`
/// para qualquer outro: o leitor não adivinha o tamanho de um resumo que não
/// conhece.
pub const fn tamanho_do_resumo(alg: u16) -> Option<usize> {
    match alg {
        0x0004 => Some(20),
        0x000B | 0x0012 => Some(32),
        0x000C => Some(48),
        0x000D => Some(64),
        _ => None,
    }
}

/// Onde termina o evento que começa em `inicio`, pelo que ele declara — sem
/// conferir que o dado cabe em lugar nenhum. `ler_u32` e `ler_u16` leem no
/// deslocamento dado, e dão `None` onde não se pode ler.
///
/// Os dois formatos do registro: o primeiro evento é o `TCG_PCR_EVENT`
/// antigo (o PCR, o tipo, um resumo SHA-1, o tamanho e o dado); os outros
/// são o `TCG_PCR_EVENT2` (o PCR, o tipo, a lista de resumos — a conta, e
/// cada algoritmo com o resumo dele —, o tamanho e o dado). `None` se o
/// evento usa um algoritmo que não se conhece, tem mais de oito resumos ou
/// nenhum, ou se uma conta estoura.
pub fn fim_declarado(
    inicio: usize,
    primeiro: bool,
    ler_u32: impl Fn(usize) -> Option<usize>,
    ler_u16: impl Fn(usize) -> Option<u16>,
) -> Option<usize> {
    if primeiro {
        // PCR(4) + tipo(4) + SHA-1(20), e o tamanho do dado.
        let n = ler_u32(inicio.checked_add(28)?)?;
        inicio.checked_add(32)?.checked_add(n)
    } else {
        let quantos = ler_u32(inicio.checked_add(8)?)?;
        if quantos == 0 || quantos > 8 {
            return None;
        }
        let mut em = inicio.checked_add(12)?;
        for _ in 0..quantos {
            let tam = tamanho_do_resumo(ler_u16(em)?)?;
            em = em.checked_add(2)?.checked_add(tam)?;
        }
        let n = ler_u32(em)?;
        em.checked_add(4)?.checked_add(n)
    }
}

/// Quantos bytes tem o evento que começa em `inicio`, dentro de `area`.
/// `None` se o evento não cabe em `area` ou tem forma desconhecida.
pub fn tamanho_do_evento(area: &[u8], inicio: usize, primeiro: bool) -> Option<usize> {
    let ler_u32 = |em: usize| -> Option<usize> {
        let b = area.get(em..em.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let ler_u16 = |em: usize| -> Option<u16> {
        let b = area.get(em..em.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    };
    let fim = fim_declarado(inicio, primeiro, ler_u32, ler_u16)?;
    if fim <= area.len() {
        Some(fim - inicio)
    } else {
        None
    }
}

/// O tamanho em bytes da tabela dos eventos finais
/// (`EFI_TCG2_FINAL_EVENTS_TABLE`): o cabeçalho de dezesseis bytes — a versão
/// e a contagem, dois `u64` — e os eventos, todos no formato `TCG_PCR_EVENT2`.
/// `contagem` é a do cabeçalho; as leituras só vão até `teto` bytes a partir
/// do começo da tabela, e a conta que não fecha neles dá `None`.
///
/// A contagem vem da memória do firmware, e não se confia nela: um número
/// absurdo acaba na primeira leitura fora do teto, e não numa varredura.
pub fn tamanho_dos_finais_por(
    contagem: u64,
    teto: usize,
    ler_u32: impl Fn(usize) -> Option<usize>,
    ler_u16: impl Fn(usize) -> Option<u16>,
) -> Option<usize> {
    let mut em = 16usize;
    let mut vistos = 0u64;
    while vistos < contagem {
        let fim = fim_declarado(em, false, &ler_u32, &ler_u16)?;
        if fim > teto {
            return None;
        }
        em = fim;
        vistos += 1;
    }
    (em <= teto).then_some(em)
}

/// [`tamanho_dos_finais_por`] sobre uma tabela já em `area`: lê a contagem
/// do cabeçalho e não passa do fim de `area` nem de [`MAIOR_REGISTRO`].
pub fn tamanho_dos_finais(area: &[u8]) -> Option<usize> {
    let contagem = u64::from_le_bytes(area.get(8..16)?.try_into().ok()?);
    let teto = area.len().min(MAIOR_REGISTRO);
    let ler_u32 = |em: usize| -> Option<usize> {
        let b = area.get(em..em.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let ler_u16 = |em: usize| -> Option<u16> {
        let b = area.get(em..em.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    };
    tamanho_dos_finais_por(contagem, teto, ler_u32, ler_u16)
}

#[cfg(test)]
mod testes {
    use super::*;

    const M: [u8; TAM_RESUMO] = [0xA5; TAM_RESUMO];

    #[test]
    fn o_evento_do_manifesto_tem_a_forma_fixa() {
        let e = evento(Origem::Manifesto, Arquitetura::X86_64, &M);
        let b = e.bytes();
        // 17 do domínio, 1 da arquitetura, 32 do resumo.
        assert_eq!(b.len(), 50);
        assert_eq!(&b[..17], b"Duke manifesto v1");
        assert_eq!(b[17], 1);
        assert_eq!(&b[18..], &M);
    }

    #[test]
    fn o_evento_da_esp_tem_a_forma_fixa() {
        let e = evento(Origem::Esp, Arquitetura::Aarch64, &M);
        let b = e.bytes();
        // 21 do domínio, 1 da arquitetura, 32 do resumo.
        assert_eq!(b.len(), 54);
        assert_eq!(&b[..21], b"Duke kernel da ESP v1");
        assert_eq!(b[21], 2);
        assert_eq!(&b[22..], &M);
    }

    /// O vetor, byte a byte, escrito à mão: quem muda a codificação passa
    /// por aqui, e por todo selo que a usar.
    #[test]
    fn o_vetor_do_manifesto_x86_64() {
        let mut m = [0u8; TAM_RESUMO];
        for (i, b) in m.iter_mut().enumerate() {
            *b = i as u8;
        }
        let e = evento(Origem::Manifesto, Arquitetura::X86_64, &m);
        let esperado: [u8; 50] = [
            // "Duke manifesto v1"
            0x44, 0x75, 0x6b, 0x65, 0x20, 0x6d, 0x61, 0x6e, 0x69, 0x66, 0x65, 0x73, 0x74, 0x6f,
            0x20, 0x76, 0x31, // x86_64
            0x01, // 00..1f
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        assert_eq!(e.bytes(), &esperado);
    }

    #[test]
    fn o_vetor_da_esp_aarch64() {
        let m = [0xFFu8; TAM_RESUMO];
        let e = evento(Origem::Esp, Arquitetura::Aarch64, &m);
        let mut esperado = b"Duke kernel da ESP v1".to_vec();
        esperado.push(0x02);
        esperado.extend_from_slice(&m);
        assert_eq!(e.bytes(), &esperado[..]);
        assert_eq!(&e.bytes()[..4], &[0x44, 0x75, 0x6b, 0x65]);
    }

    #[test]
    fn os_dominios_diferem_com_o_mesmo_resumo() {
        let a = evento(Origem::Manifesto, Arquitetura::X86_64, &M);
        let b = evento(Origem::Esp, Arquitetura::X86_64, &M);
        assert_ne!(a.bytes(), b.bytes());
        assert_ne!(a.bytes().len(), b.bytes().len());
    }

    /// Nenhum domínio é prefixo do outro: um evento não pode ser lido como
    /// o do outro domínio, nem por truncamento. O do fecho entra na conta.
    #[test]
    fn nenhum_dominio_e_prefixo_do_outro() {
        let todos = [
            DOMINIO_DO_MANIFESTO,
            DOMINIO_DA_ESP,
            FECHO,
            DOMINIO_DA_CONFIGURACAO,
        ];
        for (i, a) in todos.iter().enumerate() {
            for (j, b) in todos.iter().enumerate() {
                if i != j {
                    assert!(!a.starts_with(b), "{i} comeca com {j}");
                }
            }
        }
    }

    /// O evento da configuração (R13-I4, I4.1): o domínio de 20 bytes, a
    /// arquitetura e o `C`, 53 bytes — nenhum dos outros três tamanhos —, e
    /// a arquitetura muda o evento.
    #[test]
    fn o_evento_da_configuracao_tem_a_forma_fixa() {
        let e = evento_do_kernel(OrigemDoKernel::Configuracao, Arquitetura::X86_64, &M);
        let b = e.bytes();
        assert_eq!(b.len(), 53);
        assert_eq!(&b[..20], b"Duke configuracao v1");
        assert_eq!(b[20], 1);
        assert_eq!(&b[21..], &M);
        let arm = evento_do_kernel(OrigemDoKernel::Configuracao, Arquitetura::Aarch64, &M);
        assert_eq!(arm.bytes()[20], 2);
        assert_ne!(arm.bytes(), b);
        for outro in [
            evento(Origem::Manifesto, Arquitetura::X86_64, &M)
                .bytes()
                .len(),
            evento(Origem::Esp, Arquitetura::X86_64, &M).bytes().len(),
            FECHO.len(),
        ] {
            assert_ne!(outro, b.len());
        }
        assert!(b.len() <= TAM_MAXIMO);
        // Nenhum domínio é o do fecho, nem o do manifesto.
        assert!(!b.starts_with(FECHO) && !b.starts_with(DOMINIO_DO_MANIFESTO));
    }

    /// O fecho é fixo, byte a byte, e não tem o tamanho de nenhum evento de
    /// kernel: nenhum par (origem, resumo) dá os bytes dele.
    #[test]
    fn o_fecho_e_fixo_e_de_outro_tamanho() {
        assert_eq!(FECHO, b"Duke fecho v1");
        assert_eq!(
            FECHO,
            &[
                0x44, 0x75, 0x6b, 0x65, 0x20, 0x66, 0x65, 0x63, 0x68, 0x6f, 0x20, 0x76, 0x31
            ]
        );
        for origem in [Origem::Manifesto, Origem::Esp] {
            for arq in [Arquitetura::X86_64, Arquitetura::Aarch64] {
                assert_ne!(evento(origem, arq, &M).bytes().len(), FECHO.len());
            }
        }
    }

    /// Os vetores do SHA-256, calculados fora deste pacote (o `hashlib` do
    /// Python): o resumo do fecho; o PCR 8 de um boot que mediu o M
    /// `00..1f` no x86_64, antes e depois do fecho; e o PCR 8 de um boot sem
    /// nenhum evento antes do fecho — o ARM pelo `-kernel`, sem firmware.
    #[test]
    fn os_vetores_do_fecho_no_pcr_8() {
        use sha2::{Digest, Sha256};
        fn h(partes: &[&[u8]]) -> [u8; 32] {
            let mut s = Sha256::new();
            for p in partes {
                s.update(p);
            }
            s.finalize().into()
        }
        fn hex(b: &[u8]) -> [u8; 64] {
            let mut s = [0u8; 64];
            for (i, x) in b.iter().enumerate() {
                s[2 * i] = b"0123456789abcdef"[(x >> 4) as usize];
                s[2 * i + 1] = b"0123456789abcdef"[(x & 15) as usize];
            }
            s
        }
        let fecho = h(&[FECHO]);
        assert_eq!(
            &hex(&fecho),
            b"96eecd5fb61699168355922e5685e43708b652b4a3fb6d50ca2485f26eea30b7"
        );
        let mut m = [0u8; TAM_RESUMO];
        for (i, b) in m.iter_mut().enumerate() {
            *b = i as u8;
        }
        let ev = evento(Origem::Manifesto, Arquitetura::X86_64, &m);
        let medido = h(&[&[0u8; 32], &h(&[ev.bytes()])]);
        assert_eq!(
            &hex(&medido),
            b"1cc2a121e6405a0b0850f1f8c677b090f1f66e00cc2afe7a1c4ddac3c493771c"
        );
        assert_eq!(
            &hex(&h(&[&medido, &fecho])),
            b"54b25464bdb85f846085a567b96edf00d71258190b025eb262ac641534c101ba"
        );
        assert_eq!(
            &hex(&h(&[&[0u8; 32], &fecho])),
            b"8448a6bc374ac6b44b612f082a281e4ceb01e6fcb45dc35b53d8521e14b9170b"
        );
    }

    #[test]
    fn a_arquitetura_entra_no_evento() {
        for origem in [Origem::Manifesto, Origem::Esp] {
            let x = evento(origem, Arquitetura::X86_64, &M);
            let a = evento(origem, Arquitetura::Aarch64, &M);
            assert_ne!(x.bytes(), a.bytes());
        }
        assert_ne!(
            byte_da_arquitetura(Arquitetura::X86_64),
            byte_da_arquitetura(Arquitetura::Aarch64)
        );
    }

    #[test]
    fn o_resumo_entra_no_evento_inteiro() {
        let base = evento(Origem::Manifesto, Arquitetura::X86_64, &M);
        for i in 0..TAM_RESUMO {
            let mut m = M;
            m[i] ^= 1;
            let outro = evento(Origem::Manifesto, Arquitetura::X86_64, &m);
            assert_ne!(base.bytes(), outro.bytes(), "o byte {i} do resumo");
        }
    }

    #[test]
    fn o_maior_evento_e_o_da_esp() {
        let e = evento(Origem::Esp, Arquitetura::X86_64, &M);
        assert_eq!(e.bytes().len(), TAM_MAXIMO);
        assert!(
            evento(Origem::Manifesto, Arquitetura::X86_64, &M)
                .bytes()
                .len()
                < TAM_MAXIMO
        );
    }

    #[test]
    fn o_pcr_e_o_tipo_sao_os_da_decisao() {
        assert_eq!(PCR, 8);
        assert_eq!(TIPO_DO_EVENTO, 0x0D);
    }
}

/// Os leitores do registro de eventos, com a entrada hostil — precisam do
/// `alloc` para montar os registros.
#[cfg(all(test, feature = "alloc"))]
mod testes_do_registro {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    // -----------------------------------------------------------------
    // O registro de eventos, com a entrada hostil.
    // -----------------------------------------------------------------

    /// Um evento `TCG_PCR_EVENT2` com os resumos `(alg, tamanho)` e `dado`.
    fn evento2(resumos: &[(u16, usize)], dado: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&8u32.to_le_bytes());
        e.extend_from_slice(&TIPO_DO_EVENTO.to_le_bytes());
        e.extend_from_slice(&(resumos.len() as u32).to_le_bytes());
        for (alg, t) in resumos {
            e.extend_from_slice(&alg.to_le_bytes());
            e.extend(core::iter::repeat_n(0xAB, *t));
        }
        e.extend_from_slice(&(dado.len() as u32).to_le_bytes());
        e.extend_from_slice(dado);
        e
    }

    fn finais(eventos: &[Vec<u8>], contagem: u64) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&1u64.to_le_bytes());
        t.extend_from_slice(&contagem.to_le_bytes());
        for e in eventos {
            t.extend_from_slice(e);
        }
        t
    }

    #[test]
    fn o_tamanho_de_um_evento_e_o_declarado() {
        let e = evento2(&[(0x000B, 32), (0x000C, 48)], b"dado");
        assert_eq!(tamanho_do_evento(&e, 0, false), Some(e.len()));
        // Num registro com lixo depois, o tamanho é o do evento.
        let mut com_lixo = e.clone();
        com_lixo.extend_from_slice(&[0xEE; 40]);
        assert_eq!(tamanho_do_evento(&com_lixo, 0, false), Some(e.len()));
    }

    #[test]
    fn o_evento_cortado_ou_de_forma_desconhecida_nao_tem_tamanho() {
        let e = evento2(&[(0x000B, 32)], b"dado");
        // Cortado em cada ponto: nunca um tamanho, nunca um pânico.
        for n in 0..e.len() {
            assert_eq!(tamanho_do_evento(&e[..n], 0, false), None, "cortado em {n}");
        }
        // Um algoritmo que o leitor não conhece.
        let estranho = evento2(&[(0x1234, 32)], b"dado");
        assert_eq!(tamanho_do_evento(&estranho, 0, false), None);
        // Nenhum resumo, e mais de oito.
        assert_eq!(tamanho_do_evento(&evento2(&[], b""), 0, false), None);
        let nove = vec![(0x000B, 32); 9];
        assert_eq!(tamanho_do_evento(&evento2(&nove, b""), 0, false), None);
    }

    #[test]
    fn o_tamanho_do_dado_que_estoura_nao_da_tamanho_nem_panico() {
        for dado in [u32::MAX, u32::MAX - 3, i32::MAX as u32, 1 << 31] {
            let mut e = evento2(&[(0x000B, 32)], b"");
            let n = e.len();
            e[n - 4..].copy_from_slice(&dado.to_le_bytes());
            assert_eq!(tamanho_do_evento(&e, 0, false), None, "dado de {dado}");
            // Na ponta do espaço de endereços, as contas não dão a volta.
            assert_eq!(tamanho_do_evento(&e, usize::MAX - 8, false), None);
            assert_eq!(tamanho_do_evento(&e, usize::MAX - 8, true), None);
        }
    }

    #[test]
    fn o_primeiro_evento_tem_o_formato_antigo() {
        let mut e = Vec::new();
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&3u32.to_le_bytes());
        e.extend_from_slice(&[0u8; 20]);
        e.extend_from_slice(&5u32.to_le_bytes());
        e.extend_from_slice(b"12345");
        assert_eq!(tamanho_do_evento(&e, 0, true), Some(37));
        assert_eq!(tamanho_do_evento(&e[..36], 0, true), None);
    }

    #[test]
    fn a_tabela_dos_finais_soma_o_cabecalho_e_os_eventos() {
        let a = evento2(&[(0x000B, 32)], b"aaaa");
        let b = evento2(&[(0x000B, 32), (0x000D, 64)], b"");
        let t = finais(&[a.clone(), b.clone()], 2);
        assert_eq!(tamanho_dos_finais(&t), Some(16 + a.len() + b.len()));
        // Sem eventos: só o cabeçalho.
        assert_eq!(tamanho_dos_finais(&finais(&[], 0)), Some(16));
        // Lixo depois da tabela não entra na conta.
        let mut com_lixo = t.clone();
        com_lixo.extend_from_slice(&[0xEE; 100]);
        assert_eq!(tamanho_dos_finais(&com_lixo), Some(16 + a.len() + b.len()));
    }

    #[test]
    fn a_tabela_dos_finais_hostil_nao_da_tamanho_nem_panico() {
        let a = evento2(&[(0x000B, 32)], b"aaaa");
        // A contagem maior que os eventos que existem: a leitura sai do teto.
        assert_eq!(
            tamanho_dos_finais(&finais(core::slice::from_ref(&a), 2)),
            None
        );
        // A contagem absurda: acaba na primeira leitura fora, sem varredura.
        assert_eq!(
            tamanho_dos_finais(&finais(core::slice::from_ref(&a), u64::MAX)),
            None
        );
        assert_eq!(
            tamanho_dos_finais(&finais(core::slice::from_ref(&a), 1 << 40)),
            None
        );
        // Um evento de forma desconhecida no meio.
        let estranho = evento2(&[(0x1234, 32)], b"");
        assert_eq!(tamanho_dos_finais(&finais(&[a.clone(), estranho], 2)), None);
        // O cabeçalho cortado.
        for n in 0..16 {
            assert_eq!(tamanho_dos_finais(&finais(&[], 0)[..n]), None);
        }
        // A tabela que passa do teto: um evento com o dado de 64 KiB.
        let grande = evento2(&[(0x000B, 32)], &vec![0u8; MAIOR_REGISTRO]);
        assert_eq!(tamanho_dos_finais(&finais(&[grande], 1)), None);
        // E a que cabe justo no teto: o último byte é o do teto.
        let justo = evento2(
            &[(0x000B, 32)],
            &vec![0u8; MAIOR_REGISTRO - 16 - (4 + 4 + 4 + 2 + 32 + 4)],
        );
        let t = finais(&[justo], 1);
        assert_eq!(t.len(), MAIOR_REGISTRO);
        assert_eq!(tamanho_dos_finais(&t), Some(MAIOR_REGISTRO));
    }

    #[test]
    fn os_tamanhos_dos_resumos_sao_os_do_tpm() {
        assert_eq!(tamanho_do_resumo(0x0004), Some(20));
        assert_eq!(tamanho_do_resumo(0x000B), Some(32));
        assert_eq!(tamanho_do_resumo(0x000C), Some(48));
        assert_eq!(tamanho_do_resumo(0x000D), Some(64));
        assert_eq!(tamanho_do_resumo(0x0012), Some(32));
        assert_eq!(tamanho_do_resumo(0x0000), None);
        assert_eq!(tamanho_do_resumo(0xFFFF), None);
    }
}
