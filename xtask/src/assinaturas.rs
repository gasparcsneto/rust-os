//! As listas de assinaturas do Secure Boot e o acréscimo (I6.7, a
//! alternativa (4) da C-CANCEL7): a lista exata que o firmware guarda num
//! `KEK`, num `db` ou num `dbx` depois de um `SetVariable` com
//! `EFI_VARIABLE_APPEND_WRITE`.
//!
//! # Por que importa
//!
//! O `configure` que declara `plataforma/variaveis/<KEK|db|dbx>` prevê o PCR
//! 7 pelos bytes **exatos** da variável, que o firmware mede inteira. Um
//! `dbx` de fabricante só cresce, por acréscimo, e o acréscimo não é a
//! concatenação: a UEFI manda o firmware não acrescentar uma
//! `EFI_SIGNATURE_DATA` que a variável já tem. Declarar a concatenação, ou
//! a lista do pacote, é declarar um PCR 7 que nenhum boot terá — e, com uma
//! variável sem volta, trancar a identidade (o A1 da I6.6).
//!
//! # A regra
//!
//! [`acrescentar`] faz o que o EDK II faz (`FilterSignatureList`, no
//! `AuthServiceInternalUpdateVariableWithTimeStamp`); a bancada do ARM a
//! confere contra o AAVMF no `dbx`, com listas de SHA-256 e no modo de
//! configuração (`cargo xtask medicao acrescimo --arch aarch64`: a repetida
//! que sai, o outro dono, a lista que some e a repetida dentro do pacote);
//! o resto — o X.509, a separação pelo tipo e pelo tamanho, o `KEK`, o `db`
//! e a variável que não existe — só pelos testes do hospedeiro:
//!
//! 1. a variável de antes fica inteira, como estava;
//! 2. cada lista do acréscimo, na ordem, perde as assinaturas que a variável
//!    **de antes** já tem — a mesma `SignatureType`, o mesmo
//!    `SignatureSize` e os mesmos bytes da `EFI_SIGNATURE_DATA` inteira, o
//!    dono (`SignatureOwner`) junto: o mesmo resumo com outro dono **fica**;
//! 3. a lista que fica sem assinatura nenhuma some, com o cabeçalho; a que
//!    fica com alguma vai depois da de antes, com o cabeçalho dela e o
//!    `SignatureListSize` refeito;
//! 4. as repetidas **dentro** do acréscimo não se comparam entre si: ficam
//!    todas;
//! 5. sem a variável de antes, o acréscimo é guardado como veio;
//! 6. o acréscimo que não traz nada novo não muda a variável — e o
//!    firmware pode recusá-lo: o AAVMF da bancada devolve
//!    `EFI_INVALID_PARAMETER`, com a variável como estava.
//!
//! A especificação só manda não repetir; o lugar das que ficam é o do EDK II
//! — de onde vem o firmware da maioria das máquinas. Numa máquina física, a
//! previsão é do operador, e quem decide é o kernel, com o PCR 7 medido.
//!
//! # O que se recusa
//!
//! Uma lista que a especificação deixa ambígua é recusada, e nunca
//! calculada de um jeito que o firmware talvez não calcule: o tamanho que
//! não fecha, a lista sem assinatura, a assinatura menor que o dono, o
//! resumo de tamanho errado para o tipo e o cabeçalho próprio num tipo que
//! não tem — o `CheckSignatureListFormat` do EDK II os recusa no
//! `SetVariable` —; e o tipo que esta ferramenta não conhece, que o
//! firmware pode aceitar, mas cujo acréscimo ela não sabe prever.

use sha2::{Digest, Sha256};

/// O tamanho de um `EFI_SIGNATURE_LIST` sem o cabeçalho próprio: o tipo
/// (16), o `SignatureListSize`, o `SignatureHeaderSize` e o `SignatureSize`.
const CABECALHO: usize = 16 + 4 + 4 + 4;

/// O tamanho do dono de cada assinatura (`SignatureOwner`, um GUID).
const DONO: usize = 16;

/// Um GUID nos bytes que a UEFI grava: os três primeiros campos em
/// little-endian.
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

/// `EFI_CERT_SHA256_GUID`.
pub(crate) const SHA256: [u8; 16] = guid(
    0xc1c4_1626,
    0x504c,
    0x4092,
    [0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28],
);
/// `EFI_CERT_X509_GUID`: um certificado DER, de tamanho livre.
pub(crate) const X509: [u8; 16] = guid(
    0xa5c0_59a1,
    0x94e4,
    0x4aa7,
    [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72],
);
/// `EFI_CERT_SHA384_GUID`.
const SHA384: [u8; 16] = guid(
    0xff3e_5307,
    0x9fd0,
    0x48c9,
    [0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70, 0x1e, 0x01],
);
/// `EFI_CERT_SHA512_GUID`.
const SHA512: [u8; 16] = guid(
    0x093e_0fae,
    0xa6c4,
    0x4f50,
    [0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89, 0xc1, 0x9a],
);
/// `EFI_CERT_X509_SHA256_GUID`: o resumo do `TBSCertificate` e a hora da
/// revogação (`EFI_TIME`, 16 bytes).
const X509_SHA256: [u8; 16] = guid(
    0x3bd2_a492,
    0x96c0,
    0x4079,
    [0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed],
);
/// `EFI_CERT_TYPE_PKCS7_GUID`, o tipo do certificado do
/// `EFI_VARIABLE_AUTHENTICATION_2`.
pub(crate) const PKCS7: [u8; 16] = guid(
    0x4aaf_d29d,
    0x68df,
    0x49ee,
    [0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7],
);

/// Os tipos que esta ferramenta conhece, com o tamanho do dado de cada
/// assinatura (sem o dono); `None` é o tamanho livre do X.509.
const TIPOS: [([u8; 16], &str, Option<usize>); 5] = [
    (SHA256, "EFI_CERT_SHA256", Some(32)),
    (X509, "EFI_CERT_X509", None),
    (SHA384, "EFI_CERT_SHA384", Some(48)),
    (SHA512, "EFI_CERT_SHA512", Some(64)),
    (X509_SHA256, "EFI_CERT_X509_SHA256", Some(32 + 16)),
];

/// Os atributos de uma variável do Secure Boot como o `efivarfs` do Linux
/// os põe nos 4 primeiros bytes do arquivo: não volátil, de boot, de
/// execução e autenticada por tempo.
const ATRIBUTOS_DO_EFIVARFS: [u8; 4] = [0x27, 0, 0, 0];

/// O maior valor que se lê: o `dbx` da Microsoft passa pouco de 15 KiB, e
/// o firmware guarda poucas dezenas.
pub(crate) const MAIOR_VALOR: usize = 1 << 20;

/// Uma `EFI_SIGNATURE_LIST`, emprestada dos bytes lidos.
#[derive(Debug)]
struct Lista<'a> {
    tipo: [u8; 16],
    /// O `SignatureHeaderSize` e os bytes dele.
    cabecalho: &'a [u8],
    tamanho: usize,
    /// Cada `EFI_SIGNATURE_DATA` inteira, o dono junto.
    assinaturas: Vec<&'a [u8]>,
}

fn u32_em(b: &[u8], de: usize) -> usize {
    u32::from_le_bytes([b[de], b[de + 1], b[de + 2], b[de + 3]]) as usize
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lê as listas de `bytes`, inteiros, recusando o que a especificação deixa
/// ambíguo (ver o começo do módulo). `o_que` vai nas mensagens.
fn ler<'a>(bytes: &'a [u8], o_que: &str) -> Result<Vec<Lista<'a>>, String> {
    let mut listas = Vec::new();
    let mut em = 0usize;
    while em < bytes.len() {
        let resto = bytes.len() - em;
        let erro = |m: String| format!("{o_que}: a lista no byte {em}: {m}");
        if resto < CABECALHO {
            return Err(erro(format!(
                "sobram {resto} bytes, menos que o cabeçalho ({CABECALHO})"
            )));
        }
        let mut tipo = [0u8; 16];
        tipo.copy_from_slice(&bytes[em..em + 16]);
        let tamanho_da_lista = u32_em(bytes, em + 16);
        let tamanho_do_cabecalho = u32_em(bytes, em + 20);
        let tamanho = u32_em(bytes, em + 24);
        if tamanho_da_lista > resto {
            return Err(erro(format!(
                "SignatureListSize {tamanho_da_lista} passa do fim ({resto} bytes)"
            )));
        }
        let corpo = tamanho_da_lista
            .checked_sub(CABECALHO)
            .and_then(|c| c.checked_sub(tamanho_do_cabecalho))
            .ok_or_else(|| {
                erro(format!(
                    "SignatureListSize {tamanho_da_lista} menor que os cabeçalhos ({CABECALHO} + {tamanho_do_cabecalho})"
                ))
            })?;
        if tamanho <= DONO {
            return Err(erro(format!(
                "SignatureSize {tamanho}: nem o dono ({DONO}) e um byte de dado"
            )));
        }
        if corpo == 0 || corpo % tamanho != 0 {
            return Err(erro(format!(
                "{corpo} bytes de assinaturas não são um número inteiro, e não nulo, de SignatureSize {tamanho}"
            )));
        }
        let (nome, dado) = TIPOS
            .iter()
            .find(|(g, _, _)| *g == tipo)
            .map(|(_, n, d)| (*n, *d))
            .ok_or_else(|| erro(format!("o tipo {} não é conhecido", hex(&tipo))))?;
        if let Some(d) = dado
            && tamanho != DONO + d
        {
            return Err(erro(format!(
                "SignatureSize {tamanho} num {nome}, que pede {}",
                DONO + d
            )));
        }
        if dado.is_some() && tamanho_do_cabecalho != 0 {
            return Err(erro(format!(
                "SignatureHeaderSize {tamanho_do_cabecalho} num {nome}, que não tem cabeçalho"
            )));
        }
        let inicio = em + CABECALHO + tamanho_do_cabecalho;
        let assinaturas = bytes[inicio..em + tamanho_da_lista]
            .chunks_exact(tamanho)
            .collect();
        listas.push(Lista {
            tipo,
            cabecalho: &bytes[em + CABECALHO..inicio],
            tamanho,
            assinaturas,
        });
        em += tamanho_da_lista;
    }
    Ok(listas)
}

/// Confere que `bytes` são listas de assinaturas inteiras e bem formadas:
/// as que o firmware aceita numa variável. Devolve quantas listas e quantas
/// assinaturas.
pub(crate) fn conferir(bytes: &[u8], o_que: &str) -> Result<(usize, usize), String> {
    let listas = ler(bytes, o_que)?;
    let n = listas.iter().map(|l| l.assinaturas.len()).sum();
    Ok((listas.len(), n))
}

/// A variável que o firmware guarda depois do acréscimo de `novo` a
/// `antes` (a regra do começo do módulo). `antes` vazio é a variável que
/// não existe.
pub(crate) fn acrescentar(antes: &[u8], novo: &[u8]) -> Result<Vec<u8>, String> {
    let velhas = ler(antes, "a variável de antes")?;
    let novas = ler(novo, "o acréscimo")?;
    if novas.is_empty() {
        return Err("o acréscimo não tem lista nenhuma".into());
    }
    if velhas.is_empty() {
        return Ok(novo.to_vec());
    }
    let mut saida = antes.to_vec();
    for l in &novas {
        let ficam: Vec<&[u8]> = l
            .assinaturas
            .iter()
            .copied()
            .filter(|a| {
                !velhas
                    .iter()
                    .filter(|v| v.tipo == l.tipo && v.tamanho == l.tamanho)
                    .any(|v| v.assinaturas.contains(a))
            })
            .collect();
        if ficam.is_empty() {
            continue;
        }
        let tamanho_da_lista = CABECALHO + l.cabecalho.len() + ficam.len() * l.tamanho;
        saida.extend_from_slice(&l.tipo);
        saida.extend_from_slice(&(tamanho_da_lista as u32).to_le_bytes());
        saida.extend_from_slice(&(l.cabecalho.len() as u32).to_le_bytes());
        saida.extend_from_slice(&(l.tamanho as u32).to_le_bytes());
        saida.extend_from_slice(l.cabecalho);
        for a in ficam {
            saida.extend_from_slice(a);
        }
    }
    Ok(saida)
}

/// As listas de um pacote de acréscimo autenticado — o que o fabricante
/// publica e o `SetVariable` recebe: o `EFI_VARIABLE_AUTHENTICATION_2` (a
/// hora, 16 bytes, e um `WIN_CERTIFICATE_UEFI_GUID` do tipo PKCS #7, de
/// `dwLength` bytes) e as listas depois dele. A assinatura não se confere
/// aqui: quem a confere é o firmware, contra a `KEK` dele.
pub(crate) fn listas_do_pacote(pacote: &[u8]) -> Result<&[u8], String> {
    const HORA: usize = 16;
    const WIN_CERTIFICATE: usize = 8 + 16;
    if pacote.len() < HORA + WIN_CERTIFICATE {
        return Err(format!(
            "o pacote tem {} bytes, menos que o EFI_VARIABLE_AUTHENTICATION_2 ({})",
            pacote.len(),
            HORA + WIN_CERTIFICATE
        ));
    }
    let comprimento = u32_em(pacote, HORA);
    let revisao = u16::from_le_bytes([pacote[HORA + 4], pacote[HORA + 5]]);
    let tipo = u16::from_le_bytes([pacote[HORA + 6], pacote[HORA + 7]]);
    if revisao != 0x0200 || tipo != 0x0EF1 || pacote[HORA + 8..HORA + 24] != PKCS7 {
        return Err(format!(
            "o pacote não começa por um EFI_VARIABLE_AUTHENTICATION_2 (wRevision {revisao:#06x}, wCertificateType {tipo:#06x}, CertType {}): é a lista sem a autenticação?",
            hex(&pacote[HORA + 8..HORA + 24])
        ));
    }
    if comprimento < WIN_CERTIFICATE || HORA + comprimento > pacote.len() {
        return Err(format!(
            "o dwLength {comprimento} do pacote não cabe nos {} bytes dele",
            pacote.len()
        ));
    }
    Ok(&pacote[HORA + comprimento..])
}

/// A dica para quem passa o arquivo do `efivarfs` inteiro: os 4 primeiros
/// bytes dele são os atributos, não a variável.
pub(crate) fn dica_do_efivarfs(bytes: &[u8]) -> &'static str {
    if bytes.len() > 4 && bytes[..4] == ATRIBUTOS_DO_EFIVARFS && ler(&bytes[4..], "").is_ok() {
        " — o arquivo parece ser o do efivarfs, com os 4 bytes dos atributos na frente: passe `tail -c +5` dele"
    } else {
        ""
    }
}

/// O SHA-256 dos bytes, em hexadecimal, para o operador conferir.
pub(crate) fn resumo(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[cfg(test)]
mod testes {
    use super::*;

    const DONO_A: [u8; 16] = *b"dono-a-do-testes";
    const DONO_B: [u8; 16] = *b"dono-b-do-testes";

    fn r(n: u8) -> [u8; 32] {
        [n; 32]
    }

    /// Uma lista de `tipo` com o cabeçalho próprio `cab` e as assinaturas
    /// `(dono, dado)`, montada à mão.
    fn lista_com(tipo: [u8; 16], cab: &[u8], sigs: &[([u8; 16], &[u8])]) -> Vec<u8> {
        let tamanho = DONO + sigs[0].1.len();
        let mut v = Vec::new();
        v.extend_from_slice(&tipo);
        v.extend_from_slice(&((CABECALHO + cab.len() + tamanho * sigs.len()) as u32).to_le_bytes());
        v.extend_from_slice(&(cab.len() as u32).to_le_bytes());
        v.extend_from_slice(&(tamanho as u32).to_le_bytes());
        v.extend_from_slice(cab);
        for (d, s) in sigs {
            v.extend_from_slice(d);
            v.extend_from_slice(s);
        }
        v
    }

    fn sha(sigs: &[([u8; 16], [u8; 32])]) -> Vec<u8> {
        let s: Vec<([u8; 16], &[u8])> = sigs.iter().map(|(d, h)| (*d, &h[..])).collect();
        lista_com(SHA256, &[], &s)
    }

    #[test]
    fn os_guids_sao_os_da_uefi() {
        // c1c41626-504c-4092-aca9-41f936934328, nos bytes da UEFI.
        assert_eq!(
            SHA256,
            [
                0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93,
                0x43, 0x28
            ]
        );
        assert_eq!(&PKCS7[..4], &[0x9d, 0xd2, 0xaf, 0x4a]);
    }

    #[test]
    fn o_acrescimo_tira_so_as_que_a_de_antes_ja_tem() {
        let antes = sha(&[(DONO_A, r(1)), (DONO_A, r(2))]);
        let novo = [
            // r(2) repetida sai; r(3) fica, as duas vezes.
            sha(&[(DONO_A, r(2)), (DONO_A, r(3)), (DONO_A, r(3))]),
            // Toda repetida: some com o cabeçalho.
            sha(&[(DONO_A, r(1))]),
            // O mesmo resumo com outro dono fica.
            sha(&[(DONO_B, r(1))]),
        ]
        .concat();
        let esperado = [
            antes.clone(),
            sha(&[(DONO_A, r(3)), (DONO_A, r(3))]),
            sha(&[(DONO_B, r(1))]),
        ]
        .concat();
        let feito = acrescentar(&antes, &novo).unwrap();
        assert_eq!(feito, esperado);
        assert_ne!(feito, [antes.clone(), novo.clone()].concat());
        assert_eq!(conferir(&feito, "x").unwrap(), (3, 5));
        // O mesmo acréscimo de novo não muda nada: tudo já está lá.
        assert_eq!(acrescentar(&feito, &novo).unwrap(), feito);
    }

    #[test]
    fn sem_a_de_antes_o_acrescimo_fica_como_veio() {
        let novo = [
            sha(&[(DONO_A, r(3)), (DONO_A, r(3))]),
            sha(&[(DONO_A, r(3))]),
        ]
        .concat();
        assert_eq!(acrescentar(&[], &novo).unwrap(), novo);
    }

    #[test]
    fn o_tipo_e_o_tamanho_separam_as_iguais() {
        // O mesmo dono e os mesmos 32 bytes, num X509 e num SHA256: não são a
        // mesma assinatura.
        let antes = lista_com(X509, &[], &[(DONO_A, &r(7)[..])]);
        let novo = sha(&[(DONO_A, r(7))]);
        assert_eq!(
            acrescentar(&antes, &novo).unwrap(),
            [antes.clone(), novo.clone()].concat()
        );
        // Um X509 do mesmo dono e dos mesmos bytes, numa lista de outro
        // tamanho, não se compara com um mais curto.
        let longo = [r(7).to_vec(), vec![9]].concat();
        let novo = lista_com(X509, &[], &[(DONO_A, &longo[..])]);
        assert_eq!(
            acrescentar(&antes, &novo).unwrap(),
            [antes.clone(), novo.clone()].concat()
        );
        // E o mesmo X509 sai.
        assert_eq!(acrescentar(&antes, &antes).unwrap(), antes);
    }

    #[test]
    fn a_comparacao_e_contra_todas_as_listas_de_antes() {
        let antes = [sha(&[(DONO_A, r(1))]), sha(&[(DONO_A, r(2))])].concat();
        let novo = sha(&[(DONO_A, r(2)), (DONO_A, r(4)), (DONO_A, r(1))]);
        assert_eq!(
            acrescentar(&antes, &novo).unwrap(),
            [antes.clone(), sha(&[(DONO_A, r(4))])].concat()
        );
    }

    #[test]
    fn o_cabecalho_proprio_vai_junto() {
        let antes = lista_com(X509, b"cab", &[(DONO_A, &r(1)[..])]);
        let novo = lista_com(X509, b"outro", &[(DONO_A, &r(1)[..]), (DONO_A, &r(2)[..])]);
        assert_eq!(
            acrescentar(&antes, &novo).unwrap(),
            [
                antes.clone(),
                lista_com(X509, b"outro", &[(DONO_A, &r(2)[..])])
            ]
            .concat()
        );
    }

    #[test]
    fn as_listas_ambiguas_se_recusam() {
        let boa = sha(&[(DONO_A, r(1))]);
        let com = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut v = boa.clone();
            f(&mut v);
            v
        };
        let casos: Vec<(&str, Vec<u8>)> = vec![
            ("cortada", boa[..boa.len() - 1].to_vec()),
            ("sobra", [boa.clone(), vec![0; 5]].concat()),
            (
                "tamanho maior",
                com(&|v| v[16..20].copy_from_slice(&200u32.to_le_bytes())),
            ),
            (
                "tamanho menor que o cabeçalho",
                com(&|v| v[16..20].copy_from_slice(&20u32.to_le_bytes())),
            ),
            (
                "sem assinatura",
                sha(&[(DONO_A, r(1))])[..CABECALHO].to_vec(),
            ),
            (
                "sem assinatura, o tamanho certo",
                com(&|v| {
                    v.truncate(CABECALHO);
                    v[16..20].copy_from_slice(&(CABECALHO as u32).to_le_bytes());
                }),
            ),
            (
                "assinatura só com o dono",
                com(&|v| v[24..28].copy_from_slice(&16u32.to_le_bytes())),
            ),
            (
                "resto na divisão",
                com(&|v| v[24..28].copy_from_slice(&40u32.to_le_bytes())),
            ),
            ("tipo desconhecido", com(&|v| v[0] ^= 1)),
            (
                "SHA256 de outro tamanho",
                lista_com(SHA256, &[], &[(DONO_A, &[1u8; 31][..])]),
            ),
            (
                "SHA256 com cabeçalho",
                lista_com(SHA256, b"x", &[(DONO_A, &r(1)[..])]),
            ),
            (
                "tamanho zero",
                com(&|v| v[24..28].copy_from_slice(&0u32.to_le_bytes())),
            ),
            (
                "cabeçalho enorme",
                com(&|v| v[20..24].copy_from_slice(&u32::MAX.to_le_bytes())),
            ),
        ];
        for (nome, v) in &casos {
            assert!(conferir(v, "x").is_err(), "{nome} passou");
            assert!(acrescentar(&boa, v).is_err(), "{nome} passou no acréscimo");
            assert!(
                acrescentar(v, &boa).is_err(),
                "{nome} passou como a de antes"
            );
        }
        assert!(acrescentar(&boa, &[]).is_err(), "o acréscimo vazio passou");
    }

    fn pacote(lista: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p[0..2].copy_from_slice(&2026u16.to_le_bytes());
        p.extend_from_slice(&(24u32 + 3).to_le_bytes());
        p.extend_from_slice(&0x0200u16.to_le_bytes());
        p.extend_from_slice(&0x0EF1u16.to_le_bytes());
        p.extend_from_slice(&PKCS7);
        p.extend_from_slice(b"sig");
        p.extend_from_slice(lista);
        p
    }

    #[test]
    fn o_pacote_autenticado_entrega_as_listas() {
        let l = sha(&[(DONO_A, r(1))]);
        assert_eq!(listas_do_pacote(&pacote(&l)).unwrap(), &l[..]);
        // A lista sem a autenticação não passa por pacote.
        assert!(listas_do_pacote(&l).is_err());
        for (de, x) in [(20usize, 0x01u8), (22, 0x01), (24, 0x01)] {
            let mut p = pacote(&l);
            p[de] ^= x;
            assert!(listas_do_pacote(&p).is_err(), "o byte {de} trocado passou");
        }
        let mut p = pacote(&l);
        p[16..20].copy_from_slice(&10_000u32.to_le_bytes());
        assert!(listas_do_pacote(&p).is_err());
        p[16..20].copy_from_slice(&23u32.to_le_bytes());
        assert!(listas_do_pacote(&p).is_err());
        assert!(listas_do_pacote(&pacote(&l)[..39]).is_err());
    }

    #[test]
    fn o_arquivo_do_efivarfs_ganha_a_dica() {
        let l = sha(&[(DONO_A, r(1))]);
        let efivarfs = [ATRIBUTOS_DO_EFIVARFS.to_vec(), l.clone()].concat();
        assert!(ler(&efivarfs, "x").is_err());
        assert!(!dica_do_efivarfs(&efivarfs).is_empty());
        assert!(dica_do_efivarfs(&l).is_empty());
    }
}
