//! A área v2 do selo da identidade, sem TPM (R13-BOOT, a C-2 (b'), I4.2):
//! o formato, a leitura, a decisão v2, a união das cópias e a ordem pura
//! das candidatas — ver `ancora::area`. O que só o TPM confere — que uma
//! entrada mexida não carrega, que a forjada não abre — está em
//! `tests/estagios.rs`, contra o `swtpm`.

use std::cell::RefCell;

use ancora::area::{
    self, Area, Decisao, Entrada, FalhaDasCandidatas, Leitura, MAIOR_CANDIDATAS, MAIOR_ENTRADAS,
    Recusa, RecusaDasCandidatas, TAM_COPIA, Tipo,
};
use ancora::identidade;
use ancora::medida::SeladoMedido;
use sha2::{Digest, Sha256};

/// A política da medição de agora nos casos: só um rótulo.
const D2: [u8; 32] = [0xD2; 32];

/// O `d₃` de agora para a geração `g`: só um rótulo.
fn d3(g: u64) -> [u8; 32] {
    let mut d = [0xD3; 32];
    d[..8].copy_from_slice(&g.to_le_bytes());
    d
}

fn selado(politica: &[u8; 32], marca: u8) -> SeladoMedido {
    SeladoMedido::de_partes(politica, &[marca; 32], &[marca; 158]).unwrap()
}

fn s1(marca: u8) -> Entrada {
    Entrada::s1(selado(&D2, marca))
}

fn s2(g: u64, marca: u8) -> Entrada {
    Entrada::s2(g, selado(&d3(g), marca))
}

fn area_com(entradas: &[Entrada]) -> Area {
    let mut x = Area::nova(1, [0xE0; 64], [0x9B; 32]);
    for e in entradas {
        x.incluir(e.clone()).unwrap();
    }
    x
}

/// Refaz o resumo de uma cópia mexida: o que quem escreve no disco faz.
fn resumir(b: &mut [u8; TAM_COPIA]) {
    let r: [u8; 32] = Sha256::digest(&b[..TAM_COPIA - 32]).into();
    b[TAM_COPIA - 32..].copy_from_slice(&r);
}

fn valida(x: &Area) -> Leitura {
    Leitura::Valida(x.clone())
}

// ---------------------------------------------------------------------------
// O formato
// ---------------------------------------------------------------------------

/// O cabeçalho e a primeira entrada nos bytes que o formato fixa.
#[test]
fn os_bytes_do_formato() {
    let x = area_com(&[s2(7, 0x11), s1(0x22)]);
    let b = x.em_bytes();
    assert_eq!(&b[..8], b"DUKEIDT2");
    assert_eq!(&b[8..10], &2u16.to_le_bytes());
    assert_eq!(&b[10..12], &2u16.to_le_bytes());
    assert_eq!(&b[12..16], &1u32.to_le_bytes());
    assert_eq!(&b[16..80], &[0xE0; 64]);
    assert_eq!(&b[80..112], &[0x9B; 32]);
    // A entrada 0, de 352 bytes, a partir do 112.
    let e = &b[112..112 + 352];
    assert_eq!(e[0], 2);
    assert_eq!(&e[1..8], &[0; 7]);
    assert_eq!(&e[8..16], &7u64.to_le_bytes());
    assert_eq!(&e[16..48], &d3(7));
    assert_eq!(&e[48..80], &[0x11; 32]);
    assert_eq!(&e[80..82], &158u16.to_le_bytes());
    assert_eq!(&e[82..82 + 158], &[0x11; 158]);
    assert!(e[82 + 158..].iter().all(|&v| v == 0));
    // A entrada 1, um S1 de geração zero.
    let e = &b[112 + 352..112 + 2 * 352];
    assert_eq!(e[0], 1);
    assert_eq!(&e[8..16], &[0; 8]);
    assert!(b[112 + 2 * 352..TAM_COPIA - 32].iter().all(|&v| v == 0));
    let r: [u8; 32] = Sha256::digest(&b[..TAM_COPIA - 32]).into();
    assert_eq!(&b[TAM_COPIA - 32..], &r);
    assert_eq!(TAM_COPIA, 16 * 512);
    assert_eq!(area::tamanho_da_entrada(2), Some(352));
    assert_eq!(area::tamanho_da_entrada(3), None);
}

/// A ida e volta, com a área cheia: 16 entradas cabem, a 17ª não.
#[test]
fn a_area_cheia_vai_e_volta() {
    let mut x = Area::nova(u32::MAX, [1; 64], [2; 32]);
    for n in 0..MAIOR_ENTRADAS {
        let e = if n % 2 == 0 {
            s1(n as u8)
        } else {
            s2(n as u64, n as u8)
        };
        x.incluir(e).unwrap();
    }
    assert!(x.incluir(s1(0xFF)).is_err());
    assert_eq!(area::ler(&x.em_bytes()), Leitura::Valida(x.clone()));
    let tipos: Vec<Tipo> = x.entradas().map(|e| e.tipo()).collect();
    assert_eq!(tipos[..2], [Tipo::S1, Tipo::S2]);
}

/// Cada defeito é uma cópia estragada, mesmo com o resumo refeito: a
/// versão desconhecida, nenhuma entrada, entradas demais, o reservado, o
/// tipo, a geração num S1, um tamanho fora, um byte depois do privado ou
/// depois das entradas. E o resumo que não confere.
#[test]
fn os_defeitos_estragam_a_copia() {
    let x = area_com(&[s1(1), s2(4, 2)]);
    let boa = x.em_bytes();
    assert_eq!(area::ler(&boa), Leitura::Valida(x));
    let e1 = 112 + 352;
    #[allow(clippy::type_complexity)]
    let mexidas: [(&str, Box<dyn Fn(&mut [u8; TAM_COPIA])>); 11] = [
        ("versao 3", Box::new(|b: &mut [u8; TAM_COPIA]| b[8] = 3)),
        ("versao 1", Box::new(|b: &mut [u8; TAM_COPIA]| b[8] = 1)),
        ("n zero", Box::new(|b: &mut [u8; TAM_COPIA]| b[10] = 0)),
        ("n 17", Box::new(|b: &mut [u8; TAM_COPIA]| b[10] = 17)),
        (
            "n 3 sem a terceira",
            Box::new(|b: &mut [u8; TAM_COPIA]| b[10] = 3),
        ),
        (
            "reservado",
            Box::new(|b: &mut [u8; TAM_COPIA]| b[112 + 3] = 1),
        ),
        ("tipo 3", Box::new(|b: &mut [u8; TAM_COPIA]| b[112] = 3)),
        (
            "S1 com geracao",
            Box::new(|b: &mut [u8; TAM_COPIA]| b[112 + 8] = 1),
        ),
        (
            "tamanho 0",
            Box::new(move |b: &mut [u8; TAM_COPIA]| b[e1 + 80..e1 + 82].copy_from_slice(&[0, 0])),
        ),
        (
            "tamanho 257",
            Box::new(move |b: &mut [u8; TAM_COPIA]| {
                b[e1 + 80..e1 + 82].copy_from_slice(&257u16.to_le_bytes())
            }),
        ),
        (
            "depois das entradas",
            Box::new(|b: &mut [u8; TAM_COPIA]| b[112 + 2 * 352 + 5] = 1),
        ),
    ];
    for (nome, mexer) in mexidas {
        let mut b = boa;
        mexer(&mut b);
        resumir(&mut b);
        assert_eq!(area::ler(&b), Leitura::Estragada, "{nome}");
    }
    // Um byte depois do privado de uma entrada.
    let mut b = boa;
    b[e1 + 82 + 158] = 1;
    resumir(&mut b);
    assert_eq!(area::ler(&b), Leitura::Estragada, "depois do privado");
    // O resumo que não confere.
    let mut b = boa;
    b[200] ^= 1;
    assert_eq!(area::ler(&b), Leitura::Estragada, "o resumo");
    // Outra magia.
    let mut b = boa;
    b[7] = b'3';
    resumir(&mut b);
    assert_eq!(area::ler(&b), Leitura::Estragada, "outra magia");
    assert_eq!(area::ler(&[0; TAM_COPIA]), Leitura::Vazia);
}

/// Uma área `DUKEIDT1` — a v1 mora nos dois primeiros setores da primeira
/// cópia — é a do formato sem medição, numa cópia ou na outra.
#[test]
fn a_area_v1_e_sem_medicao() {
    let v1 = identidade::Area {
        ek: [3; 64],
        publica: [4; 32],
        selado: ancora::cofre::SeladoDaIdentidade::de_partes(&[5; 32], &[6; 158]).unwrap(),
    }
    .em_bytes();
    for setor in [0, 1] {
        let mut b = [0u8; TAM_COPIA];
        b[setor * 512..(setor + 1) * 512].copy_from_slice(&v1);
        assert_eq!(area::ler(&b), Leitura::SemMedicao, "no setor {setor}");
    }
}

// ---------------------------------------------------------------------------
// A decisão v2
// ---------------------------------------------------------------------------

/// A tabela: a v1 recusa antes de tudo; duas cópias com a EK ou a pública
/// diferentes recusam; as entradas e a sequência diferentes não; o resto é o
/// da v1.
#[test]
fn a_decisao_v2() {
    let a = area_com(&[s1(1), s2(4, 2)]);
    let mut b = area_com(&[s1(1), s2(4, 2), s2(5, 3)]);
    b.sequencia = 2;
    let mut outra_ek = b.clone();
    outra_ek.ek[63] ^= 1;
    let mut outra_publica = b.clone();
    outra_publica.publica[0] ^= 1;
    use Leitura::*;
    let casos: Vec<([Leitura; 2], bool, Option<bool>, Decisao)> = vec![
        (
            [valida(&a), valida(&a)],
            true,
            Some(true),
            Decisao::Abrir { reparar: false },
        ),
        (
            [valida(&a), valida(&b)],
            true,
            Some(true),
            Decisao::Abrir { reparar: true },
        ),
        (
            [valida(&a), Vazia],
            true,
            Some(true),
            Decisao::Abrir { reparar: true },
        ),
        (
            [Estragada, valida(&b)],
            false,
            Some(false),
            Decisao::Abrir { reparar: true },
        ),
        (
            [Ilegivel, valida(&b)],
            true,
            Some(true),
            Decisao::Abrir { reparar: true },
        ),
        (
            [valida(&a), valida(&outra_ek)],
            true,
            Some(true),
            Decisao::Recusar(Recusa::CopiasDivergem),
        ),
        (
            [valida(&outra_publica), valida(&a)],
            true,
            Some(true),
            Decisao::Recusar(Recusa::CopiasDivergem),
        ),
        (
            [valida(&a), Vazia],
            true,
            None,
            Decisao::Recusar(Recusa::SemTpm),
        ),
        (
            [SemMedicao, Vazia],
            true,
            Some(true),
            Decisao::Recusar(Recusa::SemMedicao),
        ),
        (
            [SemMedicao, valida(&a)],
            true,
            Some(true),
            Decisao::Recusar(Recusa::SemMedicao),
        ),
        (
            [valida(&a), SemMedicao],
            false,
            Some(false),
            Decisao::Recusar(Recusa::SemMedicao),
        ),
        (
            [Ilegivel, SemMedicao],
            false,
            None,
            Decisao::Recusar(Recusa::SemMedicao),
        ),
        (
            [Ilegivel, Vazia],
            false,
            Some(false),
            Decisao::Recusar(Recusa::AreaIlegivel),
        ),
        (
            [Estragada, Vazia],
            true,
            Some(false),
            Decisao::Recusar(Recusa::SemSelo),
        ),
        (
            [Vazia, Vazia],
            false,
            None,
            Decisao::Recusar(Recusa::SemTpm),
        ),
        (
            [Vazia, Estragada],
            false,
            Some(true),
            Decisao::Recusar(Recusa::TpmDeOutraInstalacao),
        ),
        ([Vazia, Vazia], false, Some(false), Decisao::Nascer),
        ([Estragada, Estragada], false, Some(false), Decisao::Nascer),
    ];
    for (n, (copias, journal, tpm, esperada)) in casos.into_iter().enumerate() {
        assert_eq!(area::decidir(&copias, journal, tpm), esperada, "caso {n}");
    }
    for r in [
        Recusa::CopiasDivergem,
        Recusa::AreaIlegivel,
        Recusa::SemSelo,
        Recusa::SemTpm,
        Recusa::TpmDeOutraInstalacao,
        Recusa::SemMedicao,
    ] {
        assert!(r.motivo().len() <= 96, "{r:?}");
        assert!(r.motivo().is_ascii());
    }
}

// ---------------------------------------------------------------------------
// A união
// ---------------------------------------------------------------------------

/// A união junta as entradas das duas cópias — as da primeira, na ordem, e
/// as da segunda que faltam —, e não só as da primeira; as iguais entram
/// uma vez. Sem cópia inteira, ou com duas que não concordam, não há união.
#[test]
fn a_uniao_junta_as_copias() {
    let a = area_com(&[s1(1), s2(4, 2)]);
    let b = area_com(&[s2(5, 3), s1(1), s2(4, 2), s1(9)]);
    let copias = [valida(&a), valida(&b)];
    let u = area::unir(&copias).unwrap();
    let marcas: Vec<u8> = u.entradas().map(|e| e.selado().unico()[0]).collect();
    assert_eq!(marcas, [1, 2, 3, 9]);
    assert_eq!(u.ek, &a.ek);
    assert_eq!(u.publica, &a.publica);
    // A segunda sozinha, na primeira posição.
    let copias = [Leitura::Estragada, valida(&b)];
    let marcas: Vec<u8> = area::unir(&copias)
        .unwrap()
        .entradas()
        .map(|e| e.selado().unico()[0])
        .collect();
    assert_eq!(marcas, [3, 1, 2, 9]);
    assert!(area::unir(&[Leitura::Vazia, Leitura::Ilegivel]).is_none());
    let mut outra_ek = b.clone();
    outra_ek.ek[0] ^= 1;
    assert!(area::unir(&[valida(&a), valida(&outra_ek)]).is_none());
    // Duas cópias cheias e disjuntas: 32 candidatas.
    let mut c1 = Area::nova(1, a.ek, a.publica);
    let mut c2 = Area::nova(2, a.ek, a.publica);
    for n in 0..MAIOR_ENTRADAS as u8 {
        c1.incluir(s2(1, n)).unwrap();
        c2.incluir(s2(1, 100 + n)).unwrap();
    }
    let copias = [valida(&c1), valida(&c2)];
    assert_eq!(
        area::unir(&copias).unwrap().entradas().count(),
        MAIOR_CANDIDATAS
    );
}

// ---------------------------------------------------------------------------
// A ordem das candidatas
// ---------------------------------------------------------------------------

/// Uma senha de teste que registra quando sai de uso.
struct Senha<'a> {
    marca: u8,
    soltas: &'a RefCell<Vec<u8>>,
}

impl Drop for Senha<'_> {
    fn drop(&mut self) {
        self.soltas.borrow_mut().push(self.marca);
    }
}

/// Roda a ordem com o resultado de cada tentativa dado por `s1_abre`
/// (marca → geração lida, ou nada) e `s2_abre` (marca do S2 e do S1 →
/// abre). Devolve o resultado, as tentativas na ordem e as senhas soltas.
#[allow(clippy::type_complexity)]
fn rodar(
    copias: &[Leitura; 2],
    s1_abre: impl Fn(u8) -> Option<u64>,
    s2_abre: impl Fn(u8, u8) -> bool,
) -> (
    Result<area::Aberta<u8>, RecusaDasCandidatas>,
    Vec<(Tipo, u8)>,
    Vec<u8>,
) {
    let u = area::unir(copias).unwrap();
    let tentativas = RefCell::new(Vec::new());
    let soltas = RefCell::new(Vec::new());
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| (g != 666).then(|| d3(g)),
        |e| {
            let m = e.selado().unico()[0];
            tentativas.borrow_mut().push((Tipo::S1, m));
            Ok::<_, ()>(s1_abre(m).map(|g| {
                (
                    Senha {
                        marca: m,
                        soltas: &soltas,
                    },
                    g,
                )
            }))
        },
        |e, senha| {
            let m = e.selado().unico()[0];
            tentativas.borrow_mut().push((Tipo::S2, m));
            Ok(s2_abre(m, senha.marca).then_some(m))
        },
    )
    .map_err(|f| match f {
        FalhaDasCandidatas::Recusa(r) => r,
        FalhaDasCandidatas::Interrompida((), _) => unreachable!("nenhuma tentativa interrompe"),
    });
    (r, tentativas.into_inner(), soltas.into_inner())
}

/// As forjadas na frente — dois S1 que não leem o índice, dois S2 que não
/// conferem — não escondem a verdadeira: tudo se tenta, na ordem da união, e
/// a senha de cada S1 descartado sai de uso antes do seguinte.
#[test]
fn todas_as_candidatas_na_ordem() {
    let a = area_com(&[s1(1), s1(2), s2(7, 10), s2(7, 11)]);
    let b = area_com(&[s1(3), s2(7, 12)]);
    let (r, tentativas, soltas) = rodar(
        &[valida(&a), valida(&b)],
        |m| (m == 3).then_some(7),
        |s2, s1| s2 == 12 && s1 == 3,
    );
    let aberta = r.unwrap();
    assert_eq!(aberta.identidade, 12);
    assert_eq!((aberta.s1_descartados, aberta.s2_descartados), (2, 2));
    use Tipo::*;
    assert_eq!(
        tentativas,
        [(S1, 1), (S1, 2), (S1, 3), (S2, 10), (S2, 11), (S2, 12)]
    );
    assert_eq!(soltas, [3], "a senha do S1 que abriu sai no fim");
}

/// Só os S1 da medição de agora e só os S2 da geração lida e da política
/// dela se tentam; os outros não contam como descartes. Um S1 que abre e
/// não acha S2 não para a busca: o S1 seguinte se tenta.
#[test]
fn so_as_candidatas_da_medicao_e_da_geracao() {
    let s1_velho = Entrada::s1(selado(&[0x01; 32], 4));
    let s2_outra_politica = Entrada::s2(7, selado(&[0x02; 32], 13));
    let a = area_com(&[
        s1_velho,
        s1(5),
        s2(6, 14),
        s2_outra_politica,
        s1(8),
        s2(7, 15),
    ]);
    let (r, tentativas, soltas) = rodar(
        &[valida(&a), Leitura::Vazia],
        |m| match m {
            5 => Some(666),
            8 => Some(7),
            _ => None,
        },
        |_, _| true,
    );
    let aberta = r.unwrap();
    assert_eq!(aberta.identidade, 15);
    assert_eq!((aberta.s1_descartados, aberta.s2_descartados), (0, 0));
    use Tipo::*;
    assert_eq!(tentativas, [(S1, 5), (S1, 8), (S2, 15)]);
    assert_eq!(soltas, [5, 8]);
}

/// A recusa só depois de todas as 32: sem S1 que abra, "nenhum S1"; com S1 e
/// sem S2 que confira, "nenhum S2", com as contas.
#[test]
fn a_recusa_so_depois_de_todas() {
    let mut a = Area::nova(1, [0xE0; 64], [0x9B; 32]);
    let mut b = Area::nova(2, [0xE0; 64], [0x9B; 32]);
    for n in 0..8u8 {
        a.incluir(s1(n)).unwrap();
        a.incluir(s2(7, 50 + n)).unwrap();
        b.incluir(s1(100 + n)).unwrap();
        b.incluir(s2(7, 150 + n)).unwrap();
    }
    let copias = [valida(&a), valida(&b)];
    let (r, tentativas, _) = rodar(&copias, |_| None, |_, _| true);
    assert_eq!(
        r.err(),
        Some(RecusaDasCandidatas::NenhumS1 { s1_descartados: 16 })
    );
    assert_eq!(tentativas.len(), 16);
    let (r, tentativas, soltas) = rodar(&copias, |m| (m >= 100).then_some(7), |_, _| false);
    assert_eq!(
        r.err(),
        Some(RecusaDasCandidatas::NenhumS2 {
            s1_abertos: 8,
            s1_descartados: 8,
            s2_descartados: 16
        })
    );
    // Cada S2 uma vez: o primeiro S1 que abre tenta os 16, e os outros sete
    // não repetem nenhum.
    assert_eq!(tentativas.len(), 16 + 16);
    assert_eq!(soltas.len(), 8);
    // A última de todas abre.
    let (r, _, _) = rodar(&copias, |m| (m == 107).then_some(7), |s2, _| s2 == 157);
    let aberta = r.unwrap();
    assert_eq!(aberta.identidade, 157);
    // O `Debug` de `Aberta` mostra as contas e não a identidade.
    let texto = format!("{aberta:?}");
    assert!(
        texto.contains("s2_descartados") && !texto.contains("157"),
        "{texto}"
    );
    for r in [
        RecusaDasCandidatas::NenhumS1 { s1_descartados: 0 },
        RecusaDasCandidatas::NenhumS2 {
            s1_abertos: 0,
            s1_descartados: 0,
            s2_descartados: 0,
        },
    ] {
        assert!(r.motivo().len() <= 96 && r.motivo().is_ascii());
    }
}

/// O B2 da revisão da I4.2: só a recusa da candidata a descarta. Um erro
/// que não é dela — o índice que sumiu, o TPM ocupado, o transporte —
/// interrompe a ordem com ele, no S1 e no S2, e nenhuma candidata depois
/// dele se tenta: não vira "a versão ou a configuração não são as
/// aprovadas".
#[test]
fn o_erro_que_nao_e_da_candidata_interrompe_a_ordem() {
    use ancora::{Erro, codigo};
    let a = area_com(&[s1(1), s1(2), s2(7, 10), s2(7, 11)]);
    let copias = [valida(&a), Leitura::Vazia];
    let u = area::unir(&copias).unwrap();
    // No S1: o primeiro dá o índice apagado; o segundo nunca se tenta.
    let tentados = RefCell::new(Vec::new());
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| Some(d3(g)),
        |e| {
            let m = e.selado().unico()[0];
            tentados.borrow_mut().push(m);
            area::descartar::<((), u64)>(Err(Erro::Codigo(codigo::INDICE_INEXISTENTE)))
        },
        |_, _| Ok(Some(())),
    );
    assert_eq!(
        r.err(),
        Some(FalhaDasCandidatas::Interrompida(
            Erro::Codigo(codigo::INDICE_INEXISTENTE),
            area::Descartadas::default()
        ))
    );
    assert_eq!(*tentados.borrow(), [1]);
    // No S2: o primeiro S1 abre, o primeiro S2 dá o TPM ocupado; o segundo
    // S2 e o segundo S1 nunca se tentam.
    let tentados = RefCell::new(Vec::new());
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| Some(d3(g)),
        |e| {
            tentados.borrow_mut().push(e.selado().unico()[0]);
            Ok(Some(((), 7)))
        },
        |e, _| {
            tentados.borrow_mut().push(e.selado().unico()[0]);
            area::descartar::<()>(Err(Erro::Codigo(0x922)))
        },
    );
    assert_eq!(
        r.err(),
        Some(FalhaDasCandidatas::Interrompida(
            Erro::Codigo(0x922),
            area::Descartadas::default()
        ))
    );
    assert_eq!(*tentados.borrow(), [1, 10]);
    // E as recusas da candidata descartam: a ordem segue até a última.
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| Some(d3(g)),
        |_| area::descartar(Ok(((), 7))),
        |e, _| {
            if e.selado().unico()[0] == 10 {
                area::descartar::<u8>(Err(Erro::Codigo(codigo::SENHA_ERRADA)))
            } else {
                Ok(Some(11))
            }
        },
    );
    let aberta = r.unwrap();
    assert_eq!((aberta.identidade, aberta.s2_descartados), (11, 1));
}

/// O B4 da revisão da I4.3: as contas chegam a quem chama em toda saída.
/// Uma ordem interrompida leva os descartes de antes do erro; e a recusa
/// "nenhum S2" diz os S1 descartados antes do que abriu, e não zero.
#[test]
fn as_contas_vao_na_ordem_interrompida_e_no_nenhum_s2() {
    use ancora::{Erro, codigo};
    // Dois S1 forjados na frente do verdadeiro, e dois S2 de 7.
    let a = area_com(&[s1(1), s1(2), s1(3), s2(7, 10), s2(7, 11)]);
    let copias = [valida(&a), Leitura::Vazia];
    let u = area::unir(&copias).unwrap();
    // O 1 e o 2 não abrem; o 3 abre e lê 7; o S2 10 não confere; o 11 dá o
    // TPM ocupado: interrompida, com s1 2 e s2 1.
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| Some(d3(g)),
        |e| match e.selado().unico()[0] {
            3 => Ok(Some(((), 7))),
            _ => area::descartar::<((), u64)>(Err(Erro::Codigo(codigo::SENHA_ERRADA))),
        },
        |e, _| match e.selado().unico()[0] {
            10 => Ok(None),
            _ => area::descartar::<()>(Err(Erro::Codigo(0x922))),
        },
    );
    assert_eq!(
        r.err(),
        Some(FalhaDasCandidatas::Interrompida(
            Erro::Codigo(0x922),
            area::Descartadas { s1: 2, s2: 1 }
        ))
    );
    // Interrompida no S1: o que se descartou antes.
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| Some(d3(g)),
        |e| match e.selado().unico()[0] {
            1 => area::descartar::<((), u64)>(Err(Erro::Codigo(codigo::SENHA_ERRADA))),
            _ => area::descartar::<((), u64)>(Err(Erro::Codigo(codigo::INDICE_INEXISTENTE))),
        },
        |_, _| Ok(Some(())),
    );
    assert_eq!(
        r.err(),
        Some(FalhaDasCandidatas::Interrompida(
            Erro::Codigo(codigo::INDICE_INEXISTENTE),
            area::Descartadas { s1: 1, s2: 0 }
        ))
    );
    // Nenhum S2: os dois S1 forjados contam.
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| Some(d3(g)),
        |e| match e.selado().unico()[0] {
            3 => Ok(Some(((), 7))),
            _ => Ok(None),
        },
        |_, _| Ok::<Option<()>, ()>(None),
    );
    assert_eq!(
        r.err(),
        Some(FalhaDasCandidatas::Recusa(RecusaDasCandidatas::NenhumS2 {
            s1_abertos: 1,
            s1_descartados: 2,
            s2_descartados: 2
        }))
    );
}

/// A tabela do que é da candidata: o código base, com qualquer número de
/// parâmetro, de handle ou de sessão; e nada do resto.
#[test]
fn o_que_e_da_candidata() {
    use ancora::{Erro, codigo};
    for rc in [
        codigo::SENHA_ERRADA,      // 0x9A2: BAD_AUTH na sessão 1
        0x0A2,                     // BAD_AUTH sem número
        0x8A2 | 0x200,             // BAD_AUTH noutra sessão
        codigo::POLITICA_RECUSADA, // 0x126
        codigo::MEDICAO_DIFERENTE, // 0x1C4: VALUE no parâmetro 1
        0x2C4,                     // VALUE no parâmetro 2
        codigo::INTEGRIDADE,       // 0x1DF: INTEGRITY no parâmetro 1
        0x09F,
    ] {
        assert!(area::da_candidata(&Erro::Codigo(rc)), "{rc:#x}");
    }
    assert!(area::da_candidata(&Erro::SeladoEstranho));
    for rc in [
        codigo::INDICE_INEXISTENTE,  // 0x18B: o índice apagado
        codigo::NV_NAO_INICIALIZADO, // 0x14A
        0x922,                       // TPM_RC_RETRY
        0x902,                       // TPM_RC_OBJECT_MEMORY
        0x903,                       // TPM_RC_SESSION_MEMORY
        0x908,                       // TPM_RC_YIELDED
        0x101,                       // TPM_RC_FAILURE
        0x98E,                       // TPM_RC_AUTH_FAIL: conta para o bloqueio
        0x921,                       // TPM_RC_LOCKOUT
    ] {
        assert!(!area::da_candidata(&Erro::Codigo(rc)), "{rc:#x}");
    }
    for e in [
        Erro::Transporte("x"),
        Erro::RespostaNaoAutenticada,
        Erro::RespostaMalformada("x"),
        Erro::ChaveDoTpmTrocada,
        Erro::SemEntropia,
        Erro::IndiceEstranho,
        Erro::SelecaoReiniciavel,
    ] {
        assert!(!area::da_candidata(&e), "{e:?}");
    }
    assert_eq!(area::descartar(Ok::<u8, Erro>(3)), Ok(Some(3)));
    assert_eq!(
        area::descartar::<u8>(Err(Erro::Codigo(codigo::SENHA_ERRADA))),
        Ok(None)
    );
    assert_eq!(
        area::descartar::<u8>(Err(Erro::Transporte("x"))),
        Err(Erro::Transporte("x"))
    );
}
