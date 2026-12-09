//! A revisão adversarial da I4.2 (os selos em dois estágios e a área v2):
//! casos que tentam quebrar o que `ancora::estagios` e `ancora::area`
//! entregam. Não é segurança paralela: só exercita o que existe.
//!
//! - `reprova_*`: o caso que pega uma mutação que a suíte da I4.2 deixa
//!   viver, ou um comportamento que contradiz a decisão.
//! - `resiste_*`: o ataque tentado, e o que o código fez.
//!
//! Precisa do `swtpm` no `PATH` nos casos com TPM.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use ancora::area::{self, Area, Entrada, Leitura, RecusaDasCandidatas, TAM_COPIA, Tipo};
use ancora::cofre::{Cofre, Geracao};
use ancora::estagios::{politica_s1, politica_s2};
use ancora::medida::{self, Medicao, SeladoMedido, Selecao};
use ancora::{Ancora, Erro, MAIOR_QUADRO, Sorteio, Tpm};
use sha2::{Digest, Sha256};

const INDICE: u32 = 0x0180_D0E0;
const SENHA: [u8; 32] = [0x3C; 32];
const GERACAO: u32 = 0x0180_D0E2;
const SELECAO: [u32; 5] = [0, 2, 4, 7, 8];
const FECHO: u32 = 8;
const CONTADOR_DO_BLOQUEIO: u32 = 0x20E;
const CC_GET_CAPABILITY: u32 = 0x17A;
const DONO: u32 = 0x4000_0001;

// ---------------------------------------------------------------------------
// O swtpm (o mesmo de tests/estagios.rs)
// ---------------------------------------------------------------------------

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Swtpm {
    processo: Child,
    fluxo: UnixStream,
    _dir: Dir,
}

impl Swtpm {
    fn novo(nome: &str) -> Swtpm {
        let dir = std::env::temp_dir().join(format!("adv42-{nome}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let processo = Command::new("swtpm")
            .args([
                "socket",
                "--tpm2",
                "--tpmstate",
                &format!("dir={}", dir.display()),
                "--server",
                &format!("type=unixio,path={}", socket.display()),
                "--flags",
                "not-need-init",
            ])
            .spawn()
            .expect("o swtpm precisa estar no PATH");
        let limite = Instant::now() + Duration::from_secs(10);
        let fluxo = loop {
            if let Ok(f) = UnixStream::connect(&socket) {
                break f;
            }
            assert!(Instant::now() < limite, "o swtpm nao abriu o socket");
            std::thread::sleep(Duration::from_millis(20));
        };
        fluxo
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Swtpm {
            processo,
            fluxo,
            _dir: Dir(dir),
        }
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.processo.kill();
        let _ = self.processo.wait();
    }
}

impl Tpm for Swtpm {
    fn trocar(&mut self, comando: &[u8], resposta: &mut [u8; MAIOR_QUADRO]) -> Result<usize, Erro> {
        self.fluxo
            .write_all(comando)
            .map_err(|_| Erro::Transporte("escrita"))?;
        self.fluxo
            .read_exact(&mut resposta[..10])
            .map_err(|_| Erro::Transporte("cabecalho"))?;
        let n = u32::from_be_bytes(resposta[2..6].try_into().unwrap()) as usize;
        assert!((10..=MAIOR_QUADRO).contains(&n));
        self.fluxo
            .read_exact(&mut resposta[10..n])
            .map_err(|_| Erro::Transporte("corpo"))?;
        Ok(n)
    }
}

struct DoSistema;
impl Sorteio for DoSistema {
    fn sortear(&mut self, destino: &mut [u8]) -> Result<(), Erro> {
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(destino))
            .map_err(|_| Erro::SemEntropia)
    }
}

fn a_mao(etiqueta: u16, codigo: u32, corpo: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&etiqueta.to_be_bytes());
    c.extend_from_slice(&((10 + corpo.len()) as u32).to_be_bytes());
    c.extend_from_slice(&codigo.to_be_bytes());
    c.extend_from_slice(corpo);
    c
}

fn tpm2b(v: &mut Vec<u8>, b: &[u8]) {
    v.extend_from_slice(&(b.len() as u16).to_be_bytes());
    v.extend_from_slice(b);
}

fn sessao_de_senha(senha: &[u8]) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(&0x4000_0009u32.to_be_bytes());
    a.extend_from_slice(&[0, 0, 1]);
    tpm2b(&mut a, senha);
    let mut v = (a.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(&a);
    v
}

fn mandar<T: Tpm>(tpm: &mut T, c: &[u8]) -> (u32, Vec<u8>) {
    let mut r = [0; MAIOR_QUADRO];
    let n = tpm.trocar(c, &mut r).unwrap();
    (
        u32::from_be_bytes(r[6..10].try_into().unwrap()),
        r[10..n].to_vec(),
    )
}

fn sha(partes: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in partes {
        h.update(p);
    }
    h.finalize().into()
}

fn identidade(semeadura: u8) -> [u8; 32] {
    core::array::from_fn(|i| semeadura.wrapping_mul(31).wrapping_add(i as u8 * 7 + 1))
}

/// O papel do HKDF do kernel, como em tests/estagios.rs.
fn senha_de(i: &[u8; 32]) -> [u8; 32] {
    sha(&[b"senha da geracao ", i])
}

/// O papel do X25519, como em tests/estagios.rs.
fn publica_de(i: &[u8; 32]) -> [u8; 32] {
    sha(&[b"publica ", i])
}

fn conectado<T: Tpm>(tpm: &mut T) -> (Ancora, Cofre) {
    let mut a = Ancora::conectar(tpm, INDICE, SENHA, None).unwrap();
    let c = a.abrir_cofre(tpm, &[], &mut DoSistema).unwrap();
    (a, c)
}

fn nascido<T: Tpm>(tpm: &mut T, a: &mut Ancora, i: &[u8; 32]) -> (Geracao, u64) {
    let mut g = Geracao::nova(GERACAO, senha_de(i));
    a.definir_geracao(tpm, &mut g, &[], &mut DoSistema).unwrap();
    let k = a.valor_da_geracao(tpm, &mut g, &mut DoSistema).unwrap();
    (g, k)
}

fn evento(pcr: u32, versao: &str) -> [u8; 32] {
    if pcr == FECHO {
        sha(&[b"M_c ", versao.as_bytes()])
    } else {
        sha(&[b"firmware ", &pcr.to_be_bytes()])
    }
}

fn medir<T: Tpm>(tpm: &mut T, a: &mut Ancora, versao: &str) -> Medicao {
    for pcr in SELECAO {
        a.estender_pcr(tpm, pcr, &evento(pcr, versao), &mut DoSistema)
            .unwrap();
    }
    let valores: Vec<[u8; 32]> = SELECAO
        .iter()
        .map(|&p| medida::estendido(&[0; 32], &evento(p, versao)))
        .collect();
    Medicao::nova(Selecao::nova(&SELECAO).unwrap(), &valores).unwrap()
}

fn propriedade<T: Tpm>(tpm: &mut T, prop: u32) -> u32 {
    let mut corpo = Vec::new();
    corpo.extend_from_slice(&6u32.to_be_bytes());
    corpo.extend_from_slice(&prop.to_be_bytes());
    corpo.extend_from_slice(&1u32.to_be_bytes());
    let (rc, r) = mandar(tpm, &a_mao(0x8001, CC_GET_CAPABILITY, &corpo));
    assert_eq!(rc, 0);
    u32::from_be_bytes(r[13..17].try_into().unwrap())
}

/// Quais conferências o boot faz sobre a identidade que um S2 deu.
#[derive(Clone, Copy)]
enum Conferencias {
    /// Só a pública da área (a conferência de `selo.rs` de hoje).
    SoAPublica,
    /// A pública da área e `Geracao::tem_a_senha(HKDF(I'))` (a §2.3, passo 5).
    AsDuas,
}

/// O boot da I4.3 sobre a ordem pura das candidatas, como o
/// `abrir_pela_area` de tests/estagios.rs, com as conferências escolhidas.
fn abrir_pela_area<T: Tpm>(
    tpm: &mut T,
    a: &mut Ancora,
    c: &Cofre,
    m: &Medicao,
    uniao: &area::Uniao,
    conferencias: Conferencias,
) -> Result<area::Aberta<[u8; 32]>, RecusaDasCandidatas> {
    let d2 = politica_s1(m).unwrap();
    let a = RefCell::new(a);
    let tpm = RefCell::new(tpm);
    area::abrir_pelas_candidatas(
        uniao,
        &d2,
        |g| politica_s2(m, GERACAO, g).ok(),
        |s1| {
            let mut a = a.borrow_mut();
            let mut tpm = tpm.borrow_mut();
            let Some(mut g) = area::descartar(a.abrir_s1(
                &mut **tpm,
                c,
                m,
                s1.selado(),
                GERACAO,
                &mut DoSistema,
            ))?
            else {
                return Ok(None);
            };
            Ok::<_, Erro>(
                area::descartar(a.ler_geracao(&mut **tpm, &mut g, &mut DoSistema))?.map(|k| (g, k)),
            )
        },
        |s2, g| {
            let mut a = a.borrow_mut();
            let mut tpm = tpm.borrow_mut();
            let Some(i) = area::descartar(a.abrir_s2(
                &mut **tpm,
                c,
                m,
                g,
                s2.geracao(),
                s2.selado(),
                &mut DoSistema,
            ))?
            else {
                return Ok(None);
            };
            let i = *i.como_bytes();
            let publica = publica_de(&i) == *uniao.publica;
            let ok = match conferencias {
                Conferencias::SoAPublica => publica,
                Conferencias::AsDuas => publica && g.tem_a_senha(&senha_de(&i)),
            };
            Ok(ok.then_some(i))
        },
    )
    .map_err(|f| match f {
        area::FalhaDasCandidatas::Recusa(r) => r,
        area::FalhaDasCandidatas::Interrompida(e, _) => panic!("a ordem parou: {e:?}"),
    })
}

// ---------------------------------------------------------------------------
// A segunda conferência: o único obstáculo ao S2 forjado sem P
// ---------------------------------------------------------------------------

/// O ataque do disco com o dono do TPM de senha vazia (a de hoje), sem `P` e
/// sem tocar no índice: o atacante sela no S2 uma identidade `I'` dele, com
/// a política verdadeira (a medição é pública, o nome do índice não leva a
/// senha, e `k` está escrito na área), e troca a pública da área pela de
/// `I'` nas duas cópias (o resumo não é chave). No boot legítimo, o S1
/// verdadeiro dá a `P` verdadeira, e ela mesma autoriza o `PolicyNV` do S2
/// forjado: ele abre. A pública da área confere com `I'` (o atacante a
/// escreveu). Só a segunda conferência — `HKDF(I') = P'` — o pega.
///
/// Nenhum caso da I4.2 chega a ela com a primeira passando: o
/// `abrir_pela_area` de tests/estagios.rs só chama `tem_a_senha` depois de a
/// pública conferir, e em todos os casos a pública é a da identidade
/// verdadeira. Por isso a mutação `Geracao::tem_a_senha` → `true` vive na
/// suíte inteira; este caso a mata.
#[test]
fn reprova_a_mutacao_a_segunda_conferencia_pega_o_s2_forjado_com_a_publica_trocada() {
    let mut tpm = Swtpm::novo("conf2");
    let (mut a, c) = conectado(&mut tpm);
    let ek = a.ponto_do_tpm();
    let i = identidade(21);
    let (g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s1 = a.selar_s1(&mut tpm, &c, &m, &g, &mut DoSistema).unwrap();
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    drop(g);
    // O atacante: `selar_s2` não pede `P` nem a geração do índice.
    let forjada = identidade(22);
    let s2_forjado = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &forjada, &mut DoSistema)
        .unwrap();
    let mut x = Area::nova(1, ek, publica_de(&forjada));
    for e in [
        Entrada::s1(s1),
        Entrada::s2(k, s2_forjado),
        Entrada::s2(k, s2),
    ] {
        x.incluir(e).unwrap();
    }
    let b = x.em_bytes();
    let copias = [area::ler(&b), area::ler(&b)];
    assert_eq!(
        area::decidir(&copias, true, Some(true)),
        area::Decisao::Abrir { reparar: false }
    );
    let u = area::unir(&copias).unwrap();
    let antes = propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO);
    // Sem a segunda conferência, o boot abre com a identidade do atacante.
    let so_a_publica = abrir_pela_area(&mut tpm, &mut a, &c, &m, &u, Conferencias::SoAPublica);
    assert_eq!(so_a_publica.unwrap().identidade, forjada);
    // Com as duas: a forjada cai na segunda, a verdadeira na primeira.
    let as_duas = abrir_pela_area(&mut tpm, &mut a, &c, &m, &u, Conferencias::AsDuas);
    assert_eq!(
        as_duas.err(),
        Some(RecusaDasCandidatas::NenhumS2 {
            s1_abertos: 1,
            s1_descartados: 0,
            s2_descartados: 2
        }),
        "a segunda conferencia deixou o S2 forjado passar"
    );
    assert_eq!(propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO), antes);
    c.fechar(&mut tpm);
}

/// `tem_a_senha` confere os 32 bytes: um byte diferente em qualquer ponta
/// é outra senha.
#[test]
fn reprova_a_mutacao_tem_a_senha_confere_cada_byte() {
    let p: [u8; 32] = core::array::from_fn(|i| i as u8 ^ 0xA5);
    let g = Geracao::nova(GERACAO, p);
    assert!(g.tem_a_senha(&p));
    for i in [0, 1, 15, 16, 30, 31] {
        let mut q = p;
        q[i] ^= 0x01;
        assert!(!g.tem_a_senha(&q), "o byte {i}");
    }
    assert!(!g.tem_a_senha(&[0; 32]));
}

// ---------------------------------------------------------------------------
// O índice de geração com P, com a semente e pelo dono
// ---------------------------------------------------------------------------

/// Com `P` (ou com `I`, de que `P` deriva), o índice só se lê e avança: ele
/// é um contador, e o TPM recusa escrever, estender, ligar bits e travar
/// leitura ou escrita. O dono não lê, não avança e não autoriza o
/// `PolicyNV` (sem `OWNERREAD`/`OWNERWRITE`). Uma semente do journal como
/// senha é `BAD_AUTH`, sem bloqueio. O valor e o contador do bloqueio não
/// mudam.
#[test]
fn resiste_o_indice_com_p_com_a_semente_e_pelo_dono() {
    let mut tpm = Swtpm::novo("indice");
    let (mut a, c) = conectado(&mut tpm);
    let i = identidade(31);
    let p = senha_de(&i);
    let (mut g, k) = nascido(&mut tpm, &mut a, &i);
    let antes = propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO);
    let comando = |cc: u32, auth: u32, senha: &[u8], params: &[u8]| {
        let mut corpo = Vec::new();
        corpo.extend_from_slice(&auth.to_be_bytes());
        corpo.extend_from_slice(&GERACAO.to_be_bytes());
        corpo.extend_from_slice(&sessao_de_senha(senha));
        corpo.extend_from_slice(params);
        a_mao(0x8002, cc, &corpo)
    };
    let mut oito = Vec::new();
    tpm2b(&mut oito, &u64::MAX.to_be_bytes());
    let mut escrever = oito.clone();
    escrever.extend_from_slice(&0u16.to_be_bytes());
    let ler = [8u16.to_be_bytes(), 0u16.to_be_bytes()].concat();
    let casos: Vec<(&str, Vec<u8>)> = vec![
        ("NV_Write com P", comando(0x137, GERACAO, &p, &escrever)),
        ("NV_Extend com P", comando(0x136, GERACAO, &p, &oito)),
        (
            "NV_SetBits com P",
            comando(0x135, GERACAO, &p, &u64::MAX.to_be_bytes()),
        ),
        ("NV_WriteLock com P", comando(0x138, GERACAO, &p, &[])),
        ("NV_ReadLock com P", comando(0x14F, GERACAO, &p, &[])),
        ("NV_Read pelo dono", comando(0x14E, DONO, &[], &ler)),
        ("NV_Increment pelo dono", comando(0x134, DONO, &[], &[])),
        (
            "NV_Increment com a semente",
            comando(0x134, GERACAO, &identidade(32), &[]),
        ),
        (
            "NV_Read com a semente",
            comando(0x14E, GERACAO, &identidade(32), &ler),
        ),
    ];
    let mut codigos = Vec::new();
    for (nome, cmd) in &casos {
        let (rc, _) = mandar(&mut tpm, cmd);
        codigos.push(format!("{nome}={rc:#x}"));
        assert_ne!(rc, 0, "{nome} passou");
    }
    // O PolicyNV autorizado pelo dono, numa sessão de política sem sal.
    let mut corpo = Vec::new();
    corpo.extend_from_slice(&0x4000_0007u32.to_be_bytes());
    corpo.extend_from_slice(&0x4000_0007u32.to_be_bytes());
    tpm2b(&mut corpo, &[7u8; 16]);
    tpm2b(&mut corpo, &[]);
    corpo.push(0x01);
    corpo.extend_from_slice(&0x0010u16.to_be_bytes());
    corpo.extend_from_slice(&0x000Bu16.to_be_bytes());
    let (rc, r) = mandar(&mut tpm, &a_mao(0x8001, 0x176, &corpo));
    assert_eq!(rc, 0);
    let sessao = u32::from_be_bytes(r[..4].try_into().unwrap());
    let mut corpo = Vec::new();
    corpo.extend_from_slice(&DONO.to_be_bytes());
    corpo.extend_from_slice(&GERACAO.to_be_bytes());
    corpo.extend_from_slice(&sessao.to_be_bytes());
    corpo.extend_from_slice(&sessao_de_senha(&[]));
    tpm2b(&mut corpo, &k.to_be_bytes());
    corpo.extend_from_slice(&0u16.to_be_bytes());
    corpo.extend_from_slice(&0u16.to_be_bytes());
    let (rc, _) = mandar(&mut tpm, &a_mao(0x8002, 0x149, &corpo));
    codigos.push(format!("PolicyNV pelo dono={rc:#x}"));
    assert_ne!(rc, 0, "o PolicyNV pelo dono passou");
    let _ = mandar(&mut tpm, &a_mao(0x8001, 0x165, &sessao.to_be_bytes()));
    eprintln!("[adv-i42] codigos: {}", codigos.join(" "));
    assert_eq!(a.ler_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap(), k);
    assert_eq!(propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO), antes);
    c.fechar(&mut tpm);
}

// ---------------------------------------------------------------------------
// A área com bytes hostis, e a ordem contra as propriedades da A12
// ---------------------------------------------------------------------------

/// Um gerador pequeno e determinístico (xorshift64*).
struct Gerador(u64);
impl Gerador {
    fn n(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn ate(&mut self, n: u64) -> u64 {
        self.n() % n
    }
}

const D2: [u8; 32] = [0xD2; 32];

fn d3(g: u64) -> [u8; 32] {
    let mut d = [0xD3; 32];
    d[..8].copy_from_slice(&g.to_le_bytes());
    d
}

/// Uma entrada sorteada num espaço pequeno, para haver repetidas: o tipo, a
/// geração e a política entre poucos valores, e a marca no `unico`.
fn entrada_sorteada(r: &mut Gerador) -> Entrada {
    let marca = r.ate(12) as u8;
    let tam = 1 + r.ate(256) as usize;
    if r.ate(2) == 0 {
        let politica = if r.ate(4) == 0 { [0x01; 32] } else { D2 };
        Entrada::s1(SeladoMedido::de_partes(&politica, &[marca; 32], &vec![marca; tam]).unwrap())
    } else {
        let g = 1 + r.ate(3);
        let politica = if r.ate(4) == 0 { d3(g + 1) } else { d3(g) };
        Entrada::s2(
            g,
            SeladoMedido::de_partes(&politica, &[marca; 32], &vec![marca; tam]).unwrap(),
        )
    }
}

fn area_sorteada(r: &mut Gerador, n: usize) -> Area {
    let mut x = Area::nova(r.n() as u32, [0xE0; 64], [0x9B; 32]);
    for _ in 0..n {
        x.incluir(entrada_sorteada(r)).unwrap();
    }
    x
}

fn resumir(b: &mut [u8; TAM_COPIA]) {
    let r = sha(&[&b[..TAM_COPIA - 32]]);
    b[TAM_COPIA - 32..].copy_from_slice(&r);
}

/// `ler` com bytes hostis: nenhum pânico, e toda cópia aceita é canônica —
/// escrita de novo, dá os mesmos bytes. Os campos do cabeçalho vão aos
/// extremos (a versão, o `n` até 65535, o tamanho), e o resumo é refeito na
/// maior parte das vezes, como faz quem escreve no disco.
#[test]
fn resiste_ler_com_bytes_hostis_e_so_aceita_a_forma_canonica() {
    let mut r = Gerador(0x9E37_79B9_7F4A_7C15);
    let mut aceitas = 0;
    for volta in 0..40_000u32 {
        let n = 1 + r.ate(16) as usize;
        let mut b = area_sorteada(&mut r, n).em_bytes();
        for _ in 0..1 + r.ate(6) {
            match r.ate(8) {
                0 => b[8..10].copy_from_slice(&(r.ate(5) as u16).to_le_bytes()),
                1 => b[10..12].copy_from_slice(&(r.n() as u16).to_le_bytes()),
                2 => b[10..12].copy_from_slice(&(r.ate(20) as u16).to_le_bytes()),
                3 => {
                    let e = 112 + 352 * r.ate(17) as usize;
                    let t = [0u16, 1, 255, 256, 257, 0xFFFF][r.ate(6) as usize];
                    if e + 82 <= TAM_COPIA - 32 {
                        b[e + 80..e + 82].copy_from_slice(&t.to_le_bytes());
                    }
                }
                4 => {
                    let e = 112 + 352 * r.ate(17) as usize;
                    if e < TAM_COPIA - 32 {
                        b[e] = r.ate(4) as u8;
                    }
                }
                5 => b[512..520].copy_from_slice(b"DUKEIDT1"),
                _ => {
                    let i = r.ate(TAM_COPIA as u64) as usize;
                    b[i] = r.n() as u8;
                }
            }
        }
        if r.ate(10) != 0 {
            resumir(&mut b);
        }
        match area::ler(&b) {
            Leitura::Valida(x) => {
                aceitas += 1;
                assert_eq!(x.em_bytes(), b, "volta {volta}: aceita e nao canonica");
                assert!((1..=16).contains(&x.quantas()));
            }
            Leitura::SemMedicao => assert!(&b[..8] != b"DUKEIDT2"),
            Leitura::Vazia => assert!(b.iter().all(|&v| v == 0)),
            Leitura::Estragada => {}
            Leitura::Ilegivel => panic!("ler nunca diz ilegivel"),
        }
    }
    eprintln!("[adv-i42] ler: 40000 copias hostis, {aceitas} aceitas, todas canonicas");
    assert!(aceitas > 0);
}

/// A união e a ordem das candidatas, com áreas e resultados sorteados,
/// contra as propriedades da A12: a união não repete e não perde entrada,
/// na ordem; toda candidata da medição se tenta antes de uma recusa; para
/// cada S1 que abre, todo S2 da geração e da política dela se tenta; o que
/// abre é o primeiro par na ordem; a senha de cada S1 sai de uso antes do
/// S1 seguinte; a recusa diz "nenhum S1" só se nenhum S1 abriu.
#[test]
fn resiste_a_ordem_das_candidatas_contra_as_propriedades() {
    struct Senha<'a> {
        id: usize,
        soltas: &'a RefCell<Vec<usize>>,
    }
    impl Drop for Senha<'_> {
        fn drop(&mut self) {
            self.soltas.borrow_mut().push(self.id);
        }
    }
    let mut r = Gerador(0xD1B5_4A32_D192_ED03);
    for _ in 0..5_000 {
        let n1 = r.ate(17) as usize;
        let n2 = r.ate(17) as usize;
        let a = area_sorteada(&mut r, n1);
        let mut b = area_sorteada(&mut r, n2);
        // Às vezes a segunda cópia repete entradas da primeira.
        if n1 > 0 && r.ate(2) == 0 {
            b = a.clone();
            b.sequencia ^= 1;
        }
        let copias = [
            if n1 > 0 {
                Leitura::Valida(a.clone())
            } else {
                Leitura::Vazia
            },
            if n2 > 0 || b.quantas() > 0 {
                Leitura::Valida(b.clone())
            } else {
                Leitura::Estragada
            },
        ];
        let Some(u) = area::unir(&copias) else {
            assert!(!copias.iter().any(|c| matches!(c, Leitura::Valida(_))));
            continue;
        };
        let lista: Vec<&Entrada> = u.entradas().collect();
        // A união: sem repetidas, todas as entradas das cópias, na ordem.
        let mut esperada: Vec<&Entrada> = Vec::new();
        for c in &copias {
            if let Leitura::Valida(x) = c {
                for e in x.entradas() {
                    if !esperada.contains(&e) {
                        esperada.push(e);
                    }
                }
            }
        }
        assert_eq!(lista, esperada);
        assert!(lista.len() <= area::MAIOR_CANDIDATAS);
        // Resultados sorteados por posição na união.
        let s1_le: Vec<Option<u64>> = lista
            .iter()
            .map(|_| (r.ate(3) != 0).then(|| 1 + r.ate(3)))
            .collect();
        let s2_abre: Vec<Vec<bool>> = lista
            .iter()
            .map(|_| lista.iter().map(|_| r.ate(6) == 0).collect())
            .collect();
        let pos = |e: &Entrada| lista.iter().position(|x| std::ptr::eq(*x, e)).unwrap();
        let tentativas = RefCell::new(Vec::new());
        let soltas = RefCell::new(Vec::new());
        let res = area::abrir_pelas_candidatas(
            &u,
            &D2,
            |g| Some(d3(g)),
            |e| {
                let i = pos(e);
                tentativas.borrow_mut().push((Tipo::S1, i, usize::MAX));
                assert_eq!(*soltas.borrow(), {
                    let t = tentativas.borrow();
                    let antes: Vec<usize> = t[..t.len() - 1]
                        .iter()
                        .filter(|(tipo, j, _)| *tipo == Tipo::S1 && s1_le[*j].is_some())
                        .map(|(_, j, _)| *j)
                        .collect();
                    antes
                });
                Ok::<_, ()>(s1_le[i].map(|g| {
                    (
                        Senha {
                            id: i,
                            soltas: &soltas,
                        },
                        g,
                    )
                }))
            },
            |e, s| {
                let i = pos(e);
                tentativas.borrow_mut().push((Tipo::S2, i, s.id));
                Ok(s2_abre[i][s.id].then_some((s.id, i)))
            },
        )
        .map_err(|f| match f {
            area::FalhaDasCandidatas::Recusa(r) => r,
            area::FalhaDasCandidatas::Interrompida((), _) => unreachable!(),
        });
        // A referência, escrita a partir da §2.3, passos 3 e 4.
        let mut ref_t = Vec::new();
        let mut ref_res = None;
        let mut abertos = 0;
        let mut tentados = Vec::new();
        'fora: for (i, s1) in lista.iter().enumerate() {
            if s1.tipo() != Tipo::S1 || s1.selado().politica() != &D2 {
                continue;
            }
            ref_t.push((Tipo::S1, i, usize::MAX));
            let Some(g) = s1_le[i] else { continue };
            abertos += 1;
            for (j, s2) in lista.iter().enumerate() {
                if s2.tipo() == Tipo::S2
                    && s2.geracao() == g
                    && s2.selado().politica() == &d3(g)
                    && !tentados.contains(&j)
                {
                    tentados.push(j);
                    ref_t.push((Tipo::S2, j, i));
                    if s2_abre[j][i] {
                        ref_res = Some((i, j));
                        break 'fora;
                    }
                }
            }
        }
        assert_eq!(*tentativas.borrow(), ref_t);
        match (res, ref_res) {
            (Ok(x), Some(par)) => assert_eq!(x.identidade, par),
            (Err(RecusaDasCandidatas::NenhumS1 { .. }), None) => assert_eq!(abertos, 0),
            (Err(RecusaDasCandidatas::NenhumS2 { s1_abertos, .. }), None) => {
                assert_eq!(s1_abertos, abertos);
                assert!(abertos > 0);
            }
            (x, y) => panic!("diverge: {:?} contra {y:?}", x.map(|a| a.identidade)),
        }
        // Toda senha saiu de uso no fim.
        assert_eq!(
            soltas.borrow().len(),
            s1_le
                .iter()
                .enumerate()
                .filter(|(i, l)| l.is_some() && ref_t.contains(&(Tipo::S1, *i, usize::MAX)))
                .count()
        );
    }
    eprintln!("[adv-i42] ordem: 5000 unioes sorteadas conferidas contra a referencia");
}

/// A conta da auditoria (§2.3, passo 8: "o tipo e o número" das candidatas
/// descartadas): com dois S1 da mesma medição que abrem — a cópia velha e a
/// nova de uma área regravada, cada uma com o seu S1 selado de novo para a
/// mesma medição, ambos com a `P` verdadeira —, o S2 que não confere se
/// tenta uma vez só e conta uma: `s2_descartados` diz candidatas, não
/// tentativas. (Antes da correção, 2 com um S2 só na união.)
#[test]
fn s2_descartados_conta_candidatas_e_nao_tentativas() {
    let selado = |politica: &[u8; 32], marca: u8| {
        SeladoMedido::de_partes(politica, &[marca; 32], &[marca; 158]).unwrap()
    };
    let velha = {
        let mut x = Area::nova(1, [0xE0; 64], [0x9B; 32]);
        x.incluir(Entrada::s1(selado(&D2, 1))).unwrap();
        x.incluir(Entrada::s2(7, selado(&d3(7), 9))).unwrap();
        x
    };
    let nova = {
        let mut x = Area::nova(2, [0xE0; 64], [0x9B; 32]);
        x.incluir(Entrada::s1(selado(&D2, 2))).unwrap();
        x.incluir(Entrada::s2(7, selado(&d3(7), 9))).unwrap();
        x
    };
    let copias = [Leitura::Valida(nova), Leitura::Valida(velha)];
    let u = area::unir(&copias).unwrap();
    let s2_na_uniao = u.entradas().filter(|e| e.tipo() == Tipo::S2).count();
    assert_eq!(s2_na_uniao, 1);
    let r = area::abrir_pelas_candidatas(
        &u,
        &D2,
        |g| Some(d3(g)),
        |_| Ok::<_, ()>(Some(((), 7))),
        |_, _| Ok(None::<()>),
    );
    let s2_descartados = match r {
        Err(area::FalhaDasCandidatas::Recusa(RecusaDasCandidatas::NenhumS2 {
            s2_descartados,
            ..
        })) => s2_descartados,
        outro => panic!("{outro:?}"),
    };
    assert_eq!(
        s2_descartados, s2_na_uniao,
        "{s2_descartados} S2 descartados, com {s2_na_uniao} S2 na uniao"
    );
}
