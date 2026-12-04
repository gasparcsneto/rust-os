//! As políticas medidas da âncora contra um TPM de verdade (R13-BOOT, I1):
//! o `TPM2_PCR_Extend`, a leitura autenticada dos PCR, a política calculada
//! em software e provada no `swtpm`, e o objeto selado preso a ela — ver
//! `ancora::medida`.
//!
//! A seleção dos casos é {0, 2, 4, 7} + 8, a que o desenho da R13-BOOT
//! propõe, como **dado de teste**: o módulo a recebe como parâmetro, e a
//! forma da política dos selos de produção não está decidida. Sem firmware,
//! os PCR do `swtpm` começam zerados; os casos fazem o papel dele e do
//! iniciador, estendendo cada PCR da seleção com um evento próprio.
//!
//! Precisa do `swtpm` no `PATH`. Sem ele o teste **falha**, e não pula.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use ancora::cofre::{Cofre, objeto};
use ancora::medida::{self, Medicao, SeladoMedido, Selecao};
use ancora::{Ancora, Erro, MAIOR_QUADRO, Sorteio, Tpm};
use sha2::{Digest, Sha256};

const INDICE: u32 = 0x0180_D0E0;
const SENHA: [u8; 32] = [0x3C; 32];

/// A seleção dos casos — um dado de teste, não uma decisão.
const SELECAO: [u32; 5] = [0, 2, 4, 7, 8];
/// O PCR do fecho nos casos.
const FECHO: u32 = 8;

/// `TPM_RC_VALUE` no primeiro parâmetro do `TPM2_PolicyPCR`: o resumo dos
/// valores esperados não é o dos PCR de agora. Escrito aqui à parte da
/// constante do pacote (`codigo::MEDICAO_DIFERENTE`), que o nomeia igual.
const MEDICAO_DIFERENTE: u32 = 0x1C4;
/// `TPM_RC_POLICY_CC` na primeira sessão: a sessão de política foi
/// restrita a outro comando.
const OUTRO_COMANDO: u32 = 0x9A4;
/// `TPM_RC_MODE` na primeira sessão: o `TPM2_PolicySecret` autorizado por
/// uma sessão de política que não prova a senha da entidade.
const SEM_SENHA_NA_POLITICA: u32 = 0x989;
/// `TPM_RC_INTEGRITY` no primeiro parâmetro do `TPM2_Load`.
const INTEGRIDADE: u32 = 0x1DF;

const CC_PCR_READ: u32 = 0x17E;
const CC_PCR_EXTEND: u32 = 0x182;
const CC_PCR_ALLOCATE: u32 = 0x12B;
const CC_START_AUTH_SESSION: u32 = 0x176;
const CC_POLICY_GET_DIGEST: u32 = 0x189;
const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15E;
const CC_OBJECT_CHANGE_AUTH: u32 = 0x150;
const CC_POLICY_SECRET: u32 = 0x151;
const SE_POLICY: u8 = 0x01;
const SE_TRIAL: u8 = 0x03;

// ---------------------------------------------------------------------------
// O swtpm, o sorteio e o interposto
// ---------------------------------------------------------------------------

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Um `swtpm` num diretório próprio, falando o protocolo cru do TPM.
struct Swtpm {
    processo: Child,
    fluxo: UnixStream,
    dir: Dir,
}

impl Swtpm {
    fn novo(nome: &str) -> Swtpm {
        let dir = std::env::temp_dir().join(format!("md-{nome}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (processo, fluxo) = Swtpm::ligar(&dir);
        Swtpm {
            processo,
            fluxo,
            dir: Dir(dir),
        }
    }

    /// Desliga e liga de novo sobre o mesmo estado: um boot. As sementes
    /// ficam; os PCR voltam a zero no `TPM2_Startup(CLEAR)`.
    fn reiniciar(&mut self) {
        let _ = self.processo.kill();
        let _ = self.processo.wait();
        let (processo, fluxo) = Swtpm::ligar(&self.dir.0);
        self.processo = processo;
        self.fluxo = fluxo;
    }

    fn ligar(dir: &std::path::Path) -> (Child, UnixStream) {
        let socket = dir.join("s");
        let _ = std::fs::remove_file(&socket);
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
            .expect("o swtpm precisa estar no PATH (pacote swtpm)");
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
        (processo, fluxo)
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
            .map_err(|_| Erro::Transporte("escrita no socket do swtpm"))?;
        self.fluxo
            .read_exact(&mut resposta[..10])
            .map_err(|_| Erro::Transporte("leitura do cabecalho"))?;
        let n = u32::from_be_bytes(resposta[2..6].try_into().unwrap()) as usize;
        assert!((10..=MAIOR_QUADRO).contains(&n), "resposta de {n} bytes");
        self.fluxo
            .read_exact(&mut resposta[10..n])
            .map_err(|_| Erro::Transporte("leitura do corpo"))?;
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

/// O que o interposto faz com uma resposta: vê o comando, a resposta e as
/// respostas de antes, e mexe na de agora.
type Mexer<'a> = Box<dyn FnMut(&[u8], &mut Vec<u8>, &[(Vec<u8>, Vec<u8>)]) + 'a>;

/// Um interposto no barramento: guarda cada par comando e resposta, e pode
/// mexer em cada resposta antes de ela voltar.
struct Interposto<'a> {
    tpm: &'a mut Swtpm,
    trocas: Vec<(Vec<u8>, Vec<u8>)>,
    mexer: Option<Mexer<'a>>,
}

impl<'a> Interposto<'a> {
    fn novo(tpm: &'a mut Swtpm) -> Interposto<'a> {
        Interposto {
            tpm,
            trocas: Vec::new(),
            mexer: None,
        }
    }
}

impl Tpm for Interposto<'_> {
    fn trocar(&mut self, comando: &[u8], resposta: &mut [u8; MAIOR_QUADRO]) -> Result<usize, Erro> {
        let n = self.tpm.trocar(comando, resposta)?;
        let mut r = resposta[..n].to_vec();
        if let Some(m) = self.mexer.as_mut() {
            m(comando, &mut r, &self.trocas);
        }
        self.trocas.push((comando.to_vec(), resposta[..n].to_vec()));
        resposta[..r.len()].copy_from_slice(&r);
        Ok(r.len())
    }
}

fn codigo_do_comando(c: &[u8]) -> u32 {
    u32::from_be_bytes(c[6..10].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Os comandos à mão
// ---------------------------------------------------------------------------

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

/// A área de autorização com uma sessão de senha.
fn sessao_de_senha(senha: &[u8]) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(&0x4000_0009u32.to_be_bytes());
    a.extend_from_slice(&[0, 0, 1]);
    tpm2b(&mut a, senha);
    let mut v = (a.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(&a);
    v
}

/// A área de autorização com uma sessão de política sem sal: sem nonce e
/// sem HMAC.
fn sessao_de_politica(sessao: u32) -> Vec<u8> {
    let mut v = 9u32.to_be_bytes().to_vec();
    v.extend_from_slice(&sessao.to_be_bytes());
    v.extend_from_slice(&[0, 0, 1, 0, 0]);
    v
}

/// Manda um comando e devolve o código e o corpo da resposta.
fn mandar<T: Tpm>(tpm: &mut T, c: &[u8]) -> (u32, Vec<u8>) {
    let mut r = [0; MAIOR_QUADRO];
    let n = tpm.trocar(c, &mut r).unwrap();
    (
        u32::from_be_bytes(r[6..10].try_into().unwrap()),
        r[10..n].to_vec(),
    )
}

/// Uma sessão de política (ou de teste) sem sal e sem vínculo.
fn sessao<T: Tpm>(tpm: &mut T, tipo: u8) -> u32 {
    let mut corpo = Vec::new();
    corpo.extend_from_slice(&0x4000_0007u32.to_be_bytes());
    corpo.extend_from_slice(&0x4000_0007u32.to_be_bytes());
    tpm2b(&mut corpo, &[7u8; 16]);
    tpm2b(&mut corpo, &[]);
    corpo.push(tipo);
    corpo.extend_from_slice(&0x0010u16.to_be_bytes());
    corpo.extend_from_slice(&0x000Bu16.to_be_bytes());
    let (rc, r) = mandar(tpm, &a_mao(0x8001, CC_START_AUTH_SESSION, &corpo));
    assert_eq!(rc, 0, "StartAuthSession");
    u32::from_be_bytes(r[..4].try_into().unwrap())
}

fn resumo_da_sessao<T: Tpm>(tpm: &mut T, sessao: u32) -> Vec<u8> {
    let (rc, r) = mandar(
        tpm,
        &a_mao(0x8001, CC_POLICY_GET_DIGEST, &sessao.to_be_bytes()),
    );
    assert_eq!(rc, 0, "PolicyGetDigest");
    r[2..].to_vec()
}

fn esquecer<T: Tpm>(tpm: &mut T, handle: u32) {
    let _ = mandar(tpm, &a_mao(0x8001, 0x165, &handle.to_be_bytes()));
}

fn sha(partes: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in partes {
        h.update(p);
    }
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// O boot simulado
// ---------------------------------------------------------------------------

/// A âncora conectada e o primário criado, num TPM recém-iniciado.
fn conectado<T: Tpm>(tpm: &mut T, ek: Option<&[u8; 64]>) -> (Ancora, Cofre) {
    let mut a = Ancora::conectar(tpm, INDICE, SENHA, ek).unwrap();
    let c = a.abrir_cofre(tpm, &[], &mut DoSistema).unwrap();
    (a, c)
}

/// O evento que o "firmware" estende em cada PCR, e o que o "iniciador"
/// estende no do fecho: `versao` faz o papel da medição do kernel.
fn evento(pcr: u32, versao: &str) -> [u8; 32] {
    if pcr == FECHO {
        sha(&[b"M_c ", versao.as_bytes()])
    } else {
        sha(&[b"firmware ", &pcr.to_be_bytes()])
    }
}

fn selecao() -> Selecao {
    Selecao::nova(&SELECAO).unwrap()
}

/// O boot até antes do fecho: cada PCR da seleção estendido uma vez, pela
/// âncora, com o evento dele — `trocado`, se houver, com outro evento. Devolve
/// a medição prevista em software para os eventos de `versao`.
fn medir<T: Tpm>(tpm: &mut T, a: &mut Ancora, versao: &str, trocado: Option<u32>) -> Medicao {
    for pcr in SELECAO.iter().copied().chain([9]) {
        let mut ev = evento(pcr, versao);
        if trocado == Some(pcr) {
            ev = sha(&[b"outro ", &ev]);
        }
        a.estender_pcr(tpm, pcr, &ev, &mut DoSistema).unwrap();
    }
    prevista(versao)
}

/// A medição que os eventos de `versao` dão, em software.
fn prevista(versao: &str) -> Medicao {
    let valores: Vec<[u8; 32]> = SELECAO
        .iter()
        .map(|&p| medida::estendido(&[0; 32], &evento(p, versao)))
        .collect();
    Medicao::nova(selecao(), &valores).unwrap()
}

fn segredo(semeadura: u8) -> [u8; 32] {
    core::array::from_fn(|i| semeadura.wrapping_mul(31).wrapping_add(i as u8 * 7 + 1))
}

// ---------------------------------------------------------------------------
// Os casos
// ---------------------------------------------------------------------------

/// A política calculada em software é a que o TPM acumula quando
/// [`medida::provar`] passa por uma sessão de teste — para várias seleções,
/// inclusive as dos três bytes da máscara — e numa sessão de política de
/// verdade, com os PCR iguais aos esperados.
#[test]
fn politica_medida_igual_a_do_tpm() {
    let mut tpm = Swtpm::novo("igual");
    let (mut a, c) = conectado(&mut tpm, None);
    let selecoes: [&[u32]; 5] = [&SELECAO, &[8], &[16, 23], &[1, 9, 17], &[]];
    for (i, pcrs) in selecoes.iter().enumerate() {
        let s = if pcrs.is_empty() {
            Selecao::nova(&(0..24).collect::<Vec<_>>()).unwrap()
        } else {
            Selecao::nova(pcrs).unwrap()
        };
        let valores: Vec<[u8; 32]> = (0..s.quantos())
            .map(|k| sha(&[&[i as u8, k as u8]]))
            .collect();
        let m = Medicao::nova(s, &valores).unwrap();
        let t = sessao(&mut tpm, SE_TRIAL);
        medida::provar(&mut tpm, t, &m).unwrap();
        assert_eq!(
            resumo_da_sessao(&mut tpm, t),
            m.politica(),
            "selecao {pcrs:?}"
        );
        esquecer(&mut tpm, t);
    }

    // Numa sessão de política, com os PCR na medição prevista.
    let m = medir(&mut tpm, &mut a, "v1", None);
    assert_eq!(a.ler_pcrs(&mut tpm, selecao(), &mut DoSistema).unwrap(), m);
    let p = sessao(&mut tpm, SE_POLICY);
    medida::provar(&mut tpm, p, &m).unwrap();
    assert_eq!(resumo_da_sessao(&mut tpm, p), m.politica());
    esquecer(&mut tpm, p);

    // E com outra medição o TPM recusa já no `PolicyPCR`.
    let p = sessao(&mut tpm, SE_POLICY);
    assert_eq!(
        medida::provar(&mut tpm, p, &prevista("v2")),
        Err(Erro::Codigo(MEDICAO_DIFERENTE))
    );
    esquecer(&mut tpm, p);
    c.fechar(&mut tpm);
}

/// O selo abre na medição para a qual foi feito, e em nenhuma que mude um
/// PCR da seleção — cada um deles, um de cada vez. Um PCR fora da seleção
/// não conta.
#[test]
fn selo_medido_abre_so_na_medicao() {
    let mut tpm = Swtpm::novo("abre");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let m = medir(&mut tpm, &mut a, "v1", None);
    let selado = a
        .selar_medido(&mut tpm, &c, &m, &segredo(1), &mut DoSistema)
        .unwrap();
    assert_eq!(selado.politica(), &m.politica());
    let aberto = a
        .abrir_medido(&mut tpm, &c, &m, &selado, &mut DoSistema)
        .unwrap();
    assert_eq!(aberto.como_bytes(), &segredo(1));
    // Um selado guardado e lido de volta abre igual.
    let lido =
        SeladoMedido::de_partes(selado.politica(), selado.unico(), selado.privado()).unwrap();
    let aberto = a
        .abrir_medido(&mut tpm, &c, &m, &lido, &mut DoSistema)
        .unwrap();
    assert_eq!(aberto.como_bytes(), &segredo(1));
    drop(c);

    for trocado in SELECAO.iter().copied().chain([9]) {
        tpm.reiniciar();
        let (mut a, c) = conectado(&mut tpm, Some(&ek));
        let previsto = medir(&mut tpm, &mut a, "v1", Some(trocado));
        let r = a.abrir_medido(&mut tpm, &c, &m, &selado, &mut DoSistema);
        if trocado == 9 {
            // Fora da seleção: abre.
            assert_eq!(r.unwrap().como_bytes(), &segredo(1));
            assert_eq!(previsto, m);
        } else {
            assert_eq!(
                r.err(),
                Some(Erro::Codigo(MEDICAO_DIFERENTE)),
                "o PCR {trocado} trocado"
            );
            // A medição de agora, lida, não é a do selo: abrir com ela é
            // recusado antes do TPM.
            let agora = a.ler_pcrs(&mut tpm, selecao(), &mut DoSistema).unwrap();
            assert_ne!(agora, m);
            assert_eq!(
                a.abrir_medido(&mut tpm, &c, &agora, &selado, &mut DoSistema)
                    .err(),
                Some(Erro::SeladoEstranho)
            );
        }
        c.fechar(&mut tpm);
    }
}

/// Estender o PCR do fecho depois de abrir impede a segunda abertura no
/// mesmo boot; o boot seguinte, com a mesma medição, abre de novo.
#[test]
fn fecho_fecha() {
    let mut tpm = Swtpm::novo("fecho");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let m = medir(&mut tpm, &mut a, "v1", None);
    let selado = a
        .selar_medido(&mut tpm, &c, &m, &segredo(2), &mut DoSistema)
        .unwrap();
    let aberto = a
        .abrir_medido(&mut tpm, &c, &m, &selado, &mut DoSistema)
        .unwrap();
    assert_eq!(aberto.como_bytes(), &segredo(2));

    let fecho = sha(&[b"fecho"]);
    a.estender_pcr(&mut tpm, FECHO, &fecho, &mut DoSistema)
        .unwrap();
    let lida = a.ler_pcrs(&mut tpm, selecao(), &mut DoSistema).unwrap();
    assert_eq!(
        lida.valor(FECHO).unwrap(),
        &medida::estendido(m.valor(FECHO).unwrap(), &fecho)
    );
    assert_eq!(
        a.abrir_medido(&mut tpm, &c, &m, &selado, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(MEDICAO_DIFERENTE))
    );
    drop(c);

    tpm.reiniciar();
    let (mut a, c) = conectado(&mut tpm, Some(&ek));
    medir(&mut tpm, &mut a, "v1", None);
    let aberto = a
        .abrir_medido(&mut tpm, &c, &m, &selado, &mut DoSistema)
        .unwrap();
    assert_eq!(aberto.como_bytes(), &segredo(2));
    c.fechar(&mut tpm);
}

/// A sessão que passou pela política medida abre o objeto, e não serve a
/// mais nada: nem administra (`TPM2_ObjectChangeAuth`, papel ADMIN), nem
/// empresta a autorização do objeto a outra política (`TPM2_PolicySecret`
/// com ele, papel USER).
///
/// Medido, e escrito porque muda o que o `PolicyCommandCode(Unseal)` vale:
/// o TPM já recusa as duas coisas por regras próprias. O papel ADMIN, com
/// `adminWithPolicy`, só se concede a uma sessão com o `PolicyCommandCode`
/// do próprio comando — sem passo nenhum, `TPM_RC_POLICY_FAIL` (`0x99D`), o
/// que a mutação sem o passo dá; com o do `Unseal`, `TPM_RC_POLICY_CC`. E o
/// `TPM2_PolicySecret` só aceita uma sessão de política que prove a senha do
/// objeto (`PolicyAuthValue` ou `PolicyPassword`): `TPM_RC_MODE`. Para este
/// modelo — dados, sem chave, `fixedParent` —, o passo é defesa em
/// profundidade: a política diz "só o `Unseal`" por si, sem depender dessas
/// regras nem dos atributos do objeto.
#[test]
fn politica_sem_unseal_nao_administra() {
    let mut tpm = Swtpm::novo("admin");
    let (mut a, c) = conectado(&mut tpm, None);
    let m = medir(&mut tpm, &mut a, "v1", None);
    let selado = a
        .selar_medido(&mut tpm, &c, &m, &segredo(3), &mut DoSistema)
        .unwrap();
    c.fechar(&mut tpm);

    // O mesmo primário, à mão: o mesmo modelo, a mesma semente do dono.
    let mut publico_do_primario = Vec::new();
    publico_do_primario.extend_from_slice(&0x0023u16.to_be_bytes());
    publico_do_primario.extend_from_slice(&0x000Bu16.to_be_bytes());
    publico_do_primario.extend_from_slice(&objeto::DO_PRIMARIO.to_be_bytes());
    tpm2b(&mut publico_do_primario, &[]);
    for v in [0x0006u16, 128, 0x0043, 0x0010, 0x0003, 0x0010] {
        publico_do_primario.extend_from_slice(&v.to_be_bytes());
    }
    tpm2b(&mut publico_do_primario, &[0; 32]);
    tpm2b(&mut publico_do_primario, &[0; 32]);
    let mut corpo = 0x4000_0001u32.to_be_bytes().to_vec();
    corpo.extend_from_slice(&sessao_de_senha(&[]));
    corpo.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
    tpm2b(&mut corpo, &publico_do_primario);
    tpm2b(&mut corpo, &[]);
    corpo.extend_from_slice(&0u32.to_be_bytes());
    let (rc, r) = mandar(&mut tpm, &a_mao(0x8002, CC_CREATE_PRIMARY, &corpo));
    assert_eq!(rc, 0, "CreatePrimary");
    let primario = u32::from_be_bytes(r[..4].try_into().unwrap());

    let mut publico = Vec::new();
    publico.extend_from_slice(&0x0008u16.to_be_bytes());
    publico.extend_from_slice(&0x000Bu16.to_be_bytes());
    publico.extend_from_slice(&objeto::DO_SELADO.to_be_bytes());
    tpm2b(&mut publico, selado.politica());
    publico.extend_from_slice(&0x0010u16.to_be_bytes());
    tpm2b(&mut publico, selado.unico());
    let mut corpo = primario.to_be_bytes().to_vec();
    corpo.extend_from_slice(&sessao_de_senha(&[]));
    tpm2b(&mut corpo, selado.privado());
    tpm2b(&mut corpo, &publico);
    let (rc, r) = mandar(&mut tpm, &a_mao(0x8002, CC_LOAD, &corpo));
    assert_eq!(rc, 0, "Load");
    let objeto = u32::from_be_bytes(r[..4].try_into().unwrap());

    // O papel USER noutro comando: o `TPM2_PolicySecret` com o objeto como
    // a entidade cuja autorização se prova, numa outra sessão de política.
    let p = sessao(&mut tpm, SE_POLICY);
    medida::provar(&mut tpm, p, &m).unwrap();
    let outra = sessao(&mut tpm, SE_POLICY);
    let mut corpo = objeto.to_be_bytes().to_vec();
    corpo.extend_from_slice(&outra.to_be_bytes());
    corpo.extend_from_slice(&sessao_de_politica(p));
    tpm2b(&mut corpo, &[]); // nonceTPM
    tpm2b(&mut corpo, &[]); // cpHashA
    tpm2b(&mut corpo, &[]); // policyRef
    corpo.extend_from_slice(&0i32.to_be_bytes()); // expiration
    let (rc, _) = mandar(&mut tpm, &a_mao(0x8002, CC_POLICY_SECRET, &corpo));
    assert_eq!(
        rc, SEM_SENHA_NA_POLITICA,
        "PolicySecret pela politica medida"
    );
    esquecer(&mut tpm, p);
    esquecer(&mut tpm, outra);

    // A administração: trocar a senha do objeto pela sessão que provou a
    // medição.
    let p = sessao(&mut tpm, SE_POLICY);
    medida::provar(&mut tpm, p, &m).unwrap();
    let mut corpo = objeto.to_be_bytes().to_vec();
    corpo.extend_from_slice(&primario.to_be_bytes());
    corpo.extend_from_slice(&sessao_de_politica(p));
    tpm2b(&mut corpo, b"senha nova");
    let (rc, _) = mandar(&mut tpm, &a_mao(0x8002, CC_OBJECT_CHANGE_AUTH, &corpo));
    assert_eq!(rc, OUTRO_COMANDO, "ObjectChangeAuth pela politica medida");
    esquecer(&mut tpm, p);

    // O controle: a mesma sessão, o mesmo objeto, o `TPM2_Unseal` abre.
    let p = sessao(&mut tpm, SE_POLICY);
    medida::provar(&mut tpm, p, &m).unwrap();
    let mut corpo = objeto.to_be_bytes().to_vec();
    corpo.extend_from_slice(&sessao_de_politica(p));
    let (rc, r) = mandar(&mut tpm, &a_mao(0x8002, CC_UNSEAL, &corpo));
    assert_eq!(rc, 0, "Unseal pela politica medida");
    assert_eq!(&r[6..6 + 32], &segredo(3));
    esquecer(&mut tpm, p);
    esquecer(&mut tpm, objeto);
    esquecer(&mut tpm, primario);
}

/// Depois do fecho, sela-se para a medição de **outro** boot — a versão
/// seguinte — e confere-se o selo pelo nome, sem abri-lo: o TPM o carrega
/// só com a política esperada. Ele não abre no boot de agora, e abre no
/// boot da versão para a qual foi feito.
#[test]
fn selar_depois_do_fecho_e_conferir_pelo_nome() {
    let mut tpm = Swtpm::novo("nome");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let agora = medir(&mut tpm, &mut a, "v1", None);
    a.estender_pcr(&mut tpm, FECHO, &sha(&[b"fecho"]), &mut DoSistema)
        .unwrap();

    let mut proxima = a.ler_pcrs(&mut tpm, selecao(), &mut DoSistema).unwrap();
    assert!(proxima.definir(FECHO, &medida::estendido(&[0; 32], &evento(FECHO, "v2"))));
    assert_eq!(proxima, prevista("v2"));
    let selado = a
        .selar_medido(&mut tpm, &c, &proxima, &segredo(4), &mut DoSistema)
        .unwrap();
    a.conferir_selo_medido(&mut tpm, &c, &proxima, &selado, &mut DoSistema)
        .unwrap();

    // Esperar outra medição — a de agora — recusa o selo.
    assert_eq!(
        a.conferir_selo_medido(&mut tpm, &c, &agora, &selado, &mut DoSistema),
        Err(Erro::SeladoEstranho)
    );
    // Um selado que diz ter a política de agora, com o bloco da próxima: o
    // TPM não o carrega.
    let mentiroso =
        SeladoMedido::de_partes(&agora.politica(), selado.unico(), selado.privado()).unwrap();
    assert_eq!(
        a.conferir_selo_medido(&mut tpm, &c, &agora, &mentiroso, &mut DoSistema),
        Err(Erro::Codigo(INTEGRIDADE))
    );
    // Não abre no boot de agora.
    assert_eq!(
        a.abrir_medido(&mut tpm, &c, &proxima, &selado, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(MEDICAO_DIFERENTE))
    );
    drop(c);

    // O boot da versão seguinte abre.
    tpm.reiniciar();
    let (mut a, c) = conectado(&mut tpm, Some(&ek));
    medir(&mut tpm, &mut a, "v2", None);
    let aberto = a
        .abrir_medido(&mut tpm, &c, &proxima, &selado, &mut DoSistema)
        .unwrap();
    assert_eq!(aberto.como_bytes(), &segredo(4));
    c.fechar(&mut tpm);
}

/// A leitura dos PCR vem autenticada pela sessão salgada: uma resposta com
/// um byte trocado, uma resposta repetida de antes do fecho, ou uma
/// resposta sem sessão, são recusadas.
#[test]
fn leitura_dos_pcrs_autenticada() {
    let mut tpm = Swtpm::novo("leitura");
    let (mut a, c) = conectado(&mut tpm, None);
    let m = medir(&mut tpm, &mut a, "v1", None);
    c.fechar(&mut tpm);

    let mut t = Interposto::novo(&mut tpm);
    assert_eq!(a.ler_pcrs(&mut t, selecao(), &mut DoSistema).unwrap(), m);
    // O comando leva a sessão como auditoria.
    let (comando, _) = t.trocas.last().unwrap();
    assert_eq!(codigo_do_comando(comando), CC_PCR_READ);
    assert_eq!(&comando[0..2], &[0x80, 0x02]);

    // Um byte do último PCR trocado.
    t.mexer = Some(Box::new(|c, r, _| {
        if codigo_do_comando(c) == CC_PCR_READ {
            let tam = u32::from_be_bytes(r[10..14].try_into().unwrap()) as usize;
            r[14 + tam - 1] ^= 1;
        }
    }));
    assert_eq!(
        a.ler_pcrs(&mut t, selecao(), &mut DoSistema),
        Err(Erro::RespostaNaoAutenticada)
    );

    // O fecho, e a resposta de antes dele repetida: o HMAC é de outros
    // nonces.
    t.mexer = None;
    a.estender_pcr(&mut t, FECHO, &sha(&[b"fecho"]), &mut DoSistema)
        .unwrap();
    t.mexer = Some(Box::new(|c, r, antes| {
        if codigo_do_comando(c) == CC_PCR_READ {
            let velha = antes
                .iter()
                .find(|(c, _)| codigo_do_comando(c) == CC_PCR_READ)
                .unwrap();
            *r = velha.1.clone();
        }
    }));
    assert_eq!(
        a.ler_pcrs(&mut t, selecao(), &mut DoSistema),
        Err(Erro::RespostaNaoAutenticada)
    );

    // A resposta sem sessão, com os valores de antes do fecho.
    t.mexer = Some(Box::new(|c, r, _| {
        if codigo_do_comando(c) == CC_PCR_READ {
            let tam = u32::from_be_bytes(r[10..14].try_into().unwrap()) as usize;
            let corpo = r[14..14 + tam].to_vec();
            *r = a_mao(0x8001, 0, &corpo);
        }
    }));
    assert!(matches!(
        a.ler_pcrs(&mut t, selecao(), &mut DoSistema),
        Err(Erro::RespostaMalformada(_))
    ));

    // Sem interposto, a leitura vê o fecho.
    t.mexer = None;
    let lida = a.ler_pcrs(&mut t, selecao(), &mut DoSistema).unwrap();
    assert_ne!(lida, m);
}

/// O fecho não se finge: a resposta de sucesso de um `TPM2_PCR_Extend` é
/// autenticada, e a de um outro, repetida, é recusada.
#[test]
fn o_fecho_nao_se_finge() {
    let mut tpm = Swtpm::novo("finge");
    let (mut a, c) = conectado(&mut tpm, None);
    medir(&mut tpm, &mut a, "v1", None);
    c.fechar(&mut tpm);
    let mut t = Interposto::novo(&mut tpm);
    a.estender_pcr(&mut t, 9, &sha(&[b"um"]), &mut DoSistema)
        .unwrap();
    t.mexer = Some(Box::new(|c, r, antes| {
        if codigo_do_comando(c) == CC_PCR_EXTEND {
            let velha = antes
                .iter()
                .rfind(|(c, _)| codigo_do_comando(c) == CC_PCR_EXTEND)
                .unwrap();
            *r = velha.1.clone();
        }
    }));
    assert_eq!(
        a.estender_pcr(&mut t, FECHO, &sha(&[b"fecho"]), &mut DoSistema),
        Err(Erro::RespostaNaoAutenticada)
    );
}

/// O sucesso autenticado do `TPM2_PCR_Extend` diz que o TPM aceitou o
/// comando, e não que estendeu: um banco que não está alocado o TPM pula em
/// silêncio, e o `TPM_RH_NULL` é um PCR que aceita tudo e não guarda nada.
/// A âncora confere o extend pela leitura autenticada do PCR, que só volta
/// com o banco alocado — e recusa os dois.
///
/// O banco se desaloca pelo `TPM2_PCR_Allocate` com a senha da plataforma,
/// vazia no `swtpm` (numa máquina, o firmware a tranca antes do sistema), e
/// vale no boot seguinte.
#[test]
fn o_fecho_num_banco_nao_alocado_nao_passa() {
    let mut tpm = Swtpm::novo("banco");
    {
        let (mut a, c) = conectado(&mut tpm, None);
        // O `TPM_RH_NULL` não é PCR nenhum.
        assert!(
            a.estender_pcr(&mut tpm, 0x4000_0007, &sha(&[b"nada"]), &mut DoSistema)
                .is_err()
        );
        c.fechar(&mut tpm);
    }
    // Só o SHA-384, inteiro; o SHA-1 e o SHA-256, vazios.
    let mut corpo = 0x4000_000Cu32.to_be_bytes().to_vec();
    corpo.extend_from_slice(&sessao_de_senha(&[]));
    corpo.extend_from_slice(&3u32.to_be_bytes());
    corpo.extend_from_slice(&[0x00, 0x04, 3, 0, 0, 0]);
    corpo.extend_from_slice(&[0x00, 0x0B, 3, 0, 0, 0]);
    corpo.extend_from_slice(&[0x00, 0x0C, 3, 0xFF, 0xFF, 0xFF]);
    let (rc, r) = mandar(&mut tpm, &a_mao(0x8002, CC_PCR_ALLOCATE, &corpo));
    assert_eq!(rc, 0, "PCR_Allocate");
    assert_eq!(r[4], 1, "allocationSuccess");
    tpm.reiniciar();

    let (mut a, c) = conectado(&mut tpm, None);
    let s = a
        .selar_medido(&mut tpm, &c, &prevista("v1"), &segredo(9), &mut DoSistema)
        .unwrap();
    assert!(matches!(
        a.estender_pcr(&mut tpm, FECHO, &sha(&[b"fecho"]), &mut DoSistema),
        Err(Erro::RespostaMalformada(_))
    ));
    assert!(matches!(
        a.ler_pcrs(&mut tpm, Selecao::nova(&[FECHO]).unwrap(), &mut DoSistema),
        Err(Erro::RespostaMalformada(_))
    ));
    // Nenhum selo do SHA-256 abre: o `PolicyPCR` filtra a seleção pelo que
    // está alocado e recusa — com o mesmo `TPM_RC_VALUE` de uma medição
    // diferente. O código é diagnóstico, e não diz qual dos dois.
    assert_eq!(
        a.abrir_medido(&mut tpm, &c, &prevista("v1"), &s, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(MEDICAO_DIFERENTE))
    );
    c.fechar(&mut tpm);
}

/// O TPM devolve até oito resumos por `TPM2_PCR_Read`: uma seleção maior a
/// âncora recusa, em vez de a ler em partes.
#[test]
fn leitura_de_mais_de_oito_pcrs_recusada() {
    let mut tpm = Swtpm::novo("oito");
    let (mut a, c) = conectado(&mut tpm, None);
    let oito = Selecao::nova(&[0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
    assert_eq!(
        a.ler_pcrs(&mut tpm, oito, &mut DoSistema)
            .unwrap()
            .selecao(),
        oito
    );
    let nove = Selecao::nova(&[0, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    assert!(matches!(
        a.ler_pcrs(&mut tpm, nove, &mut DoSistema),
        Err(Erro::RespostaMalformada(_))
    ));
    c.fechar(&mut tpm);
}
