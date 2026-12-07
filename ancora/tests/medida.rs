//! As políticas medidas da âncora contra um TPM de verdade (R13-BOOT, I1):
//! o `TPM2_PCR_Extend`, o `TPM2_PCR_Event` — o do fecho, que estende todo
//! banco alocado —, a leitura autenticada dos PCR, a política calculada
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
use sha2::{Digest, Sha256, Sha384, Sha512};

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
const CC_PCR_EVENT: u32 = 0x13C;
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

/// O PCR 23, o da suíte (R13-I4, I4.0): reiniciado e estendido como um
/// boot simulado, ele troca a medição dentro de um boot só. Um selo S1
/// preso a {23} abre na medição dele, não abre noutra, e volta a abrir
/// quando a simulação volta à dele. O PCR 8 não se reinicia da localidade 0.
#[test]
fn o_pcr_23_simula_boots_e_o_s1_segue_a_medicao() {
    const SIMULADO: u32 = 23;
    let mut tpm = Swtpm::novo("pcr23");
    let (mut a, c) = conectado(&mut tpm, None);
    let so_o_23 = Selecao::nova(&[SIMULADO]).unwrap();
    let simular = |tpm: &mut Swtpm, a: &mut Ancora, m: &[u8], cfg: &[u8]| {
        a.reiniciar_pcr(tpm, SIMULADO, &mut DoSistema).unwrap();
        a.registrar_evento_pcr(tpm, SIMULADO, m, &mut DoSistema)
            .unwrap();
        a.registrar_evento_pcr(tpm, SIMULADO, cfg, &mut DoSistema)
            .unwrap();
        a.ler_pcrs(tpm, so_o_23, &mut DoSistema).unwrap()
    };
    let esperada = |m: &[u8], cfg: &[u8]| {
        let v = medida::estendido(
            &medida::estendido(&[0; 32], &medida::resumo_do_evento(m)),
            &medida::resumo_do_evento(cfg),
        );
        Medicao::nova(so_o_23, &[v]).unwrap()
    };
    let mu_a = simular(&mut tpm, &mut a, b"evento M_a", b"evento C_a");
    assert_eq!(mu_a, esperada(b"evento M_a", b"evento C_a"));
    // O vetor calculado fora (o mesmo do caso de unidade).
    assert_eq!(
        mu_a.politica(),
        hex32("b17928965f3809795daea49ac5f1943865204801692ff3b8956215a51c996e65")
    );
    let selado = a
        .selar_medido(&mut tpm, &c, &mu_a, &segredo(23), &mut DoSistema)
        .unwrap();
    assert_eq!(
        a.abrir_medido(&mut tpm, &c, &mu_a, &selado, &mut DoSistema)
            .unwrap()
            .como_bytes(),
        &segredo(23)
    );
    // Outra configuração: a medição muda, e o selo não abre.
    let mu_b = simular(&mut tpm, &mut a, b"evento M_a", b"evento C_b");
    assert_ne!(mu_b, mu_a);
    assert_eq!(
        a.abrir_medido(&mut tpm, &c, &mu_a, &selado, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(MEDICAO_DIFERENTE))
    );
    // A ordem dos eventos também conta.
    let trocada = simular(&mut tpm, &mut a, b"evento C_a", b"evento M_a");
    assert_ne!(trocada, mu_a);
    assert_eq!(
        a.abrir_medido(&mut tpm, &c, &mu_a, &selado, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(MEDICAO_DIFERENTE))
    );
    // De volta à medição do selo: abre de novo, no mesmo boot.
    assert_eq!(
        simular(&mut tpm, &mut a, b"evento M_a", b"evento C_a"),
        mu_a
    );
    assert_eq!(
        a.abrir_medido(&mut tpm, &c, &mu_a, &selado, &mut DoSistema)
            .unwrap()
            .como_bytes(),
        &segredo(23)
    );
    // O PCR 8 não se reinicia da localidade 0: o TPM recusa, e ele fica.
    let so_o_8 = Selecao::nova(&[FECHO]).unwrap();
    a.estender_pcr(&mut tpm, FECHO, &sha(&[b"algo"]), &mut DoSistema)
        .unwrap();
    let antes = a.ler_pcrs(&mut tpm, so_o_8, &mut DoSistema).unwrap();
    assert!(matches!(
        a.reiniciar_pcr(&mut tpm, FECHO, &mut DoSistema),
        Err(Erro::Codigo(_))
    ));
    // O erro fechou a sessão; a âncora abre outra sozinha.
    assert_eq!(a.ler_pcrs(&mut tpm, so_o_8, &mut DoSistema).unwrap(), antes);
    c.fechar(&mut tpm);
}

fn hex32(s: &str) -> [u8; 32] {
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

/// O bloco privado do selo medido não passa em claro pelo barramento (A1):
/// volta cifrado do `TPM2_Create` e vai cifrado ao `TPM2_Load`, na selagem,
/// na conferência sem abrir e na abertura. O segredo também não.
#[test]
fn o_bloco_privado_do_selo_medido_nao_passa_pelo_barramento() {
    let mut tpm = Swtpm::novo("bloco");
    let mut t = Interposto::novo(&mut tpm);
    let (mut a, c) = conectado(&mut t, None);
    let m = medir(&mut t, &mut a, "v1", None);
    let selado = a
        .selar_medido(&mut t, &c, &m, &segredo(7), &mut DoSistema)
        .unwrap();
    a.conferir_selo_medido(&mut t, &c, &m, &selado, &mut DoSistema)
        .unwrap();
    let aberto = a
        .abrir_medido(&mut t, &c, &m, &selado, &mut DoSistema)
        .unwrap();
    assert_eq!(aberto.como_bytes(), &segredo(7));
    let codigos: Vec<u32> = t.trocas.iter().map(|(c, _)| codigo_do_comando(c)).collect();
    for esperado in [0x153, CC_LOAD, CC_UNSEAL] {
        assert!(
            codigos.contains(&esperado),
            "o comando {esperado:#x} nao passou"
        );
    }
    let privado = selado.privado();
    assert!(privado.len() >= 16);
    for (n, (c, r)) in t.trocas.iter().enumerate() {
        for b in [c, r] {
            assert!(
                !b.windows(16).any(|w| privado.windows(16).any(|p| p == w)),
                "o bloco privado passou em claro na troca {n}"
            );
            assert!(
                !b.windows(8).any(|w| segredo(7).windows(8).any(|p| p == w)),
                "o segredo passou em claro na troca {n}"
            );
        }
    }
    c.fechar(&mut t);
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

// ---------------------------------------------------------------------------
// O `TPM2_PCR_Event`: o fecho em todos os bancos
// ---------------------------------------------------------------------------

/// Os bancos do `swtpm`, pelo algoritmo.
const SHA1: u16 = 0x0004;
const SHA256: u16 = 0x000B;
const SHA384: u16 = 0x000C;
const SHA512: u16 = 0x000D;

/// O evento do fecho do kernel (`atualizacao::medicao::FECHO`), escrito
/// aqui à parte.
const EVENTO_DO_FECHO: &[u8] = b"Duke fecho v1";

/// `TPM2_PCR_Read` cru, sem sessão, de um PCR num banco qualquer — a âncora
/// só lê o SHA-256. `None` se o banco não está alocado: o TPM devolve a
/// seleção vazia e nenhum resumo.
fn ler_cru<T: Tpm>(tpm: &mut T, banco: u16, pcr: u32) -> Option<Vec<u8>> {
    let mut mascara = [0u8; 3];
    mascara[(pcr / 8) as usize] = 1 << (pcr % 8);
    let mut corpo = 1u32.to_be_bytes().to_vec();
    corpo.extend_from_slice(&banco.to_be_bytes());
    corpo.push(3);
    corpo.extend_from_slice(&mascara);
    let (rc, r) = mandar(tpm, &a_mao(0x8001, CC_PCR_READ, &corpo));
    assert_eq!(rc, 0, "PCR_Read cru");
    // updateCounter (4) | TPML_PCR_SELECTION (4 + 2 + 1 + 3) | TPML_DIGEST
    assert_eq!(&r[4..8], &1u32.to_be_bytes(), "uma selecao na resposta");
    let quantos = u32::from_be_bytes(r[14..18].try_into().unwrap());
    if quantos == 0 {
        assert_eq!(&r[11..14], &[0, 0, 0], "a selecao lida nao esta vazia");
        return None;
    }
    assert_eq!(quantos, 1);
    let n = u16::from_be_bytes(r[18..20].try_into().unwrap()) as usize;
    assert_eq!(r.len(), 20 + n);
    Some(r[20..].to_vec())
}

/// `E(antes, H(dado))` num banco de hash `H`.
fn estendido_em<D: Digest>(antes: &[u8], dado: &[u8]) -> Vec<u8> {
    let evento = D::digest(dado);
    let mut h = D::new();
    h.update(antes);
    h.update(&evento);
    h.finalize().to_vec()
}

/// O `TPM2_PCR_Event` estende **todo** banco alocado: o SHA-256 com o mesmo
/// valor do `TPM2_PCR_Extend(H(dado))`, e o SHA-1, o SHA-384 e o SHA-512
/// também — que o `TPM2_PCR_Extend` com o resumo SHA-256 só deixa como
/// estavam. O comando vai pela sessão, com o PCR como a entidade.
#[test]
fn o_evento_estende_todos_os_bancos() {
    let mut tpm = Swtpm::novo("evento");
    let (mut a, c) = conectado(&mut tpm, None);
    let m = medir(&mut tpm, &mut a, "v1", None);
    c.fechar(&mut tpm);
    for banco in [SHA1, SHA384, SHA512] {
        assert!(
            ler_cru(&mut tpm, banco, FECHO).is_some(),
            "o swtpm nao alocou o banco {banco:#06x}"
        );
    }

    // O extend, como era o fecho: só o SHA-256 anda.
    let antes384 = ler_cru(&mut tpm, SHA384, 9).unwrap();
    let antes1 = ler_cru(&mut tpm, SHA1, 9).unwrap();
    a.estender_pcr(&mut tpm, 9, &sha(&[EVENTO_DO_FECHO]), &mut DoSistema)
        .unwrap();
    assert_eq!(ler_cru(&mut tpm, SHA384, 9).unwrap(), antes384);
    assert_eq!(ler_cru(&mut tpm, SHA1, 9).unwrap(), antes1);

    // O evento: todos andam.
    let antes1 = ler_cru(&mut tpm, SHA1, FECHO).unwrap();
    let antes384 = ler_cru(&mut tpm, SHA384, FECHO).unwrap();
    let antes512 = ler_cru(&mut tpm, SHA512, FECHO).unwrap();
    let mut t = Interposto::novo(&mut tpm);
    a.registrar_evento_pcr(&mut t, FECHO, EVENTO_DO_FECHO, &mut DoSistema)
        .unwrap();
    let (comando, _) = t
        .trocas
        .iter()
        .find(|(c, _)| codigo_do_comando(c) == CC_PCR_EVENT)
        .expect("o PCR_Event foi ao TPM");
    assert_eq!(&comando[0..2], &[0x80, 0x02], "o PCR_Event vai pela sessao");
    assert_eq!(&comando[10..14], &FECHO.to_be_bytes(), "o PCR e a entidade");
    assert!(comando.ends_with(EVENTO_DO_FECHO));
    // E a leitura autenticada depois.
    assert_eq!(codigo_do_comando(&t.trocas.last().unwrap().0), CC_PCR_READ);
    drop(t);

    let lida = a
        .ler_pcrs(&mut tpm, Selecao::nova(&[FECHO]).unwrap(), &mut DoSistema)
        .unwrap();
    assert_eq!(
        lida.valor(FECHO).unwrap(),
        &medida::estendido(m.valor(FECHO).unwrap(), &sha(&[EVENTO_DO_FECHO]))
    );
    assert_eq!(
        lida.valor(FECHO).unwrap(),
        &medida::estendido(
            m.valor(FECHO).unwrap(),
            &medida::resumo_do_evento(EVENTO_DO_FECHO)
        )
    );
    assert_eq!(
        ler_cru(&mut tpm, SHA256, FECHO).unwrap(),
        lida.valor(FECHO).unwrap()
    );
    assert_eq!(
        ler_cru(&mut tpm, SHA384, FECHO).unwrap(),
        estendido_em::<Sha384>(&antes384, EVENTO_DO_FECHO)
    );
    assert_eq!(
        ler_cru(&mut tpm, SHA512, FECHO).unwrap(),
        estendido_em::<Sha512>(&antes512, EVENTO_DO_FECHO)
    );
    let depois1 = ler_cru(&mut tpm, SHA1, FECHO).unwrap();
    assert_eq!(depois1.len(), 20);
    assert_ne!(depois1, antes1, "o banco SHA-1 nao andou");
}

/// Os bancos da resposta de um `TPM2_PCR_Event`, lidos e escritos de novo
/// com o tamanho dos parâmetros acertado: para o interposto mexer na lista
/// sem quebrar o formato do quadro.
fn mexer_na_lista(r: &mut Vec<u8>, f: impl FnOnce(&mut Vec<(u16, Vec<u8>)>)) {
    let tam = u32::from_be_bytes(r[10..14].try_into().unwrap()) as usize;
    let p = &r[14..14 + tam];
    let quantos = u32::from_be_bytes(p[..4].try_into().unwrap());
    let mut bancos = Vec::new();
    let mut i = 4;
    for _ in 0..quantos {
        let alg = u16::from_be_bytes(p[i..i + 2].try_into().unwrap());
        let n = match alg {
            SHA1 => 20,
            SHA256 => 32,
            SHA384 => 48,
            SHA512 => 64,
            _ => panic!("banco inesperado {alg:#06x}"),
        };
        bancos.push((alg, p[i + 2..i + 2 + n].to_vec()));
        i += 2 + n;
    }
    assert_eq!(i, tam);
    f(&mut bancos);
    let mut novo = (bancos.len() as u32).to_be_bytes().to_vec();
    for (alg, d) in &bancos {
        novo.extend_from_slice(&alg.to_be_bytes());
        novo.extend_from_slice(d);
    }
    let sessao = r[14 + tam..].to_vec();
    let mut q = r[..10].to_vec();
    q.extend_from_slice(&(novo.len() as u32).to_be_bytes());
    q.extend_from_slice(&novo);
    q.extend_from_slice(&sessao);
    let n = q.len() as u32;
    q[2..6].copy_from_slice(&n.to_be_bytes());
    *r = q;
}

/// A resposta do `TPM2_PCR_Event` vem autenticada: um resumo trocado, a
/// lista truncada, sem o SHA-256 ou com ele repetido, e a resposta de um
/// evento anterior repetida — nenhuma passa. As formas da lista que o HMAC
/// não deixa chegar até a conferência dela têm os casos de unidade em
/// `ancora::medida`.
#[test]
fn a_resposta_do_evento_e_autenticada() {
    let mut tpm = Swtpm::novo("evento-adulterado");
    let (mut a, c) = conectado(&mut tpm, None);
    medir(&mut tpm, &mut a, "v1", None);
    c.fechar(&mut tpm);
    let mut t = Interposto::novo(&mut tpm);
    a.registrar_evento_pcr(&mut t, 9, b"um", &mut DoSistema)
        .unwrap();

    type Mexida = fn(&mut Vec<(u16, Vec<u8>)>);
    let mexidas: [(&str, Mexida); 5] = [
        ("um resumo SHA-256 trocado", |l| {
            let i = l.iter().position(|b| b.0 == SHA256).unwrap();
            l[i].1[0] ^= 1;
        }),
        ("um resumo SHA-384 trocado", |l| {
            let i = l.iter().position(|b| b.0 == SHA384).unwrap();
            l[i].1[47] ^= 1;
        }),
        ("a lista truncada", |l| {
            l.pop();
        }),
        ("sem o SHA-256", |l| l.retain(|b| b.0 != SHA256)),
        ("o SHA-256 repetido", |l| {
            let s = l.iter().find(|b| b.0 == SHA256).unwrap().clone();
            l.push(s);
        }),
    ];
    for (caso, mexida) in mexidas {
        let antes = ler_cru(t.tpm, SHA256, 9).unwrap();
        t.mexer = Some(Box::new(move |c, r, _| {
            if codigo_do_comando(c) == CC_PCR_EVENT {
                mexer_na_lista(r, mexida);
            }
        }));
        assert_eq!(
            a.registrar_evento_pcr(&mut t, 9, b"dois", &mut DoSistema),
            Err(Erro::RespostaNaoAutenticada),
            "{caso}"
        );
        // O TPM estendeu — a resposta é que não vale: a falha do fecho é
        // de quem chama.
        t.mexer = None;
        assert_ne!(ler_cru(t.tpm, SHA256, 9).unwrap(), antes, "{caso}");
    }

    // A resposta de sucesso de um evento anterior, repetida.
    t.mexer = Some(Box::new(|c, r, antes| {
        if codigo_do_comando(c) == CC_PCR_EVENT {
            let velha = antes
                .iter()
                .rfind(|(c, _)| codigo_do_comando(c) == CC_PCR_EVENT)
                .unwrap();
            *r = velha.1.clone();
        }
    }));
    assert_eq!(
        a.registrar_evento_pcr(&mut t, FECHO, EVENTO_DO_FECHO, &mut DoSistema),
        Err(Erro::RespostaNaoAutenticada)
    );
    // Sem o interposto, o evento passa de novo — por uma sessão nova.
    t.mexer = None;
    a.registrar_evento_pcr(&mut t, FECHO, EVENTO_DO_FECHO, &mut DoSistema)
        .unwrap();
}

/// O que não pode ir ao TPM é recusado antes dele: o evento vazio, o maior
/// que o `TPM2B_EVENT`, o que não cabe no quadro, e o PCR fora dos 24. O
/// maior evento que cabe vai, e estende o SHA-256 com o resumo dele.
#[test]
fn o_evento_fora_dos_limites_nao_vai_ao_tpm() {
    let mut tpm = Swtpm::novo("evento-limites");
    let (mut a, c) = conectado(&mut tpm, None);
    c.fechar(&mut tpm);
    let mut t = Interposto::novo(&mut tpm);
    let grande = vec![0x5Au8; medida::MAIOR_EVENTO + 1];
    let recusados: [(u32, &[u8]); 6] = [
        (9, &[]),
        (9, &grande),
        (9, &grande[..medida::MAIOR_EVENTO]),
        (9, &grande[..medida::MAIOR_EVENTO_NO_QUADRO + 1]),
        (24, b"um"),
        (0x4000_0007, b"um"),
    ];
    for (pcr, dado) in recusados {
        assert!(
            matches!(
                a.registrar_evento_pcr(&mut t, pcr, dado, &mut DoSistema),
                Err(Erro::RespostaMalformada(_))
            ),
            "PCR {pcr}, {} bytes",
            dado.len()
        );
        assert!(
            t.trocas.is_empty(),
            "PCR {pcr}, {} bytes: foi ao TPM",
            dado.len()
        );
    }

    let maior = &grande[..medida::MAIOR_EVENTO_NO_QUADRO];
    let antes = a
        .ler_pcrs(&mut t, Selecao::nova(&[9]).unwrap(), &mut DoSistema)
        .unwrap();
    a.registrar_evento_pcr(&mut t, 9, maior, &mut DoSistema)
        .unwrap();
    let depois = a
        .ler_pcrs(&mut t, Selecao::nova(&[9]).unwrap(), &mut DoSistema)
        .unwrap();
    assert_eq!(
        depois.valor(9).unwrap(),
        &medida::estendido(antes.valor(9).unwrap(), &sha(&[maior]))
    );
    let (comando, _) = t
        .trocas
        .iter()
        .find(|(c, _)| codigo_do_comando(c) == CC_PCR_EVENT)
        .unwrap();
    assert_eq!(comando.len(), MAIOR_QUADRO, "o maior evento enche o quadro");
}
