//! Os selos em dois estágios contra um TPM de verdade (R13-BOOT, a C-2
//! (b'), I4.2): o S1 — a senha `P` do índice de geração presa à medição —,
//! o S2 — a identidade presa à medição e à geração —, a área v2 com as
//! cópias unidas, e a ordem das candidatas — ver `ancora::estagios` e
//! `ancora::area`.
//!
//! Cada recusa se prova pelo efeito: o erro que o TPM dá, e a identidade que
//! não sai. Sem firmware, os PCR do `swtpm` começam zerados; os casos fazem o
//! papel dele e do iniciador, estendendo cada PCR da seleção {0, 2, 4, 7, 8}
//! com um evento próprio.
//!
//! A derivação de `P` a partir da identidade, e a pública da identidade, são
//! do kernel (HKDF e X25519); aqui fazem o papel delas dois resumos — o que
//! importa nos casos é que `P` e a pública **dependem** da identidade, e que
//! a conferência os compara.
//!
//! Precisa do `swtpm` no `PATH`. Sem ele o teste **falha**, e não pula.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use ancora::area::{self, Area, Entrada, FalhaDasCandidatas, Leitura, RecusaDasCandidatas, Tipo};
use ancora::cofre::{Cofre, Geracao};
use ancora::estagios::{politica_s1, politica_s2};
use ancora::medida::{self, Medicao, SeladoMedido, Selecao};
use ancora::{Ancora, Erro, MAIOR_QUADRO, Sorteio, Tpm, codigo};
use sha2::{Digest, Sha256};

const INDICE: u32 = 0x0180_D0E0;
const SENHA: [u8; 32] = [0x3C; 32];
/// O índice de geração do ICP-5, o mesmo número da persistência.
const GERACAO: u32 = 0x0180_D0E2;

/// A seleção dos selos: {0, 2, 4, 7} e o 8, o do fecho.
const SELECAO: [u32; 5] = [0, 2, 4, 7, 8];
const FECHO: u32 = 8;

/// `TPM_RC_VALUE` no primeiro parâmetro do `TPM2_PolicyPCR`.
const MEDICAO_DIFERENTE: u32 = 0x1C4;
/// `TPM_RC_POLICY`: o `TPM2_PolicyNV` com o valor que o contador não tem.
const POLITICA_RECUSADA: u32 = 0x126;
/// `TPM_RC_INTEGRITY` no primeiro parâmetro do `TPM2_Load`.
const INTEGRIDADE: u32 = 0x1DF;
/// `TPM_RC_BAD_AUTH` na primeira sessão: a senha errada de uma entidade
/// `noDA` — o `TPM_RC_AUTH_FAIL` (0x98E) seria a que conta para o bloqueio.
const SENHA_ERRADA: u32 = 0x9A2;
/// `TPM_PT_LOCKOUT_COUNTER`: quantas autorizações erradas contaram.
const CONTADOR_DO_BLOQUEIO: u32 = 0x20E;

const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15E;
const CC_POLICY_NV: u32 = 0x149;
const CC_POLICY_PCR: u32 = 0x17F;
const CC_START_AUTH_SESSION: u32 = 0x176;
const CC_POLICY_COMMAND_CODE: u32 = 0x16C;
const CC_NV_CHANGE_AUTH: u32 = 0x13B;
const CC_NV_READ: u32 = 0x14E;
const CC_GET_CAPABILITY: u32 = 0x17A;
const SE_POLICY: u8 = 0x01;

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
        let dir = std::env::temp_dir().join(format!("e2-{nome}-{}", std::process::id()));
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

/// A identidade dos casos, e o que o kernel deriva dela.
fn identidade(semeadura: u8) -> [u8; 32] {
    core::array::from_fn(|i| semeadura.wrapping_mul(31).wrapping_add(i as u8 * 7 + 1))
}

/// O papel do HKDF do kernel: a senha `P` do índice de geração, da identidade.
fn senha_de(i: &[u8; 32]) -> [u8; 32] {
    sha(&[b"senha da geracao ", i])
}

/// O papel do X25519: a pública da identidade.
fn publica_de(i: &[u8; 32]) -> [u8; 32] {
    sha(&[b"publica ", i])
}

/// A âncora conectada e o primário criado, num TPM recém-iniciado.
fn conectado<T: Tpm>(tpm: &mut T, ek: Option<&[u8; 64]>) -> (Ancora, Cofre) {
    let mut a = Ancora::conectar(tpm, INDICE, SENHA, ek).unwrap();
    let c = a.abrir_cofre(tpm, &[], &mut DoSistema).unwrap();
    (a, c)
}

/// O nascimento, no que toca à âncora: o índice de geração definido com a
/// `P` da identidade e avançado uma vez. Devolve o índice e a geração `k`.
fn nascido<T: Tpm>(tpm: &mut T, a: &mut Ancora, i: &[u8; 32]) -> (Geracao, u64) {
    let mut g = Geracao::nova(GERACAO, senha_de(i));
    assert!(!a.geracao_existe(tpm, &mut g).unwrap());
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

fn selecao() -> Selecao {
    Selecao::nova(&SELECAO).unwrap()
}

/// O boot até antes do fecho, com a versão `versao`: cada PCR da seleção
/// estendido uma vez. Devolve a medição prevista em software.
fn medir<T: Tpm>(tpm: &mut T, a: &mut Ancora, versao: &str) -> Medicao {
    for pcr in SELECAO {
        a.estender_pcr(tpm, pcr, &evento(pcr, versao), &mut DoSistema)
            .unwrap();
    }
    prevista(versao)
}

fn prevista(versao: &str) -> Medicao {
    let valores: Vec<[u8; 32]> = SELECAO
        .iter()
        .map(|&p| medida::estendido(&[0; 32], &evento(p, versao)))
        .collect();
    Medicao::nova(selecao(), &valores).unwrap()
}

/// Uma propriedade do TPM, por `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)`.
fn propriedade<T: Tpm>(tpm: &mut T, prop: u32) -> u32 {
    let mut corpo = Vec::new();
    corpo.extend_from_slice(&6u32.to_be_bytes());
    corpo.extend_from_slice(&prop.to_be_bytes());
    corpo.extend_from_slice(&1u32.to_be_bytes());
    let (rc, r) = mandar(tpm, &a_mao(0x8001, CC_GET_CAPABILITY, &corpo));
    assert_eq!(rc, 0);
    assert_eq!(u32::from_be_bytes(r[9..13].try_into().unwrap()), prop);
    u32::from_be_bytes(r[13..17].try_into().unwrap())
}

/// O selado com outra política escrita ao lado — o que um disco mexido
/// guardaria.
fn com_politica(s: &SeladoMedido, politica: &[u8; 32]) -> SeladoMedido {
    SeladoMedido::de_partes(politica, s.unico(), s.privado()).unwrap()
}

/// O que o boot da I4.3 fará, com o TPM, sobre a ordem pura das candidatas:
/// o S1 abre e a senha lê o índice; o S2 abre com ela e a identidade confere
/// com a pública da área e com a senha. Devolve a identidade e o número da
/// entrada do S2 que abriu (a ordem da união), e os descartes.
fn abrir_pela_area<T: Tpm>(
    tpm: &mut T,
    a: &mut Ancora,
    c: &Cofre,
    m: &Medicao,
    uniao: &area::Uniao,
) -> Result<area::Aberta<([u8; 32], usize)>, FalhaDasCandidatas<Erro>> {
    let d2 = politica_s1(m).unwrap();
    let posicoes: Vec<&Entrada> = uniao.entradas().collect();
    let a = std::cell::RefCell::new(a);
    let tpm = std::cell::RefCell::new(tpm);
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
            // As duas conferências: a pública da área, e a senha que a
            // identidade dá é a do S1 que abriu.
            if publica_de(&i) != *uniao.publica || !g.tem_a_senha(&senha_de(&i)) {
                return Ok(None);
            }
            let n = posicoes.iter().position(|e| std::ptr::eq(*e, s2)).unwrap();
            Ok(Some((i, n)))
        },
    )
}

/// Uma área com estas entradas, e a pública da identidade `i`.
fn area_com(ek: &[u8; 64], i: &[u8; 32], sequencia: u32, entradas: &[Entrada]) -> Area {
    let mut x = Area::nova(sequencia, *ek, publica_de(i));
    for e in entradas {
        x.incluir(e.clone()).unwrap();
    }
    x
}

fn lida(x: &Area) -> Leitura {
    area::ler(&x.em_bytes())
}

// ---------------------------------------------------------------------------
// Os casos
// ---------------------------------------------------------------------------

/// O S1 guarda `P` e abre só na medição: na mesma medição, depois de um boot,
/// e depois do avanço do índice — ele não leva o `PolicyNV`, e não morre com
/// a geração. Com qualquer PCR da seleção trocado, o TPM recusa no
/// `PolicyPCR`, e nenhuma senha sai.
#[test]
fn o_s1_abre_so_na_medicao() {
    let mut tpm = Swtpm::novo("s1");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(1);
    let (g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s1 = a.selar_s1(&mut tpm, &c, &m, &g, &mut DoSistema).unwrap();
    assert_eq!(s1.politica(), &m.politica(), "o S1 e a politica da I1");
    let mut aberta = a
        .abrir_s1(&mut tpm, &c, &m, &s1, GERACAO, &mut DoSistema)
        .unwrap();
    // A senha que saiu lê o índice: é a P.
    assert_eq!(
        a.ler_geracao(&mut tpm, &mut aberta, &mut DoSistema)
            .unwrap(),
        k
    );
    drop(c);

    // O boot seguinte, com o índice avançado: o S1 abre igual.
    tpm.reiniciar();
    let (mut a, c) = conectado(&mut tpm, Some(&ek));
    let mut g = Geracao::nova(GERACAO, senha_de(&i));
    assert_eq!(
        a.avancar_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap(),
        k + 1
    );
    assert_eq!(medir(&mut tpm, &mut a, "v1"), m);
    let mut aberta = a
        .abrir_s1(&mut tpm, &c, &m, &s1, GERACAO, &mut DoSistema)
        .unwrap();
    assert_eq!(
        a.ler_geracao(&mut tpm, &mut aberta, &mut DoSistema)
            .unwrap(),
        k + 1
    );
    drop(c);

    // Outra versão: o PCR do fecho com outro M.
    tpm.reiniciar();
    let (mut a, c) = conectado(&mut tpm, Some(&ek));
    let outra = medir(&mut tpm, &mut a, "v2");
    assert_ne!(outra, m);
    assert_eq!(
        a.abrir_s1(&mut tpm, &c, &m, &s1, GERACAO, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(MEDICAO_DIFERENTE))
    );
    // E com a medição de agora: o S1 não é dela, recusado antes do TPM.
    assert_eq!(
        a.abrir_s1(&mut tpm, &c, &outra, &s1, GERACAO, &mut DoSistema)
            .err(),
        Some(Erro::SeladoEstranho)
    );
    // E a política de agora escrita ao lado: o TPM2_Load não carrega.
    assert_eq!(
        a.abrir_s1(
            &mut tpm,
            &c,
            &outra,
            &com_politica(&s1, &politica_s1(&outra).unwrap()),
            GERACAO,
            &mut DoSistema
        )
        .err(),
        Some(Erro::Codigo(INTEGRIDADE))
    );
    c.fechar(&mut tpm);
}

/// O S2 abre na medição e na geração, com a `P` certa, e recusa com o índice
/// avançado: o `PolicyNV` igual morre com o avanço, e nenhuma identidade sai.
#[test]
fn o_s2_recusa_com_o_indice_avancado() {
    let mut tpm = Swtpm::novo("s2-avancado");
    let (mut a, c) = conectado(&mut tpm, None);
    let i = identidade(2);
    let (mut g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    assert_eq!(s2.politica(), &politica_s2(&m, GERACAO, k).unwrap());
    let aberta = a
        .abrir_s2(&mut tpm, &c, &m, &mut g, k, &s2, &mut DoSistema)
        .unwrap();
    assert_eq!(aberta.como_bytes(), &i);
    assert_eq!(
        a.avancar_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap(),
        k + 1
    );
    for _ in 0..2 {
        assert_eq!(
            a.abrir_s2(&mut tpm, &c, &m, &mut g, k, &s2, &mut DoSistema)
                .err(),
            Some(Erro::Codigo(POLITICA_RECUSADA))
        );
    }
    c.fechar(&mut tpm);
}

/// Outro `k` escrito ao lado do S2 não abre: com a política velha, a área
/// mente e a âncora recusa antes do TPM; com a política de `k+1` escrita
/// junto, a parte pública refeita não é a do bloco privado, e o
/// `TPM2_Load` não carrega — mesmo com o índice em `k+1`.
#[test]
fn o_s2_recusa_com_outro_k_ao_lado() {
    let mut tpm = Swtpm::novo("s2-outro-k");
    let (mut a, c) = conectado(&mut tpm, None);
    let i = identidade(3);
    let (mut g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    a.avancar_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap();
    assert_eq!(
        a.abrir_s2(&mut tpm, &c, &m, &mut g, k + 1, &s2, &mut DoSistema)
            .err(),
        Some(Erro::SeladoEstranho)
    );
    let mexido = com_politica(&s2, &politica_s2(&m, GERACAO, k + 1).unwrap());
    assert_eq!(
        a.abrir_s2(&mut tpm, &c, &m, &mut g, k + 1, &mexido, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(INTEGRIDADE))
    );
    c.fechar(&mut tpm);
}

/// O S2 recusa com outra medição: com qualquer PCR da seleção trocado, o
/// TPM recusa no `PolicyPCR`, mesmo com a `P` certa e o índice na geração.
/// A `P`, sozinha, não abre a identidade fora da medição.
#[test]
fn o_s2_recusa_com_outra_medicao() {
    let mut tpm = Swtpm::novo("s2-medicao");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(4);
    let (_, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    drop(c);
    for versao in ["v2", "v1-de-outra-configuracao"] {
        tpm.reiniciar();
        let (mut a, c) = conectado(&mut tpm, Some(&ek));
        let mut g = Geracao::nova(GERACAO, senha_de(&i));
        let agora = medir(&mut tpm, &mut a, versao);
        assert_ne!(agora, m);
        assert_eq!(
            a.abrir_s2(&mut tpm, &c, &m, &mut g, k, &s2, &mut DoSistema)
                .err(),
            Some(Erro::Codigo(MEDICAO_DIFERENTE)),
            "{versao}"
        );
        assert_eq!(
            a.abrir_s2(&mut tpm, &c, &agora, &mut g, k, &s2, &mut DoSistema)
                .err(),
            Some(Erro::SeladoEstranho)
        );
        let mexido = com_politica(&s2, &politica_s2(&agora, GERACAO, k).unwrap());
        assert_eq!(
            a.abrir_s2(&mut tpm, &c, &agora, &mut g, k, &mexido, &mut DoSistema)
                .err(),
            Some(Erro::Codigo(INTEGRIDADE))
        );
        // A P é a certa: ela lê o índice.
        assert_eq!(a.ler_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap(), k);
        c.fechar(&mut tpm);
    }
}

/// Com uma `P` errada o S2 não abre — `TPM_RC_BAD_AUTH`, e não o
/// `TPM_RC_AUTH_FAIL` — e as tentativas não contam para o bloqueio do TPM
/// (`NO_DA`). A `P` certa abre depois delas.
#[test]
fn o_s2_recusa_a_senha_errada_sem_bloqueio() {
    let mut tpm = Swtpm::novo("s2-senha");
    let (mut a, c) = conectado(&mut tpm, None);
    let i = identidade(5);
    let (mut g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    let antes = propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO);
    let mut errada = Geracao::nova(GERACAO, senha_de(&identidade(6)));
    for _ in 0..5 {
        assert_eq!(
            a.abrir_s2(&mut tpm, &c, &m, &mut errada, k, &s2, &mut DoSistema)
                .err(),
            Some(Erro::Codigo(SENHA_ERRADA))
        );
    }
    assert_eq!(propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO), antes);
    assert_eq!(SENHA_ERRADA, codigo::SENHA_ERRADA);
    let aberta = a
        .abrir_s2(&mut tpm, &c, &m, &mut g, k, &s2, &mut DoSistema)
        .unwrap();
    assert_eq!(aberta.como_bytes(), &i);
    c.fechar(&mut tpm);
}

/// O `TPM2_NV_ChangeAuth` no índice de geração é recusado: o papel ADMIN de
/// um índice de NV só se autoriza por uma sessão de política, e a política
/// do índice é vazia — nenhuma sessão a satisfaz. Nem pela política, nem pela
/// senha `P`. A senha continua a de antes, e a nova não lê nada.
#[test]
fn o_indice_nao_troca_de_senha() {
    let mut tpm = Swtpm::novo("change-auth");
    let (mut a, c) = conectado(&mut tpm, None);
    let i = identidade(7);
    let (mut g, k) = nascido(&mut tpm, &mut a, &i);
    let nova = [0x77u8; 32];
    let pedido = |area: &[u8]| {
        let mut corpo = Vec::new();
        corpo.extend_from_slice(&GERACAO.to_be_bytes());
        corpo.extend_from_slice(area);
        tpm2b(&mut corpo, &nova);
        a_mao(0x8002, CC_NV_CHANGE_AUTH, &corpo)
    };
    // Pela política: uma sessão restrita ao NV_ChangeAuth, que a política
    // vazia do índice não aceita.
    let s = sessao(&mut tpm, SE_POLICY);
    let (rc, _) = mandar(
        &mut tpm,
        &a_mao(
            0x8001,
            CC_POLICY_COMMAND_CODE,
            &[s.to_be_bytes(), CC_NV_CHANGE_AUTH.to_be_bytes()].concat(),
        ),
    );
    assert_eq!(rc, 0, "PolicyCommandCode");
    let (pela_politica, _) = mandar(&mut tpm, &pedido(&sessao_de_politica(s)));
    esquecer(&mut tpm, s);
    // Pela senha P, numa sessão de senha: o papel ADMIN não aceita senha.
    let (pela_senha, _) = mandar(&mut tpm, &pedido(&sessao_de_senha(&senha_de(&i))));
    // `TPM_RC_AUTH_UNAVAILABLE`: a política do índice é vazia, e nenhuma
    // sessão a satisfaz; `TPM_RC_AUTH_TYPE`: o papel ADMIN não aceita senha.
    // Conferidos contra o `swtpm`.
    assert_eq!(pela_politica, 0x12F, "o NV_ChangeAuth pela politica");
    assert_eq!(pela_senha, 0x124, "o NV_ChangeAuth pela senha");
    // O efeito: a P de antes lê o índice, e a nova não.
    assert_eq!(a.ler_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap(), k);
    let mut com_a_nova = Geracao::nova(GERACAO, nova);
    assert_eq!(
        a.ler_geracao(&mut tpm, &mut com_a_nova, &mut DoSistema)
            .err(),
        Some(Erro::Codigo(SENHA_ERRADA))
    );
    // Pela leitura crua com a senha nova, numa sessão de senha: recusada.
    let mut corpo = Vec::new();
    corpo.extend_from_slice(&GERACAO.to_be_bytes());
    corpo.extend_from_slice(&GERACAO.to_be_bytes());
    corpo.extend_from_slice(&sessao_de_senha(&nova));
    corpo.extend_from_slice(&8u16.to_be_bytes());
    corpo.extend_from_slice(&0u16.to_be_bytes());
    assert_ne!(mandar(&mut tpm, &a_mao(0x8002, CC_NV_READ, &corpo)).0, 0);
    c.fechar(&mut tpm);
}

/// A transcrição (A1): nem `P`, nem a identidade, nem o bloco privado de
/// cada selado aparecem em claro no barramento — em `selar` e em `abrir`, nos
/// dois estágios. O segredo e o `outPrivate` voltam cifrados do
/// `TPM2_Create`, o `inPrivate` vai cifrado ao `TPM2_Load`, a `P` autoriza o
/// `PolicyNV` só pelo HMAC da sessão salgada, e a identidade volta cifrada do
/// `TPM2_Unseal`.
#[test]
fn a_transcricao_nao_traz_p_i_nem_os_blocos() {
    let mut tpm = Swtpm::novo("transcricao");
    let mut t = Interposto::novo(&mut tpm);
    let (mut a, c) = conectado(&mut t, None);
    let i = identidade(8);
    let p = senha_de(&i);
    let (mut g, k) = nascido(&mut t, &mut a, &i);
    let m = medir(&mut t, &mut a, "v1");
    let s1 = a.selar_s1(&mut t, &c, &m, &g, &mut DoSistema).unwrap();
    let s2 = a
        .selar_s2(&mut t, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    let mut aberta = a
        .abrir_s1(&mut t, &c, &m, &s1, GERACAO, &mut DoSistema)
        .unwrap();
    assert_eq!(
        a.ler_geracao(&mut t, &mut aberta, &mut DoSistema).unwrap(),
        k
    );
    let identidade_aberta = a
        .abrir_s2(&mut t, &c, &m, &mut aberta, k, &s2, &mut DoSistema)
        .unwrap();
    assert_eq!(identidade_aberta.como_bytes(), &i);
    // As sementes do ICP-5 pelo mesmo caminho: uma selada e aberta.
    let semente = identidade(9);
    let selada = a
        .selar(&mut t, &c, &g, k, &semente, &mut DoSistema)
        .unwrap();
    let mut c = c;
    assert_eq!(
        a.abrir(&mut t, &mut c, &mut g, &selada, &mut DoSistema)
            .unwrap()
            .como_bytes(),
        &semente
    );
    let codigos: Vec<u32> = t.trocas.iter().map(|(c, _)| codigo_do_comando(c)).collect();
    for esperado in [CC_CREATE, CC_LOAD, CC_POLICY_PCR, CC_POLICY_NV, CC_UNSEAL] {
        assert!(
            codigos.contains(&esperado),
            "o comando {esperado:#x} nao passou"
        );
    }
    let blocos = [
        ("o S1", s1.privado()),
        ("o S2", s2.privado()),
        ("uma semente", selada.privado()),
    ];
    for (n, (cmd, resp)) in t.trocas.iter().enumerate() {
        for b in [cmd, resp] {
            for (de_que, privado) in blocos {
                assert!(privado.len() >= 16);
                assert!(
                    !b.windows(16).any(|w| privado.windows(16).any(|p| p == w)),
                    "o bloco privado de {de_que} passou em claro na troca {n}"
                );
            }
            for (de_que, segredo) in [("P", &p), ("I", &i), ("a semente", &semente)] {
                assert!(
                    !b.windows(8).any(|w| segredo.windows(8).any(|s| s == w)),
                    "{de_que} passou em claro na troca {n}"
                );
            }
        }
    }
    c.fechar(&mut t);
}

/// O bloco de uma semente do ICP-5, tirado do journal, abre com `P` e com os
/// PCR fora da medição: a política das sementes é só o `PolicyNV`
/// autorizado por `P`, sem PCR. O caso documenta que `P` basta para isso —
/// e `P` sai de qualquer versão velha que teve S1 (o resíduo da (b')). O que
/// guarda as sementes é o bloco não vazar: cifrado com a identidade no
/// journal, e cifrado pela sessão salgada no barramento — a transcrição
/// acima é a garantia.
#[test]
fn com_p_o_bloco_de_uma_semente_abre_fora_da_medicao() {
    let mut tpm = Swtpm::novo("semente-com-p");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(10);
    let (g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let semente = identidade(11);
    let do_journal = a
        .selar(&mut tpm, &c, &g, k, &semente, &mut DoSistema)
        .unwrap();
    drop(c);
    tpm.reiniciar();
    let (mut a, mut c) = conectado(&mut tpm, Some(&ek));
    let outra = medir(&mut tpm, &mut a, "versao-velha-explorada");
    assert_ne!(outra, m);
    let mut so_p = Geracao::nova(GERACAO, senha_de(&i));
    assert_eq!(
        a.abrir(&mut tpm, &mut c, &mut so_p, &do_journal, &mut DoSistema)
            .unwrap()
            .como_bytes(),
        &semente
    );
    c.fechar(&mut tpm);
}

/// A candidata forjada posta na frente — um S1 com outra senha `P'`, um S2
/// com outra identidade `I'` e a política verdadeira — não esconde a
/// verdadeira: o S1 forjado abre, e a `P'` não lê o índice (sem bloqueio); o
/// S2 forjado abre com a `P` verdadeira, e `I'` não confere. A verdadeira
/// abre, e os descartes são contados. Só com as forjadas, a recusa vem
/// depois de todas.
#[test]
fn a_candidata_forjada_na_frente_nao_esconde_a_verdadeira() {
    let mut tpm = Swtpm::novo("forjada");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(12);
    let (g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let forjada = identidade(13);
    let p_forjada = Geracao::nova(GERACAO, senha_de(&forjada));
    let s1_forjado = a
        .selar_s1(&mut tpm, &c, &m, &p_forjada, &mut DoSistema)
        .unwrap();
    let s2_forjado = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &forjada, &mut DoSistema)
        .unwrap();
    let s1 = a.selar_s1(&mut tpm, &c, &m, &g, &mut DoSistema).unwrap();
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    let antes = propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO);
    let x = area_com(
        &ek,
        &i,
        1,
        &[
            Entrada::s1(s1_forjado.clone()),
            Entrada::s2(k, s2_forjado.clone()),
            Entrada::s1(s1.clone()),
            Entrada::s2(k, s2.clone()),
        ],
    );
    let copias = [lida(&x), Leitura::Vazia];
    assert_eq!(
        area::decidir(&copias, true, Some(true)),
        area::Decisao::Abrir { reparar: true }
    );
    let u = area::unir(&copias).unwrap();
    let aberta = abrir_pela_area(&mut tpm, &mut a, &c, &m, &u).unwrap();
    assert_eq!(aberta.identidade, (i, 3));
    assert_eq!((aberta.s1_descartados, aberta.s2_descartados), (1, 1));
    assert_eq!(propriedade(&mut tpm, CONTADOR_DO_BLOQUEIO), antes);

    // Só as forjadas: nenhuma abre, e a recusa diz por quê.
    let so_s1_forjado = area_com(
        &ek,
        &i,
        2,
        &[Entrada::s1(s1_forjado), Entrada::s2(k, s2.clone())],
    );
    let copias = [lida(&so_s1_forjado), Leitura::Vazia];
    let u = area::unir(&copias).unwrap();
    assert_eq!(
        abrir_pela_area(&mut tpm, &mut a, &c, &m, &u).err(),
        Some(FalhaDasCandidatas::Recusa(RecusaDasCandidatas::NenhumS1 {
            s1_descartados: 1
        }))
    );
    let so_s2_forjado = area_com(&ek, &i, 3, &[Entrada::s1(s1), Entrada::s2(k, s2_forjado)]);
    let copias = [lida(&so_s2_forjado), Leitura::Vazia];
    let u = area::unir(&copias).unwrap();
    assert_eq!(
        abrir_pela_area(&mut tpm, &mut a, &c, &m, &u).err(),
        Some(FalhaDasCandidatas::Recusa(RecusaDasCandidatas::NenhumS2 {
            s1_abertos: 1,
            s1_descartados: 0,
            s2_descartados: 1
        }))
    );
    c.fechar(&mut tpm);
}

/// As cópias unidas, no meio de uma gravação: a cópia nova já tem o S2 de
/// `k+1`, a velha não, e o índice já avançou. A união acha o S2 que abre na
/// cópia nova, posta em segundo. Duas cópias de outra EK são recusa, e uma
/// área `DUKEIDT1` também.
#[test]
fn as_copias_unidas_abrem_no_meio_da_gravacao() {
    let mut tpm = Swtpm::novo("unidas");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(14);
    let (mut g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s1 = a.selar_s1(&mut tpm, &c, &m, &g, &mut DoSistema).unwrap();
    let s2_k = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    let s2_k1 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k + 1, &i, &mut DoSistema)
        .unwrap();
    let velha = area_com(
        &ek,
        &i,
        1,
        &[Entrada::s1(s1.clone()), Entrada::s2(k, s2_k.clone())],
    );
    let nova = area_com(
        &ek,
        &i,
        2,
        &[
            Entrada::s1(s1),
            Entrada::s2(k, s2_k),
            Entrada::s2(k + 1, s2_k1),
        ],
    );
    a.avancar_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap();
    let copias = [lida(&velha), lida(&nova)];
    assert_eq!(
        area::decidir(&copias, true, Some(true)),
        area::Decisao::Abrir { reparar: true }
    );
    let u = area::unir(&copias).unwrap();
    assert_eq!(u.entradas().count(), 3, "as iguais entram uma vez");
    let aberta = abrir_pela_area(&mut tpm, &mut a, &c, &m, &u).unwrap();
    assert_eq!(aberta.identidade, (i, 2));
    // Só a cópia velha: o S2 de k morreu com o avanço.
    let so_a_velha = [lida(&velha), Leitura::Vazia];
    let u = area::unir(&so_a_velha).unwrap();
    assert_eq!(
        abrir_pela_area(&mut tpm, &mut a, &c, &m, &u).err(),
        Some(FalhaDasCandidatas::Recusa(RecusaDasCandidatas::NenhumS2 {
            s1_abertos: 1,
            s1_descartados: 0,
            s2_descartados: 0
        }))
    );

    // A cópia nova com outra EK: recusa, e nada se une.
    let mut outra_ek = nova.clone();
    outra_ek.ek[0] ^= 1;
    let copias = [lida(&velha), lida(&outra_ek)];
    assert_eq!(
        area::decidir(&copias, true, Some(true)),
        area::Decisao::Recusar(area::Recusa::CopiasDivergem)
    );
    assert!(area::unir(&copias).is_none());
    // Uma área DUKEIDT1 no lugar da primeira cópia: recusa — reinstalar.
    let mut v1 = [0u8; area::TAM_COPIA];
    v1[..8].copy_from_slice(b"DUKEIDT1");
    assert_eq!(area::ler(&v1), Leitura::SemMedicao);
    assert_eq!(
        area::decidir(&[Leitura::SemMedicao, lida(&nova)], true, Some(true)),
        area::Decisao::Recusar(area::Recusa::SemMedicao)
    );
    c.fechar(&mut tpm);
}

/// A atomicidade no nível da âncora: com o S2 de `k` e o de `k+1` lado a
/// lado, antes do avanço o de `k` abre e o de `k+1` não; depois, o de `k+1`
/// abre e o de `k` não. Nunca os dois na mesma geração, e nunca nenhum: o
/// avanço do índice é o ponto de troca, e a área pode ter os dois antes e
/// depois dele.
#[test]
fn o_avanco_troca_o_s2_que_abre_e_nunca_abrem_os_dois() {
    let mut tpm = Swtpm::novo("atomicidade");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(15);
    let (mut g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s1 = a.selar_s1(&mut tpm, &c, &m, &g, &mut DoSistema).unwrap();
    let s2_k = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    let s2_k1 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k + 1, &i, &mut DoSistema)
        .unwrap();
    let x = area_com(
        &ek,
        &i,
        1,
        &[
            Entrada::s1(s1),
            Entrada::s2(k, s2_k.clone()),
            Entrada::s2(k + 1, s2_k1.clone()),
        ],
    );
    let copias = [lida(&x), lida(&x)];
    assert_eq!(
        area::decidir(&copias, true, Some(true)),
        area::Decisao::Abrir { reparar: false }
    );
    for (geracao, abre) in [(k, 1usize), (k + 1, 2)] {
        if geracao == k + 1 {
            assert_eq!(
                a.avancar_geracao(&mut tpm, &mut g, &mut DoSistema).unwrap(),
                k + 1
            );
        }
        let r_k = a.abrir_s2(&mut tpm, &c, &m, &mut g, k, &s2_k, &mut DoSistema);
        let r_k1 = a.abrir_s2(&mut tpm, &c, &m, &mut g, k + 1, &s2_k1, &mut DoSistema);
        let abertos = [r_k.is_ok(), r_k1.is_ok()];
        assert_eq!(
            abertos.iter().filter(|&&x| x).count(),
            1,
            "na geracao {geracao}: {abertos:?}"
        );
        let recusado = if abre == 1 { r_k1.err() } else { r_k.err() };
        assert_eq!(recusado, Some(Erro::Codigo(POLITICA_RECUSADA)));
        let u = area::unir(&copias).unwrap();
        let aberta = abrir_pela_area(&mut tpm, &mut a, &c, &m, &u).unwrap();
        assert_eq!(aberta.identidade, (i, abre), "na geracao {geracao}");
        assert_eq!(aberta.s2_descartados, 0);
    }
    c.fechar(&mut tpm);
}

/// O B2 da revisão da I4.2, contra o `swtpm`: o índice de geração apagado
/// depois do nascimento não é a recusa de uma candidata. A senha do S1
/// verdadeiro não lê um índice que não existe (`TPM_RC_HANDLE`), e a ordem
/// para com esse erro — não vira "a versão ou a configuração não são as
/// aprovadas", nem tenta o S1 seguinte.
#[test]
fn o_indice_apagado_interrompe_a_ordem() {
    let mut tpm = Swtpm::novo("apagado");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(21);
    let (g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s1 = a.selar_s1(&mut tpm, &c, &m, &g, &mut DoSistema).unwrap();
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    let x = area_com(
        &ek,
        &i,
        1,
        &[Entrada::s1(s1.clone()), Entrada::s1(s1), Entrada::s2(k, s2)],
    );
    let copias = [lida(&x), Leitura::Vazia];
    let u = area::unir(&copias).unwrap();
    assert_eq!(
        abrir_pela_area(&mut tpm, &mut a, &c, &m, &u)
            .unwrap()
            .identidade
            .0,
        i
    );
    ancora::apagar(&mut tpm, GERACAO, &[]).unwrap();
    match abrir_pela_area(&mut tpm, &mut a, &c, &m, &u) {
        Err(FalhaDasCandidatas::Interrompida(Erro::Codigo(rc), _)) => {
            assert_eq!(rc, codigo::INDICE_INEXISTENTE, "{rc:#x}")
        }
        outro => panic!("o indice apagado nao interrompeu a ordem: {outro:?}"),
    }
    c.fechar(&mut tpm);
}

/// O tipo de cada entrada sobrevive à ida e volta do disco.
#[test]
fn os_tipos_vao_e_voltam() {
    let s = SeladoMedido::de_partes(&[1; 32], &[2; 32], &[3; 100]).unwrap();
    let x = area_com(
        &[4; 64],
        &identidade(1),
        9,
        &[Entrada::s1(s.clone()), Entrada::s2(5, s)],
    );
    let Leitura::Valida(y) = lida(&x) else {
        panic!("a area nao voltou");
    };
    assert_eq!(y, x);
    let tipos: Vec<(Tipo, u64)> = y.entradas().map(|e| (e.tipo(), e.geracao())).collect();
    assert_eq!(tipos, [(Tipo::S1, 0), (Tipo::S2, 5)]);
}

/// A candidata forjada só no disco — sem TPM nenhum para forjá-la —, com o
/// bloco privado malformado nos tamanhos, posta na frente da verdadeira
/// (A12; o B2 da I4.3). Um `TPM2_Load` que recusa pelos tamanhos não dá
/// `TPM_RC_INTEGRITY`, e o código dele não é da candidata: a ordem não pode
/// parar nele, senão a forjada esconde a verdadeira.
#[test]
fn a_forjada_malformada_na_frente_nao_esconde_a_verdadeira() {
    let mut tpm = Swtpm::novo("malformada");
    let (mut a, c) = conectado(&mut tpm, None);
    let ek = a.ponto_do_tpm();
    let i = identidade(31);
    let (g, k) = nascido(&mut tpm, &mut a, &i);
    let m = medir(&mut tpm, &mut a, "v1");
    let s1 = a.selar_s1(&mut tpm, &c, &m, &g, &mut DoSistema).unwrap();
    let s2 = a
        .selar_s2(&mut tpm, &c, &m, GERACAO, k, &i, &mut DoSistema)
        .unwrap();
    eprintln!(
        "o privado verdadeiro comeca por {:02x?} e tem {} bytes",
        &s1.privado()[..2],
        s1.privado().len()
    );
    let malformados: [(&str, Vec<u8>); 4] = [
        ("o HMAC de 0xFFFF bytes", {
            let mut p = vec![0u8; 64];
            p[0] = 0xFF;
            p[1] = 0xFF;
            p
        }),
        ("o HMAC de 65 bytes", {
            let mut p = vec![0u8; 64];
            p[1] = 0x41;
            p
        }),
        ("um byte so", vec![0x00]),
        ("o HMAC de 32 bytes e lixo", {
            let mut p = vec![0x5Au8; 64];
            p[0] = 0;
            p[1] = 0x20;
            p
        }),
    ];
    let mut escondeu = Vec::new();
    for (nome, privado) in malformados {
        let s1_forjado = SeladoMedido::de_partes(s1.politica(), &[0x11; 32], &privado).unwrap();
        let s2_forjado = SeladoMedido::de_partes(s2.politica(), &[0x22; 32], &privado).unwrap();
        let na_frente_do_s1 = area_com(
            &ek,
            &i,
            1,
            &[
                Entrada::s1(s1_forjado),
                Entrada::s1(s1.clone()),
                Entrada::s2(k, s2.clone()),
            ],
        );
        let na_frente_do_s2 = area_com(
            &ek,
            &i,
            2,
            &[
                Entrada::s1(s1.clone()),
                Entrada::s2(k, s2_forjado),
                Entrada::s2(k, s2.clone()),
            ],
        );
        for (onde, x) in [("S1", na_frente_do_s1), ("S2", na_frente_do_s2)] {
            let copias = [lida(&x), Leitura::Vazia];
            assert_eq!(
                area::decidir(&copias, true, Some(true)),
                area::Decisao::Abrir { reparar: true }
            );
            let u = area::unir(&copias).unwrap();
            let r = abrir_pela_area(&mut tpm, &mut a, &c, &m, &u);
            let resumo = match &r {
                Ok(x) => format!(
                    "abriu a verdadeira: {}; descartes ({}, {})",
                    x.identidade.0 == i,
                    x.s1_descartados,
                    x.s2_descartados
                ),
                Err(FalhaDasCandidatas::Interrompida(Erro::Codigo(rc), _)) => {
                    format!("INTERROMPIDA com {rc:#x}")
                }
                Err(e) => format!("{e:?}"),
            };
            eprintln!("ADV-I43 {onde} forjado na frente, {nome}: {resumo}");
            if !matches!(&r, Ok(x) if x.identidade.0 == i) {
                escondeu.push(format!("{onde}, {nome}: {resumo}"));
            }
        }
    }
    c.fechar(&mut tpm);
    assert!(
        escondeu.is_empty(),
        "a forjada malformada na frente escondeu a verdadeira: {escondeu:#?}"
    );
}
