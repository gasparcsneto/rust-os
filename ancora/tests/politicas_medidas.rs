//! As políticas medidas contra um TPM de verdade — só a **medição** (R13-BOOT,
//! I0): o `swtpm` aceita o `TPM2_PolicyPCR`, o `TPM2_PolicyNV` e o
//! `TPM2_PolicyAuthorizeNV`, e o resumo de política que cada um produz é o
//! que a conta em software dá?
//!
//! # O que este arquivo não é
//!
//! Não muda o `ancora` de produção, não sela nada do Duke e não define uma
//! política dele. Os comandos são montados aqui, à mão, sobre um `swtpm`
//! próprio num diretório temporário: um programa de teste que responde se a
//! mecânica existe — a base de que a I1 (as políticas medidas da âncora)
//! depende —, e deixa gravadas as respostas e os códigos de erro que o TPM dá
//! quando a medição não bate.
//!
//! O que se prova, sem sessão de HMAC (as de política, sem sal e sem
//! vínculo, e a autorização do índice por senha):
//!
//! - `PolicyPCR` com o resumo vazio (o TPM usa os PCR de agora): o resumo da
//!   sessão é o calculado em software, e um índice cuja política é ele só
//!   se lê com os PCR do momento da política;
//! - `PolicyAuthorizeNV`: a política vira "o que o índice de aprovação
//!   diz", e reescrever o índice troca a política aprovada **sem** mexer no
//!   objeto protegido — o que a revogação dos selos superados (C-2) usaria;
//! - `PolicyNV`: o contador de geração.
//!
//! Precisa do `swtpm` no `PATH`. Sem ele o teste **falha**, e não pula.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

const SHA256: u16 = 0x000B;
const SENHA: &[u8] = b"senha-do-indice";

// Os comandos e handles.
const CC_STARTUP: u32 = 0x144;
const CC_PCR_EXTEND: u32 = 0x182;
const CC_PCR_READ: u32 = 0x17E;
const CC_START_AUTH_SESSION: u32 = 0x176;
const CC_POLICY_PCR: u32 = 0x17F;
const CC_POLICY_NV: u32 = 0x149;
const CC_POLICY_AUTHORIZE_NV: u32 = 0x192;
const CC_POLICY_GET_DIGEST: u32 = 0x189;
const CC_NV_DEFINE_SPACE: u32 = 0x12A;
const CC_NV_WRITE: u32 = 0x137;
const CC_NV_READ: u32 = 0x14E;
const CC_NV_READ_PUBLIC: u32 = 0x169;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PW: u32 = 0x4000_0009;
const SE_POLICY: u8 = 0x01;

/// Os códigos de erro que o TPM dá.
const RC_POLICY_FAIL: u32 = 0x99D;

/// O PCR que o teste estende: o 8, que o iniciador do Duke estenderia.
const PCR: u32 = 8;

// Os atributos de um índice de NV.
const NV_AUTHWRITE: u32 = 1 << 2;
const NV_POLICYWRITE: u32 = 1 << 3;
const NV_AUTHREAD: u32 = 1 << 18;
const NV_POLICYREAD: u32 = 1 << 19;
const NV_NO_DA: u32 = 1 << 25;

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

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.processo.kill();
        let _ = self.processo.wait();
    }
}

impl Swtpm {
    fn novo(nome: &str) -> Swtpm {
        let dir = std::env::temp_dir().join(format!("pm-{nome}-{}", std::process::id()));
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
        let mut t = Swtpm {
            processo,
            fluxo,
            _dir: Dir(dir),
        };
        // O `TPM2_Startup(CLEAR)`: o que o firmware faz num boot.
        let r = t.mandar(&Cmd::sem_sessoes(CC_STARTUP).u16(0).fechar());
        assert_eq!(codigo(&r), 0, "Startup");
        t
    }

    fn mandar(&mut self, comando: &[u8]) -> Vec<u8> {
        self.fluxo.write_all(comando).unwrap();
        let mut cab = [0u8; 10];
        self.fluxo.read_exact(&mut cab).unwrap();
        let n = u32::from_be_bytes(cab[2..6].try_into().unwrap()) as usize;
        assert!((10..=8192).contains(&n), "resposta de {n} bytes");
        let mut r = cab.to_vec();
        r.resize(n, 0);
        self.fluxo.read_exact(&mut r[10..]).unwrap();
        r
    }
}

fn codigo(resposta: &[u8]) -> u32 {
    u32::from_be_bytes(resposta[6..10].try_into().unwrap())
}

/// Um comando em construção, em big-endian.
struct Cmd(Vec<u8>);

impl Cmd {
    fn novo(tag: u16, cc: u32) -> Cmd {
        let mut v = Vec::new();
        v.extend_from_slice(&tag.to_be_bytes());
        v.extend_from_slice(&[0; 4]);
        v.extend_from_slice(&cc.to_be_bytes());
        Cmd(v)
    }
    fn sem_sessoes(cc: u32) -> Cmd {
        Cmd::novo(0x8001, cc)
    }
    fn com_sessoes(cc: u32) -> Cmd {
        Cmd::novo(0x8002, cc)
    }
    fn u8(mut self, x: u8) -> Cmd {
        self.0.push(x);
        self
    }
    fn u16(mut self, x: u16) -> Cmd {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    fn u32(mut self, x: u32) -> Cmd {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    fn tpm2b(mut self, b: &[u8]) -> Cmd {
        self.0.extend_from_slice(&(b.len() as u16).to_be_bytes());
        self.0.extend_from_slice(b);
        self
    }
    /// A área de autorização com uma sessão de senha.
    fn senha(self, senha: &[u8]) -> Cmd {
        let tam = 4 + 2 + 1 + 2 + senha.len();
        self.u32(tam as u32).u32(RS_PW).u16(0).u8(1).tpm2b(senha)
    }
    /// A área de autorização com uma sessão de política: sem nonce e sem
    /// HMAC — a sessão não leva o valor de autorização do objeto.
    fn politica(self, sessao: u32) -> Cmd {
        self.u32(4 + 2 + 1 + 2).u32(sessao).u16(0).u8(1).u16(0)
    }
    fn bytes(mut self, b: &[u8]) -> Cmd {
        self.0.extend_from_slice(b);
        self
    }
    fn fechar(mut self) -> Vec<u8> {
        let n = self.0.len() as u32;
        self.0[2..6].copy_from_slice(&n.to_be_bytes());
        self.0
    }
}

fn sha(partes: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in partes {
        h.update(p);
    }
    h.finalize().to_vec()
}

/// A seleção de um PCR do banco SHA-256, como o TPM a marshala.
fn selecao(pcr: u32) -> Vec<u8> {
    let mut mascara = [0u8; 3];
    mascara[(pcr / 8) as usize] = 1 << (pcr % 8);
    let mut v = Vec::new();
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&SHA256.to_be_bytes());
    v.push(3);
    v.extend_from_slice(&mascara);
    v
}

fn estender(t: &mut Swtpm, pcr: u32, dado: &[u8]) {
    let r = t.mandar(
        &Cmd::com_sessoes(CC_PCR_EXTEND)
            .u32(pcr)
            .senha(b"")
            .u32(1)
            .u16(SHA256)
            .bytes(&sha(&[dado]))
            .fechar(),
    );
    assert_eq!(codigo(&r), 0, "PCR_Extend");
}

fn ler_pcr(t: &mut Swtpm, pcr: u32) -> Vec<u8> {
    let r = t.mandar(&Cmd::sem_sessoes(CC_PCR_READ).bytes(&selecao(pcr)).fechar());
    assert_eq!(codigo(&r), 0, "PCR_Read");
    // Depois do contador (4) e da seleção (4 + 2 + 1 + 3): a contagem (4), o
    // tamanho (2) e o valor.
    let i = 10 + 4 + 10 + 4;
    let tam = u16::from_be_bytes(r[i..i + 2].try_into().unwrap()) as usize;
    r[i + 2..i + 2 + tam].to_vec()
}

/// Abre uma sessão de política sem sal e sem vínculo.
fn abrir_politica(t: &mut Swtpm) -> u32 {
    let r = t.mandar(
        &Cmd::sem_sessoes(CC_START_AUTH_SESSION)
            .u32(RH_NULL)
            .u32(RH_NULL)
            .tpm2b(&[7u8; 16])
            .tpm2b(&[])
            .u8(SE_POLICY)
            .u16(0x0010) // TPM_ALG_NULL: sem cifra de parâmetro
            .u16(SHA256)
            .fechar(),
    );
    assert_eq!(codigo(&r), 0, "StartAuthSession");
    u32::from_be_bytes(r[10..14].try_into().unwrap())
}

fn fechar_sessao(t: &mut Swtpm, sessao: u32) {
    let r = t.mandar(&Cmd::sem_sessoes(CC_FLUSH_CONTEXT).u32(sessao).fechar());
    assert_eq!(codigo(&r), 0, "FlushContext");
}

fn resumo_da_sessao(t: &mut Swtpm, sessao: u32) -> Vec<u8> {
    let r = t.mandar(&Cmd::sem_sessoes(CC_POLICY_GET_DIGEST).u32(sessao).fechar());
    assert_eq!(codigo(&r), 0, "PolicyGetDigest");
    let tam = u16::from_be_bytes(r[10..12].try_into().unwrap()) as usize;
    r[12..12 + tam].to_vec()
}

/// `TPM2_PolicyPCR` com o resumo vazio: o TPM usa os PCR de agora.
fn policy_pcr(t: &mut Swtpm, sessao: u32, pcr: u32) -> u32 {
    let r = t.mandar(
        &Cmd::sem_sessoes(CC_POLICY_PCR)
            .u32(sessao)
            .tpm2b(&[])
            .bytes(&selecao(pcr))
            .fechar(),
    );
    codigo(&r)
}

/// O resumo que o `PolicyPCR` dá, em software: o da sessão nova, estendido
/// com o comando, a seleção e o resumo do valor do PCR.
fn resumo_do_policy_pcr(anterior: &[u8], pcr: u32, valor: &[u8]) -> Vec<u8> {
    sha(&[
        anterior,
        &CC_POLICY_PCR.to_be_bytes(),
        &selecao(pcr),
        &sha(&[valor]),
    ])
}

/// Define um índice de NV ordinário de `tamanho` bytes, com a política dada.
fn definir_indice(t: &mut Swtpm, indice: u32, atributos: u32, politica: &[u8], tamanho: u16) {
    let mut publico = Vec::new();
    publico.extend_from_slice(&indice.to_be_bytes());
    publico.extend_from_slice(&SHA256.to_be_bytes());
    publico.extend_from_slice(&atributos.to_be_bytes());
    publico.extend_from_slice(&(politica.len() as u16).to_be_bytes());
    publico.extend_from_slice(politica);
    publico.extend_from_slice(&tamanho.to_be_bytes());
    let r = t.mandar(
        &Cmd::com_sessoes(CC_NV_DEFINE_SPACE)
            .u32(RH_OWNER)
            .senha(b"")
            .tpm2b(SENHA)
            .tpm2b(&publico)
            .fechar(),
    );
    assert_eq!(codigo(&r), 0, "NV_DefineSpace de {indice:#x}");
}

/// O nome do índice, como o TPM o devolve (`NV_ReadPublic`).
fn nome_do_indice(t: &mut Swtpm, indice: u32) -> Vec<u8> {
    let r = t.mandar(&Cmd::sem_sessoes(CC_NV_READ_PUBLIC).u32(indice).fechar());
    assert_eq!(codigo(&r), 0, "NV_ReadPublic");
    let tam_publico = u16::from_be_bytes(r[10..12].try_into().unwrap()) as usize;
    let i = 12 + tam_publico;
    let tam = u16::from_be_bytes(r[i..i + 2].try_into().unwrap()) as usize;
    r[i + 2..i + 2 + tam].to_vec()
}

enum Autoriza {
    Senha,
    Politica(u32),
}

fn autorizar(c: Cmd, a: &Autoriza) -> Cmd {
    match a {
        Autoriza::Senha => c.senha(SENHA),
        Autoriza::Politica(s) => c.politica(*s),
    }
}

/// `NV_Write` no índice, autorizado pelo próprio índice.
fn escrever(t: &mut Swtpm, indice: u32, a: &Autoriza, dado: &[u8]) -> u32 {
    let c = Cmd::com_sessoes(CC_NV_WRITE).u32(indice).u32(indice);
    let r = t.mandar(&autorizar(c, a).tpm2b(dado).u16(0).fechar());
    codigo(&r)
}

/// `NV_Read` do índice inteiro: o código e o dado.
fn ler(t: &mut Swtpm, indice: u32, a: &Autoriza, tamanho: u16) -> (u32, Vec<u8>) {
    let c = Cmd::com_sessoes(CC_NV_READ).u32(indice).u32(indice);
    let r = t.mandar(&autorizar(c, a).u16(tamanho).u16(0).fechar());
    let rc = codigo(&r);
    if rc != 0 {
        return (rc, Vec::new());
    }
    // O tamanho dos parâmetros (4), o TPM2B_MAX_NV_BUFFER.
    let tam = u16::from_be_bytes(r[14..16].try_into().unwrap()) as usize;
    (0, r[16..16 + tam].to_vec())
}

#[test]
fn o_swtpm_aceita_policy_pcr_e_o_resumo_e_o_do_software() {
    let mut t = Swtpm::novo("pcr");
    estender(&mut t, PCR, b"o iniciador");
    let valor = ler_pcr(&mut t, PCR);
    assert_ne!(valor, vec![0; 32], "o PCR 8 foi estendido");
    // O valor lido é o que a conta em software dá.
    assert_eq!(valor, sha(&[&[0u8; 32], &sha(&[b"o iniciador"])]));

    // O resumo da sessão é o calculado em software.
    let s = abrir_politica(&mut t);
    assert_eq!(resumo_da_sessao(&mut t, s), vec![0; 32]);
    assert_eq!(policy_pcr(&mut t, s, PCR), 0);
    let esperado = resumo_do_policy_pcr(&[0; 32], PCR, &valor);
    assert_eq!(resumo_da_sessao(&mut t, s), esperado);
    fechar_sessao(&mut t, s);

    // Um índice cuja política é ela só se lê com os PCR daquela medição.
    const D: u32 = 0x0180_0100;
    definir_indice(
        &mut t,
        D,
        NV_POLICYWRITE | NV_POLICYREAD | NV_NO_DA,
        &esperado,
        8,
    );
    let s = abrir_politica(&mut t);
    assert_eq!(policy_pcr(&mut t, s, PCR), 0);
    assert_eq!(escrever(&mut t, D, &Autoriza::Politica(s), b"segredo!"), 0);
    fechar_sessao(&mut t, s);
    // Cada operação, com uma sessão sua: medido, o `swtpm` recusa (com o
    // `TPM_RC_POLICY_FAIL`) a segunda operação sobre a mesma sessão de
    // política, depois de a primeira usá-la — o `cofre` já abre uma sessão por
    // `Unseal`.
    let s = abrir_politica(&mut t);
    assert_eq!(policy_pcr(&mut t, s, PCR), 0);
    let (rc, dado) = ler(&mut t, D, &Autoriza::Politica(s), 8);
    assert_eq!((rc, dado.as_slice()), (0, &b"segredo!"[..]));
    fechar_sessao(&mut t, s);

    // O PCR muda: a política mede outra coisa, e o índice não abre.
    estender(&mut t, PCR, b"outro iniciador");
    let s = abrir_politica(&mut t);
    assert_eq!(policy_pcr(&mut t, s, PCR), 0);
    assert_ne!(resumo_da_sessao(&mut t, s), esperado);
    let (rc, _) = ler(&mut t, D, &Autoriza::Politica(s), 8);
    assert_eq!(
        rc, RC_POLICY_FAIL,
        "o TPM recusa a política com outra medição"
    );
    fechar_sessao(&mut t, s);

    // O TPM recusa o `PolicyPCR` com um resumo que não é o dos PCR de agora.
    let s = abrir_politica(&mut t);
    let r = t.mandar(
        &Cmd::sem_sessoes(CC_POLICY_PCR)
            .u32(s)
            .tpm2b(&sha(&[b"qualquer"]))
            .bytes(&selecao(PCR))
            .fechar(),
    );
    assert_ne!(codigo(&r), 0, "o resumo dos PCR que não confere é recusado");
    fechar_sessao(&mut t, s);
}

#[test]
fn o_swtpm_aceita_policy_authorize_nv_e_a_reescrita_do_indice_troca_a_politica() {
    let mut t = Swtpm::novo("anv");
    estender(&mut t, PCR, b"o iniciador");
    let valor = ler_pcr(&mut t, PCR);
    let politica_aprovada = resumo_do_policy_pcr(&[0; 32], PCR, &valor);

    // O índice de aprovação: o `TPMT_HA` da política aprovada.
    const A: u32 = 0x0180_0200;
    let mut ha = SHA256.to_be_bytes().to_vec();
    ha.extend_from_slice(&politica_aprovada);
    definir_indice(&mut t, A, NV_AUTHWRITE | NV_AUTHREAD | NV_NO_DA, &[], 34);
    assert_eq!(escrever(&mut t, A, &Autoriza::Senha, &ha), 0);
    let nome_a = nome_do_indice(&mut t, A);
    assert_eq!(nome_a.len(), 34);

    // O objeto protegido: a política dele é "o que o índice A aprova".
    let politica_do_objeto = sha(&[&[0u8; 32], &CC_POLICY_AUTHORIZE_NV.to_be_bytes(), &nome_a]);
    const D: u32 = 0x0180_0201;
    definir_indice(
        &mut t,
        D,
        NV_POLICYWRITE | NV_POLICYREAD | NV_NO_DA,
        &politica_do_objeto,
        4,
    );

    // Cumpre a política aprovada (o `PolicyPCR`) e a autoriza pelo índice.
    let autorizar_nv = |t: &mut Swtpm, s: u32| -> u32 {
        let r = t.mandar(
            &Cmd::com_sessoes(CC_POLICY_AUTHORIZE_NV)
                .u32(A)
                .u32(A)
                .u32(s)
                .senha(SENHA)
                .fechar(),
        );
        codigo(&r)
    };
    let s = abrir_politica(&mut t);
    assert_eq!(policy_pcr(&mut t, s, PCR), 0);
    assert_eq!(autorizar_nv(&mut t, s), 0, "PolicyAuthorizeNV");
    // O resumo da sessão passa a ser o do objeto: calculado em software.
    assert_eq!(resumo_da_sessao(&mut t, s), politica_do_objeto);
    assert_eq!(escrever(&mut t, D, &Autoriza::Politica(s), b"abcd"), 0);
    fechar_sessao(&mut t, s);

    // O PCR muda: o `PolicyPCR` dá outro resumo, e o índice A não o aprova.
    estender(&mut t, PCR, b"outro iniciador");
    let s = abrir_politica(&mut t);
    assert_eq!(policy_pcr(&mut t, s, PCR), 0);
    assert_ne!(
        autorizar_nv(&mut t, s),
        0,
        "o índice A não aprova a outra medição"
    );
    fechar_sessao(&mut t, s);

    // Reescrever o índice A aprova a nova medição, e o objeto — que não foi
    // tocado — passa a abrir com ela e só com ela.
    let novo = ler_pcr(&mut t, PCR);
    let mut ha2 = SHA256.to_be_bytes().to_vec();
    ha2.extend_from_slice(&resumo_do_policy_pcr(&[0; 32], PCR, &novo));
    assert_eq!(escrever(&mut t, A, &Autoriza::Senha, &ha2), 0);
    let s = abrir_politica(&mut t);
    assert_eq!(policy_pcr(&mut t, s, PCR), 0);
    assert_eq!(autorizar_nv(&mut t, s), 0);
    let (rc, dado) = ler(&mut t, D, &Autoriza::Politica(s), 4);
    assert_eq!((rc, dado.as_slice()), (0, &b"abcd"[..]));
    fechar_sessao(&mut t, s);

    // E a política velha, com os PCR velhos, já não é a aprovada: um boot que
    // volte à medição antiga — um PCR se reinicia, mas não volta atrás sem
    // reset — não reabre o objeto. Aqui, a sessão que cumpre a política
    // **antiga** por outro caminho (um `PolicyPCR` de PCR zerado) é recusada.
    let s = abrir_politica(&mut t);
    assert_eq!(policy_pcr(&mut t, s, PCR + 1), 0);
    assert_ne!(autorizar_nv(&mut t, s), 0, "outro PCR não é o aprovado");
    fechar_sessao(&mut t, s);
}

#[test]
fn o_swtpm_aceita_policy_nv_e_o_resumo_e_o_do_software() {
    let mut t = Swtpm::novo("pnv");
    // O contador de geração: um índice com AUTHREAD e o valor 7.
    const N: u32 = 0x0180_0300;
    definir_indice(&mut t, N, NV_AUTHWRITE | NV_AUTHREAD | NV_NO_DA, &[], 8);
    assert_eq!(
        escrever(&mut t, N, &Autoriza::Senha, &7u64.to_be_bytes()),
        0
    );
    let nome_n = nome_do_indice(&mut t, N);

    // A política do objeto: o valor do índice N é 7 (`TPM_EO_EQ`).
    let operando = 7u64.to_be_bytes();
    let args = sha(&[&operando, &0u16.to_be_bytes(), &0u16.to_be_bytes()]);
    let politica = sha(&[&[0u8; 32], &CC_POLICY_NV.to_be_bytes(), &args, &nome_n]);
    const D: u32 = 0x0180_0301;
    definir_indice(
        &mut t,
        D,
        NV_POLICYWRITE | NV_POLICYREAD | NV_NO_DA,
        &politica,
        4,
    );

    let policy_nv = |t: &mut Swtpm, s: u32, valor: u64| -> u32 {
        let r = t.mandar(
            &Cmd::com_sessoes(CC_POLICY_NV)
                .u32(N)
                .u32(N)
                .u32(s)
                .senha(SENHA)
                .tpm2b(&valor.to_be_bytes())
                .u16(0)
                .u16(0)
                .fechar(),
        );
        codigo(&r)
    };
    let s = abrir_politica(&mut t);
    assert_eq!(policy_nv(&mut t, s, 7), 0);
    assert_eq!(resumo_da_sessao(&mut t, s), politica);
    assert_eq!(escrever(&mut t, D, &Autoriza::Politica(s), b"wxyz"), 0);
    fechar_sessao(&mut t, s);

    // O contador avança: a mesma política, com o valor velho, é recusada
    // pelo próprio `PolicyNV` (o índice já não vale 7).
    assert_eq!(
        escrever(&mut t, N, &Autoriza::Senha, &8u64.to_be_bytes()),
        0
    );
    let s = abrir_politica(&mut t);
    assert_ne!(policy_nv(&mut t, s, 7), 0, "o contador não vale mais 7");
    fechar_sessao(&mut t, s);
    // E com o valor novo o resumo é outro: o objeto de geração 7 não abre.
    let s = abrir_politica(&mut t);
    assert_eq!(policy_nv(&mut t, s, 8), 0);
    assert_ne!(resumo_da_sessao(&mut t, s), politica);
    let (rc, _) = ler(&mut t, D, &Autoriza::Politica(s), 4);
    assert_eq!(rc, RC_POLICY_FAIL);
    fechar_sessao(&mut t, s);
}
