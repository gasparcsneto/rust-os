//! A bancada do Internet Computer: a PocketIC, fixada, o canister da
//! bancada e o proxy TLS que a suíte usa para mentir.
//!
//! # A PocketIC
//!
//! O IC de verdade da bancada: a [`VERSAO`] da PocketIC, o binário da
//! release oficial da DFINITY, baixado uma vez para `target/pocketic/` e
//! **conferido pelo SHA-256** ([`SHA256`]) antes de rodar — um binário que
//! não confere não roda. Ela escuta em `127.0.0.1`, numa porta que ela
//! escolhe, e nada de fora a alcança.
//!
//! [`Bancada::ligar`] sobe o servidor e roda `bancada/icp.py preparar`: a
//! instância (a NNS, a II e duas sub-redes de aplicação), o canister da
//! bancada, os ledgers e o gateway HTTP dela — ver o cabeçalho do script. A
//! PocketIC deriva as chaves das sub-redes de sementes fixas: a raiz e o
//! canister são os mesmos a cada instância desta versão, e a bancada
//! confere que são [`RAIZ`] e [`CANISTER`], e que os ledgers respondem nos
//! ids da rede principal. Uma PocketIC que mudou é um erro aqui, e não um
//! caso da suíte falhando sem dizer por quê.
//!
//! # O proxy, sem porta aberta no hospedeiro
//!
//! Como o eco TLS: um `guestfwd` do emulador roda, a **cada conexão** para
//! `10.0.2.100:4943`, o script em modo `proxy` — o TLS 1.3 com o
//! certificado de `icp.duke` e `*.icp.duke` da raiz da bancada, e cada
//! pedido HTTP repassado ao gateway. O nome que o TLS provou escolhe o que
//! o proxy faz com a resposta: nada, atrasar, ou mentir de um jeito.
//!
//! # As redes na imagem
//!
//! `/dados/icp/redes` ([`redes`]): uma rede por modo do proxy, todas com a
//! raiz da PocketIC — menos a `raiz-errada`, com a da rede principal do IC,
//! que é de outra rede. O gate decide um destino só, `tcp:10.0.2.100:4943`,
//! para todas: os nomes são do TLS e do programa, e não autorizam nada.
//!
//! # Os módulos da gestão de canister
//!
//! `/dados/icp/modulos/` ([`modulos`]): dois módulos escritos à mão, o A e o
//! B, que o programa `implantacao` instala num canister que ele mesmo cria
//! na bancada (ICP-4e). Cada um responde a versão dele e conta numa memória
//! estável, que o upgrade guarda e o reinstall apaga.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// A versão da PocketIC da bancada.
pub(crate) const VERSAO: &str = "16.1.0";

/// O binário da release oficial.
const URL: &str =
    "https://github.com/dfinity/pocketic/releases/download/16.1.0/pocket-ic-x86_64-linux.gz";

/// O SHA-256 do arquivo da release, conferido antes de rodar.
const SHA256: &str = "131219d90dcf9bf6f3ed8ee02d8f55504ea24a6db382f5680675b7bd6b7ed3bf";

/// O script da bancada, no repositório.
pub(crate) const SCRIPT: &str = "xtask/bancada/icp.py";

/// Onde as redes moram na imagem — o caminho que `web3::icp::registro` lê.
pub(crate) const REDES_NA_IMAGEM: &str = "dados/icp/redes";

/// A chave da raiz da PocketIC da [`VERSAO`], em DER: a da sub-rede NNS,
/// a mesma a cada instância.
pub(crate) const RAIZ: &str = "308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c05030201036100a587ac27884f235a91ddd86927eec11e09872417231b41ab8fb95605c633af9702849c0ad6929613392b39c715fc232c0a0d8eb00a1ea91985b3e440bc9d0b78a5872f96dae753f395cd6602516ad58748d698958976c6c25b86c55aa30a3af9";

/// O canister da bancada: o primeiro da primeira sub-rede de aplicação.
/// O programa `icp` tem o mesmo.
pub(crate) const CANISTER: &str = "pi33i-pt777-77776-aaaaa-cai";

/// O canister da bancada na NNS, a sub-rede raiz: o mesmo módulo, e a
/// prova sem delegação — a raiz assina, e as faixas vêm da leitura à parte
/// de `["subnet"]`. O programa `icp` tem o mesmo.
pub(crate) const CANISTER_DA_RAIZ: &str = "xp3jw-ot777-77777-aaaaa-cai";

/// A sub-rede do canister: a suíte confere que a prova veio dela.
const SUB_REDE: &str = "753q6-ah42a-rm7md-yb6nn-3egqb-e2tyy-zdjgf-ind25-haovq-fe74w-pqe";

/// Os ledgers da bancada (ICP-4d), nos ids da rede principal: o ledger de
/// ICP, o CMC e o ledger de cycles, que a PocketIC sobe (`IcpFeatures`). O
/// programa `carteira` tem os mesmos.
const LEDGERS: [(&str, &str); 3] = [
    ("ledger", "ryjl3-tyaaa-aaaaa-aaaba-cai"),
    ("cmc", "rkp4c-7iaaa-aaaaa-aaaca-cai"),
    ("ledger_de_ciclos", "um5iw-rqaaa-aaaaq-qaaba-cai"),
];

/// A chave da raiz da rede principal do IC, em DER: a `IC_ROOT_KEY` do
/// `ic-agent`, num arquivo só — o mesmo com que os testes do `web3` conferem
/// respostas gravadas da rede principal (ver
/// `web3/src/icp/certificado/rede_principal.rs`). É a da rede `mainnet`, e
/// a da `raiz-errada`: na bancada, a de outra rede.
pub(crate) fn raiz_da_rede_principal() -> &'static str {
    include_str!("../../web3/dados/rede_principal/raiz.hex").trim()
}

/// A rede principal do IC: o nome em `/dados/icp/redes`, e o endpoint dos
/// *API boundary nodes* — o que o TLS prova e o que vai no `Host`. O host
/// vai pelo DNS do programa; o destino, pelo gate.
pub(crate) const REDE_PRINCIPAL: (&str, &str) = ("mainnet", "icp-api.io");

/// As redes da imagem, na ordem do programa `icp`: o nome, e se o host
/// vai pelo DNS — senão, o endereço fixo da bancada. A `bancada` passa
/// pelo DNS da suíte; as outras, direto — e a `direta` é a honesta sem
/// DNS, a da fumaça: a imagem de produção não tem o DNS da suíte.
pub(crate) const REDES: [(&str, bool); 13] = [
    ("bancada", true),
    ("lenta", false),
    ("raiz-errada", false),
    ("bls-invalida", false),
    ("sem-assinatura", false),
    ("no-de-fora", false),
    ("assinatura-errada", false),
    ("pedido-trocado", false),
    ("aninhada", false),
    ("faixa-errada", false),
    ("velho", false),
    ("direta", false),
    ("assincrona", false),
];

/// O conteúdo de `/dados/icp/redes`: as redes da bancada e a rede
/// principal.
pub(crate) fn redes() -> String {
    // Pequeno: dois pedaços do `fs.read`, de 4 KiB.
    let mut texto =
        String::from("# A PocketIC da bancada, um modo do proxy por rede (xtask/src/icp.rs).\n");
    for (nome, dns) in REDES {
        let host = if nome == "bancada" {
            String::from("icp.duke")
        } else {
            format!("{nome}.icp.duke")
        };
        let endereco = if dns { "dns" } else { "10.0.2.100" };
        let raiz = if nome == "raiz-errada" {
            raiz_da_rede_principal()
        } else {
            RAIZ
        };
        texto.push_str(&format!(
            "rede {nome} https://{host}:4943 {endereco} bls:{raiz}\n"
        ));
    }
    // A rede principal: o endereço pelo DNS, e a raiz da imagem — nunca a
    // que a rede anuncia. Conectar a ela é do gate: nenhum destino dela
    // está na política padrão.
    let (nome, host) = REDE_PRINCIPAL;
    texto.push_str(&format!(
        "# A rede principal do IC: os API boundary nodes, pelo DNS.\nrede {nome} https://{host} dns bls:{}\n",
        raiz_da_rede_principal()
    ));
    texto
}

/// O diretório da bancada: o estado da instância, a resposta velha e os
/// registros do proxy.
pub(crate) fn diretorio() -> PathBuf {
    super::raiz_do_projeto().join("target").join("bancada-icp")
}

/// O `guestfwd` do proxy: o destino e o comando que o emulador roda a cada
/// conexão. Sem a bancada ligada, cada conexão cai — o proxy não acha o
/// estado —, e só os casos do IC dependem dela.
pub(crate) fn guestfwd() -> Result<String, String> {
    let script = super::raiz_do_projeto().join(SCRIPT);
    let tls = super::tls::preparar()?;
    let dir = diretorio();
    let (script, dir, tls) = (
        script.display().to_string(),
        dir.display().to_string(),
        tls.display().to_string(),
    );
    for caminho in [&script, &dir, &tls] {
        if caminho.contains([',', ' ']) {
            return Err(format!(
                "o caminho da bancada do IC não cabe na opção do emulador: {caminho}"
            ));
        }
    }
    Ok(format!(
        "guestfwd=tcp:10.0.2.100:4943-cmd:python3 -I {script} proxy {dir} {tls}"
    ))
}

/// O SHA-256 de `bytes`, em hexadecimal.
fn resumo(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// O binário da PocketIC, conferido: baixado na primeira vez, e
/// desempacotado de um arquivo cujo SHA-256 é o fixado.
fn pocketic() -> Result<PathBuf, String> {
    let dir = super::raiz_do_projeto()
        .join("target")
        .join("pocketic")
        .join(VERSAO);
    let binario = dir.join("pocket-ic");
    let marca = dir.join("pocket-ic.sha256");
    if binario.is_file() && std::fs::read_to_string(&marca).ok().as_deref() == Some(SHA256) {
        return Ok(binario);
    }
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("não foi possível criar {}: {e}", dir.display()))?;
    let arquivo = dir.join("pocket-ic-x86_64-linux.gz");
    if !arquivo.is_file() {
        println!("[xtask] baixando a PocketIC {VERSAO}");
        let parcial = dir.join("pocket-ic-x86_64-linux.gz.parcial");
        let status = Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o"])
            .arg(&parcial)
            .arg(URL)
            .status()
            .map_err(|e| format!("não foi possível rodar o curl: {e}"))?;
        if !status.success() {
            return Err(format!("o download da PocketIC falhou ({status}): {URL}"));
        }
        std::fs::rename(&parcial, &arquivo)
            .map_err(|e| format!("não foi possível guardar {}: {e}", arquivo.display()))?;
    }
    let bytes = std::fs::read(&arquivo)
        .map_err(|e| format!("não foi possível ler {}: {e}", arquivo.display()))?;
    let obtido = resumo(&bytes);
    if obtido != SHA256 {
        let _ = std::fs::remove_file(&arquivo);
        return Err(format!(
            "a PocketIC baixada não confere: SHA-256 {obtido}, e o fixado é {SHA256}"
        ));
    }
    let saida = std::fs::File::create(&binario)
        .map_err(|e| format!("não foi possível criar {}: {e}", binario.display()))?;
    let status = Command::new("gzip")
        .arg("-dc")
        .arg(&arquivo)
        .stdout(saida)
        .status()
        .map_err(|e| format!("não foi possível rodar o gzip: {e}"))?;
    if !status.success() {
        return Err(format!("o gzip não desempacotou a PocketIC ({status})"));
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&binario, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("não foi possível marcar {}: {e}", binario.display()))?;
    std::fs::write(&marca, SHA256)
        .map_err(|e| format!("não foi possível gravar {}: {e}", marca.display()))?;
    Ok(binario)
}

/// Um campo de texto do `estado.json` do script.
fn campo(estado: &str, nome: &str) -> Option<String> {
    let j = protocolo::json::Json(estado.as_bytes());
    j.member(nome)?.as_str().map(String::from)
}

/// A PocketIC ligada, com a instância da bancada pronta. Largada, o
/// servidor sai, e o estado dele com ele.
pub(crate) struct Bancada {
    servidor: Child,
    /// O `TMPDIR` do servidor — ver [`Bancada::ligar`].
    temporario: PathBuf,
}

impl Bancada {
    /// Sobe a PocketIC e prepara a instância — ver o cabeçalho do módulo.
    pub(crate) fn ligar() -> Result<Bancada, String> {
        let binario = pocketic()?;
        let dir = diretorio();
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("não foi possível criar {}: {e}", dir.display()))?;
        let porta = dir.join("porta");
        let _ = std::fs::remove_file(&porta);
        let _ = std::fs::remove_file(dir.join("estado.json"));
        let registro = std::fs::File::create(dir.join("pocketic.log"))
            .map_err(|e| format!("não foi possível criar o registro da PocketIC: {e}"))?;
        // O estado de cada instância — os checkpoints da réplica, uns 90 MB —
        // vai para o `TMPDIR` do servidor, e ele só o apaga quando sai
        // sozinho; a bancada o mata. No `/tmp` do hospedeiro, cada rodada da
        // suíte deixava o seu, e uma campanha de mutações encheu o disco com
        // milhares. Aqui o diretório é desta bancada, e sai com ela; o de uma
        // que morreu sem largar — o `xtask` morto por um `timeout` — sai na
        // próxima.
        if let Ok(entradas) = std::fs::read_dir(&dir) {
            for e in entradas.flatten() {
                let nome = e.file_name();
                if let Some(pid) = nome.to_str().and_then(|n| n.strip_prefix("tmp-"))
                    && !Path::new("/proc").join(pid).exists()
                {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        let temporario = dir.join(format!("tmp-{}", std::process::id()));
        std::fs::create_dir_all(&temporario)
            .map_err(|e| format!("não foi possível criar {}: {e}", temporario.display()))?;
        let servidor = Command::new(&binario)
            .env("TMPDIR", &temporario)
            .arg("--port-file")
            .arg(&porta)
            // Ociosa por seis horas, ela sai sozinha: um `xtask` morto sem
            // largar a bancada não a deixa para sempre — e a suíte mais
            // lenta chega aos casos do IC muito antes.
            .args(["--ttl", "21600"])
            .stdout(Stdio::null())
            .stderr(registro)
            .spawn()
            .map_err(|e| format!("não foi possível iniciar a PocketIC: {e}"))?;
        let mut bancada = Bancada {
            servidor,
            temporario,
        };
        let inicio = Instant::now();
        let numero = loop {
            if let Ok(texto) = std::fs::read_to_string(&porta)
                && let Ok(n) = texto.trim().parse::<u16>()
            {
                break n;
            }
            if let Ok(Some(status)) = bancada.servidor.try_wait() {
                return Err(format!(
                    "a PocketIC saiu antes de escutar ({status}); ver {}",
                    dir.join("pocketic.log").display()
                ));
            }
            if inicio.elapsed() > Duration::from_secs(60) {
                return Err("a PocketIC não escutou em 60s".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        bancada.preparar(numero, &dir)?;
        Ok(bancada)
    }

    fn preparar(&mut self, porta: u16, dir: &Path) -> Result<(), String> {
        let script = super::raiz_do_projeto().join(SCRIPT);
        let saida = Command::new("python3")
            .arg("-I")
            .arg(&script)
            .arg("preparar")
            .arg(format!("http://127.0.0.1:{porta}"))
            .arg(dir)
            .output()
            .map_err(|e| format!("não foi possível rodar o script da bancada do IC: {e}"))?;
        if !saida.status.success() {
            return Err(format!(
                "a bancada do IC não se preparou ({}):\n{}",
                saida.status,
                String::from_utf8_lossy(&saida.stderr)
            ));
        }
        let estado = std::fs::read_to_string(dir.join("estado.json"))
            .map_err(|e| format!("a bancada do IC não deixou o estado: {e}"))?;
        let raiz = campo(&estado, "raiz").unwrap_or_default();
        let canister = campo(&estado, "canister").unwrap_or_default();
        let sub_rede = campo(&estado, "sub_rede").unwrap_or_default();
        let da_raiz = campo(&estado, "canister_da_raiz").unwrap_or_default();
        if raiz != RAIZ
            || canister != CANISTER
            || sub_rede != SUB_REDE
            || da_raiz != CANISTER_DA_RAIZ
        {
            return Err(format!(
                "a PocketIC {VERSAO} não é a fixada: raiz {raiz}, canister {canister}, sub-rede {sub_rede}, canister da raiz {da_raiz}"
            ));
        }
        for (nome, fixado) in LEDGERS {
            let dela = campo(&estado, nome).unwrap_or_default();
            if dela != fixado {
                return Err(format!(
                    "a PocketIC {VERSAO} não subiu o {nome} em {fixado}: {dela}"
                ));
            }
        }
        println!("[xtask] bancada do IC: PocketIC {VERSAO}, canister {canister}");
        Ok(())
    }
}

impl Drop for Bancada {
    fn drop(&mut self) {
        let _ = self.servidor.kill();
        let _ = self.servidor.wait();
        let _ = std::fs::remove_dir_all(&self.temporario);
    }
}

/// Os módulos da gestão de canister (ICP-4e), onde moram na imagem, e a
/// versão de cada um: o que o programa `implantacao` instala num canister
/// novo, o A, e o que põe no lugar dele em pedaços, o B. O programa tem os
/// mesmos caminhos.
pub(crate) const MODULOS: [(&str, &str); 2] = [
    ("dados/icp/modulos/implantavel-a.wasm", "A"),
    ("dados/icp/modulos/implantavel-b.wasm", "B"),
];

/// Os módulos do gestor de canisters nas bordas do tamanho, o caminho de
/// cada um na imagem, a versão e o tamanho exato: o que cabe num pedaço de
/// 1 MiB e vai inteiro, o de um byte a mais, que vai em dois pedaços — o
/// segundo de um byte —, e o do teto do gestor, 8 MiB, em oito. O acima do
/// teto a suíte grava no armazém.
pub(crate) const MODULOS_DO_GESTOR: [(&str, &str, usize); 3] = [
    ("dados/icp/modulos/gestor-inteiro.wasm", "I", 1 << 20),
    ("dados/icp/modulos/gestor-dois.wasm", "D", (1 << 20) + 1),
    ("dados/icp/modulos/gestor-teto.wasm", "T", 8 << 20),
];

/// Os módulos da gestão de canister e os do gestor, com o caminho de cada
/// um na imagem — ver [`modulo_estavel`] e [`modulo_com_tamanho`].
pub(crate) fn modulos() -> Vec<(String, Vec<u8>)> {
    MODULOS
        .iter()
        .map(|(caminho, versao)| (caminho.to_string(), modulo_estavel(versao)))
        .chain(MODULOS_DO_GESTOR.iter().map(|(caminho, versao, total)| {
            (caminho.to_string(), modulo_com_tamanho(versao, *total))
        }))
        .collect()
}

/// O [`modulo_estavel`] da `versao` com exatamente `total` bytes: o que
/// falta vai num segmento de dados a mais, na segunda página da memória em
/// diante, de bytes pseudoaleatórios da versão — cada pedaço de 1 MiB com
/// um hash dele, como um módulo de verdade. O segmento não muda o que o
/// módulo faz.
fn modulo_com_tamanho(versao: &str, total: usize) -> Vec<u8> {
    let base = modulo(versao, 0).len();
    assert!(total > base + 64, "o tamanho pedido nao cabe o modulo");
    // O enchimento de `n` bytes soma `n` mais os campos que crescem com
    // ele — o tamanho do segmento, o da seção, as páginas da memória —; de
    // perto, um byte a mais no enchimento é um a mais no módulo.
    let mut n = total - base - 16;
    loop {
        let m = modulo(versao, n);
        match m.len().cmp(&total) {
            std::cmp::Ordering::Equal => return m,
            std::cmp::Ordering::Less => n += total - m.len(),
            std::cmp::Ordering::Greater => {
                n = n
                    .checked_sub(m.len() - total)
                    .expect("o enchimento nao chega ao tamanho");
            }
        }
    }
}

/// O LEB128 sem sinal de `n`.
fn leb(n: usize) -> Vec<u8> {
    let (bytes, tamanho) = web3::icp::resumo::leb128(n as u64);
    bytes[..tamanho].to_vec()
}

/// O LEB128 com sinal de `n`.
fn sleb(mut n: i64) -> Vec<u8> {
    let mut saida = Vec::new();
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        let fim = (n == 0 && byte & 0x40 == 0) || (n == -1 && byte & 0x40 != 0);
        saida.push(if fim { byte } else { byte | 0x80 });
        if fim {
            return saida;
        }
    }
}

/// Um módulo da gestão de canister, escrito à mão como o do canister da
/// bancada (`bancada/icp.py`, `modulo`), com duas funções e nada importado
/// além do `ic0`:
///
/// - `versao`, uma consulta: responde `(text)` com a `versao` do módulo;
/// - `contar`, uma chamada: soma um ao contador de 64 bits no começo da
///   memória estável — que ganha a primeira página na primeira vez — e
///   responde `(nat64)` com ele.
///
/// O upgrade guarda a memória estável, e o reinstall a apaga. Depois de um
/// upgrade, o `contar` continua de onde estava; depois de um reinstall,
/// recomeça do 1. A versão diz que módulo o canister roda.
fn modulo_estavel(versao: &str) -> Vec<u8> {
    modulo(versao, 0)
}

/// O [`modulo_estavel`], com `enchimento` bytes num segmento de dados a
/// mais, a partir da segunda página — zero, sem o segmento: os bytes do
/// estável.
fn modulo(versao: &str, enchimento: usize) -> Vec<u8> {
    fn vetor(itens: &[Vec<u8>]) -> Vec<u8> {
        let mut v = leb(itens.len());
        for item in itens {
            v.extend_from_slice(item);
        }
        v
    }
    fn nome(s: &str) -> Vec<u8> {
        [leb(s.len()), s.as_bytes().to_vec()].concat()
    }
    fn secao(numero: u8, conteudo: &[u8]) -> Vec<u8> {
        [vec![numero], leb(conteudo.len()), conteudo.to_vec()].concat()
    }
    fn tipo(params: &[u8], resultados: &[u8]) -> Vec<u8> {
        [
            vec![0x60],
            leb(params.len()),
            params.to_vec(),
            leb(resultados.len()),
            resultados.to_vec(),
        ]
        .concat()
    }
    fn i32_const(n: usize) -> Vec<u8> {
        [vec![0x41], sleb(n as i64)].concat()
    }
    fn i64_const(n: usize) -> Vec<u8> {
        [vec![0x42], sleb(n as i64)].concat()
    }
    fn chama(f: usize) -> Vec<u8> {
        [vec![0x10], leb(f)].concat()
    }

    const I32: u8 = 0x7f;
    const I64: u8 = 0x7e;
    // Os tipos: 0 () -> (); 1 (i32 i32) -> (); 2 () -> i64; 3 (i64) -> i64;
    // 4 (i64 i64 i64) -> ().
    let tipos = vetor(&[
        tipo(&[], &[]),
        tipo(&[I32, I32], &[]),
        tipo(&[], &[I64]),
        tipo(&[I64], &[I64]),
        tipo(&[I64; 3], &[]),
    ]);
    // As importações, que são as funções 0 a 5.
    let importacoes = [
        ("msg_reply_data_append", 1),
        ("msg_reply", 0),
        ("stable64_size", 2),
        ("stable64_grow", 3),
        ("stable64_read", 4),
        ("stable64_write", 4),
    ];
    let (anexar, responder, tamanho, crescer, ler, gravar) = (0, 1, 2, 3, 4, 5);
    let importa = vetor(
        &importacoes
            .iter()
            .map(|(n, t)| [nome("ic0"), nome(n), vec![0x00], leb(*t)].concat())
            .collect::<Vec<_>>(),
    );
    // Os dados: a resposta da versão em 0, e o começo da do contador em 64,
    // com os 8 bytes do contador logo depois.
    let texto = [
        b"DIDL\x00\x01\x71".to_vec(),
        leb(versao.len()),
        versao.as_bytes().to_vec(),
    ]
    .concat();
    let contador = b"DIDL\x00\x01\x78".to_vec();
    let (em_texto, em_contador) = (0, 64);
    let numero = em_contador + contador.len();
    let corpo_da_versao = [
        i32_const(em_texto),
        i32_const(texto.len()),
        chama(anexar),
        chama(responder),
    ]
    .concat();
    let corpo_do_contar = [
        // A primeira página da memória estável, se ela não tem nenhuma.
        chama(tamanho),
        vec![0x50],       // i64.eqz
        vec![0x04, 0x40], // if
        i64_const(1),
        chama(crescer),
        vec![0x1a], // drop
        vec![0x0b], // end
        // O contador, da memória estável para a comum.
        i64_const(numero),
        i64_const(0),
        i64_const(8),
        chama(ler),
        // Mais um.
        i32_const(numero),
        i32_const(numero),
        vec![0x29, 0x00, 0x00], // i64.load
        i64_const(1),
        vec![0x7c],             // i64.add
        vec![0x37, 0x00, 0x00], // i64.store
        // De volta à memória estável.
        i64_const(0),
        i64_const(numero),
        i64_const(8),
        chama(gravar),
        // E a resposta, com ele.
        i32_const(em_contador),
        i32_const(contador.len() + 8),
        chama(anexar),
        chama(responder),
    ]
    .concat();
    let corpos = [corpo_da_versao, corpo_do_contar];
    let funcoes = vetor(&corpos.iter().map(|_| leb(0)).collect::<Vec<_>>());
    // A primeira página, com as respostas; e as do enchimento, se há.
    const PAGINA: usize = 64 * 1024;
    let paginas = 1 + enchimento.div_ceil(PAGINA);
    let memoria = vetor(&[[vec![0x00], leb(paginas)].concat()]);
    let primeira = importacoes.len();
    let exporta = vetor(&[
        [nome("canister_query versao"), vec![0x00], leb(primeira)].concat(),
        [
            nome("canister_update contar"),
            vec![0x00],
            leb(primeira + 1),
        ]
        .concat(),
    ]);
    // Cada corpo sem locais: o zero, as instruções e o fim.
    let codigo = vetor(
        &corpos
            .iter()
            .map(|c| {
                let corpo = [vec![0x00], c.clone(), vec![0x0b]].concat();
                [leb(corpo.len()), corpo].concat()
            })
            .collect::<Vec<_>>(),
    );
    let mut segmentos = vec![
        [
            vec![0x00],
            i32_const(em_texto),
            vec![0x0b],
            leb(texto.len()),
            texto,
        ]
        .concat(),
        [
            vec![0x00],
            i32_const(em_contador),
            vec![0x0b],
            leb(contador.len()),
            contador,
        ]
        .concat(),
    ];
    if enchimento > 0 {
        // Um xorshift de 64 bits semeado pela versão.
        let mut x = versao.bytes().fold(0x9e37_79b9_7f4a_7c15_u64, |a, b| {
            (a ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
        let bytes: Vec<u8> = (0..enchimento)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        segmentos.push(
            [
                vec![0x00],
                i32_const(PAGINA),
                vec![0x0b],
                leb(enchimento),
                bytes,
            ]
            .concat(),
        );
    }
    let dados = vetor(&segmentos);
    [
        b"\x00asm\x01\x00\x00\x00".to_vec(),
        secao(1, &tipos),
        secao(2, &importa),
        secao(3, &funcoes),
        secao(5, &memoria),
        secao(7, &exporta),
        secao(10, &codigo),
        secao(11, &dados),
    ]
    .concat()
}

#[cfg(test)]
mod testes {
    use super::*;

    /// As redes da imagem são as que o registro do programa lê: os nomes,
    /// os hosts, as chaves — e o arquivo inteiro vale.
    #[test]
    fn as_redes_da_imagem() {
        let texto = redes();
        let lidas = web3::icp::registro::ler(&texto).expect("o arquivo da imagem não vale");
        assert_eq!(lidas.len(), REDES.len() + 1);
        for ((nome, dns), rede) in REDES.iter().zip(&lidas) {
            assert_eq!(rede.nome, *nome);
            assert_eq!(rede.porta, 4943);
            assert_eq!(rede.endereco.is_none(), *dns);
            assert!(rede.host == "icp.duke" || rede.host == format!("{nome}.icp.duke"));
        }
        let raiz = |n: &str| lidas.iter().find(|r| r.nome == n).unwrap().raiz;
        assert_ne!(raiz("raiz-errada"), raiz("bancada"));
        assert_eq!(raiz("velho"), raiz("bancada"));
        assert_eq!(raiz("direta"), raiz("bancada"));
        assert_eq!(raiz("assincrona"), raiz("bancada"));
        // A rede principal: o endpoint dos API boundary nodes, na porta do
        // HTTPS, pelo DNS, com a raiz da rede principal — a mesma da
        // `raiz-errada`, que na bancada é de outra rede.
        let principal = lidas.last().unwrap();
        assert_eq!(principal.nome, "mainnet");
        assert_eq!(principal.host, "icp-api.io");
        assert_eq!(principal.porta, 443);
        assert_eq!(principal.endereco, None);
        assert_eq!(principal.raiz, raiz("raiz-errada"));
        let der: Vec<u8> = (0..raiz_da_rede_principal().len() / 2)
            .map(|i| u8::from_str_radix(&raiz_da_rede_principal()[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        assert_eq!(principal.raiz.der().as_slice(), der.as_slice());
        // O programa lê o arquivo em pedaços de 4 KiB do `fs.read`, uma
        // decisão do gate cada: dois, com as catorze redes — a suíte conta
        // pelo tamanho.
        assert!(texto.len() <= 2 * 4096, "{} bytes", texto.len());
    }

    /// As âncoras públicas da imagem: as duas raízes fixadas, nada mais, e o
    /// arquivo se lê como as âncoras do programa: uma abertura por bloco,
    /// como o `tls::Ancoras::de_pem` as conta, e nenhum cabeçalho.
    #[test]
    fn as_ancoras_publicas_da_imagem() {
        let pem = super::super::tls::publicas().expect("as ancoras publicas");
        let blocos = pem::parse_many(&pem).unwrap();
        assert_eq!(blocos.len(), 2);
        assert!(blocos.iter().all(|b| b.tag() == "CERTIFICATE"));
        assert!(blocos.iter().all(|b| b.headers().iter().next().is_none()));
        let texto = std::str::from_utf8(&pem).unwrap();
        assert_eq!(texto.matches("-----BEGIN ").count(), blocos.len());
        // Cabe no teto do programa, que lê 16 KiB.
        assert!(pem.len() <= 16 * 1024);
    }

    /// Os módulos da gestão de canister são os bytes que a PocketIC da
    /// [`VERSAO`] rodou na inspeção do ICP-4e: instalou o A, contou na
    /// memória estável, trocou pelo B em três pedaços e continuou contando.
    /// O SHA-256 de cada um é o hash que o `canister_status` diz do módulo
    /// instalado, e a suíte do kernel tem os mesmos.
    #[test]
    fn os_modulos_da_gestao() {
        let modulos = modulos();
        assert_eq!(modulos.len(), 2 + MODULOS_DO_GESTOR.len());
        let resumos = [
            "9b6cc41ff390673f7c41030d1764a945419bff2dd7260bf37e8cb6a4e82d6590",
            "4b80bb110309a6ba48366c96d3350bcf40688754e6a8bfc02f28ee9dc887d317",
        ];
        for ((caminho, bytes), esperado) in modulos.iter().zip(resumos) {
            assert!(caminho.starts_with("dados/icp/modulos/"), "{caminho}");
            assert!(bytes.starts_with(b"\x00asm\x01\x00\x00\x00"));
            assert_eq!(resumo(bytes), esperado, "{caminho}");
            // Num `fs.read` só, de 4 KiB, e em três pedaços de 128 bytes.
            assert!(bytes.len() <= 4096 && bytes.len().div_ceil(128) == 3);
        }
        // Os dois diferem só na versão, um byte da resposta dela.
        let (a, b) = (&modulos[0].1, &modulos[1].1);
        assert_eq!(modulo_estavel("A"), *a);
        assert_eq!(a.len(), b.len());
        let diferentes: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        assert_eq!(diferentes.len(), 1);
        assert_eq!((a[diferentes[0]], b[diferentes[0]]), (b'A', b'B'));
    }

    /// Um LEB128 sem sinal de `b` a partir de `i`: o valor e onde acaba.
    fn ler_leb(b: &[u8], mut i: usize) -> (usize, usize) {
        let (mut v, mut deslocamento) = (0usize, 0);
        loop {
            let byte = b[i];
            i += 1;
            v |= usize::from(byte & 0x7f) << deslocamento;
            if byte & 0x80 == 0 {
                return (v, i);
            }
            deslocamento += 7;
        }
    }

    /// Os módulos do gestor têm o tamanho exato de cada borda, a forma do
    /// Wasm — as seções em ordem, cada uma do tamanho que diz —, o
    /// enchimento dentro das páginas da memória, e cada pedaço de 1 MiB
    /// com um hash próprio. O código e as respostas são os do estável: só
    /// o enchimento muda.
    #[test]
    fn os_modulos_do_gestor_nas_bordas() {
        const PEDACO: usize = 1 << 20;
        let todos = modulos();
        let mut hashes = std::collections::BTreeSet::new();
        for (caminho, versao, total) in MODULOS_DO_GESTOR {
            let m = &todos.iter().find(|(c, _)| c == caminho).unwrap().1;
            assert_eq!(m.len(), total, "{caminho}");
            assert!(m.starts_with(b"\x00asm\x01\x00\x00\x00"));
            // As seções, em ordem, até o fim exato.
            let (mut i, mut anterior, mut paginas, mut dados) = (8, 0u8, 0, None);
            while i < m.len() {
                let id = m[i];
                assert!(id > anterior, "{caminho}: secao {id} fora de ordem");
                anterior = id;
                let (n, inicio) = ler_leb(m, i + 1);
                match id {
                    5 => paginas = ler_leb(m, inicio + 2).0,
                    11 => dados = Some(inicio),
                    _ => {}
                }
                i = inicio + n;
            }
            assert_eq!(i, m.len(), "{caminho}");
            // O terceiro segmento: ativo, na segunda página, dentro da memória.
            let mut j = dados.unwrap();
            let (segmentos, k) = ler_leb(m, j);
            assert_eq!(segmentos, 3);
            j = k;
            for s in 0..3 {
                // Ativo, com o deslocamento num `i32.const` e o `end`.
                assert_eq!(m[j..j + 2], [0x00, 0x41], "segmento ativo");
                let (deslocamento, fim_do_i32) = ler_leb(m, j + 2);
                assert_eq!(m[fim_do_i32], 0x0b);
                let (n, inicio) = ler_leb(m, fim_do_i32 + 1);
                if s == 2 {
                    // O LEB com sinal de 65 536 lido sem sinal é o mesmo:
                    // o último byte não tem o bit do sinal.
                    assert_eq!(deslocamento, 64 * 1024);
                    assert!(deslocamento + n <= paginas * 64 * 1024, "{caminho}");
                    assert!(n > total - 1024);
                }
                j = inicio + n;
            }
            assert_eq!(j, m.len());
            // Os pedaços de 1 MiB: quantos o gestor manda, cada um outro.
            let pedacos: Vec<&[u8]> = m.chunks(PEDACO).collect();
            assert_eq!(pedacos.len(), total.div_ceil(PEDACO));
            for p in pedacos {
                assert!(hashes.insert(resumo(p)), "{caminho}: pedaco repetido");
            }
            // O começo — tipos, importações, funções, exportações, código e
            // as respostas — é o do estável da mesma versão.
            let estavel = modulo_estavel(versao);
            let codigo = |b: &[u8]| -> Vec<u8> {
                let (mut i, mut v) = (8, Vec::new());
                while i < b.len() {
                    let (n, inicio) = ler_leb(b, i + 1);
                    if ![5, 11].contains(&b[i]) {
                        v.extend_from_slice(&b[i..inicio + n]);
                    }
                    i = inicio + n;
                }
                v
            };
            assert_eq!(codigo(m), codigo(&estavel), "{caminho}");
        }
        // As versões que se dizem são as das bordas, e os da gestão não
        // mudaram.
        assert_eq!(todos.len(), 5);
    }

    /// O LEB128 com sinal, nas bordas de um byte — as constantes do
    /// módulo.
    #[test]
    fn o_leb128_com_sinal() {
        assert_eq!(sleb(0), [0x00]);
        assert_eq!(sleb(63), [0x3f]);
        assert_eq!(sleb(64), [0xc0, 0x00]);
        assert_eq!(sleb(71), [0xc7, 0x00]);
        assert_eq!(sleb(-1), [0x7f]);
        assert_eq!(sleb(-64), [0x40]);
        assert_eq!(sleb(-65), [0xbf, 0x7f]);
        assert_eq!(leb(127), [0x7f]);
        assert_eq!(leb(128), [0x80, 0x01]);
    }
}
