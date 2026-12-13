//! `cargo xtask plataforma` — o Authenticode do iniciador e a plataforma
//! aprovada (R13-I6, I6.2a).
//!
//! # O que é a plataforma aprovada
//!
//! O firmware mede o iniciador no PCR 4 (`EV_EFI_BOOT_SERVICES_APPLICATION`)
//! pelo resumo **PE/COFF Authenticode** da imagem — não pelo SHA-256 do
//! arquivo. A I6 faz da plataforma aprovada um arquivo da própria
//! configuração medida, `/etc/duke/plataforma/iniciador`: o Authenticode
//! SHA-256 do `.efi` aprovado, em 64 dígitos hexadecimais minúsculos e uma
//! quebra de linha ([`texto_do_arquivo`]). Ele anda pelo `configure` e pelo
//! `confirm-configuration` que já existem; o kernel não grava a ESP nem
//! variável nenhuma. Esta ferramenta faz as pontas do lado do operador.
//!
//! # O Authenticode
//!
//! [`authenticode_sha256`] é o resumo da especificação (Windows
//! Authenticode PE Signature Format, "Calculating the PE Image Hash"), o que
//! o EDK II mede:
//!
//! 1. do começo do arquivo até o campo `CheckSum` do cabeçalho opcional,
//!    exclusive;
//! 2. do fim do `CheckSum` até a entrada 4 do diretório de dados — a tabela
//!    de certificados —, exclusive;
//! 3. do fim dessa entrada até o fim dos cabeçalhos (`SizeOfHeaders`);
//! 4. as seções com `SizeOfRawData` ≠ 0, **na ordem do arquivo**
//!    (`PointerToRawData` crescente), cada uma inteira;
//! 5. o resto do arquivo, **menos a tabela de certificados**.
//!
//! O `CheckSum` e a entrada 4 ficam de fora porque a assinatura os muda; a
//! tabela de certificados, porque é a própria assinatura. Uma imagem que a
//! especificação deixa ambígua é **recusada**, e nunca resumida de um jeito
//! que o firmware talvez não resuma: a tabela de certificados que não vai até
//! o fim do arquivo, as seções que se sobrepõem, que deixam folga entre si
//! ou que começam dentro dos cabeçalhos, e os cabeçalhos que não cabem.
//!
//! # Os comandos
//!
//! - `plataforma calcular --iniciador <.efi> [--saida <diretório>]`: o
//!   Authenticode do `.efi`. Com `--saida`, grava `plataforma/iniciador` no
//!   diretório — o `/etc/duke` novo que o `configuracao c` e o
//!   `configuration.stage` leem.
//! - `plataforma calcular --variavel <KEK|db|dbx> --antes <arquivo>
//!   --acrescimo <pacote> [--saida <diretório>]` (I6.7): a variável que o
//!   firmware guarda depois de acrescentar a ela o pacote autenticado do
//!   fabricante (`EFI_VARIABLE_APPEND_WRITE`) — **não** a concatenação: as
//!   assinaturas que ela já tem não entram de novo (a regra em
//!   [`super::assinaturas`]). `--antes` tem os bytes da variável de agora
//!   (um arquivo vazio se ela não existe; do `efivarfs`, sem os 4 bytes dos
//!   atributos). Diz o tamanho, as listas, as assinaturas novas e o
//!   SHA-256; com `--saida`, grava `plataforma/variaveis/<nome>` no
//!   diretório, o que o `configure` declara.
//!
//!   A regra se confere contra o firmware da bancada do ARM por `cargo
//!   xtask medicao acrescimo --arch aarch64` — uma bancada, fora deste
//!   comando de operador, que não chama o programa EFI de bancada.
//! - `plataforma escrever <alvo> --iniciador <.efi> --authenticode <hex>`: grava
//!   o `.efi` na ESP de `alvo` — uma imagem de disco (a ESP na partição de
//!   1 MiB) ou o diretório de uma ESP montada —, **recusando** o que não tem o
//!   Authenticode aprovado, **guardando** o de antes (`BOOTX64.EFI.antes-<16
//!   dígitos>`, no molde do `configuracao escrever`) e gravando num nome
//!   temporário antes de renomear. O FAT não troca de forma atômica: um corte
//!   no meio pode deixar um `.efi` estragado, e a volta é por mídia externa.
//! - `plataforma avaliar --registro <binary_bios_measurements> --pcrs
//!   <arquivo> [--iniciador <.efi> | --authenticode <hex>]`: a conferência
//!   de uma máquina física antes de instalar. O registro de eventos
//!   (`/sys/kernel/security/tpm0/binary_bios_measurements`) e os PCR 0–7 do
//!   banco SHA-256 (`tpm2_pcrread sha256:0,1,2,3,4,5,6,7`, ou oito linhas
//!   hexadecimais — [`ler_os_pcrs`]) passam pela **mesma** função pura que o
//!   kernel aplica no nascimento, `atualizacao::cadeia_tcg::avaliar`, com o
//!   SHA-256 do hospedeiro; nenhuma regra mora aqui. Com o iniciador, a
//!   imagem do PCR 4 tem de ser ele, como o kernel exige do
//!   `/etc/duke/plataforma/iniciador`. Diz cada critério que falhou e sai
//!   com falha quando a máquina não nasceria. A leitura dos PCR fora do
//!   Duke não é autenticada: o `avaliar` é uma previsão para o operador, e
//!   quem decide é o kernel, com a leitura autenticada dele.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use sha2::{Digest, Sha256};

/// Onde o Authenticode do iniciador mora em `/etc/duke`.
pub(crate) const CAMINHO_NO_ETC_DUKE: &str = "plataforma/iniciador";

/// O mesmo, a partir da raiz da imagem.
pub(crate) const CAMINHO_NA_RAIZ: &str = "etc/duke/plataforma/iniciador";

/// O pior que um PE de iniciador pode ter: sem isto, um cabeçalho que diz
/// milhares de seções faria o resumo ler à toa.
const MAIOR_NUMERO_DE_SECOES: usize = 96;

/// O maior `.efi` que a ferramenta lê: o do iniciador tem centenas de KiB.
const MAIOR_EFI: u64 = 64 << 20;

// ---------------------------------------------------------------------
// O Authenticode.
// ---------------------------------------------------------------------

fn u16_em(b: &[u8], de: usize) -> Result<u16, String> {
    b.get(de..de.checked_add(2).ok_or("deslocamento")?)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| format!("o arquivo acaba antes do byte {de}: não é um PE"))
}

fn u32_em(b: &[u8], de: usize) -> Result<u32, String> {
    b.get(de..de.checked_add(4).ok_or("deslocamento")?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| format!("o arquivo acaba antes do byte {de}: não é um PE"))
}

/// O que o Authenticode precisa saber de um PE.
#[derive(Debug)]
struct Forma {
    /// A máquina do cabeçalho COFF.
    maquina: u16,
    /// O deslocamento do campo `CheckSum`.
    checksum: usize,
    /// O deslocamento da entrada 4 do diretório de dados, se o cabeçalho a
    /// tem.
    entrada_de_certificados: Option<usize>,
    /// O fim dos cabeçalhos.
    cabecalhos: usize,
    /// A tabela de certificados: onde começa no arquivo e o tamanho.
    certificados: Option<(usize, usize)>,
    /// As seções com bytes no arquivo, na ordem do arquivo: onde começam e
    /// o tamanho.
    secoes: Vec<(usize, usize)>,
}

fn ler_a_forma(pe: &[u8]) -> Result<Forma, String> {
    if pe.get(..2) != Some(b"MZ") {
        return Err("não é um PE: falta o `MZ` do começo".into());
    }
    let pe_off = u32_em(pe, 0x3c)? as usize;
    if pe_off < 0x40 || pe.get(pe_off..pe_off.saturating_add(4)) != Some(b"PE\0\0") {
        return Err("não é um PE: falta a assinatura `PE\\0\\0`".into());
    }
    let maquina = u16_em(pe, pe_off + 4)?;
    let n_secoes = usize::from(u16_em(pe, pe_off + 6)?);
    let tam_opcional = usize::from(u16_em(pe, pe_off + 20)?);
    let opt = pe_off + 24;
    let dados = match u16_em(pe, opt)? {
        0x10b => 96,
        0x20b => 112,
        m => {
            return Err(format!(
                "o cabeçalho opcional tem a magia {m:#x}, e não PE32/PE32+"
            ));
        }
    };
    let n_dirs = u32_em(pe, opt + dados - 4)? as usize;
    if n_dirs > 16 {
        return Err(format!(
            "{n_dirs} entradas no diretório de dados: no máximo 16"
        ));
    }
    if tam_opcional < dados + 8 * n_dirs {
        return Err("o cabeçalho opcional é menor que os campos que ele mesmo declara".into());
    }
    let checksum = opt + 64;
    let cabecalhos = u32_em(pe, opt + 60)? as usize;
    let tabela_de_secoes = opt + tam_opcional;
    if n_secoes > MAIOR_NUMERO_DE_SECOES {
        return Err(format!(
            "{n_secoes} seções: no máximo {MAIOR_NUMERO_DE_SECOES}"
        ));
    }
    let fim_da_tabela = tabela_de_secoes + 40 * n_secoes;
    let entrada_de_certificados = (n_dirs > 4).then_some(opt + dados + 8 * 4);
    if cabecalhos > pe.len() || cabecalhos < fim_da_tabela || cabecalhos < checksum + 4 {
        return Err(format!(
            "SizeOfHeaders ({cabecalhos}) não cobre os cabeçalhos ({fim_da_tabela}) ou passa do arquivo ({})",
            pe.len()
        ));
    }

    let certificados = match entrada_de_certificados {
        Some(e) => {
            let desloc = u32_em(pe, e)? as usize;
            let tam = u32_em(pe, e + 4)? as usize;
            (tam != 0).then_some((desloc, tam))
        }
        None => None,
    };

    let mut secoes = Vec::new();
    for i in 0..n_secoes {
        let s = tabela_de_secoes + 40 * i;
        let tam = u32_em(pe, s + 16)? as usize;
        let desloc = u32_em(pe, s + 20)? as usize;
        if tam != 0 {
            secoes.push((desloc, tam));
        }
    }
    secoes.sort_by_key(|(desloc, _)| *desloc);

    // As seções, na ordem do arquivo, se seguem desde o fim dos cabeçalhos,
    // sem folga nem sobreposição: o resto do arquivo começa onde a soma dos
    // bytes resumidos acaba, e só então a posição e a soma são a mesma coisa.
    let mut soma = cabecalhos;
    for (desloc, tam) in &secoes {
        if *desloc != soma {
            return Err(format!(
                "uma seção começa em {desloc}, e a anterior acaba em {soma}: seções com folga ou sobrepostas"
            ));
        }
        soma = soma
            .checked_add(*tam)
            .filter(|f| *f <= pe.len())
            .ok_or("uma seção passa do fim do arquivo")?;
    }
    if let Some((desloc, tam)) = certificados
        && (desloc < soma || desloc.checked_add(tam) != Some(pe.len()))
    {
        return Err(format!(
            "a tabela de certificados ({desloc}, {tam} bytes) não vai do fim das seções ({soma}) até o fim do arquivo ({})",
            pe.len()
        ));
    }
    Ok(Forma {
        maquina,
        checksum,
        entrada_de_certificados,
        cabecalhos,
        certificados,
        secoes,
    })
}

/// O resumo PE/COFF Authenticode SHA-256 de `pe` — ver a documentação do
/// módulo. Recusa o que a especificação não fecha.
pub(crate) fn authenticode_sha256(pe: &[u8]) -> Result<[u8; 32], String> {
    let f = ler_a_forma(pe)?;
    let mut h = Sha256::new();
    h.update(&pe[..f.checksum]);
    match f.entrada_de_certificados {
        Some(e) => {
            h.update(&pe[f.checksum + 4..e]);
            h.update(&pe[e + 8..f.cabecalhos]);
        }
        None => h.update(&pe[f.checksum + 4..f.cabecalhos]),
    }
    let mut soma = f.cabecalhos;
    for (desloc, tam) in &f.secoes {
        h.update(&pe[*desloc..*desloc + *tam]);
        soma = *desloc + *tam;
    }
    let fim = f.certificados.map_or(pe.len(), |(desloc, _)| desloc);
    h.update(&pe[soma..fim]);
    Ok(h.finalize().into())
}

/// O nome do `.efi` da ESP para a máquina do PE.
fn nome_na_esp(pe: &[u8]) -> Result<&'static str, String> {
    match ler_a_forma(pe)?.maquina {
        0x8664 => Ok("BOOTX64.EFI"),
        0xaa64 => Ok("BOOTAA64.EFI"),
        m => Err(format!(
            "a máquina {m:#x} do PE não é x86_64 (0x8664) nem aarch64 (0xaa64)"
        )),
    }
}

// ---------------------------------------------------------------------
// O arquivo da plataforma.
// ---------------------------------------------------------------------

/// Os bytes de `/etc/duke/plataforma/iniciador`: o Authenticode em 64
/// dígitos hexadecimais minúsculos e uma quebra de linha. Uma grafia só: o
/// `C` da configuração é o resumo destes bytes.
pub(crate) fn texto_do_arquivo(authenticode: &[u8; 32]) -> String {
    format!("{}\n", sigilo::hex_de(authenticode))
}

/// O Authenticode que um arquivo da plataforma diz — só a grafia de
/// [`texto_do_arquivo`].
// Quem lê é o kernel, na I6.1: aqui só a conferência da imagem e os testes.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn ler_o_arquivo(bytes: &[u8]) -> Result<[u8; 32], String> {
    let texto = std::str::from_utf8(bytes).map_err(|_| "o arquivo não é texto")?;
    texto
        .strip_suffix('\n')
        .and_then(atualizacao::resumo_do_hex)
        .ok_or_else(|| {
            "o arquivo não é 64 dígitos hexadecimais minúsculos e uma quebra de linha".into()
        })
}

/// O arquivo da plataforma para o `.efi` em `efi`: o par (os bytes do
/// arquivo, o Authenticode).
pub(crate) fn arquivo_do_iniciador(efi: &Path) -> Result<(Vec<u8>, [u8; 32]), String> {
    let pe = ler_o_efi(efi)?;
    let a = authenticode_sha256(&pe).map_err(|e| format!("{}: {e}", efi.display()))?;
    Ok((texto_do_arquivo(&a).into_bytes(), a))
}

fn ler_o_efi(efi: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(efi).map_err(|e| format!("{}: {e}", efi.display()))?;
    if !meta.is_file() || meta.len() > MAIOR_EFI {
        return Err(format!(
            "{}: não é um arquivo de até {MAIOR_EFI} bytes",
            efi.display()
        ));
    }
    std::fs::read(efi).map_err(|e| format!("{}: {e}", efi.display()))
}

// ---------------------------------------------------------------------
// A ESP: uma imagem de disco, ou um diretório montado.
// ---------------------------------------------------------------------

/// Onde a ESP está.
enum Esp {
    /// Um diretório: a ESP montada.
    Diretorio(PathBuf),
    /// Uma imagem de disco, a ESP no `@@<deslocamento>` do `mtools`.
    Imagem(PathBuf, &'static str),
}

/// O `EFI/BOOT` da ESP.
const DIR_DO_BOOT: &str = "EFI/BOOT";

impl Esp {
    fn de(alvo: &Path) -> Result<Esp, String> {
        let meta =
            std::fs::symlink_metadata(alvo).map_err(|e| format!("{}: {e}", alvo.display()))?;
        if meta.is_dir() {
            Ok(Esp::Diretorio(alvo.to_path_buf()))
        } else if meta.is_file() {
            Ok(Esp::Imagem(alvo.to_path_buf(), "@@1M"))
        } else {
            Err(format!(
                "{}: nem uma imagem de disco nem um diretório",
                alvo.display()
            ))
        }
    }

    fn imagem_do_mtools(img: &Path, desloc: &str) -> String {
        format!("{}{desloc}", img.display())
    }

    /// Os nomes do `EFI/BOOT`.
    fn nomes(&self) -> Result<Vec<String>, String> {
        match self {
            Esp::Diretorio(raiz) => {
                let mut caminho = raiz.clone();
                for parte in DIR_DO_BOOT.split('/') {
                    caminho.push(parte);
                    match std::fs::symlink_metadata(&caminho) {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => {
                            return Err(format!(
                                "{}: um link ou um arquivo no lugar de um diretório",
                                caminho.display()
                            ));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                        Err(e) => return Err(format!("{}: {e}", caminho.display())),
                    }
                }
                let mut v = Vec::new();
                for e in std::fs::read_dir(&caminho)
                    .map_err(|e| format!("{}: {e}", caminho.display()))?
                {
                    let e = e.map_err(|e| format!("{}: {e}", caminho.display()))?;
                    v.push(
                        e.file_name().into_string().map_err(|_| {
                            format!("{}: um nome que não é UTF-8", caminho.display())
                        })?,
                    );
                }
                Ok(v)
            }
            Esp::Imagem(img, desloc) => {
                let i = Esp::imagem_do_mtools(img, desloc);
                let saida = Command::new("mdir")
                    .args(["-b", "-i", &i, &format!("::/{DIR_DO_BOOT}")])
                    .output()
                    .map_err(|e| format!("não foi possível executar `mdir`: {e}"))?;
                if !saida.status.success() {
                    // `EFI/BOOT` ainda não existe.
                    return Ok(Vec::new());
                }
                Ok(String::from_utf8_lossy(&saida.stdout)
                    .lines()
                    .filter_map(|l| l.trim().rsplit('/').next().map(str::to_string))
                    .filter(|n| !n.is_empty())
                    .collect())
            }
        }
    }

    /// Os bytes de `nome` em `EFI/BOOT`, se ele existe (o FAT não distingue
    /// maiúsculas de minúsculas).
    fn ler(&self, nome: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(real) = self
            .nomes()?
            .into_iter()
            .find(|n| n.eq_ignore_ascii_case(nome))
        else {
            return Ok(None);
        };
        match self {
            Esp::Diretorio(raiz) => {
                let caminho = raiz.join(DIR_DO_BOOT).join(&real);
                let m = std::fs::symlink_metadata(&caminho)
                    .map_err(|e| format!("{}: {e}", caminho.display()))?;
                if !m.is_file() || m.len() > MAIOR_EFI {
                    return Err(format!(
                        "{}: não é um arquivo de até {MAIOR_EFI} bytes",
                        caminho.display()
                    ));
                }
                std::fs::read(&caminho)
                    .map(Some)
                    .map_err(|e| format!("{}: {e}", caminho.display()))
            }
            Esp::Imagem(img, desloc) => {
                let i = Esp::imagem_do_mtools(img, desloc);
                let saida = Command::new("mcopy")
                    .args(["-i", &i, &format!("::/{DIR_DO_BOOT}/{real}"), "-"])
                    .output()
                    .map_err(|e| format!("não foi possível executar `mcopy`: {e}"))?;
                if !saida.status.success() {
                    return Err(format!(
                        "`mcopy` falhou: {}",
                        String::from_utf8_lossy(&saida.stderr).trim()
                    ));
                }
                Ok(Some(saida.stdout))
            }
        }
    }

    /// Grava `bytes` em `nome`, num arquivo que ainda não existe ou que é do
    /// próprio `xtask` (o temporário), e o faz chegar ao meio de gravação.
    fn gravar(&self, nome: &str, bytes: &[u8]) -> Result<(), String> {
        match self {
            Esp::Diretorio(raiz) => {
                let dir = raiz.join(DIR_DO_BOOT);
                std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                let caminho = dir.join(nome);
                if std::fs::symlink_metadata(&caminho).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(format!("{}: um link", caminho.display()));
                }
                let mut f = std::fs::File::create(&caminho)
                    .map_err(|e| format!("{}: {e}", caminho.display()))?;
                std::io::Write::write_all(&mut f, bytes)
                    .map_err(|e| format!("{}: {e}", caminho.display()))?;
                f.sync_all()
                    .map_err(|e| format!("{}: {e}", caminho.display()))
            }
            Esp::Imagem(img, desloc) => {
                let i = Esp::imagem_do_mtools(img, desloc);
                for d in ["::/EFI", "::/EFI/BOOT"] {
                    let _ = Command::new("mmd").args(["-i", &i, d]).output();
                }
                let origem =
                    std::env::temp_dir().join(format!("xtask-plataforma-{}", std::process::id()));
                std::fs::write(&origem, bytes).map_err(|e| format!("{}: {e}", origem.display()))?;
                let r = super::ferramenta(
                    "mcopy",
                    &[
                        "-o",
                        "-i",
                        &i,
                        &origem.display().to_string(),
                        &format!("::/{DIR_DO_BOOT}/{nome}"),
                    ],
                );
                let _ = std::fs::remove_file(&origem);
                r
            }
        }
    }

    /// Faz de `temporario` o `destino`, por cima do que houver.
    fn renomear(&self, temporario: &str, destino: &str) -> Result<(), String> {
        match self {
            Esp::Diretorio(raiz) => {
                let dir = raiz.join(DIR_DO_BOOT);
                std::fs::rename(dir.join(temporario), dir.join(destino))
                    .map_err(|e| format!("{}: {e}", dir.join(destino).display()))?;
                // O diretório com a entrada nova, no meio de gravação.
                std::fs::File::open(&dir)
                    .and_then(|d| d.sync_all())
                    .map_err(|e| format!("{}: {e}", dir.display()))
            }
            Esp::Imagem(img, desloc) => {
                let i = Esp::imagem_do_mtools(img, desloc);
                if self
                    .nomes()?
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(destino))
                {
                    super::ferramenta("mdel", &["-i", &i, &format!("::/{DIR_DO_BOOT}/{destino}")])?;
                }
                super::ferramenta(
                    "mren",
                    &[
                        "-i",
                        &i,
                        &format!("::/{DIR_DO_BOOT}/{temporario}"),
                        &format!("::/{DIR_DO_BOOT}/{destino}"),
                    ],
                )
            }
        }
    }

    fn descricao(&self) -> String {
        match self {
            Esp::Diretorio(d) => d.display().to_string(),
            Esp::Imagem(i, _) => format!("{} (a ESP da imagem)", i.display()),
        }
    }
}

/// O nome com que o `.efi` de antes fica guardado: os 16 primeiros dígitos
/// do Authenticode dele, ou — se ele nem é um PE, o que um corte no meio da
/// gravação deixa — os do SHA-256 dos bytes, com a marca `ilegivel`.
fn nome_do_de_antes(nome: &str, antes: &[u8]) -> (String, Option<[u8; 32]>) {
    match authenticode_sha256(antes) {
        Ok(a) => (
            format!("{nome}.antes-{}", &sigilo::hex_de(&a)[..16]),
            Some(a),
        ),
        Err(_) => (
            format!(
                "{nome}.antes-ilegivel-{}",
                &sigilo::hex_de(&Sha256::digest(antes))[..16]
            ),
            None,
        ),
    }
}

/// O que `escrever` fez.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Escrito {
    /// A ESP já tinha o `.efi` aprovado.
    JaEra,
    /// Gravou; o de antes ficou guardado em `guardado`, se havia.
    Gravou {
        guardado: Option<(String, Option<[u8; 32]>)>,
    },
}

/// Grava na ESP `esp` o `.efi` `efi`, só se o Authenticode dele é `aprovado`.
///
/// 1. confere o Authenticode — antes de qualquer escrita;
/// 2. guarda o `.efi` de antes, lendo-o de volta;
/// 3. grava o novo num nome temporário e o lê de volta, conferindo o
///    Authenticode;
/// 4. renomeia, e confere de novo o que a ESP passou a ter.
fn escrever_na_esp_de(esp: &Esp, efi: &Path, aprovado: &[u8; 32]) -> Result<Escrito, String> {
    let novo = ler_o_efi(efi)?;
    let a = authenticode_sha256(&novo).map_err(|e| format!("{}: {e}", efi.display()))?;
    if &a != aprovado {
        return Err(format!(
            "{}: o Authenticode é {}, e o aprovado é {}: nada foi escrito",
            efi.display(),
            sigilo::hex_de(&a),
            sigilo::hex_de(aprovado)
        ));
    }
    let nome = nome_na_esp(&novo)?;
    let temporario = format!("{nome}.novo");

    let antes = esp.ler(nome)?;
    if antes.as_deref() == Some(novo.as_slice()) {
        return Ok(Escrito::JaEra);
    }
    let guardado = match &antes {
        Some(antes) => {
            let (guardado, dele) = nome_do_de_antes(nome, antes);
            match esp.ler(&guardado)? {
                Some(ja) if ja == *antes => {}
                Some(_) => {
                    return Err(format!(
                        "`{guardado}` já existe na ESP e é outro arquivo: guarde-o fora dali antes"
                    ));
                }
                None => {
                    esp.gravar(&guardado, antes)?;
                    if esp.ler(&guardado)?.as_deref() != Some(antes.as_slice()) {
                        return Err(format!(
                            "o `{guardado}` guardado não se lê igual ao de antes: nada mais foi escrito"
                        ));
                    }
                }
            }
            Some((guardado, dele))
        }
        None => None,
    };

    esp.gravar(&temporario, &novo)?;
    let lido = esp
        .ler(&temporario)?
        .ok_or_else(|| format!("o `{temporario}` gravado não aparece na ESP"))?;
    if authenticode_sha256(&lido).as_ref() != Ok(aprovado) {
        return Err(format!(
            "o `{temporario}` gravado não tem o Authenticode aprovado: o `{nome}` não foi trocado"
        ));
    }
    esp.renomear(&temporario, nome)?;
    let depois = esp
        .ler(nome)?
        .ok_or_else(|| format!("o `{nome}` sumiu depois da troca"))?;
    if authenticode_sha256(&depois).as_ref() != Ok(aprovado) {
        return Err(format!(
            "o `{nome}` da ESP não tem o Authenticode aprovado depois da troca"
        ));
    }
    Ok(Escrito::Gravou { guardado })
}

/// O `escrever` sem a saída do comando: grava o `.efi` `efi` na ESP de
/// `alvo` — uma imagem de disco ou o diretório de uma ESP montada —, só com
/// o Authenticode `aprovado`, guardando o de antes. Os cenários da troca do
/// iniciador (a C-3 (p), a I6.3) o usam como o operador.
pub(crate) fn escrever_o_iniciador(
    alvo: &Path,
    efi: &Path,
    aprovado: &[u8; 32],
) -> Result<(), String> {
    escrever_na_esp_de(&Esp::de(alvo)?, efi, aprovado).map(drop)
}

// ---------------------------------------------------------------------
// Os comandos.
// ---------------------------------------------------------------------

const USO: &str = "uso: cargo xtask plataforma calcular --iniciador <.efi> [--saida <diretório>] \
     | plataforma calcular --variavel <KEK|db|dbx> --antes <a variável de agora> --acrescimo <pacote autenticado> [--saida <diretório>] \
     | plataforma escrever <imagem ou ESP montada> --iniciador <.efi> --authenticode <hex> \
     | plataforma avaliar --registro <binary_bios_measurements> --pcrs <tpm2_pcrread sha256:0-7> [--iniciador <.efi> | --authenticode <hex>]";

fn calcular(args: &[String]) -> Result<ExitCode, String> {
    if let Some(nome) = super::extrair_valor(args, "--variavel") {
        if super::extrair_valor(args, "--iniciador").is_some() {
            return Err("calcular: --iniciador ou --variavel, um de cada vez".into());
        }
        return calcular_a_variavel(nome, args);
    }
    let efi = super::extrair_valor(args, "--iniciador")
        .ok_or("calcular pede --iniciador <.efi> ou --variavel <KEK|db|dbx>")?;
    let (arquivo, a) = arquivo_do_iniciador(Path::new(efi))?;
    println!(
        "[xtask] Authenticode SHA-256 de {efi}: {}",
        sigilo::hex_de(&a)
    );
    if let Some(saida) = super::extrair_valor(args, "--saida") {
        let destino = Path::new(saida).join(CAMINHO_NO_ETC_DUKE);
        let pai = destino.parent().ok_or("sem diretório")?;
        std::fs::create_dir_all(pai).map_err(|e| format!("{}: {e}", pai.display()))?;
        if std::fs::symlink_metadata(&destino).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("{}: um link", destino.display()));
        }
        std::fs::write(&destino, &arquivo).map_err(|e| format!("{}: {e}", destino.display()))?;
        println!(
            "[xtask] {} gravado: o `/etc/duke` novo leva a plataforma; o `configuracao c` e o `configuration.stage` o leem daí",
            destino.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// As variáveis do Secure Boot que crescem por acréscimo e que o
/// `configure` declara (`plataforma/variaveis/<nome>`).
const VARIAVEIS_DE_ACRESCIMO: [&str; 3] = ["KEK", "db", "dbx"];

/// Lê um arquivo de até [`super::assinaturas::MAIOR_VALOR`] bytes.
fn ler_o_valor(caminho: &str, o_que: &str) -> Result<Vec<u8>, String> {
    let m = std::fs::metadata(caminho).map_err(|e| format!("{o_que} {caminho}: {e}"))?;
    if !m.is_file() || m.len() > super::assinaturas::MAIOR_VALOR as u64 {
        return Err(format!(
            "{o_que} {caminho}: não é um arquivo de até {} bytes",
            super::assinaturas::MAIOR_VALOR
        ));
    }
    std::fs::read(caminho).map_err(|e| format!("{o_que} {caminho}: {e}"))
}

/// `plataforma calcular --variavel`: a variável que o firmware guarda
/// depois do acréscimo (`super::assinaturas`), e, com `--saida`, o
/// `plataforma/variaveis/<nome>` do `/etc/duke` novo.
fn calcular_a_variavel(nome: &str, args: &[String]) -> Result<ExitCode, String> {
    if !VARIAVEIS_DE_ACRESCIMO.contains(&nome) {
        return Err(format!(
            "calcular --variavel {nome}: só {VARIAVEIS_DE_ACRESCIMO:?}, as que crescem por acréscimo; o PK se declara inteiro"
        ));
    }
    let antes = super::extrair_valor(args, "--antes").ok_or(
        "calcular --variavel pede --antes <a variável de agora, os bytes dela; um arquivo vazio se ela não existe>",
    )?;
    let acrescimo = super::extrair_valor(args, "--acrescimo")
        .ok_or("calcular --variavel pede --acrescimo <o pacote autenticado do fabricante>")?;
    let antes_bytes = ler_o_valor(antes, "--antes")?;
    let pacote = ler_o_valor(acrescimo, "--acrescimo")?;
    let listas = super::assinaturas::listas_do_pacote(&pacote)?;
    let depois = super::assinaturas::acrescentar(&antes_bytes, listas)
        .map_err(|e| format!("{e}{}", super::assinaturas::dica_do_efivarfs(&antes_bytes)))?;
    let (n_listas, n_assinaturas) = super::assinaturas::conferir(&depois, "a variável de depois")?;
    let acrescidas = n_assinaturas - super::assinaturas::conferir(&antes_bytes, "--antes")?.1;
    println!(
        "[xtask] {nome} depois do acréscimo: {} bytes, {n_listas} listas, {n_assinaturas} assinaturas ({acrescidas} novas), SHA-256 {}",
        depois.len(),
        super::assinaturas::resumo(&depois)
    );
    if depois == antes_bytes {
        println!(
            "[xtask] o acréscimo não muda o {nome}: a variável já tem todas as assinaturas do pacote, e o PCR 7 não muda; ele pode até recusar o pacote (o AAVMF diz EFI_INVALID_PARAMETER)"
        );
    }
    if let Some(saida) = super::extrair_valor(args, "--saida") {
        let destino = Path::new(saida).join("plataforma/variaveis").join(nome);
        let pai = destino.parent().ok_or("sem diretório")?;
        std::fs::create_dir_all(pai).map_err(|e| format!("{}: {e}", pai.display()))?;
        if std::fs::symlink_metadata(&destino).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("{}: um link", destino.display()));
        }
        std::fs::write(&destino, &depois).map_err(|e| format!("{}: {e}", destino.display()))?;
        println!(
            "[xtask] {} gravado: o `/etc/duke` novo declara o {nome} que o firmware guarda depois do acréscimo",
            destino.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn escrever(alvo: &str, args: &[String]) -> Result<ExitCode, String> {
    let efi =
        super::extrair_valor(args, "--iniciador").ok_or("escrever pede --iniciador <.efi>")?;
    let aprovado = super::extrair_valor(args, "--authenticode")
        .and_then(atualizacao::resumo_do_hex)
        .ok_or(
            "escrever pede --authenticode <o aprovado, em 64 dígitos hexadecimais minúsculos>",
        )?;
    let esp = Esp::de(Path::new(alvo))?;
    match escrever_na_esp_de(&esp, Path::new(efi), &aprovado)? {
        Escrito::JaEra => println!(
            "[xtask] {}: a ESP já tem o iniciador aprovado ({}): nada a escrever",
            esp.descricao(),
            sigilo::hex_de(&aprovado)
        ),
        Escrito::Gravou { guardado } => {
            if let Some((nome, dele)) = guardado {
                match dele {
                    Some(a) => println!(
                        "[xtask] o iniciador de antes ficou em {DIR_DO_BOOT}/{nome}: Authenticode {} — guarde-o até a confirmação; a volta é `cargo xtask plataforma escrever {alvo} --iniciador <o guardado> --authenticode {}`",
                        sigilo::hex_de(&a),
                        sigilo::hex_de(&a)
                    ),
                    None => println!(
                        "[xtask] o iniciador de antes não era um PE legível (um corte no meio de uma gravação?) e ficou em {DIR_DO_BOOT}/{nome}"
                    ),
                }
            }
            println!(
                "[xtask] {}: iniciador escrito, Authenticode {} — reinicie a máquina; o FAT não troca de forma atômica: um corte no meio da escrita pede a volta por mídia externa",
                esp.descricao(),
                sigilo::hex_de(&aprovado)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------
// O `avaliar`: a máquina física antes de instalar.
// ---------------------------------------------------------------------

/// O SHA-256 das partes concatenadas: o `resumir` da avaliação.
fn sha256_das_partes(partes: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in partes {
        h.update(p);
    }
    h.finalize().into()
}

/// `H(PCR ‖ resumo)`: o `estender` da avaliação.
fn estender_sha256(pcr: &[u8; 32], resumo: &[u8; 32]) -> [u8; 32] {
    sha256_das_partes(&[pcr, resumo])
}

/// Os PCR 0–7 do banco SHA-256 que a máquina leu. Duas grafias:
///
/// - oito linhas de 64 dígitos hexadecimais, o PCR 0 primeiro (a dos
///   registros de `atualizacao/tests/registros/`);
/// - a saída de `tpm2_pcrread sha256:0,1,2,3,4,5,6,7`: um cabeçalho
///   `sha256:` e as linhas `<n> : 0x<64 dígitos>`. Os outros bancos e os PCR
///   acima do 7 se ignoram.
///
/// Recusa um PCR repetido, um que falta e o que não é um resumo SHA-256.
pub(crate) fn ler_os_pcrs(texto: &str) -> Result<[[u8; 32]; 8], String> {
    let hex = |s: &str| atualizacao::resumo_do_hex(&s.to_ascii_lowercase());
    let mut pcrs: [Option<[u8; 32]>; 8] = [None; 8];
    let linhas: Vec<&str> = texto
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if linhas.iter().all(|l| !l.contains(':')) {
        if linhas.len() != 8 {
            return Err(format!(
                "os PCR: {} linhas, e a grafia simples são oito resumos (o PCR 0 primeiro)",
                linhas.len()
            ));
        }
        for (i, l) in linhas.iter().enumerate() {
            pcrs[i] = Some(hex(l).ok_or_else(|| {
                format!(
                    "os PCR: a linha {} não é um resumo SHA-256 em hexadecimal",
                    i + 1
                )
            })?);
        }
    } else {
        let mut no_sha256 = false;
        for l in linhas {
            if let Some(banco) = l.strip_suffix(':') {
                no_sha256 = banco.trim() == "sha256";
                continue;
            }
            if !no_sha256 {
                continue;
            }
            let (n, valor) = l
                .split_once(':')
                .ok_or_else(|| format!("os PCR: a linha `{l}` não é `<n> : 0x<resumo>`"))?;
            let n: usize = n
                .trim()
                .parse()
                .map_err(|_| format!("os PCR: `{}` não é o número de um PCR", n.trim()))?;
            if n >= 8 {
                continue;
            }
            let valor = valor.trim();
            let valor = valor
                .strip_prefix("0x")
                .or_else(|| valor.strip_prefix("0X"))
                .unwrap_or(valor);
            let r =
                hex(valor).ok_or_else(|| format!("os PCR: o PCR {n} não é um resumo SHA-256"))?;
            if pcrs[n].replace(r).is_some() {
                return Err(format!("os PCR: o PCR {n} aparece duas vezes"));
            }
        }
    }
    let mut saida = [[0u8; 32]; 8];
    for (i, p) in pcrs.iter().enumerate() {
        saida[i] = p.ok_or_else(|| format!("os PCR: falta o PCR {i} do banco SHA-256"))?;
    }
    Ok(saida)
}

/// A avaliação de um registro contra os PCR lidos, pela função pura da
/// cadeia do TCG — a mesma regra que o kernel aplica no nascimento
/// (`atualizacao::cadeia_tcg`). Com `declarado`, a imagem do PCR 4 tem de
/// ser esse Authenticode, como o kernel exige do `/etc/duke/plataforma/iniciador`.
pub(crate) fn avaliar_o_registro(
    registro: &[u8],
    lidos: &[[u8; 32]; 8],
    declarado: Option<&[u8; 32]>,
) -> atualizacao::cadeia_tcg::Avaliacao {
    use atualizacao::cadeia_tcg;
    let mut a = match atualizacao::registro_tcg::ler(registro) {
        Ok(eventos) => cadeia_tcg::avaliar(eventos, lidos, sha256_das_partes, estender_sha256),
        // O erro do cabeçalho: a mesma `Ilegivel` que a avaliação dá a um
        // evento que o leitor recusa.
        Err(e) => cadeia_tcg::avaliar(
            core::iter::once(Err(e)),
            lidos,
            sha256_das_partes,
            estender_sha256,
        ),
    };
    if let Some(d) = declarado {
        a.exigir_iniciador(d);
    }
    a
}

/// O relatório do `avaliar`, linha a linha.
pub(crate) fn relatorio_da_avaliacao(
    a: &atualizacao::cadeia_tcg::Avaliacao,
    declarado: Option<&[u8; 32]>,
) -> Vec<String> {
    use atualizacao::cadeia_tcg::EstadoDoSecureBoot as Sb;
    let mut l = Vec::new();
    l.push(format!("eventos lidos: {}", a.eventos()));
    l.push(match a.localidade() {
        Some(n) => format!("a partida (StartupLocality): a localidade {n}"),
        None => "a partida (StartupLocality): nenhuma conferida — o PCR 0 partiu de zero".into(),
    });
    l.push(format!(
        "o Secure Boot (só relatório, não decide): {}",
        match a.secure_boot() {
            Sb::Ausente => "sem o evento conferido",
            Sb::Vazio => "vazio",
            Sb::Desligado => "desligado",
            Sb::Ligado => "ligado",
            Sb::Outro => "um valor estranho",
        }
    ));
    l.push(format!("as imagens no PCR 4: {}", a.imagens_no_pcr4()));
    if let Some(r4) = a.resumo4() {
        l.push(format!(
            "a imagem do PCR 4 (o Authenticode do iniciador que bootou): {}",
            sigilo::hex_de(r4.imagem())
        ));
    }
    if let Some(d) = declarado {
        l.push(format!("o iniciador declarado: {}", sigilo::hex_de(d)));
    }
    if a.aprovada() {
        l.push("o boot medido é válido: esta máquina nasce na produção".into());
    } else {
        l.push(format!(
            "o boot medido NÃO é válido ({} critério(s)): esta máquina não nasce na produção",
            a.falhas().len()
        ));
        for f in a.falhas() {
            l.push(format!("  - {f}"));
        }
        if a.transbordou() {
            l.push("  - (e mais: a lista transbordou)".into());
        }
    }
    l
}

fn avaliar(args: &[String]) -> Result<ExitCode, String> {
    let caminho_do_registro = super::extrair_valor(args, "--registro")
        .ok_or("avaliar pede --registro <binary_bios_measurements>")?;
    let caminho_dos_pcrs = super::extrair_valor(args, "--pcrs")
        .ok_or("avaliar pede --pcrs <a saída de `tpm2_pcrread sha256:0,1,2,3,4,5,6,7`>")?;
    let registro =
        std::fs::read(caminho_do_registro).map_err(|e| format!("{caminho_do_registro}: {e}"))?;
    let pcrs = std::fs::read_to_string(caminho_dos_pcrs)
        .map_err(|e| format!("{caminho_dos_pcrs}: {e}"))
        .and_then(|t| ler_os_pcrs(&t))?;
    let declarado = match (
        super::extrair_valor(args, "--iniciador"),
        super::extrair_valor(args, "--authenticode"),
    ) {
        (Some(_), Some(_)) => {
            return Err("avaliar pede --iniciador ou --authenticode, não os dois".into());
        }
        (Some(efi), None) => Some(arquivo_do_iniciador(Path::new(efi))?.1),
        (None, Some(hex)) => Some(
            atualizacao::resumo_do_hex(hex)
                .ok_or("--authenticode: 64 dígitos hexadecimais minúsculos")?,
        ),
        (None, None) => None,
    };
    let a = avaliar_o_registro(&registro, &pcrs, declarado.as_ref());
    for linha in relatorio_da_avaliacao(&a, declarado.as_ref()) {
        println!("[xtask] {linha}");
    }
    if declarado.is_none() {
        println!(
            "[xtask] sem --iniciador nem --authenticode, o iniciador declarado não se conferiu: o kernel exige que a imagem do PCR 4 seja a de /etc/duke/plataforma/iniciador"
        );
    }
    Ok(if a.aprovada() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub(crate) fn plataforma(posicionais: &[&str], args: &[String]) -> Result<ExitCode, String> {
    match (posicionais.get(1).copied(), posicionais.get(2).copied()) {
        (Some("calcular"), None) => calcular(args),
        (Some("escrever"), Some(alvo)) => escrever(alvo, args),
        (Some("avaliar"), None) => avaliar(args),
        _ => Err(USO.into()),
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::temporario::Temporario;

    // ----- um construtor de PE, para os vetores ------------------------

    /// A forma de um PE de teste.
    struct Pe {
        pe32_mais: bool,
        maquina: u16,
        checksum: u32,
        secoes: Vec<Vec<u8>>,
        /// Bytes depois da última seção, antes da tabela de certificados.
        sobra: Vec<u8>,
        /// A tabela de certificados, se houver.
        certificados: Option<Vec<u8>>,
        /// Entradas do diretório de dados.
        entradas: u32,
    }

    impl Pe {
        fn novo() -> Pe {
            Pe {
                pe32_mais: true,
                maquina: 0x8664,
                checksum: 0,
                secoes: vec![
                    (0..700).map(|i| (i % 251) as u8).collect(),
                    (0..300).map(|i| (i * 7 % 253) as u8).collect(),
                ],
                sobra: Vec::new(),
                certificados: None,
                entradas: 16,
            }
        }
    }

    /// O arquivo, e o que o Authenticode tem de resumir — montado das peças,
    /// sem passar pelo leitor.
    struct Construido {
        arquivo: Vec<u8>,
        esperado: Vec<u8>,
        checksum: usize,
        entrada4: usize,
        cabecalhos: usize,
    }

    fn alinhar(v: &mut Vec<u8>, a: usize) {
        while !v.len().is_multiple_of(a) {
            v.push(0);
        }
    }

    fn construir(p: &Pe) -> Construido {
        let dados = if p.pe32_mais { 112 } else { 96 };
        let tam_opcional = dados + 8 * p.entradas as usize;
        let pe_off = 0x80usize;
        let opt = pe_off + 24;
        let tabela = opt + tam_opcional;
        let cabecalhos_len = (tabela + 40 * p.secoes.len()).div_ceil(0x200) * 0x200;

        let mut f = vec![0u8; cabecalhos_len];
        f[..2].copy_from_slice(b"MZ");
        f[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        f[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        f[pe_off + 4..pe_off + 6].copy_from_slice(&p.maquina.to_le_bytes());
        f[pe_off + 6..pe_off + 8].copy_from_slice(&(p.secoes.len() as u16).to_le_bytes());
        f[pe_off + 20..pe_off + 22].copy_from_slice(&(tam_opcional as u16).to_le_bytes());
        f[opt..opt + 2]
            .copy_from_slice(&(if p.pe32_mais { 0x20bu16 } else { 0x10b }).to_le_bytes());
        f[opt + 60..opt + 64].copy_from_slice(&(cabecalhos_len as u32).to_le_bytes());
        f[opt + 64..opt + 68].copy_from_slice(&p.checksum.to_le_bytes());
        f[opt + dados - 4..opt + dados].copy_from_slice(&p.entradas.to_le_bytes());
        // Bytes distintos nos cabeçalhos: um deslocamento errado se vê.
        for (i, b) in f[opt + 68..opt + dados - 4].iter_mut().enumerate() {
            *b = 0x40 + (i % 17) as u8;
        }

        let mut corpo = Vec::new();
        let mut ptr = cabecalhos_len;
        for (i, s) in p.secoes.iter().enumerate() {
            let h = tabela + 40 * i;
            let mut bruto = s.clone();
            alinhar(&mut bruto, 0x200);
            f[h + 16..h + 20].copy_from_slice(&(bruto.len() as u32).to_le_bytes());
            f[h + 20..h + 24].copy_from_slice(&(ptr as u32).to_le_bytes());
            ptr += bruto.len();
            corpo.extend_from_slice(&bruto);
        }
        corpo.extend_from_slice(&p.sobra);
        let fim_do_corpo = cabecalhos_len + corpo.len();
        let entrada4 = opt + dados + 8 * 4;
        if let (Some(c), true) = (&p.certificados, p.entradas > 4) {
            f[entrada4..entrada4 + 4].copy_from_slice(&(fim_do_corpo as u32).to_le_bytes());
            f[entrada4 + 4..entrada4 + 8].copy_from_slice(&(c.len() as u32).to_le_bytes());
        }
        let mut arquivo = f;
        arquivo.extend_from_slice(&corpo);
        if let Some(c) = &p.certificados {
            arquivo.extend_from_slice(c);
        }

        // O que se resume, das peças.
        let checksum = opt + 64;
        let mut esperado = Vec::new();
        esperado.extend_from_slice(&arquivo[..checksum]);
        if p.entradas > 4 {
            esperado.extend_from_slice(&arquivo[checksum + 4..entrada4]);
            esperado.extend_from_slice(&arquivo[entrada4 + 8..cabecalhos_len]);
        } else {
            esperado.extend_from_slice(&arquivo[checksum + 4..cabecalhos_len]);
        }
        esperado.extend_from_slice(&corpo);
        Construido {
            arquivo,
            esperado,
            checksum,
            entrada4,
            cabecalhos: cabecalhos_len,
        }
    }

    fn sha(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    // ----- o Authenticode ----------------------------------------------

    #[test]
    fn o_pe_sem_certificado_resume_so_o_que_a_especificacao_manda() {
        for pe32_mais in [true, false] {
            let c = construir(&Pe {
                pe32_mais,
                ..Pe::novo()
            });
            assert_eq!(authenticode_sha256(&c.arquivo).unwrap(), sha(&c.esperado));
        }
    }

    #[test]
    fn o_pe_com_a_tabela_de_certificados_a_deixa_de_fora() {
        for pe32_mais in [true, false] {
            let sem = construir(&Pe {
                pe32_mais,
                ..Pe::novo()
            });
            let com = construir(&Pe {
                pe32_mais,
                certificados: Some((0..2056).map(|i| (i % 249) as u8).collect()),
                ..Pe::novo()
            });
            // A assinatura não muda o resumo, e o do arquivo assinado é o
            // do que as peças dizem.
            assert_eq!(
                authenticode_sha256(&com.arquivo).unwrap(),
                sha(&com.esperado)
            );
            assert_eq!(
                authenticode_sha256(&com.arquivo).unwrap(),
                authenticode_sha256(&sem.arquivo).unwrap(),
                "a entrada 4 e a tabela de certificados não entram"
            );
            assert_ne!(sha(&com.arquivo), sha(&sem.arquivo));
        }
    }

    #[test]
    fn o_checksum_nao_entra() {
        let a = construir(&Pe::novo());
        let b = construir(&Pe {
            checksum: 0xdead_beef,
            ..Pe::novo()
        });
        assert_ne!(a.arquivo, b.arquivo);
        assert_eq!(
            authenticode_sha256(&a.arquivo).unwrap(),
            authenticode_sha256(&b.arquivo).unwrap()
        );
        // E a mutação que o incluiria muda o resumo: o que a bancada pega.
        let mut h = Sha256::new();
        h.update(&b.arquivo[..b.checksum + 4]);
        h.update(&b.esperado[b.checksum..]);
        let com_o_checksum: [u8; 32] = h.finalize().into();
        assert_ne!(com_o_checksum, authenticode_sha256(&b.arquivo).unwrap());
    }

    #[test]
    fn a_ordem_das_secoes_e_a_do_arquivo() {
        // A tabela de seções com a segunda antes da primeira no arquivo.
        let mut c = construir(&Pe::novo());
        let tabela = c.checksum - 64 + 112 + 8 * 16; // opt + dados + dirs
        let (s0, s1) = (tabela, tabela + 40);
        let (a, b) = (
            c.arquivo[s0..s0 + 40].to_vec(),
            c.arquivo[s1..s1 + 40].to_vec(),
        );
        c.arquivo[s0..s0 + 40].copy_from_slice(&b);
        c.arquivo[s1..s1 + 40].copy_from_slice(&a);
        // O leitor ordena por `PointerToRawData`: as seções entram na ordem
        // do arquivo, e os cabeçalhos (a tabela trocada) como estão — 12
        // bytes antes no resumo, do `CheckSum` (4) e da entrada 4 (8).
        let mut esperado = c.esperado.clone();
        esperado[s0 - 12..s0 + 28].copy_from_slice(&b);
        esperado[s1 - 12..s1 + 28].copy_from_slice(&a);
        assert_eq!(authenticode_sha256(&c.arquivo).unwrap(), sha(&esperado));
    }

    #[test]
    fn a_secao_vazia_e_o_resto_depois_das_secoes_entram_como_manda() {
        let mut p = Pe::novo();
        p.secoes.push(Vec::new()); // SizeOfRawData = 0
        p.sobra = b"dados depois das secoes".to_vec();
        p.certificados = Some(vec![0x55; 64]);
        let c = construir(&p);
        // `construir` alinha a seção vazia a 0: nenhum byte dela.
        assert_eq!(authenticode_sha256(&c.arquivo).unwrap(), sha(&c.esperado));
        assert!(c.esperado.ends_with(b"dados depois das secoes"));
    }

    #[test]
    fn sem_a_entrada_4_so_o_checksum_sai() {
        let c = construir(&Pe {
            entradas: 4,
            ..Pe::novo()
        });
        assert_eq!(authenticode_sha256(&c.arquivo).unwrap(), sha(&c.esperado));
    }

    #[test]
    fn um_byte_de_cada_parte_muda_o_resumo() {
        let c = construir(&Pe {
            certificados: Some(vec![9; 40]),
            ..Pe::novo()
        });
        let base = authenticode_sha256(&c.arquivo).unwrap();
        // Dentro dos cabeçalhos (fora do checksum e da entrada 4), numa
        // seção, e antes do checksum.
        for pos in [
            3,
            c.checksum + 4,
            c.entrada4 + 8,
            c.cabecalhos,
            c.cabecalhos + 900,
        ] {
            let mut m = c.arquivo.clone();
            m[pos] ^= 1;
            assert_ne!(authenticode_sha256(&m).unwrap(), base, "byte {pos}");
        }
        // Dentro do checksum, da entrada 4 (o resumo existente do arquivo
        // assinado) e da tabela de certificados: nada muda.
        for pos in [
            c.checksum,
            c.checksum + 3,
            c.entrada4 + 5,
            c.arquivo.len() - 1,
        ] {
            let mut m = c.arquivo.clone();
            m[pos] ^= 1;
            // A entrada 4 muda o tamanho dito da tabela: o resumo ou fica ou
            // o arquivo é recusado — nunca um resumo de outra coisa.
            match authenticode_sha256(&m) {
                Ok(a) => assert_eq!(a, base, "byte {pos}"),
                Err(_) => assert!((c.entrada4..c.entrada4 + 8).contains(&pos)),
            }
        }
    }

    #[test]
    fn os_pe_que_a_especificacao_nao_fecha_sao_recusados() {
        let bom = construir(&Pe {
            certificados: Some(vec![7; 64]),
            ..Pe::novo()
        });
        assert!(authenticode_sha256(&bom.arquivo).is_ok());
        // Não é PE, truncado, sem a assinatura, magia estranha.
        assert!(authenticode_sha256(b"").is_err());
        assert!(authenticode_sha256(b"MZ").is_err());
        assert!(authenticode_sha256(&bom.arquivo[..0x90]).is_err());
        let mut m = bom.arquivo.clone();
        m[0x80] = b'X';
        assert!(authenticode_sha256(&m).is_err());
        let mut m = bom.arquivo.clone();
        let opt = 0x80 + 24;
        m[opt] = 0x0b;
        m[opt + 1] = 0x03;
        assert!(authenticode_sha256(&m).is_err());
        // Cabeçalhos maiores que o arquivo; menores que a tabela de seções.
        for desloc in [u32::MAX, 0x40] {
            let mut m = bom.arquivo.clone();
            m[opt + 60..opt + 64].copy_from_slice(&desloc.to_le_bytes());
            assert!(
                authenticode_sha256(&m).is_err(),
                "SizeOfHeaders {desloc:#x}"
            );
        }
        // Uma seção que passa do arquivo, sobreposta, e com folga.
        let tabela = opt + 112 + 8 * 16;
        for (campo, valor) in [
            (16, u32::MAX),
            (20, bom.cabecalhos as u32 - 0x200),
            (20, bom.cabecalhos as u32 + 0x200),
        ] {
            let mut m = bom.arquivo.clone();
            m[tabela + campo..tabela + campo + 4].copy_from_slice(&valor.to_le_bytes());
            assert!(
                authenticode_sha256(&m).is_err(),
                "seção {campo} = {valor:#x}"
            );
        }
        // A tabela de certificados que não vai até o fim, ou que começa nas
        // seções, ou que passa do arquivo.
        let e4 = bom.entrada4;
        let (desloc, tam) = (
            u32::from_le_bytes(bom.arquivo[e4..e4 + 4].try_into().unwrap()),
            u32::from_le_bytes(bom.arquivo[e4 + 4..e4 + 8].try_into().unwrap()),
        );
        for (d, t) in [
            (desloc, tam - 8),
            (desloc - 8, tam),
            (desloc, tam + 8),
            (0x10, tam),
            (desloc, u32::MAX),
        ] {
            let mut m = bom.arquivo.clone();
            m[e4..e4 + 4].copy_from_slice(&d.to_le_bytes());
            m[e4 + 4..e4 + 8].copy_from_slice(&t.to_le_bytes());
            assert!(
                authenticode_sha256(&m).is_err(),
                "certificados ({d:#x}, {t:#x})"
            );
        }
        // Um cabeçalho que diz mais entradas que o tamanho dele.
        let mut m = bom.arquivo.clone();
        m[0x80 + 20..0x80 + 22].copy_from_slice(&120u16.to_le_bytes());
        assert!(authenticode_sha256(&m).is_err());
    }

    // ----- os vetores de fora ------------------------------------------
    //
    // Gerados e resumidos por um script à parte (`vetores.py`), que monta o
    // PE à mão e resume pela fórmula literal da especificação (um
    // `authenticode.py` em Python, sem nada do `xtask`): um PE32+ do x86_64
    // com duas seções de 0x200 bytes, e o mesmo com o `CheckSum`
    // `0x1234abcd`, a entrada 4 do diretório de dados e uma tabela de
    // certificados de 64 bytes no fim. O Authenticode é o mesmo — a
    // assinatura não o muda —, e o SHA-256 dos arquivos inteiros difere.

    /// O PE sem certificado (1536 bytes).
    const PE_SEM_CERTIFICADO: &str = "\
        4d5a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000800000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000000000000000050450000648602000000000000000000\
        00000000f00000000b020000000000000000000000000000000000000000000000000000000000000000000000000000\
        0000000000000000000000000000000000000000000200000000000094979a9da0a3a6a9acafb2b5b8bbbec1c4c7cacd\
        d0d3d6d9dcdfe2e5e8ebeef1f4f7fafd0003060910000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000200000002000000000000000000000000000000000000\
        000000000000000000000000000000000002000000040000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000000000000000001264b7095badf04294e7398bde2072c\
        51769bc0e50a2f54799ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff4193e6388add2f71c\
        41668bb0d5fa1f44698eb3d8fd22476c91b6db00254a6f94b9de03284d7297bce1062b50759abfe4092e53789dc2e70c\
        31567ba0c5ea0f34597ea3c8ed12375c81a6cbf0153a5f84a9cef3183d6287acd1f61b40658aafd4f91e43688db2d7fc\
        21466b90b5daff24496e93b8dd02274c7196bbe0052a4f7499bee3082d52779cc1e60b30557a9fc4e90e33587da2c7ec\
        11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc\
        01264b7095badf04294e7398bde2072c51769bc0e50a2f54799ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7cc\
        f1163b6085aacff4193e6388add2f71c41668bb0d5fa1f44698eb3d8fd22476c91b6db00254a6f94b9de03284d7297bc\
        e1062b50759abfe4092e53789dc2e70c31567ba0c5ea0f34597ea3c8ed12375c81a6cbf0153a5f84a9cef3183d6287ac\
        d1f61b40658aafd4f91e43688db2d7fc21466b90b5daff24496e93b8dd02274c7196bbe0052a4f7499bee3082d52779c\
        c1e60b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678c\
        b1d6fb20456a8fb4d9fe23486d92b7dc05101b26313c47525d68737e89949faab5c0cbd6e1ecf7020d18232e39444f5a\
        65707b86919ca7b2bdc8d3dee9f4ff0a15202b36414c57626d78838e99a4afbac5d0dbe6f1fc07121d28333e49545f6a\
        75808b96a1acb7c2cdd8e3eef9040f1a25303b46515c67727d88939ea9b4bfcad5e0ebf6010c17222d38434e59646f7a\
        85909ba6b1bcc7d2dde8f3fe09141f2a35404b56616c77828d98a3aeb9c4cfdae5f0fb06111c27323d48535e69747f8a\
        95a0abb6c1ccd7e2edf8030e19242f3a45505b66717c87929da8b3bec9d4dfeaf5000b16212c37424d58636e79848f9a\
        a5b0bbc6d1dce7f2fd08131e29343f4a55606b76818c97a2adb8c3ced9e4effa05101b26313c47525d68737e89949faa\
        b5c0cbd6e1ecf7020d18232e39444f5a65707b86919ca7b2bdc8d3dee9f4ff0a15202b36414c57626d78838e99a4afba\
        c5d0dbe6f1fc07121d28333e49545f6a75808b96a1acb7c2cdd8e3eef9040f1a25303b46515c67727d88939ea9b4bfca\
        d5e0ebf6010c17222d38434e59646f7a85909ba6b1bcc7d2dde8f3fe09141f2a35404b56616c77828d98a3aeb9c4cfda\
        e5f0fb06111c27323d48535e69747f8a95a0abb6c1ccd7e2edf8030e19242f3a45505b66717c87929da8b3bec9d4dfea\
        f5000b16212c37424d58636e79848f9aa5b0bbc6d1dce7f2fd08131e29343f4a55606b76818c97a2adb8c3ced9e4effa\
    ";
    /// O PE com a tabela de certificados (1600 bytes).
    const PE_COM_CERTIFICADOS: &str = "\
        4d5a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000800000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000000000000000050450000648602000000000000000000\
        00000000f00000000b020000000000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000020000cdab341294979a9da0a3a6a9acafb2b5b8bbbec1c4c7cacd\
        d0d3d6d9dcdfe2e5e8ebeef1f4f7fafd0003060910000000000000000000000000000000000000000000000000000000\
        000000000000000000060000400000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000200000002000000000000000000000000000000000000\
        000000000000000000000000000000000002000000040000000000000000000000000000000000000000000000000000\
        000000000000000000000000000000000000000000000000000000000000000001264b7095badf04294e7398bde2072c\
        51769bc0e50a2f54799ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff4193e6388add2f71c\
        41668bb0d5fa1f44698eb3d8fd22476c91b6db00254a6f94b9de03284d7297bce1062b50759abfe4092e53789dc2e70c\
        31567ba0c5ea0f34597ea3c8ed12375c81a6cbf0153a5f84a9cef3183d6287acd1f61b40658aafd4f91e43688db2d7fc\
        21466b90b5daff24496e93b8dd02274c7196bbe0052a4f7499bee3082d52779cc1e60b30557a9fc4e90e33587da2c7ec\
        11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc\
        01264b7095badf04294e7398bde2072c51769bc0e50a2f54799ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7cc\
        f1163b6085aacff4193e6388add2f71c41668bb0d5fa1f44698eb3d8fd22476c91b6db00254a6f94b9de03284d7297bc\
        e1062b50759abfe4092e53789dc2e70c31567ba0c5ea0f34597ea3c8ed12375c81a6cbf0153a5f84a9cef3183d6287ac\
        d1f61b40658aafd4f91e43688db2d7fc21466b90b5daff24496e93b8dd02274c7196bbe0052a4f7499bee3082d52779c\
        c1e60b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678c\
        b1d6fb20456a8fb4d9fe23486d92b7dc05101b26313c47525d68737e89949faab5c0cbd6e1ecf7020d18232e39444f5a\
        65707b86919ca7b2bdc8d3dee9f4ff0a15202b36414c57626d78838e99a4afbac5d0dbe6f1fc07121d28333e49545f6a\
        75808b96a1acb7c2cdd8e3eef9040f1a25303b46515c67727d88939ea9b4bfcad5e0ebf6010c17222d38434e59646f7a\
        85909ba6b1bcc7d2dde8f3fe09141f2a35404b56616c77828d98a3aeb9c4cfdae5f0fb06111c27323d48535e69747f8a\
        95a0abb6c1ccd7e2edf8030e19242f3a45505b66717c87929da8b3bec9d4dfeaf5000b16212c37424d58636e79848f9a\
        a5b0bbc6d1dce7f2fd08131e29343f4a55606b76818c97a2adb8c3ced9e4effa05101b26313c47525d68737e89949faa\
        b5c0cbd6e1ecf7020d18232e39444f5a65707b86919ca7b2bdc8d3dee9f4ff0a15202b36414c57626d78838e99a4afba\
        c5d0dbe6f1fc07121d28333e49545f6a75808b96a1acb7c2cdd8e3eef9040f1a25303b46515c67727d88939ea9b4bfca\
        d5e0ebf6010c17222d38434e59646f7a85909ba6b1bcc7d2dde8f3fe09141f2a35404b56616c77828d98a3aeb9c4cfda\
        e5f0fb06111c27323d48535e69747f8a95a0abb6c1ccd7e2edf8030e19242f3a45505b66717c87929da8b3bec9d4dfea\
        f5000b16212c37424d58636e79848f9aa5b0bbc6d1dce7f2fd08131e29343f4a55606b76818c97a2adb8c3ced9e4effa\
        030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c\
        535a61686f767d848b9299a0a7aeb5bc\
    ";
    const AUTHENTICODE_DOS_VETORES: &str =
        "86a6349bd4d7c73cb2efe5118a13cef83c03ab7e7659256bca39a82b1a42b6e1";
    const SHA256_DO_ARQUIVO_SEM: &str =
        "6d183bcce0593aa90359cda4ac96638129e65392f4448dd2c449523922e3bbab";
    const SHA256_DO_ARQUIVO_COM: &str =
        "6870160eebcae1770ed07643c910bf3baaccb6cfff069b4f60b35ab33c7fb0e7";

    #[test]
    fn os_vetores_de_fora_dao_o_authenticode_de_fora() {
        let sem = crate::registro_tcg::de_hex(PE_SEM_CERTIFICADO).unwrap();
        let com = crate::registro_tcg::de_hex(PE_COM_CERTIFICADOS).unwrap();
        assert_eq!((sem.len(), com.len()), (1536, 1600));
        assert_eq!(sigilo::hex_de(&sha(&sem)), SHA256_DO_ARQUIVO_SEM);
        assert_eq!(sigilo::hex_de(&sha(&com)), SHA256_DO_ARQUIVO_COM);
        assert_eq!(
            sigilo::hex_de(&authenticode_sha256(&sem).unwrap()),
            AUTHENTICODE_DOS_VETORES
        );
        assert_eq!(
            sigilo::hex_de(&authenticode_sha256(&com).unwrap()),
            AUTHENTICODE_DOS_VETORES
        );
        // O SHA-256 do arquivo inteiro não é o Authenticode.
        assert_ne!(SHA256_DO_ARQUIVO_SEM, AUTHENTICODE_DOS_VETORES);
    }

    // ----- o arquivo da plataforma -------------------------------------

    #[test]
    fn o_arquivo_da_plataforma_tem_uma_grafia_so() {
        let a = [0xabu8; 32];
        let t = texto_do_arquivo(&a);
        assert_eq!(t.len(), 65);
        assert!(t.ends_with('\n') && t.starts_with("abab"));
        assert_eq!(ler_o_arquivo(t.as_bytes()).unwrap(), a);
        for ruim in [
            t.trim_end().as_bytes().to_vec(),
            t.to_uppercase().into_bytes(),
            format!("{t}\n").into_bytes(),
            format!(" {t}").into_bytes(),
            format!("{}\r\n", t.trim_end()).into_bytes(),
            t[..64].replace("ab", "zz").into_bytes(),
            vec![0xff; 65],
            Vec::new(),
        ] {
            assert!(ler_o_arquivo(&ruim).is_err(), "{ruim:?}");
        }
    }

    /// O arquivo da plataforma é medido pela configuração: o caminho cabe na
    /// forma do kernel, não é uma exceção da medida (`rede`, `imagem`), e
    /// trocar o Authenticode muda o `C` que o quórum assina.
    #[test]
    fn o_arquivo_da_plataforma_entra_no_c_da_configuracao() {
        use atualizacao::configuracao::{caminho_aceito, e_excecao};
        assert_eq!(CAMINHO_NA_RAIZ, format!("etc/duke/{CAMINHO_NO_ETC_DUKE}"));
        assert!(caminho_aceito(CAMINHO_NO_ETC_DUKE.as_bytes()));
        assert!(!e_excecao(CAMINHO_NO_ETC_DUKE.as_bytes()));
        assert!(!e_excecao(b"plataforma"));
        let t = Temporario::novo("plataforma-c");
        let c_de = |a: &[u8; 32]| {
            let dir = t.join(sigilo::hex_de(&a[..4]));
            std::fs::create_dir_all(dir.join("plataforma")).unwrap();
            std::fs::write(dir.join(CAMINHO_NO_ETC_DUKE), texto_do_arquivo(a)).unwrap();
            crate::configuracao::c_do_diretorio(&dir).unwrap()
        };
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_ne!(c_de(&a), c_de(&b));
        assert_eq!(c_de(&a), c_de(&a));
    }

    // ----- o calcular e o escrever -------------------------------------

    fn gravar_efi(dir: &Path, nome: &str, p: &Pe) -> (PathBuf, [u8; 32]) {
        let c = construir(p);
        let caminho = dir.join(nome);
        std::fs::write(&caminho, &c.arquivo).unwrap();
        (caminho, authenticode_sha256(&c.arquivo).unwrap())
    }

    fn outro() -> Pe {
        let mut p = Pe::novo();
        p.secoes[0][10] ^= 0xff;
        p
    }

    #[test]
    fn o_calcular_grava_o_arquivo_no_etc_duke_novo() {
        let t = Temporario::novo("plataforma-calcular");
        let (efi, a) = gravar_efi(&t, "novo.efi", &Pe::novo());
        let saida = t.join("etc-duke");
        let args: Vec<String> = [
            "--iniciador",
            efi.to_str().unwrap(),
            "--saida",
            saida.to_str().unwrap(),
        ]
        .map(String::from)
        .into();
        assert_eq!(calcular(&args).unwrap(), ExitCode::SUCCESS);
        let bytes = std::fs::read(saida.join("plataforma/iniciador")).unwrap();
        assert_eq!(bytes, texto_do_arquivo(&a).into_bytes());
        assert_eq!(ler_o_arquivo(&bytes).unwrap(), a);
        // O mesmo que o `provisionar` grava.
        assert_eq!(arquivo_do_iniciador(&efi).unwrap(), (bytes, a));
        // Um arquivo que não é um PE, um link no lugar do arquivo.
        std::fs::write(t.join("lixo.efi"), b"nao sou um pe").unwrap();
        assert!(arquivo_do_iniciador(&t.join("lixo.efi")).is_err());
        std::fs::remove_file(saida.join("plataforma/iniciador")).unwrap();
        std::os::unix::fs::symlink("/tmp/outro-alvo", saida.join("plataforma/iniciador")).unwrap();
        assert!(calcular(&args).is_err(), "o link no lugar do arquivo");
    }

    #[test]
    fn o_calcular_da_variavel_grava_o_que_o_firmware_guarda() {
        let t = Temporario::novo("plataforma-calcular-variavel");
        // Uma lista de resumos SHA-256 de um dono só, montada à mão.
        let lista = |sementes: &[&[u8]]| {
            let mut v = crate::assinaturas::SHA256.to_vec();
            v.extend_from_slice(&((28 + 48 * sementes.len()) as u32).to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&48u32.to_le_bytes());
            for s in sementes {
                v.extend_from_slice(b"dono-do-teste-16");
                v.extend_from_slice(&Sha256::digest(s));
            }
            v
        };
        let antes = lista(&[b"1", b"2"]);
        let novo = lista(&[b"2", b"3"]);
        let mut pacote = vec![0u8; 16];
        pacote.extend_from_slice(&24u32.to_le_bytes());
        pacote.extend_from_slice(&0x0200u16.to_le_bytes());
        pacote.extend_from_slice(&0x0EF1u16.to_le_bytes());
        pacote.extend_from_slice(&crate::assinaturas::PKCS7);
        pacote.extend_from_slice(&novo);
        let a = t.join("dbx-agora");
        let p = t.join("dbxupdate.bin");
        std::fs::write(&a, &antes).unwrap();
        std::fs::write(&p, &pacote).unwrap();
        let saida = t.join("etc-duke");
        let args = |nome: &str, antes: &Path| -> Vec<String> {
            [
                "--variavel",
                nome,
                "--antes",
                antes.to_str().unwrap(),
                "--acrescimo",
                p.to_str().unwrap(),
                "--saida",
                saida.to_str().unwrap(),
            ]
            .map(String::from)
            .into()
        };
        assert_eq!(calcular(&args("dbx", &a)).unwrap(), ExitCode::SUCCESS);
        let gravado = std::fs::read(saida.join("plataforma/variaveis/dbx")).unwrap();
        assert_eq!(
            gravado,
            crate::assinaturas::acrescentar(&antes, &novo).unwrap()
        );
        assert_eq!(gravado, [antes.clone(), lista(&[b"3"])].concat());
        // O PK não cresce por acréscimo; o iniciador e a variável juntos não.
        assert!(calcular(&args("PK", &a)).is_err());
        let mut os_dois = args("dbx", &a);
        os_dois.extend(["--iniciador".into(), "x.efi".into()]);
        assert!(calcular(&os_dois).is_err());
        // O arquivo do efivarfs, com os atributos na frente, recusa com a dica.
        let e = t.join("dbx-efivarfs");
        std::fs::write(&e, [vec![0x27, 0, 0, 0], antes.clone()].concat()).unwrap();
        let erro = calcular(&args("dbx", &e)).unwrap_err();
        assert!(erro.contains("tail -c +5"), "{erro}");
        // A lista sem a autenticação no lugar do pacote.
        std::fs::write(&p, &novo).unwrap();
        assert!(calcular(&args("dbx", &a)).is_err());
    }

    fn esp_de_diretorio(t: &Temporario, nome: &str) -> PathBuf {
        let raiz = t.join(nome);
        std::fs::create_dir_all(raiz.join("EFI/BOOT")).unwrap();
        raiz
    }

    #[test]
    fn o_escrever_recusa_o_que_nao_e_o_aprovado_e_nada_muda() {
        let t = Temporario::novo("plataforma-recusa");
        let (velho, a_velho) = gravar_efi(&t, "velho.efi", &Pe::novo());
        let (novo, a_novo) = gravar_efi(&t, "novo.efi", &outro());
        let raiz = esp_de_diretorio(&t, "esp");
        let esp = Esp::Diretorio(raiz.clone());
        assert_eq!(
            escrever_na_esp_de(&esp, &velho, &a_velho).unwrap(),
            Escrito::Gravou { guardado: None }
        );
        let antes = std::fs::read(raiz.join("EFI/BOOT/BOOTX64.EFI")).unwrap();
        // O aprovado é o do velho: o novo não passa.
        let e = escrever_na_esp_de(&esp, &novo, &a_velho).unwrap_err();
        assert!(e.contains("nada foi escrito"), "{e}");
        // Um aprovado qualquer.
        assert!(escrever_na_esp_de(&esp, &novo, &[0; 32]).is_err());
        // Um que não é PE nem com o resumo dele.
        std::fs::write(t.join("lixo.efi"), b"lixo").unwrap();
        assert!(escrever_na_esp_de(&esp, &t.join("lixo.efi"), &sha(b"lixo")).is_err());
        // Uma máquina que não é nenhuma das duas.
        let (estranho, a_estranho) = gravar_efi(
            &t,
            "estranho.efi",
            &Pe {
                maquina: 0x14c,
                ..Pe::novo()
            },
        );
        assert!(escrever_na_esp_de(&esp, &estranho, &a_estranho).is_err());
        // Nada mudou na ESP: nem o `.efi`, nem um guardado, nem um temporário.
        assert_eq!(
            std::fs::read(raiz.join("EFI/BOOT/BOOTX64.EFI")).unwrap(),
            antes
        );
        let mut nomes: Vec<_> = std::fs::read_dir(raiz.join("EFI/BOOT"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        nomes.sort();
        assert_eq!(nomes, ["BOOTX64.EFI"]);
        let _ = a_novo;
    }

    #[test]
    fn o_escrever_guarda_o_de_antes_e_a_volta_e_ele() {
        let t = Temporario::novo("plataforma-guarda");
        let (velho, a_velho) = gravar_efi(&t, "velho.efi", &Pe::novo());
        let (novo, a_novo) = gravar_efi(&t, "novo.efi", &outro());
        let raiz = esp_de_diretorio(&t, "esp");
        let esp = Esp::Diretorio(raiz.clone());
        escrever_na_esp_de(&esp, &velho, &a_velho).unwrap();
        let r = escrever_na_esp_de(&esp, &novo, &a_novo).unwrap();
        let nome = format!("BOOTX64.EFI.antes-{}", &sigilo::hex_de(&a_velho)[..16]);
        assert_eq!(
            r,
            Escrito::Gravou {
                guardado: Some((nome.clone(), Some(a_velho)))
            }
        );
        let boot = raiz.join("EFI/BOOT");
        assert_eq!(
            std::fs::read(boot.join("BOOTX64.EFI")).unwrap(),
            std::fs::read(&novo).unwrap()
        );
        assert_eq!(
            std::fs::read(boot.join(&nome)).unwrap(),
            std::fs::read(&velho).unwrap()
        );
        assert!(
            !boot.join("BOOTX64.EFI.novo").exists(),
            "o temporário não fica"
        );
        // De novo o mesmo: já era.
        assert_eq!(
            escrever_na_esp_de(&esp, &novo, &a_novo).unwrap(),
            Escrito::JaEra
        );
        // A volta: o guardado, com o Authenticode dele.
        let r = escrever_na_esp_de(&esp, &boot.join(&nome), &a_velho).unwrap();
        assert!(matches!(r, Escrito::Gravou { guardado: Some(_) }));
        assert_eq!(
            std::fs::read(boot.join("BOOTX64.EFI")).unwrap(),
            std::fs::read(&velho).unwrap()
        );
        // O de antes (agora o novo) também ficou guardado; e o `.efi` guardado
        // com o mesmo nome e outro conteúdo é recusado, sem escrever.
        std::fs::write(boot.join(&nome), b"outro").unwrap();
        let e = escrever_na_esp_de(&esp, &novo, &a_novo).unwrap_err();
        assert!(e.contains("já existe"), "{e}");
        assert_eq!(
            std::fs::read(boot.join("BOOTX64.EFI")).unwrap(),
            std::fs::read(&velho).unwrap()
        );
    }

    #[test]
    fn o_escrever_do_aarch64_vai_para_o_nome_dele() {
        let t = Temporario::novo("plataforma-arm");
        let (efi, a) = gravar_efi(
            &t,
            "arm.efi",
            &Pe {
                maquina: 0xaa64,
                ..Pe::novo()
            },
        );
        let raiz = t.join("esp-vazia");
        std::fs::create_dir_all(&raiz).unwrap(); // nem EFI/BOOT existe
        escrever_na_esp_de(&Esp::Diretorio(raiz.clone()), &efi, &a).unwrap();
        assert!(raiz.join("EFI/BOOT/BOOTAA64.EFI").is_file());
        assert!(!raiz.join("EFI/BOOT/BOOTX64.EFI").exists());
    }

    #[test]
    fn o_de_antes_que_nao_e_pe_fica_guardado_com_a_marca() {
        let t = Temporario::novo("plataforma-ilegivel");
        let (novo, a) = gravar_efi(&t, "novo.efi", &Pe::novo());
        let raiz = esp_de_diretorio(&t, "esp");
        std::fs::write(raiz.join("EFI/BOOT/BOOTX64.EFI"), b"meio escrito").unwrap();
        let r = escrever_na_esp_de(&Esp::Diretorio(raiz.clone()), &novo, &a).unwrap();
        let Escrito::Gravou {
            guardado: Some((nome, None)),
        } = r
        else {
            panic!("{r:?}")
        };
        assert!(nome.starts_with("BOOTX64.EFI.antes-ilegivel-"), "{nome}");
        assert_eq!(
            std::fs::read(raiz.join("EFI/BOOT").join(nome)).unwrap(),
            b"meio escrito"
        );
    }

    #[test]
    fn o_escrever_nao_segue_link() {
        let t = Temporario::novo("plataforma-link");
        let (novo, a) = gravar_efi(&t, "novo.efi", &Pe::novo());
        // `EFI/BOOT` um link.
        let raiz = t.join("esp-link");
        std::fs::create_dir_all(raiz.join("EFI")).unwrap();
        std::fs::create_dir_all(t.join("fora")).unwrap();
        std::os::unix::fs::symlink(t.join("fora"), raiz.join("EFI/BOOT")).unwrap();
        assert!(escrever_na_esp_de(&Esp::Diretorio(raiz), &novo, &a).is_err());
        assert_eq!(std::fs::read_dir(t.join("fora")).unwrap().count(), 0);
        // O `.efi` de destino um link.
        let raiz = esp_de_diretorio(&t, "esp-link2");
        std::os::unix::fs::symlink(t.join("fora/alvo"), raiz.join("EFI/BOOT/BOOTX64.EFI")).unwrap();
        assert!(escrever_na_esp_de(&Esp::Diretorio(raiz), &novo, &a).is_err());
        assert_eq!(std::fs::read_dir(t.join("fora")).unwrap().count(), 0);
    }

    /// A ESP numa imagem de disco, pelo `mtools`: o `escrever` da imagem de
    /// produção. O teste usa um FAT sem tabela de partições (o deslocamento
    /// é zero); a produção usa o `@@1M`, o mesmo comando.
    #[test]
    fn o_escrever_na_imagem_de_disco() {
        for f in ["mformat", "mcopy", "mdir", "mdel", "mren", "mmd"] {
            assert!(
                crate::which(f).is_some(),
                "`{f}` não foi encontrado: o teste não passa sem o mtools"
            );
        }
        let t = Temporario::novo("plataforma-imagem");
        let (velho, a_velho) = gravar_efi(&t, "velho.efi", &Pe::novo());
        let (novo, a_novo) = gravar_efi(&t, "novo.efi", &outro());
        let img = t.join("esp.img");
        crate::ferramenta(
            "mformat",
            &["-i", img.to_str().unwrap(), "-C", "-T", "8192", "::"],
        )
        .unwrap();
        let esp = Esp::Imagem(img.clone(), "");
        assert_eq!(esp.ler("BOOTX64.EFI").unwrap(), None);
        assert_eq!(
            escrever_na_esp_de(&esp, &velho, &a_velho).unwrap(),
            Escrito::Gravou { guardado: None }
        );
        assert!(escrever_na_esp_de(&esp, &novo, &a_velho).is_err());
        assert_eq!(
            esp.ler("BOOTX64.EFI").unwrap().unwrap(),
            std::fs::read(&velho).unwrap()
        );
        let r = escrever_na_esp_de(&esp, &novo, &a_novo).unwrap();
        let nome = format!("BOOTX64.EFI.antes-{}", &sigilo::hex_de(&a_velho)[..16]);
        assert_eq!(
            r,
            Escrito::Gravou {
                guardado: Some((nome.clone(), Some(a_velho)))
            }
        );
        assert_eq!(
            esp.ler("BOOTX64.EFI").unwrap().unwrap(),
            std::fs::read(&novo).unwrap()
        );
        assert_eq!(
            esp.ler(&nome).unwrap().unwrap(),
            std::fs::read(&velho).unwrap()
        );
        assert_eq!(esp.ler("BOOTX64.EFI.novo").unwrap(), None);
        assert_eq!(
            escrever_na_esp_de(&esp, &novo, &a_novo).unwrap(),
            Escrito::JaEra
        );
    }

    // ----- o `avaliar` ---------------------------------------------------

    use atualizacao::cadeia_tcg::Falha;

    /// Os registros reais da I6.0 (`atualizacao/tests/registros/`, a origem
    /// de cada um na doc da função `real` dos testes de `cadeia_tcg`): os
    /// bytes e o texto dos PCR 0–7.
    const REAIS: [(&str, &[u8], &str); 6] = [
        (
            "ovmf-2024.02-x86_64-depuracao",
            include_bytes!(
                "../../atualizacao/tests/registros/ovmf-2024.02-x86_64-depuracao.registro"
            ),
            include_str!("../../atualizacao/tests/registros/ovmf-2024.02-x86_64-depuracao.pcr"),
        ),
        (
            "ovmf-2024.02-x86_64-release",
            include_bytes!(
                "../../atualizacao/tests/registros/ovmf-2024.02-x86_64-release.registro"
            ),
            include_str!("../../atualizacao/tests/registros/ovmf-2024.02-x86_64-release.pcr"),
        ),
        (
            "aavmf-2024.02-secboot-aarch64-depuracao",
            include_bytes!(
                "../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-depuracao.registro"
            ),
            include_str!(
                "../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-depuracao.pcr"
            ),
        ),
        (
            "aavmf-2024.02-secboot-aarch64-release",
            include_bytes!(
                "../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-release.registro"
            ),
            include_str!(
                "../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-release.pcr"
            ),
        ),
        (
            "aavmf-2025.11-secboot-aarch64-depuracao",
            include_bytes!(
                "../../atualizacao/tests/registros/aavmf-2025.11-secboot-aarch64-depuracao.registro"
            ),
            include_str!(
                "../../atualizacao/tests/registros/aavmf-2025.11-secboot-aarch64-depuracao.pcr"
            ),
        ),
        (
            "aavmf-2024.02-no-secboot-aarch64-depuracao",
            include_bytes!(
                "../../atualizacao/tests/registros/aavmf-2024.02-no-secboot-aarch64-depuracao.registro"
            ),
            include_str!(
                "../../atualizacao/tests/registros/aavmf-2024.02-no-secboot-aarch64-depuracao.pcr"
            ),
        ),
    ];

    /// Os mesmos PCR na grafia de `tpm2_pcrread`, com outro banco antes, o
    /// hexadecimal em maiúsculas e um PCR acima do 7 no meio.
    fn como_o_pcrread(pcrs: &[[u8; 32]; 8]) -> String {
        let mut t = String::from("  sha1:\n    0 : 0x");
        t.push_str(&"AB".repeat(20));
        t.push_str("\n  sha256:\n");
        for (i, p) in pcrs.iter().enumerate().rev() {
            t.push_str(&format!(
                "    {i} : 0x{}\n",
                sigilo::hex_de(p).to_ascii_uppercase()
            ));
            if i == 4 {
                t.push_str(&format!("    16 : 0x{}\n", "00".repeat(32)));
            }
        }
        t
    }

    #[test]
    fn o_avaliar_diz_so_a_localidade_nos_registros_reais_do_qemu() {
        for (nome, registro, pcr) in REAIS {
            let lidos = ler_os_pcrs(pcr).unwrap();
            assert_eq!(
                ler_os_pcrs(&como_o_pcrread(&lidos)).unwrap(),
                lidos,
                "{nome}"
            );
            let a = avaliar_o_registro(registro, &lidos, None);
            let sem_imagem = nome.contains("no-secboot");
            let esperadas: &[Falha] = if sem_imagem {
                &[Falha::Localidade(0), Falha::SemImagemNoPcr4]
            } else {
                &[Falha::Localidade(0)]
            };
            assert_eq!(a.falhas(), esperadas, "{nome}");
            assert!(!a.aprovada(), "{nome}");
            let texto = relatorio_da_avaliacao(&a, None).join("\n");
            assert!(
                texto.contains("  - o PCR 0 partiu da localidade 0"),
                "{nome}: {texto}"
            );
            assert!(texto.contains("não nasce"), "{nome}: {texto}");
            // O iniciador declarado: a imagem deste boot passa, outra não.
            let imagem = a.resumo4().map(|r| *r.imagem());
            assert_eq!(imagem.is_none(), sem_imagem, "{nome}");
            let outro = [0x5a; 32];
            let com_outro = avaliar_o_registro(registro, &lidos, Some(&outro));
            assert_eq!(
                com_outro.falhas().last(),
                Some(&Falha::IniciadorNaoDeclarado),
                "{nome}"
            );
            assert_eq!(com_outro.falhas().len(), esperadas.len() + 1, "{nome}");
            if let Some(i) = imagem {
                let certo = avaliar_o_registro(registro, &lidos, Some(&i));
                assert_eq!(certo.falhas(), esperadas, "{nome}");
                let texto = relatorio_da_avaliacao(&certo, Some(&i)).join("\n");
                assert!(texto.contains(&sigilo::hex_de(&i)), "{nome}");
            }
        }
    }

    #[test]
    fn o_avaliar_recusa_o_registro_contra_outros_pcrs_e_o_ilegivel() {
        let (_, registro, pcr) = REAIS[0];
        let mut lidos = ler_os_pcrs(pcr).unwrap();
        lidos[5][0] ^= 1;
        let a = avaliar_o_registro(registro, &lidos, None);
        assert!(
            a.falhas().contains(&Falha::NaoReproduz(5)),
            "{:?}",
            a.falhas()
        );
        // O registro de um firmware contra os PCR de outro.
        let outros = ler_os_pcrs(REAIS[2].2).unwrap();
        let a = avaliar_o_registro(registro, &outros, None);
        assert!(
            a.falhas()
                .iter()
                .any(|f| matches!(f, Falha::NaoReproduz(_)))
        );
        // O ilegível: só ele, e o relatório diz que não nasce.
        for ruim in [&[][..], &[0u8; 64][..], &registro[..40]] {
            let a = avaliar_o_registro(ruim, &lidos, None);
            assert!(
                matches!(a.falhas(), [Falha::Ilegivel(_)]),
                "{:?}",
                a.falhas()
            );
            assert!(
                relatorio_da_avaliacao(&a, None)
                    .join("\n")
                    .contains("não nasce")
            );
        }
    }

    /// O registro real do OVMF com o `StartupLocality` `l` logo depois do
    /// Spec ID — o que um firmware com a partida pelo ACM (3) ou pelo H-CRTM
    /// (4) registra —, e os PCR que um TPM que partiu dela leria.
    fn com_a_partida(l: u8) -> (Vec<u8>, [[u8; 32]; 8]) {
        let (_, registro, pcr) = REAIS[0];
        let u32_em = |i: usize| u32::from_le_bytes(registro[i..i + 4].try_into().unwrap());
        // O Spec ID: o cabeçalho de 32 bytes, e no dado a assinatura (16),
        // a classe (4), as versões (4), a contagem e os pares (alg, tamanho).
        let fim_do_spec = 32 + u32_em(28) as usize;
        let n = u32_em(32 + 24) as usize;
        let mut evento = Vec::new();
        evento.extend_from_slice(&0u32.to_le_bytes());
        evento.extend_from_slice(&3u32.to_le_bytes()); // EV_NO_ACTION
        evento.extend_from_slice(&(n as u32).to_le_bytes());
        for i in 0..n {
            let par = 32 + 28 + 4 * i;
            let tam = u16::from_le_bytes([registro[par + 2], registro[par + 3]]);
            evento.extend_from_slice(&registro[par..par + 2]);
            evento.extend(std::iter::repeat_n(0u8, tam as usize));
        }
        evento.extend_from_slice(&17u32.to_le_bytes());
        evento.extend_from_slice(b"StartupLocality\0");
        evento.push(l);
        let mut novo = registro[..fim_do_spec].to_vec();
        novo.extend_from_slice(&evento);
        novo.extend_from_slice(&registro[fim_do_spec..]);
        // O TPM que partiu da localidade `l`: o PCR 0 recomeça de `00…0l`
        // e recebe as mesmas extensões; os outros não mudam.
        let mut lidos = ler_os_pcrs(pcr).unwrap();
        let mut pcr0 = [0u8; 32];
        pcr0[31] = l;
        for e in atualizacao::registro_tcg::ler(registro).unwrap() {
            let e = e.unwrap();
            if e.pcr == 0 && e.tipo != 3 {
                pcr0 = estender_sha256(&pcr0, e.sha256.unwrap());
            }
        }
        lidos[0] = pcr0;
        (novo, lidos)
    }

    #[test]
    fn o_avaliar_aprova_a_partida_medida_em_hardware() {
        for l in [3, 4] {
            let (registro, lidos) = com_a_partida(l);
            let a = avaliar_o_registro(&registro, &lidos, None);
            assert!(a.aprovada(), "{l}: {:?}", a.falhas());
            assert_eq!(a.localidade(), Some(l));
            let texto = relatorio_da_avaliacao(&a, None).join("\n");
            assert!(texto.contains("esta máquina nasce"), "{texto}");
            assert!(texto.contains(&format!("a localidade {l}")), "{texto}");
            // O mesmo registro contra o TPM de antes (partiu de zero): o
            // PCR 0 não se reproduz — o reset pelo software.
            let antes = ler_os_pcrs(REAIS[0].2).unwrap();
            let a = avaliar_o_registro(&registro, &antes, None);
            assert_eq!(a.falhas(), &[Falha::NaoReproduz(0)]);
        }
        let (registro, lidos) = com_a_partida(0);
        let a = avaliar_o_registro(&registro, &lidos, None);
        assert_eq!(a.falhas(), &[Falha::Localidade(0)]);
    }

    #[test]
    fn os_pcrs_tem_duas_grafias_e_as_recusas() {
        let lidos = ler_os_pcrs(REAIS[0].2).unwrap();
        let linhas: Vec<String> = lidos.iter().map(|p| sigilo::hex_de(p)).collect();
        let simples = linhas.join("\n");
        assert_eq!(ler_os_pcrs(&simples).unwrap(), lidos);
        // Sete linhas, nove, uma que não é resumo.
        assert!(ler_os_pcrs(&linhas[..7].join("\n")).is_err());
        assert!(ler_os_pcrs(&format!("{simples}\n{}", linhas[0])).is_err());
        let mut curta = linhas.clone();
        curta[3].pop();
        assert!(ler_os_pcrs(&curta.join("\n")).is_err());
        // A do `tpm2_pcrread`: um PCR que falta, repetido, ou só no outro banco.
        let pcrread = como_o_pcrread(&lidos);
        let sem_o_6: String = pcrread
            .lines()
            .filter(|l| !l.trim_start().starts_with("6 :"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(ler_os_pcrs(&sem_o_6).unwrap_err().contains("PCR 6"));
        let repetido = format!("{pcrread}    2 : 0x{}\n", "11".repeat(32));
        assert!(ler_os_pcrs(&repetido).unwrap_err().contains("PCR 2"));
        let so_sha1 = pcrread.replace("sha256:", "sha384:");
        assert!(ler_os_pcrs(&so_sha1).is_err());
        assert!(ler_os_pcrs(&pcrread.replace(" : 0x", " : 0xZ")).is_err());
    }

    #[test]
    fn o_comando_avaliar_le_os_arquivos_e_sai_pelo_veredito() {
        let t = Temporario::novo("plataforma-avaliar");
        let gravar = |nome: &str, bytes: &[u8]| {
            let c = t.join(nome);
            std::fs::write(&c, bytes).unwrap();
            c.display().to_string()
        };
        let (_, registro, pcr) = REAIS[0];
        let real = gravar("real.registro", registro);
        let pcrs = gravar("real.pcr", pcr.as_bytes());
        let args = |r: &str, p: &str, mais: &[&str]| {
            let mut v: Vec<String> = ["plataforma", "avaliar", "--registro", r, "--pcrs", p]
                .iter()
                .map(|s| s.to_string())
                .collect();
            v.extend(mais.iter().map(|s| s.to_string()));
            v
        };
        let rodar = |v: Vec<String>| plataforma(&["plataforma", "avaliar"], &v);
        assert_eq!(rodar(args(&real, &pcrs, &[])).unwrap(), ExitCode::FAILURE);
        let (bom, lidos) = com_a_partida(3);
        let bom = gravar("bom.registro", &bom);
        let pcrread = gravar("bom.pcr", como_o_pcrread(&lidos).as_bytes());
        assert_eq!(rodar(args(&bom, &pcrread, &[])).unwrap(), ExitCode::SUCCESS);
        // O iniciador declarado: o desta imagem passa; outro reprova.
        let imagem = avaliar_o_registro(registro, &ler_os_pcrs(pcr).unwrap(), None)
            .resumo4()
            .map(|r| sigilo::hex_de(r.imagem()))
            .unwrap();
        assert_eq!(
            rodar(args(&bom, &pcrread, &["--authenticode", &imagem])).unwrap(),
            ExitCode::SUCCESS
        );
        let zero = "0".repeat(64);
        assert_eq!(
            rodar(args(&bom, &pcrread, &["--authenticode", &zero])).unwrap(),
            ExitCode::FAILURE
        );
        // O `.efi` declarado: o Authenticode dele, que não é a imagem.
        let (efi, _) = gravar_efi(&t, "x.efi", &Pe::novo());
        let efi = efi.display().to_string();
        assert_eq!(
            rodar(args(&bom, &pcrread, &["--iniciador", &efi])).unwrap(),
            ExitCode::FAILURE
        );
        // As recusas do uso.
        assert!(
            rodar(args(
                &bom,
                &pcrread,
                &["--iniciador", &efi, "--authenticode", &zero]
            ))
            .is_err()
        );
        assert!(rodar(args(&bom, &pcrread, &["--authenticode", "XYZ"])).is_err());
        assert!(rodar(args(&bom, &t.join("nao-ha").display().to_string(), &[])).is_err());
        assert!(plataforma(&["plataforma", "avaliar"], &[]).is_err());
        assert!(plataforma(&["plataforma", "avaliar", "a-mais"], &[]).is_err());
        assert!(plataforma(&["plataforma"], &[]).is_err());
        assert!(plataforma(&["plataforma", "outra"], &[]).is_err());
    }
}
