//! O programa EFI de bancada (`bancada-efi/`, a I6.4 da R13-I6): compilá-lo,
//! montar o disco dele e rodá-lo; e as variáveis do firmware com um `dbx`
//! novo, para os cenários da C-3 (p) do PCR 7 (`cargo xtask atualizacao`) e
//! para a medição (`cargo xtask medicao rodar`, o cenário `dbx`).
//!
//! # Nunca na produção
//!
//! O programa só existe nos discos que esta bancada monta e apaga: o
//! `cargo xtask publicar` e o `provisionar` levam só o `iniciador.efi`
//! ([`super::build_do_iniciador`]), e nenhum deles chama este módulo.
//!
//! # As duas máquinas
//!
//! - **No ARM**, o AAVMF `secboot` da bancada, com as variáveis sem chaves
//!   (`AAVMF_VARS.fd`), está no modo de configuração (`SetupMode` 1,
//!   `SecureBoot` 0): o programa grava o `dbx` pelo `SetVariable`
//!   autenticado, e a bancada sobe a máquina de novo com as variáveis que
//!   aquele boot deixou.
//! - **No x86**, o `OVMF_CODE_4M.fd` da bancada não tem o Secure Boot: ele
//!   não tem o `SetupMode`, mede o `SecureBoot` vazio, e recusa o
//!   `SetVariable` do `dbx` nas duas formas — a autenticada e a simples —
//!   com `EFI_INVALID_PARAMETER` (medido com o OVMF 2024.02 do Ubuntu 24.04).
//!   Mas ele mede o `dbx` que está na loja de variáveis, como o de qualquer
//!   firmware. A bancada põe a variável na loja do `OVMF_VARS` — os
//!   atributos de uma variável autenticada por tempo, o GUID da base de
//!   segurança e os bytes exatos —, pelo mesmo caminho do `Driver0000` do
//!   `um_driver_antes` ([`super::medicao`]). O programa, no x86, serve ao
//!   `encadear`.
//!
//! Nos dois, o que muda é o que o firmware guarda, e não o que ele mede: o
//! `dbx` entra no PCR 7 pela mesma medição do boot.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::Arquitetura;

/// O GUID `EFI_IMAGE_SECURITY_DATABASE_GUID`, nos bytes que o UEFI grava: o
/// do `db` e do `dbx`.
pub(crate) const GUID_DA_BASE_DE_SEGURANCA: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
];

/// `EFI_CERT_SHA256_GUID`: uma lista de resumos SHA-256.
const GUID_DO_SHA256: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

/// O dono das assinaturas que esta bancada escreve: um GUID nosso, fixo.
const DONO: [u8; 16] = *b"duke-bancada-dbx";

/// Os atributos de uma variável do Secure Boot: não volátil, de boot, de
/// execução e autenticada por tempo.
pub(crate) const ATRIBUTOS_DO_DBX: u32 = 0x01 | 0x02 | 0x04 | 0x20;

/// Quanto o programa tem para gravar e desligar.
const TETO_DO_PROGRAMA: Duration = Duration::from_secs(240);

/// Uma `EFI_SIGNATURE_LIST` de resumos SHA-256 — a forma que o firmware
/// aceita no `dbx` —, com um resumo por semente: os bytes exatos que o
/// `plataforma/variaveis/dbx` declara e que o firmware guarda e mede.
pub(crate) fn lista_de_resumos(sementes: &[&[u8]]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let tamanho_da_assinatura = 16 + 32;
    let mut v = Vec::new();
    v.extend_from_slice(&GUID_DO_SHA256);
    v.extend_from_slice(&((28 + tamanho_da_assinatura * sementes.len()) as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&(tamanho_da_assinatura as u32).to_le_bytes());
    for s in sementes {
        v.extend_from_slice(&DONO);
        v.extend_from_slice(&Sha256::digest(s));
    }
    v
}

/// Compila o programa para `arch` (depuração) e devolve o `.efi`, com o
/// registro de proveniência.
pub(crate) fn compilar(arch: Arquitetura) -> Result<PathBuf, String> {
    let dir = super::raiz_do_projeto().join("bancada-efi");
    let alvo = super::alvo_do_iniciador(arch);
    println!("[xtask] compilando o programa EFI de bancada ({alvo})...");
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .current_dir(&dir)
        .args(["build", "--target", alvo])
        .arg("--target-dir")
        .arg(dir.join("target"));
    // Pela razão do iniciador: as variáveis do build do xtask não valem aqui.
    for var in ["CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS", "CARGO_TARGET_DIR"] {
        cargo.env_remove(var);
    }
    let status = cargo
        .status()
        .map_err(|e| format!("não foi possível invocar o cargo: {e}"))?;
    if !status.success() {
        return Err("a compilação do programa EFI de bancada falhou".into());
    }
    let efi = dir
        .join("target")
        .join(alvo)
        .join("debug")
        .join("bancada-efi.efi");
    if !efi.exists() {
        return Err(format!("o .efi não apareceu em {}", efi.display()));
    }
    let registro = super::proveniencia::registrar(&super::proveniencia::Compilado {
        tipo: "bancada-efi",
        nome: "bancada-efi",
        arquivo: &efi,
        alvo,
        arquitetura: arch.nome(),
        perfil: "debug",
        features: &[],
        parte_da_suite: None,
        lock: &dir.join("Cargo.lock"),
    })?;
    println!(
        "[xtask] a proveniência: {}",
        super::proveniencia::para_o_log(&registro)
    );
    Ok(efi)
}

/// O nome do programa na ESP, o que o firmware boota sozinho.
fn nome_na_esp(arch: Arquitetura) -> &'static str {
    match arch {
        Arquitetura::X86_64 => "::/EFI/BOOT/BOOTX64.EFI",
        Arquitetura::Aarch64 => "::/EFI/BOOT/BOOTAA64.EFI",
    }
}

/// Um disco só com uma FAT (sem tabela de partições, que o firmware lê
/// inteiro): o programa no caminho de boot, o `pedido` e o `valor`.
fn disco_do_programa(
    arch: Arquitetura,
    destino: &Path,
    pedido: &str,
    valor: &[u8],
) -> Result<(), String> {
    let _ = std::fs::remove_file(destino);
    let f = std::fs::File::create(destino).map_err(|e| format!("{}: {e}", destino.display()))?;
    f.set_len(16 << 20)
        .map_err(|e| format!("{}: {e}", destino.display()))?;
    drop(f);
    let i = destino.display().to_string();
    super::ferramenta("mformat", &["-i", &i, "::"])?;
    for d in ["::/EFI", "::/EFI/BOOT", "::/EFI/bancada"] {
        super::ferramenta("mmd", &["-i", &i, d])?;
    }
    let efi = compilar(arch)?;
    super::ferramenta(
        "mcopy",
        &["-i", &i, &efi.display().to_string(), nome_na_esp(arch)],
    )?;
    let dir = destino.parent().unwrap_or(Path::new("."));
    for (nome, bytes) in [("pedido", pedido.as_bytes()), ("valor", valor)] {
        let local = dir.join(format!("bancada-efi.{nome}"));
        std::fs::write(&local, bytes).map_err(|e| format!("{}: {e}", local.display()))?;
        super::ferramenta(
            "mcopy",
            &[
                "-i",
                &i,
                &local.display().to_string(),
                &format!("::/EFI/bancada/{nome}"),
            ],
        )?;
        let _ = std::fs::remove_file(&local);
    }
    Ok(())
}

/// Roda o programa de `disco` com o firmware `codigo` e as variáveis
/// `vars` — que ele muda —, até ele desligar a máquina. Devolve a saída
/// dele (as linhas `bancada-efi: `).
fn rodar(arch: Arquitetura, disco: &Path, codigo: &Path, vars: &Path) -> Result<String, String> {
    let c = super::medicao::Cenario::base("bancada-efi");
    let mut q = super::medicao::comando(arch, disco, &c, None, vars, codigo)?;
    let log = disco.with_extension("serial.log");
    let arquivo = std::fs::File::create(&log).map_err(|e| format!("{}: {e}", log.display()))?;
    q.stdout(arquivo)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit());
    let mut filho = q
        .spawn()
        .map_err(|e| format!("não foi possível iniciar o {}: {e}", arch.qemu()))?;
    let inicio = Instant::now();
    let mut saiu = false;
    while inicio.elapsed() < TETO_DO_PROGRAMA {
        if let Ok(Some(_)) = filho.try_wait() {
            saiu = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !saiu {
        let _ = filho.kill();
    }
    let _ = filho.wait();
    let texto = String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default()).into_owned();
    let linhas: Vec<&str> = texto
        .lines()
        .filter_map(|l| l.find("bancada-efi: ").map(|i| l[i..].trim_end()))
        .collect();
    if !saiu || !linhas.iter().any(|l| l.ends_with("bancada-efi: fim")) {
        return Err(format!(
            "o programa EFI de bancada não terminou em {}s: {linhas:?} (ver {})",
            TETO_DO_PROGRAMA.as_secs(),
            log.display()
        ));
    }
    Ok(linhas.join("\n"))
}

/// Escreve em `destino` as variáveis do firmware `(codigo, modelo)` de
/// `arch` com o `dbx` = `dbx` (ver o começo do módulo): no ARM, pelo
/// `SetVariable` do programa, no modo de configuração — conferido antes e
/// depois —; no x86, na loja do `OVMF_VARS`. `trabalho` é um diretório
/// para o disco do programa. Devolve o que se fez, para o log.
///
/// Parte do `modelo`, e não das variáveis de uma máquina que já subiu: um
/// `Driver####` registrado antes nelas se perderia. Nenhum cenário junta
/// hoje o driver e o `dbx`; o que juntar parte das variáveis com o driver
/// (o A6 do adversário da I6.4).
pub(crate) fn variaveis_com_o_dbx(
    arch: Arquitetura,
    codigo: &Path,
    modelo: &Path,
    dbx: &[u8],
    destino: &Path,
    trabalho: &Path,
) -> Result<String, String> {
    std::fs::copy(modelo, destino).map_err(|e| format!("{}: {e}", destino.display()))?;
    match arch {
        Arquitetura::X86_64 => {
            let mut vars =
                std::fs::read(destino).map_err(|e| format!("{}: {e}", destino.display()))?;
            super::medicao::acrescentar_variavel_com(
                &mut vars,
                &GUID_DA_BASE_DE_SEGURANCA,
                "dbx",
                ATRIBUTOS_DO_DBX,
                dbx,
            )?;
            std::fs::write(destino, vars).map_err(|e| format!("{}: {e}", destino.display()))?;
            Ok(format!(
                "o dbx de {} bytes na loja do OVMF_VARS (o OVMF da bancada nao tem o Secure Boot)",
                dbx.len()
            ))
        }
        Arquitetura::Aarch64 => {
            std::fs::create_dir_all(trabalho)
                .map_err(|e| format!("{}: {e}", trabalho.display()))?;
            let disco = trabalho.join("bancada-efi.img");
            disco_do_programa(arch, &disco, "variavel dbx\n", dbx)?;
            let saida = rodar(arch, &disco, codigo, destino);
            let _ = std::fs::remove_file(&disco);
            let saida = saida?;
            let esperadas = [
                "bancada-efi: SetupMode=Some(1) SecureBoot=Some(0)",
                "variavel dbx gravada (autenticada)",
                "bancada-efi: depois: SetupMode=Some(1) SecureBoot=Some(0)",
            ];
            if let Some(falta) = esperadas.iter().find(|e| !saida.contains(**e)) {
                return Err(format!(
                    "o programa EFI de bancada nao gravou o dbx no modo de configuracao (falta `{falta}`):\n{saida}"
                ));
            }
            Ok(format!(
                "o dbx de {} bytes pelo SetVariable autenticado, no modo de configuracao (SetupMode 1, SecureBoot 0)",
                dbx.len()
            ))
        }
    }
}

/// Põe o programa no caminho de boot da ESP de `disco` — a imagem com a
/// GPT, a ESP em 1 MiB, como o `provisionar` a monta —, com o iniciador que
/// estava lá em `\EFI\bancada\iniciador.efi` e o pedido `encadear`: o
/// firmware carrega o programa, e ele, o iniciador — duas imagens no PCR 4.
pub(crate) fn encadear_no_disco(arch: Arquitetura, disco: &Path) -> Result<(), String> {
    let i = format!("{}@@1M", disco.display());
    let dir = disco.parent().unwrap_or(Path::new("."));
    let iniciador = dir.join("bancada-efi.iniciador.efi");
    let pedido = dir.join("bancada-efi.pedido");
    let r = (|| -> Result<(), String> {
        let saida = Command::new("mcopy")
            .args(["-i", &i, nome_na_esp(arch), "-"])
            .output()
            .map_err(|e| format!("não foi possível executar `mcopy`: {e}"))?;
        if !saida.status.success() || saida.stdout.is_empty() {
            return Err("a ESP do disco nao tem o iniciador no caminho de boot".into());
        }
        std::fs::write(&iniciador, &saida.stdout)
            .map_err(|e| format!("{}: {e}", iniciador.display()))?;
        std::fs::write(&pedido, "encadear\n").map_err(|e| format!("{}: {e}", pedido.display()))?;
        let _ = Command::new("mmd")
            .args(["-i", &i, "::/EFI/bancada"])
            .output();
        for (local, na_esp) in [
            (&iniciador, "::/EFI/bancada/iniciador.efi"),
            (&pedido, "::/EFI/bancada/pedido"),
        ] {
            super::ferramenta(
                "mcopy",
                &["-o", "-i", &i, &local.display().to_string(), na_esp],
            )?;
        }
        let efi = compilar(arch)?;
        super::ferramenta(
            "mcopy",
            &[
                "-o",
                "-i",
                &i,
                &efi.display().to_string(),
                nome_na_esp(arch),
            ],
        )
    })();
    let _ = std::fs::remove_file(&iniciador);
    let _ = std::fs::remove_file(&pedido);
    r
}
