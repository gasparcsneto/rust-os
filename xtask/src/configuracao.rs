//! A ferramenta do operador para a configuração nova (R13-I4, I5.2: a (b1)
//! da configuração).
//!
//! O kernel não grava a partição de dados: o `configure` aprova, pelo
//! quórum, o `C_c` de uma configuração encenada na memória dele, e o
//! operador escreve os **mesmos** bytes na raiz, fora do sistema, e
//! reinicia. Só os bytes exatos que o quórum aprovou abrem o selo. Esta
//! ferramenta faz as três pontas com a forma canônica do kernel
//! (`atualizacao::configuracao`, a mesma função):
//!
//! - `cargo xtask configuracao c <diretório>`: o `C` de um diretório com o
//!   `/etc/duke` novo, e a listagem que entra nele;
//! - `cargo xtask operar … configuration.stage --configuracao <diretório>`:
//!   encena na máquina o que muda — cada arquivo do diretório que difere do
//!   que ela mediu, e a ausência dos que saem —, e diz o `C_c` que o quórum
//!   assina;
//! - `cargo xtask configuracao escrever <diretório> <raiz> --c <C>`: confere
//!   que o diretório dá o `C` aprovado, troca o `/etc/duke` da raiz montada
//!   por ele — as exceções da medida (`rede`, `imagem`) ficam como estão —,
//!   e confere que a raiz escrita dá o mesmo `C`.
//!
//! Um link simbólico, um caminho fora da forma ou uma exceção no diretório
//! são recusados antes de qualquer escrita: o kernel mediria outra coisa.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use atualizacao::configuracao::{self as forma, Entrada, Estado, Raiz, Tipo};

/// Uma entrada de um diretório de configuração: o caminho relativo e, se é
/// arquivo, os bytes.
type DoDiretorio = BTreeMap<String, Option<Vec<u8>>>;

/// As entradas de `dir`, recursivamente, sem as exceções da medida — com
/// `aceitar_excecoes`, elas só ficam de fora; sem, recusam. Um link e um
/// caminho fora da forma recusam.
fn ler_o_diretorio(dir: &Path, aceitar_excecoes: bool) -> Result<DoDiretorio, String> {
    let mut v = DoDiretorio::new();
    let mut pendentes = vec![(dir.to_path_buf(), String::new())];
    while let Some((d, prefixo)) = pendentes.pop() {
        let lidos = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for entrada in lidos {
            let entrada = entrada.map_err(|e| format!("{}: {e}", d.display()))?;
            let nome = entrada
                .file_name()
                .into_string()
                .map_err(|_| format!("{}: um nome que não é UTF-8", d.display()))?;
            let relativo = if prefixo.is_empty() {
                nome
            } else {
                format!("{prefixo}/{nome}")
            };
            if forma::e_excecao(relativo.as_bytes()) {
                if aceitar_excecoes {
                    continue;
                }
                return Err(format!(
                    "{relativo}: uma exceção da medida não vai pela configuração aprovada pelo quórum"
                ));
            }
            if !forma::caminho_aceito(relativo.as_bytes()) {
                return Err(format!(
                    "{relativo}: fora da forma (até 4 níveis, 255 bytes)"
                ));
            }
            let tipo = entrada
                .file_type()
                .map_err(|e| format!("{relativo}: {e}"))?;
            if tipo.is_symlink() {
                return Err(format!("{relativo}: um link — o kernel o mediria ilegível"));
            } else if tipo.is_dir() {
                v.insert(relativo.clone(), None);
                pendentes.push((entrada.path(), relativo));
            } else if tipo.is_file() {
                let bytes =
                    std::fs::read(entrada.path()).map_err(|e| format!("{relativo}: {e}"))?;
                v.insert(relativo, Some(bytes));
            } else {
                return Err(format!("{relativo}: nem arquivo nem diretório"));
            }
        }
    }
    if v.len() > forma::MAIOR_NUMERO_DE_ENTRADAS {
        return Err(format!(
            "{} entradas: a forma mede até {}",
            v.len(),
            forma::MAIOR_NUMERO_DE_ENTRADAS
        ));
    }
    Ok(v)
}

/// O `C` das entradas `v`, pela forma do kernel. Um diretório vazio de
/// entradas é a raiz listada e vazia — o `/etc/duke` existe —, e não a
/// ausente.
fn c_de(v: &DoDiretorio) -> Result<[u8; 32], String> {
    let entradas: Vec<Entrada> = v
        .iter()
        .map(|(caminho, bytes)| Entrada {
            caminho: caminho.as_bytes(),
            tipo: if bytes.is_some() {
                Tipo::Arquivo
            } else {
                Tipo::Diretorio
            },
            estado: Estado::Legivel {
                tamanho: bytes.as_ref().map_or(0, |b| b.len() as u32),
                resumo: bytes.as_deref().map_or([0; 32], forma::resumo_do_arquivo),
            },
        })
        .collect();
    forma::canonica(&Raiz::Listada(&entradas)).map_err(|e| format!("a forma recusou: {e:?}"))
}

/// O `C` do `/etc/duke` novo em `dir`.
pub(crate) fn c_do_diretorio(dir: &Path) -> Result<[u8; 32], String> {
    c_de(&ler_o_diretorio(dir, false)?)
}

/// `cargo xtask configuracao c <diretório>`.
fn mostrar(dir: &Path) -> Result<ExitCode, String> {
    let v = ler_o_diretorio(dir, false)?;
    for (caminho, bytes) in &v {
        let privado = caminho == "privado" || caminho.starts_with("privado/");
        match bytes {
            None => println!("  {caminho}/"),
            Some(_) if privado => println!("  {caminho} (privado)"),
            Some(b) => println!(
                "  {caminho} {} {}",
                b.len(),
                sigilo::hex(&forma::resumo_do_arquivo(b))
            ),
        }
    }
    println!("C = {}", sigilo::hex(&c_de(&v)?));
    Ok(ExitCode::SUCCESS)
}

/// `cargo xtask configuracao escrever <diretório> <raiz> --c <C>`: o
/// `/etc/duke` de `raiz` passa a ser o de `dir`, que tem de dar `c` — antes
/// de escrever, e depois, lido de volta da raiz. As exceções da raiz ficam.
pub(crate) fn escrever(dir: &Path, raiz: &Path, c: &[u8; 32]) -> Result<(), String> {
    let novo = ler_o_diretorio(dir, false)?;
    let antes = c_de(&novo)?;
    if antes != *c {
        return Err(format!(
            "{} dá C = {}, e não o aprovado {}: nada foi escrito",
            dir.display(),
            sigilo::hex(&antes),
            sigilo::hex(c)
        ));
    }
    // A raiz montada é de um disco que quem tem o disco escreve: um link em
    // `etc` ou em `etc/duke` levaria a remoção e a escrita para fora dela,
    // no hospedeiro (a revisão adversarial da I5.2, M-3).
    for parte in ["etc", "etc/duke"] {
        let caminho = raiz.join(parte);
        if std::fs::symlink_metadata(&caminho).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!(
                "{}: um link na raiz montada — a escrita sairia dela: nada foi escrito",
                caminho.display()
            ));
        }
    }
    let alvo = raiz.join("etc/duke");
    std::fs::create_dir_all(&alvo).map_err(|e| format!("{}: {e}", alvo.display()))?;
    // Tudo o que é medido sai; as exceções ficam.
    for entrada in std::fs::read_dir(&alvo).map_err(|e| format!("{}: {e}", alvo.display()))? {
        let entrada = entrada.map_err(|e| format!("{}: {e}", alvo.display()))?;
        let nome = entrada.file_name().to_string_lossy().into_owned();
        if forma::e_excecao(nome.as_bytes()) {
            continue;
        }
        let caminho = entrada.path();
        let r = if entrada.file_type().is_ok_and(|t| t.is_dir()) {
            std::fs::remove_dir_all(&caminho)
        } else {
            std::fs::remove_file(&caminho)
        };
        r.map_err(|e| format!("{}: {e}", caminho.display()))?;
    }
    for (caminho, bytes) in &novo {
        let destino = alvo.join(caminho);
        match bytes {
            None => std::fs::create_dir_all(&destino),
            Some(b) => std::fs::write(&destino, b),
        }
        .map_err(|e| format!("{}: {e}", destino.display()))?;
        #[cfg(unix)]
        if bytes.is_some() && (caminho == "privado" || caminho.starts_with("privado/")) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&destino, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("{}: {e}", destino.display()))?;
        }
    }
    let escrito = c_de(&ler_o_diretorio(&alvo, true)?)?;
    if escrito != *c {
        return Err(format!(
            "a raiz escrita dá C = {}, e não o aprovado {}",
            sigilo::hex(&escrito),
            sigilo::hex(c)
        ));
    }
    Ok(())
}

/// O que a máquina mediu, pelo `system.info`: cada arquivo, com o resumo —
/// os de `privado/`, sem ele (`None`).
type Medidos = BTreeMap<String, Option<String>>;

fn medidos_da_maquina(info: &str) -> Result<Medidos, String> {
    use protocolo::json::Json;
    let entradas = Json(info.as_bytes())
        .member("result")
        .and_then(|r| r.member("measured_boot"))
        .and_then(|m| m.member("configuration"))
        .and_then(|c| c.member("entries"))
        .ok_or_else(|| format!("o system.info não diz a configuração medida\n  {info}"))?;
    let mut v = Medidos::new();
    for i in 0.. {
        let Some(e) = entradas.item(i) else {
            break;
        };
        let Some(caminho) = e.member("path").and_then(|p| p.as_str()) else {
            continue;
        };
        // Um diretório não se encena; o de `privado/` não diz o tipo.
        if e.member("type").and_then(|t| t.as_str()) == Some("directory") {
            continue;
        }
        let resumo = e
            .member("digest")
            .and_then(|d| d.as_str())
            .map(String::from);
        v.insert(caminho.to_string(), resumo);
    }
    // Sob `privado/` o tipo não se publica: o caminho que é o começo de
    // outro é um diretório.
    let diretorios: Vec<String> = v
        .keys()
        .filter(|k| v.keys().any(|o| o.starts_with(&format!("{k}/"))))
        .cloned()
        .collect();
    for d in diretorios {
        v.remove(&d);
    }
    Ok(v)
}

/// Encena na máquina do `agente` o `/etc/duke` novo de `dir`: cada arquivo
/// que difere do medido — os de `privado/` sempre, que a máquina não
/// publica pelo resumo —, e a ausência de cada arquivo medido que não está
/// em `dir`. Devolve o `C_c` que o quórum assina e o que se encenou.
pub(crate) fn encenar(
    agente: &mut super::AgenteNaPorta,
    dir: &Path,
) -> Result<([u8; 32], Vec<String>), String> {
    let novo = ler_o_diretorio(dir, false)?;
    let c = c_de(&novo)?;
    let info = agente.pedir("system.info", "{}")?;
    let medidos = medidos_da_maquina(&info)?;
    let r = agente.pedir("configuration.stage", r#"{"clear":true}"#)?;
    if !r.contains("descartado") {
        return Err(format!(
            "o configuration.stage não descartou o encenado\n  {r}"
        ));
    }
    let mut feitos = Vec::new();
    for (caminho, bytes) in &novo {
        let Some(b) = bytes else {
            continue;
        };
        let resumo = sigilo::hex(&forma::resumo_do_arquivo(b));
        if medidos
            .get(caminho)
            .is_some_and(|m| m.as_deref() == Some(resumo.as_str()))
        {
            continue;
        }
        let r = agente.pedir_com_anexo(
            "configuration.stage",
            &format!(r#"{{"path":"{caminho}"}}"#),
            b,
        )?;
        if !r.contains(r#""staged""#) {
            return Err(format!("o configuration.stage recusou {caminho}\n  {r}"));
        }
        feitos.push(caminho.clone());
    }
    for caminho in medidos.keys() {
        if novo.contains_key(caminho) || forma::e_excecao(caminho.as_bytes()) {
            continue;
        }
        let r = agente.pedir(
            "configuration.stage",
            &format!(r#"{{"path":"{caminho}","absent":true}}"#),
        )?;
        if !r.contains(r#""staged""#) {
            return Err(format!(
                "o configuration.stage recusou a ausência de {caminho}\n  {r}"
            ));
        }
        feitos.push(format!("{caminho} (ausente)"));
    }
    Ok((c, feitos))
}

/// `cargo xtask configuracao …`.
pub(crate) fn configuracao(posicionais: &[&str], args: &[String]) -> Result<ExitCode, String> {
    match (posicionais.get(1).copied(), posicionais.get(2), posicionais.get(3)) {
        (Some("c"), Some(dir), None) => mostrar(Path::new(dir)),
        (Some("escrever"), Some(dir), Some(raiz)) => {
            let c = super::extrair_valor(args, "--c")
                .and_then(atualizacao::resumo_do_hex)
                .ok_or("escrever pede --c <o C aprovado, em 64 dígitos hexadecimais>")?;
            escrever(Path::new(dir), Path::new(raiz), &c)?;
            println!(
                "[xtask] {}/etc/duke escrito: C = {} — reinicie a máquina",
                raiz,
                sigilo::hex(&c)
            );
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(
            "uso: cargo xtask configuracao c <diretório> | configuracao escrever <diretório> <raiz montada> --c <C>"
                .into(),
        ),
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    fn temporario(nome: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("xtask-configuracao-{nome}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// O `C` de um diretório é o da forma do kernel — o mesmo que o
    /// `medida::c_da_configuracao` dá dos arquivos de um disco.
    #[test]
    fn o_c_do_diretorio_e_o_da_forma() {
        let d = temporario("forma");
        std::fs::write(d.join("politica"), "papel x\n").unwrap();
        std::fs::create_dir_all(d.join("privado")).unwrap();
        std::fs::write(d.join("privado/pessoas"), "# ninguem\n").unwrap();
        let c = c_do_diretorio(&d).unwrap();
        let arquivos = vec![
            ("etc/duke/politica".to_string(), b"papel x\n".to_vec()),
            (
                "etc/duke/privado/pessoas".to_string(),
                b"# ninguem\n".to_vec(),
            ),
        ];
        assert_eq!(c, super::super::medida::c_da_configuracao(&arquivos));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Uma exceção, um link e um caminho fundo demais são recusados.
    #[test]
    fn as_recusas_do_diretorio() {
        let d = temporario("recusas");
        std::fs::write(d.join("rede"), "x\n").unwrap();
        assert!(c_do_diretorio(&d).is_err_and(|e| e.contains("exceção")));
        std::fs::remove_file(d.join("rede")).unwrap();
        std::fs::create_dir_all(d.join("a/b/c/d")).unwrap();
        std::fs::write(d.join("a/b/c/d/e"), "x\n").unwrap();
        assert!(c_do_diretorio(&d).is_err_and(|e| e.contains("forma")));
        std::fs::remove_dir_all(d.join("a")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", d.join("link")).unwrap();
            assert!(c_do_diretorio(&d).is_err_and(|e| e.contains("link")));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Escrever: só com o `C` aprovado; as exceções da raiz ficam, o resto
    /// sai; e a raiz escrita dá o mesmo `C`.
    #[test]
    fn escrever_confere_o_c_e_guarda_as_excecoes() {
        let d = temporario("novo");
        std::fs::write(d.join("politica"), "papel y\n").unwrap();
        let raiz = temporario("raiz");
        std::fs::create_dir_all(raiz.join("etc/duke/privado")).unwrap();
        std::fs::write(raiz.join("etc/duke/rede"), "endereco\n").unwrap();
        std::fs::write(raiz.join("etc/duke/agentes"), "velho\n").unwrap();
        std::fs::write(raiz.join("etc/duke/privado/chave"), "velha\n").unwrap();
        let c = c_do_diretorio(&d).unwrap();
        assert!(escrever(&d, &raiz, &[0; 32]).is_err());
        assert!(
            raiz.join("etc/duke/agentes").exists(),
            "escreveu com o C errado"
        );
        escrever(&d, &raiz, &c).unwrap();
        assert!(!raiz.join("etc/duke/agentes").exists());
        assert!(!raiz.join("etc/duke/privado").exists());
        assert_eq!(
            std::fs::read(raiz.join("etc/duke/rede")).unwrap(),
            b"endereco\n"
        );
        assert_eq!(
            c_de(&ler_o_diretorio(&raiz.join("etc/duke"), true).unwrap()).unwrap(),
            c
        );
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&raiz);
    }

    /// Um link em `etc` ou em `etc/duke` da raiz montada é recusado antes de
    /// qualquer remoção ou escrita: o destino dele, fora da raiz, fica como
    /// estava (a revisão adversarial da I5.2, M-3).
    #[test]
    #[cfg(unix)]
    fn o_link_na_raiz_montada_e_recusado() {
        let d = temporario("link-novo");
        std::fs::write(d.join("politica"), "papel z\n").unwrap();
        let c = c_do_diretorio(&d).unwrap();
        for link in ["etc/duke", "etc"] {
            let raiz = temporario("link-raiz");
            let fora = temporario("link-fora");
            // O `etc/duke` que o link alcança, fora da raiz, com o que o
            // hospedeiro guarda nele.
            let alcancado = if link == "etc" {
                fora.join("duke")
            } else {
                fora.clone()
            };
            std::fs::create_dir_all(alcancado.join("guardado")).unwrap();
            std::fs::write(alcancado.join("importante"), "do hospedeiro\n").unwrap();
            if link == "etc/duke" {
                std::fs::create_dir_all(raiz.join("etc")).unwrap();
            }
            std::os::unix::fs::symlink(&fora, raiz.join(link)).unwrap();
            assert!(
                escrever(&d, &raiz, &c).is_err_and(|e| e.contains("link")),
                "{link}"
            );
            assert!(
                alcancado.join("importante").exists(),
                "{link}: apagou fora da raiz"
            );
            assert!(
                alcancado.join("guardado").exists(),
                "{link}: apagou fora da raiz"
            );
            assert!(
                !alcancado.join("politica").exists(),
                "{link}: escreveu fora da raiz"
            );
            let _ = std::fs::remove_dir_all(&raiz);
            let _ = std::fs::remove_dir_all(&fora);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// O que a máquina mediu, pelo `system.info`: os arquivos com o resumo,
    /// os privados sem, e os diretórios de fora.
    #[test]
    fn os_medidos_pelo_system_info() {
        let info = r#"{"jsonrpc":"2.0","id":1,"result":{"measured_boot":{"configuration":{"digest":"00","entries":[{"path":"politica","type":"file","state":"readable","size":3,"digest":"ab"},{"path":"privado","state":"readable"},{"path":"privado/pessoas","state":"readable"},{"path":"dados","type":"directory","state":"readable"}]}}}}"#;
        let m = medidos_da_maquina(info).unwrap();
        assert_eq!(m.get("politica"), Some(&Some("ab".to_string())));
        assert_eq!(m.get("privado/pessoas"), Some(&None));
        assert!(!m.contains_key("dados"));
        assert!(!m.contains_key("privado"));
    }
}
