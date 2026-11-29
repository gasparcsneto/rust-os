//! Os diretórios temporários dos testes do `xtask`.
//!
//! Um teste que cria um diretório no diretório temporário do sistema e o
//! apaga numa linha dele só o apaga quando chega lá: o caso que reprova
//! antes dela sai pelo `panic`, e a limpeza não roda. Era assim em todos os
//! do `xtask` — os que apagavam antes das asserções deixavam o diretório
//! num `unwrap` do meio, e o caso da fixação das raízes públicas o deixava
//! em toda reprovação —, e o `temporario()` dos testes da persistência nem
//! apagava o dele: o `/tmp` da máquina de desenvolvimento juntava centenas
//! de `xtask-persistencia-<pid>`.
//!
//! [`Temporario`] é a guarda: o diretório é dela, e sai junto com ela, quando
//! ela sai de cena — no fim do bloco, e também no desenrolar de um `panic`,
//! que roda o `Drop` de cada valor vivo. Todo teste do `xtask` que precisa
//! de um diretório no diretório temporário o pede aqui.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Um diretório temporário de um teste, apagado — com o que tiver dentro —
/// quando a guarda sai de cena: no fim do bloco que a tem, ou no `panic` do
/// caso que reprova.
///
/// O nome é `xtask-<nome>-<pid>-<n>`: o processo e um número da ordem dentro
/// dele. Os testes de um processo rodam em paralelo, e dois que pedissem o
/// mesmo nome — ou o mesmo teste, chamado duas vezes — teriam cada um o seu:
/// o `Drop` de um não apaga o diretório do outro no meio.
#[derive(Debug)]
pub(crate) struct Temporario {
    caminho: PathBuf,
}

impl Temporario {
    /// Um diretório novo e vazio no diretório temporário do sistema. O que
    /// tivesse sobrado com o mesmo nome — de um processo de antes que
    /// morreu sem desenrolar, com o mesmo pid — sai antes.
    pub(crate) fn novo(nome: &str) -> Temporario {
        static PROXIMO: AtomicU64 = AtomicU64::new(0);
        let n = PROXIMO.fetch_add(1, Ordering::Relaxed);
        let caminho = std::env::temp_dir().join(format!("xtask-{nome}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&caminho);
        if let Err(e) = std::fs::create_dir_all(&caminho) {
            panic!("o diretório temporário {}: {e}", caminho.display());
        }
        Temporario { caminho }
    }

    /// O caminho do diretório.
    pub(crate) fn caminho(&self) -> &Path {
        &self.caminho
    }
}

impl std::ops::Deref for Temporario {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.caminho
    }
}

impl AsRef<Path> for Temporario {
    fn as_ref(&self) -> &Path {
        &self.caminho
    }
}

impl Drop for Temporario {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.caminho);
    }
}

#[cfg(test)]
mod testes {
    use super::Temporario;
    use std::path::PathBuf;

    /// O diretório sai quando a guarda sai de cena, com o que tem dentro —
    /// um arquivo e um subdiretório com outro.
    #[test]
    fn o_diretorio_sai_com_a_guarda() {
        let caminho;
        {
            let dir = Temporario::novo("guarda-passa");
            caminho = dir.to_path_buf();
            std::fs::write(dir.join("um"), b"1").unwrap();
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::write(dir.join("sub").join("dois"), b"2").unwrap();
            assert!(caminho.is_dir());
        }
        let ficou = caminho.exists();
        let _ = std::fs::remove_dir_all(&caminho);
        assert!(!ficou, "{} ficou depois da guarda", caminho.display());
    }

    /// O caso que reprova não deixa o diretório: o `panic` desenrola, e o
    /// `Drop` da guarda roda no caminho. Este caso limpa o que sobrar ele
    /// mesmo antes de conferir: com a guarda estragada — o `Drop` vazio —,
    /// ele reprova sem deixar lixo.
    #[test]
    fn o_caso_que_reprova_nao_deixa_o_diretorio() {
        let mut visto: Option<PathBuf> = None;
        let reprovou = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dir = Temporario::novo("guarda-reprova");
            visto = Some(dir.to_path_buf());
            std::fs::write(dir.join("arquivo"), b"x").unwrap();
            assert_eq!(1 + 1, 3, "o caso reprova de propósito");
        }));
        let caminho = visto.expect("o caso não chegou a criar o diretório");
        let ficou = caminho.exists();
        let _ = std::fs::remove_dir_all(&caminho);
        assert!(reprovou.is_err(), "o caso devia ter reprovado");
        assert!(
            !ficou,
            "{} ficou depois do caso que reprovou",
            caminho.display()
        );
    }

    /// Dois pedidos do mesmo nome, no mesmo processo, são dois diretórios: o
    /// primeiro sair não apaga o segundo, e cada um sai com a guarda dele.
    /// Como o de cima, o caso limpa o que sobrar antes de conferir.
    #[test]
    fn o_mesmo_nome_da_dois_diretorios() {
        let a = Temporario::novo("guarda-mesmo-nome");
        let b = Temporario::novo("guarda-mesmo-nome");
        let (caminho_de_a, caminho_de_b) = (a.to_path_buf(), b.to_path_buf());
        drop(a);
        let b_ficou = caminho_de_b.is_dir();
        drop(b);
        let sobrou = [&caminho_de_a, &caminho_de_b].map(|c| c.exists());
        for c in [&caminho_de_a, &caminho_de_b] {
            let _ = std::fs::remove_dir_all(c);
        }
        assert_ne!(caminho_de_a, caminho_de_b);
        assert!(b_ficou, "o Drop de um apagou o outro");
        assert_eq!(
            sobrou,
            [false, false],
            "um diretório ficou depois da guarda"
        );
    }
}
