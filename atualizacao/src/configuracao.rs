//! A forma canônica da configuração de confiança (R13-I4, C-1, I4.1): o
//! `C` que o kernel mede no PCR 8, antes de abrir qualquer selo. Uma função
//! pura, `no_std`, a mesma no kernel e no `xtask` (os vetores, a bancada e a
//! ferramenta do operador).
//!
//! # O que se mede
//!
//! A subárvore `/etc/duke` inteira, menos as duas exceções [`EXCECOES`]:
//! `rede` (alcance, e não autoridade) e `imagem` (só diz, nunca decide). Uma
//! exceção sai inteira da conta — o nome, a presença e os bytes —, e um
//! diretório com o nome dela também. Um arquivo que nenhuma versão lê muda
//! `C` mesmo assim: um leitor novo já encontra o dele medido.
//!
//! # A forma
//!
//! ```text
//! C = BLAKE2s-256( "DUKECFG1"                       8 bytes
//!                ‖ u8 estado da raiz               0 ausente, 1 listada, 2 ilegível
//!                ‖ se 2: u8 o código
//!                ‖ se 1: u16 LE n ‖ n entradas, na ordem dos bytes do caminho )
//!
//! entrada = u8 tipo                                1 arquivo, 2 diretório
//!         ‖ u8 |caminho| ‖ caminho                 relativo a /etc/duke, '/' entre os nomes
//!         ‖ u8 estado                              1 legível, 2 ilegível
//!         ‖ se arquivo e 1:  u32 LE |bytes| ‖ BLAKE2s-256(bytes)
//!         ‖ se 2:            u8 o código do erro
//! ```
//!
//! - **Ausente ≠ vazio ≠ ilegível.** Um arquivo ausente não está na
//!   listagem; um vazio está, com zero bytes e o resumo do vazio; um
//!   ilegível está, com o código.
//! - **A injetividade.** Tudo leva o tamanho na frente; o resumo tem 32
//!   bytes fixos; a ordem é a dos bytes do caminho, único na listagem; o tipo
//!   separa o arquivo do diretório de mesmo nome. Nada se interpreta, e não
//!   há nada a normalizar.
//! - **O resumo de cada arquivo, e não os bytes** (A7): o kernel zera os
//!   segredos depois de entregues e guarda o resumo, e o `C` sai de novo da
//!   instantânea sem eles. O BLAKE2s-256 resiste à segunda pré-imagem: o
//!   resumo prende os bytes como os bytes em linha prendiam.
//! - **Os limites** ([`MAIOR_NUMERO_DE_ENTRADAS`], [`MAIOR_PROFUNDIDADE`]),
//!   contados depois das exceções: passar de um é o estado 2 da raiz, com o
//!   código [`codigo::DEMAIS`] — a forma o aplica sozinha, e quem lista não
//!   precisa decidir.
//!
//! # O evento
//!
//! O kernel estende o PCR 8 com
//! `medicao::evento_do_kernel(OrigemDoKernel::Configuracao, arq, &C)` — ver
//! [`crate::medicao`].

use crate::{Resumidor, TAM_RESUMO};

/// O domínio da forma: os 8 primeiros bytes do que se resume.
pub const DOMINIO: &[u8; 8] = b"DUKECFG1";

/// O diretório medido, como o kernel o lê.
pub const DIRETORIO: &str = "/etc/duke";

/// Os nomes que ficam fora da conta, no primeiro nível de [`DIRETORIO`]: o
/// arquivo e um diretório com o nome, e tudo abaixo dele.
pub const EXCECOES: [&str; 2] = ["rede", "imagem"];

/// O maior número de entradas medidas, depois das exceções.
pub const MAIOR_NUMERO_DE_ENTRADAS: usize = 64;

/// A maior profundidade: os nomes num caminho abaixo de [`DIRETORIO`].
pub const MAIOR_PROFUNDIDADE: usize = 4;

/// Os códigos do estado 2 (ilegível), de uma entrada ou da raiz. Estáveis:
/// entram em `C`, e um código novo muda o `C` de quem o tiver.
pub mod codigo {
    /// Pediu-se o conteúdo de algo que não é arquivo, ou a listagem de
    /// algo que não é diretório.
    pub const NAO_E_DO_TIPO: u8 = 1;
    /// O arquivo não cabe no teto de leitura.
    pub const GRANDE_DEMAIS: u8 = 2;
    /// O heap não teve o pedaço, nem depois das repetições.
    pub const SEM_MEMORIA: u8 = 3;
    /// O dispositivo recusou, nem depois das repetições.
    pub const DO_DISPOSITIVO: u8 = 4;
    /// Nenhuma montagem responde pela raiz.
    pub const SEM_MONTAGEM: u8 = 5;
    /// Passou de um limite: entradas, profundidade ou o tamanho do caminho.
    pub const DEMAIS: u8 = 6;
    /// Qualquer outro erro do sistema de arquivos.
    pub const OUTRO: u8 = 7;
}

/// O tipo de uma entrada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tipo {
    /// Um arquivo.
    Arquivo = 1,
    /// Um diretório.
    Diretorio = 2,
}

/// O que se leu de uma entrada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Estado {
    /// Legível: o tamanho e o resumo dos bytes, para um arquivo; nada, para
    /// um diretório (os dois campos ficam zerados e não entram na forma).
    Legivel {
        /// O tamanho dos bytes.
        tamanho: u32,
        /// O BLAKE2s-256 dos bytes ([`resumo_do_arquivo`]).
        resumo: [u8; TAM_RESUMO],
    },
    /// Ilegível, com o código ([`codigo`]).
    Ilegivel(u8),
}

/// Uma entrada da listagem: o caminho relativo a [`DIRETORIO`], o tipo e
/// o estado.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entrada<'a> {
    /// Os bytes do caminho, os nomes separados por `/`.
    pub caminho: &'a [u8],
    /// O tipo.
    pub tipo: Tipo,
    /// O estado.
    pub estado: Estado,
}

/// O estado da raiz ([`DIRETORIO`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Raiz<'a> {
    /// A raiz não existe (o sistema de arquivos disse que não encontrou).
    Ausente,
    /// A raiz se listou: as entradas, as exceções incluídas ou não — a forma
    /// as tira.
    Listada(&'a [Entrada<'a>]),
    /// A raiz não se leu, com o código.
    Ilegivel(u8),
}

/// Por que a forma recusa uma listagem: um erro de quem a montou, e não um
/// estado do disco (esses viram o estado 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Erro {
    /// As entradas não vêm na ordem estrita dos bytes do caminho: fora de
    /// ordem, ou um caminho repetido.
    ForaDeOrdem,
    /// Um caminho vazio, com uma barra no começo ou no fim, um nome vazio,
    /// `.` ou `..`.
    CaminhoInvalido,
    /// Um código de ilegível que não é da tabela [`codigo`].
    CodigoInvalido,
}

/// O BLAKE2s-256 dos bytes de um arquivo, o que a entrada guarda.
pub fn resumo_do_arquivo(bytes: &[u8]) -> [u8; TAM_RESUMO] {
    crate::resumo(bytes)
}

/// Se o caminho é de uma exceção: o primeiro nome é um de [`EXCECOES`].
pub fn e_excecao(caminho: &[u8]) -> bool {
    let primeiro = caminho.split(|b| *b == b'/').next().unwrap_or(&[]);
    EXCECOES.iter().any(|e| e.as_bytes() == primeiro)
}

/// Quantos nomes o caminho tem.
fn profundidade(caminho: &[u8]) -> usize {
    caminho.split(|b| *b == b'/').count()
}

fn caminho_valido(caminho: &[u8]) -> bool {
    !caminho.is_empty()
        && caminho
            .split(|b| *b == b'/')
            .all(|n| !n.is_empty() && n != b"." && n != b"..")
}

/// Se `caminho` é um caminho que a forma aceita e mede, sem passar de um
/// limite: válido (os nomes não vazios, sem `.` nem `..`), com até
/// `u8::MAX` bytes e até [`MAIOR_PROFUNDIDADE`] nomes. É o que um arquivo
/// encenado para a configuração nova pode ser (R13-I4, I5.2): um caminho
/// fora disso faria a raiz ilegível (o estado 2), que nada sela.
pub fn caminho_aceito(caminho: &[u8]) -> bool {
    caminho_valido(caminho)
        && caminho.len() <= u8::MAX as usize
        && profundidade(caminho) <= MAIOR_PROFUNDIDADE
}

fn codigo_valido(c: u8) -> bool {
    (codigo::NAO_E_DO_TIPO..=codigo::OUTRO).contains(&c)
}

/// O `C` da `raiz`, na forma do módulo.
///
/// As exceções saem da conta; os limites, contados depois delas, viram o
/// estado 2 da raiz com [`codigo::DEMAIS`]. Recusa ([`Erro`]) a listagem
/// fora da ordem estrita dos caminhos, um caminho inválido e um código fora
/// da tabela.
pub fn canonica(raiz: &Raiz) -> Result<[u8; TAM_RESUMO], Erro> {
    let mut r = Resumidor::novo();
    r.somar(DOMINIO);
    match *raiz {
        Raiz::Ausente => r.somar(&[0]),
        Raiz::Ilegivel(c) => {
            if !codigo_valido(c) {
                return Err(Erro::CodigoInvalido);
            }
            r.somar(&[2, c]);
        }
        Raiz::Listada(entradas) => {
            // Primeiro, a conferência inteira: a ordem, os caminhos, os
            // códigos, e a contagem depois das exceções.
            let mut anterior: Option<&[u8]> = None;
            let mut medidas = 0usize;
            let mut demais = false;
            for e in entradas {
                if !caminho_valido(e.caminho) {
                    return Err(Erro::CaminhoInvalido);
                }
                if anterior.is_some_and(|a| a >= e.caminho) {
                    return Err(Erro::ForaDeOrdem);
                }
                anterior = Some(e.caminho);
                if let Estado::Ilegivel(c) = e.estado
                    && !codigo_valido(c)
                {
                    return Err(Erro::CodigoInvalido);
                }
                if e_excecao(e.caminho) {
                    continue;
                }
                medidas += 1;
                if e.caminho.len() > u8::MAX as usize
                    || profundidade(e.caminho) > MAIOR_PROFUNDIDADE
                {
                    demais = true;
                }
            }
            if demais || medidas > MAIOR_NUMERO_DE_ENTRADAS {
                r.somar(&[2, codigo::DEMAIS]);
                return Ok(r.terminar());
            }
            r.somar(&[1]);
            r.somar(&(medidas as u16).to_le_bytes());
            for e in entradas.iter().filter(|e| !e_excecao(e.caminho)) {
                r.somar(&[e.tipo as u8, e.caminho.len() as u8]);
                r.somar(e.caminho);
                match e.estado {
                    Estado::Legivel { tamanho, resumo } => {
                        r.somar(&[1]);
                        if e.tipo == Tipo::Arquivo {
                            r.somar(&tamanho.to_le_bytes());
                            r.somar(&resumo);
                        }
                    }
                    Estado::Ilegivel(c) => r.somar(&[2, c]),
                }
            }
        }
    }
    Ok(r.terminar())
}

#[cfg(test)]
mod testes {
    use super::*;

    /// O caminho de um encenado: o da forma, dentro dos limites.
    #[test]
    fn o_caminho_aceito_e_o_da_forma_dentro_dos_limites() {
        for bom in ["politica", "privado/pessoas", "a/b/c/d", "x.y"] {
            assert!(caminho_aceito(bom.as_bytes()), "{bom}");
        }
        let longo = "a".repeat(256);
        for ruim in [
            "",
            "/politica",
            "politica/",
            "a//b",
            "a/./b",
            "../x",
            ".",
            "a/b/c/d/e",
            longo.as_str(),
        ] {
            assert!(!caminho_aceito(ruim.as_bytes()), "{ruim}");
        }
        assert!(caminho_aceito("a".repeat(255).as_bytes()));
    }

    fn arquivo<'a>(caminho: &'a str, bytes: &[u8]) -> Entrada<'a> {
        Entrada {
            caminho: caminho.as_bytes(),
            tipo: Tipo::Arquivo,
            estado: Estado::Legivel {
                tamanho: bytes.len() as u32,
                resumo: resumo_do_arquivo(bytes),
            },
        }
    }

    fn diretorio(caminho: &str) -> Entrada<'_> {
        Entrada {
            caminho: caminho.as_bytes(),
            tipo: Tipo::Diretorio,
            estado: Estado::Legivel {
                tamanho: 0,
                resumo: [0; TAM_RESUMO],
            },
        }
    }

    fn ilegivel(caminho: &str, tipo: Tipo, c: u8) -> Entrada<'_> {
        Entrada {
            caminho: caminho.as_bytes(),
            tipo,
            estado: Estado::Ilegivel(c),
        }
    }

    fn c(entradas: &[Entrada]) -> [u8; TAM_RESUMO] {
        canonica(&Raiz::Listada(entradas)).unwrap()
    }

    fn hex(s: &str) -> [u8; TAM_RESUMO] {
        crate::resumo_do_hex(s).unwrap()
    }

    /// Os vetores, calculados fora deste pacote (o `hashlib.blake2s` do
    /// Python, pela forma escrita no cabeçalho): quem muda a forma passa por
    /// aqui, e por todo selo que a usar.
    #[test]
    fn os_vetores_calculados_fora() {
        assert_eq!(
            canonica(&Raiz::Ausente).unwrap(),
            hex("ab9c1be113de3d92032962143b3a6598638d1673680bac7181cf55bde20f58c3")
        );
        assert_eq!(
            canonica(&Raiz::Ilegivel(codigo::SEM_MONTAGEM)).unwrap(),
            hex("d15567b8c88c55c7fd31b9edbfb28402e8112107d5af3c78a68aa3c945bd1db7")
        );
        assert_eq!(
            c(&[]),
            hex("1aa0680084db1c52f8892d192f3dfa9361eb154d10fdf846343efa00e14076ab")
        );
        let tipico = [
            arquivo("administradores", b"adm\n"),
            arquivo("atualizacao", b"upd\n"),
            arquivo("politica", b""),
            diretorio("privado"),
            arquivo("privado/pessoas", b"p\n"),
        ];
        assert_eq!(
            c(&tipico),
            hex("1ce22f5469df406ef5a6810c5829bab561e8a1de4f2db79cabdabbb02d271157")
        );
        let com_ilegivel = [
            arquivo("agentes", b"a"),
            ilegivel("dominios", Tipo::Arquivo, codigo::GRANDE_DEMAIS),
            ilegivel("x", Tipo::Diretorio, codigo::NAO_E_DO_TIPO),
        ];
        assert_eq!(
            c(&com_ilegivel),
            hex("710f0c284b3b6a93ac732c7c1dc8ad86d13ab387950fd4a3e03c1f1122160090")
        );
    }

    /// Ausente ≠ vazio ≠ ilegível; o arquivo ≠ o diretório de mesmo nome; a
    /// raiz ausente ≠ a listada vazia ≠ a ilegível.
    #[test]
    fn ausente_vazio_e_ilegivel_diferem() {
        let ausente = c(&[]);
        let vazio = c(&[arquivo("politica", b"")]);
        let ilegivel_ = c(&[ilegivel("politica", Tipo::Arquivo, codigo::DO_DISPOSITIVO)]);
        let dir = c(&[diretorio("politica")]);
        let dir_ilegivel = c(&[ilegivel(
            "politica",
            Tipo::Diretorio,
            codigo::DO_DISPOSITIVO,
        )]);
        let todos = [ausente, vazio, ilegivel_, dir, dir_ilegivel];
        for (i, a) in todos.iter().enumerate() {
            for (j, b) in todos.iter().enumerate() {
                assert_eq!(i == j, a == b, "{i} e {j}");
            }
        }
        // Cada código é outro C.
        let codigos: [u8; 7] = core::array::from_fn(|i| i as u8 + 1);
        for a in codigos {
            for b in codigos {
                let ca = c(&[ilegivel("p", Tipo::Arquivo, a)]);
                let cb = c(&[ilegivel("p", Tipo::Arquivo, b)]);
                assert_eq!(a == b, ca == cb);
            }
        }
        let raizes = [
            canonica(&Raiz::Ausente).unwrap(),
            c(&[]),
            canonica(&Raiz::Ilegivel(codigo::SEM_MONTAGEM)).unwrap(),
            canonica(&Raiz::Ilegivel(codigo::OUTRO)).unwrap(),
        ];
        for (i, a) in raizes.iter().enumerate() {
            for (j, b) in raizes.iter().enumerate() {
                assert_eq!(i == j, a == b, "raiz {i} e {j}");
            }
        }
    }

    /// A ordem é a dos bytes do caminho, estrita: fora dela, ou repetido,
    /// recusa. E a fronteira entre o caminho e o tamanho: "ab" ‖ "c" ≠ "a" ‖
    /// "bc", nos caminhos e nos bytes.
    #[test]
    fn a_ordem_e_as_fronteiras() {
        let a = arquivo("a", b"1");
        let b = arquivo("b", b"2");
        assert_eq!(canonica(&Raiz::Listada(&[b, a])), Err(Erro::ForaDeOrdem));
        assert_eq!(canonica(&Raiz::Listada(&[a, a])), Err(Erro::ForaDeOrdem));
        // "a" < "a/b" < "ab": a ordem dos bytes, e não a da árvore.
        assert!(
            canonica(&Raiz::Listada(&[
                diretorio("a"),
                arquivo("a/b", b""),
                arquivo("ab", b"")
            ]))
            .is_ok()
        );
        assert_eq!(
            canonica(&Raiz::Listada(&[arquivo("ab", b""), arquivo("a/b", b"")])),
            Err(Erro::ForaDeOrdem)
        );
        assert_ne!(
            c(&[arquivo("ab", b"c")]),
            c(&[arquivo("a", b"bc")]),
            "o caminho e os bytes"
        );
        assert_ne!(
            c(&[arquivo("a", b"x"), arquivo("b", b"")]),
            c(&[arquivo("a", b""), arquivo("b", b"x")]),
        );
        assert_ne!(
            c(&[arquivo("ab", b"")]),
            c(&[arquivo("a", b""), arquivo("b", b"")])
        );
        for ruim in ["", "/a", "a/", "a//b", ".", "a/..", "./a"] {
            assert_eq!(
                canonica(&Raiz::Listada(&[arquivo(ruim, b"")])),
                Err(Erro::CaminhoInvalido),
                "{ruim:?}"
            );
        }
        assert_eq!(
            canonica(&Raiz::Listada(&[ilegivel("a", Tipo::Arquivo, 0)])),
            Err(Erro::CodigoInvalido)
        );
        assert_eq!(canonica(&Raiz::Ilegivel(99)), Err(Erro::CodigoInvalido));
    }

    /// As exceções saem inteiras da conta: o arquivo, o diretório com o
    /// nome e o que há abaixo dele. Um nome que só começa como uma exceção
    /// não é ela.
    #[test]
    fn as_excecoes_ficam_fora() {
        let base = [arquivo("politica", b"p")];
        for com in [
            &[
                arquivo("imagem", b"bancada"),
                arquivo("politica", b"p"),
                arquivo("rede", b"dhcp"),
            ][..],
            &[
                diretorio("imagem"),
                arquivo("imagem/x", b"1"),
                arquivo("politica", b"p"),
                diretorio("rede"),
                diretorio("rede/a"),
                arquivo("rede/a/b", b"2"),
            ][..],
            &[
                ilegivel("imagem", Tipo::Arquivo, codigo::OUTRO),
                arquivo("politica", b"p"),
            ][..],
        ] {
            assert_eq!(c(com), c(&base));
        }
        assert_ne!(
            c(&[arquivo("politica", b"p"), arquivo("redes", b"")]),
            c(&base)
        );
        assert_ne!(
            c(&[arquivo("imagens", b""), arquivo("politica", b"p")]),
            c(&base)
        );
        // Uma exceção abaixo do primeiro nível é um arquivo como outro.
        assert_ne!(
            c(&[
                arquivo("politica", b"p"),
                diretorio("privado"),
                arquivo("privado/rede", b"")
            ]),
            c(&[arquivo("politica", b"p"), diretorio("privado")])
        );
    }

    /// Os limites, depois das exceções, viram o estado 2 da raiz.
    #[test]
    fn os_limites_viram_o_estado_2_da_raiz() {
        let demais = canonica(&Raiz::Ilegivel(codigo::DEMAIS)).unwrap();
        let nomes: [[u8; 2]; 66] =
            core::array::from_fn(|i| [b'a' + (i / 26) as u8, b'a' + (i % 26) as u8]);
        let entradas: [Entrada; 66] = core::array::from_fn(|i| Entrada {
            caminho: &nomes[i],
            tipo: Tipo::Arquivo,
            estado: Estado::Legivel {
                tamanho: 0,
                resumo: resumo_do_arquivo(b""),
            },
        });
        assert_ne!(c(&entradas[..MAIOR_NUMERO_DE_ENTRADAS]), demais);
        assert_eq!(c(&entradas[..MAIOR_NUMERO_DE_ENTRADAS + 1]), demais);
        // As exceções não contam.
        let mut com_excecoes: [Entrada; MAIOR_NUMERO_DE_ENTRADAS + 2] =
            core::array::from_fn(|i| match i {
                0 => arquivo("imagem", b""),
                1 => arquivo("rede", b""),
                _ => entradas[i - 2],
            });
        com_excecoes.sort_unstable_by(|a, b| a.caminho.cmp(b.caminho));
        assert_eq!(c(&com_excecoes), c(&entradas[..MAIOR_NUMERO_DE_ENTRADAS]));
        // A profundidade.
        assert_ne!(c(&[arquivo("a/b/c/d", b"")]), demais);
        assert_eq!(c(&[arquivo("a/b/c/d/e", b"")]), demais);
        assert_eq!(c(&[diretorio("a/b/c/d/e")]), demais);
        // Fundo, mas numa exceção: fora da conta.
        assert_eq!(c(&[arquivo("rede/b/c/d/e", b"")]), c(&[]));
        // O caminho de mais de 255 bytes.
        let longo = [b'x'; 256];
        let e = Entrada {
            caminho: &longo,
            tipo: Tipo::Arquivo,
            estado: Estado::Legivel {
                tamanho: 0,
                resumo: [0; TAM_RESUMO],
            },
        };
        assert_eq!(c(&[e]), demais);
        assert_ne!(
            c(&[Entrada {
                caminho: &longo[..255],
                ..e
            }]),
            demais
        );
    }
}
