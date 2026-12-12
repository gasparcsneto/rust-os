//! A configuração de confiança: a instantânea de `/etc/duke`, medida no PCR 8
//! antes de qualquer selo (R13-I4, C-1, I4.1).
//!
//! # O que é
//!
//! No boot, logo depois da raiz montada — ou sem ela —, [`medir`] lê a
//! subárvore `/etc/duke` inteira, menos as duas exceções (`rede` e
//! `imagem`, ver [`atualizacao::configuracao::EXCECOES`]), calcula o `C` na
//! forma canônica ([`atualizacao::configuracao::canonica`]) e estende o PCR
//! 8 com o evento `Duke configuracao v1 ‖ arquitetura ‖ C`, pelo mesmo
//! caminho do fecho ([`crate::fecho::estender_evento_com_recuo`]). Um evento
//! por boot, sempre: com um arquivo ilegível, sem raiz (o estado 2 dela) e
//! com os limites passados. Sem TPM, não há evento.
//!
//! # Ler tudo, medir, e só depois interpretar
//!
//! Antes da medição rodam só o sistema de arquivos (a listagem e a leitura)
//! e o hash. Os interpretadores — o registro das chaves de atualização, os
//! agentes, os administradores, os editores, os domínios, as fontes de hora,
//! a política e as pessoas — rodam **depois** do evento, e sobre os bytes
//! **medidos**: nenhum deles lê o disco. Eles pedem a esta instantânea, por
//! [`bytes`] — e os dois segredos, as pessoas e a chave da imagem, por
//! [`tomar_segredo`], que os entrega e não guarda cópia. O resumo de cada
//! arquivo fica: o `C` sai de novo da instantânea sem os segredos (A7).
//!
//! Uma leitura só. Um disco que respondesse diferente na segunda vez não tem
//! segunda vez. A instalação de uma imagem nova (`slots`) relê o registro
//! das chaves daqui: o registro medido.
//!
//! # As recusas, e os estados
//!
//! - Um arquivo ausente não está na listagem; um vazio está; um que não se
//!   lê está, com o código do erro — e o leitor dele vê o erro, como antes.
//! - Os erros passageiros (`SemMemoria`, `DoDispositivo`) se repetem até
//!   [`REPETICOES`] vezes antes de virar o estado 2 (A11).
//! - Passar de um limite (64 entradas, 4 níveis) é o estado 2 da raiz: os
//!   leitores não veem arquivo nenhum, e os padrões do código valem.
//!
//! # O que este módulo não é
//!
//! Nem uma autoridade, nem uma decisão: ele lê, mede e entrega bytes. O
//! selo que dependerá do PCR 8 é a I4.3; o que cada leitor faz dos bytes é
//! dele. O `cargo xtask invariantes` confere que nenhum outro arquivo do
//! kernel, fora da suíte e das exceções, nomeia `/etc/duke` ou chama o
//! `vfs::ler_segredo`.

use alloc::string::String;
use alloc::vec::Vec;

use atualizacao::configuracao::{self as forma, Estado, Tipo, codigo};
use core::sync::atomic::{AtomicBool, Ordering};
use sigilo::zeroize::Zeroize;

use crate::trava::Mutex;

/// O diretório medido.
pub const DIRETORIO: &str = forma::DIRETORIO;

// Os caminhos são privados (o B5 (c) do adversário do lote 1 da R13-I4):
// quem lê a configuração a pede pelo [`Arquivo`], e o caminho só sai pelo
// [`Arquivo::caminho`], para o log. Um `vfs::ler_tudo(CAMINHO_…)` noutro
// módulo nem compila, e o `cargo xtask invariantes` recusa o caminho de um
// `Arquivo` numa linha que chama o VFS.

/// O registro das chaves que assinam as imagens que a máquina aceita — ver
/// [`crate::slots`].
const CAMINHO_DAS_CHAVES_DE_ATUALIZACAO: &str = "/etc/duke/atualizacao";
/// Os administradores: o grupo do quórum — ver [`crate::identidade`].
const CAMINHO_DOS_ADMINISTRADORES: &str = "/etc/duke/administradores";
/// Os agentes que falam pelas portas.
const CAMINHO_DOS_AGENTES: &str = "/etc/duke/agentes";
/// Os editores, que selam código.
const CAMINHO_DOS_EDITORES: &str = "/etc/duke/editores";
/// Os domínios de assinatura — ver [`crate::chaves`].
const CAMINHO_DOS_DOMINIOS: &str = "/etc/duke/dominios";
/// As fontes de hora — o mesmo de `hora::registro::CAMINHO`.
const CAMINHO_DAS_FONTES_DE_HORA: &str = "/etc/duke/tempo";
/// A política — ver [`crate::autorizacao`].
const CAMINHO_DA_POLITICA: &str = "/etc/duke/politica";
/// As pessoas que entram pelo console — ver [`crate::pessoas`].
const CAMINHO_DAS_PESSOAS: &str = "/etc/duke/privado/pessoas";
/// A chave do Duke da imagem — ver [`crate::selo`].
const CAMINHO_DA_CHAVE: &str = "/etc/duke/privado/chave";
/// O iniciador declarado: o Authenticode SHA-256 do `.efi` aprovado, em 64
/// dígitos hexadecimais minúsculos e uma quebra de linha (R13-I6) — ver
/// [`crate::boot_medido`].
const CAMINHO_DO_INICIADOR: &str = "/etc/duke/plataforma/iniciador";
/// As variáveis do Secure Boot declaradas (a C-3 (p) do PCR 7, a I6.4): os
/// bytes exatos de cada uma, como o firmware as guarda e mede — ver
/// [`crate::configuracao_nova`]. Uma omitida fica como a de agora.
const CAMINHO_DO_PK: &str = "/etc/duke/plataforma/variaveis/PK";
const CAMINHO_DO_KEK: &str = "/etc/duke/plataforma/variaveis/KEK";
const CAMINHO_DO_DB: &str = "/etc/duke/plataforma/variaveis/db";
const CAMINHO_DO_DBX: &str = "/etc/duke/plataforma/variaveis/dbx";

/// Se dois textos são iguais, numa constante.
const fn iguais(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(iguais(CAMINHO_DAS_FONTES_DE_HORA, hora::registro::CAMINHO));

/// Quantas vezes um erro passageiro se repete antes de virar o estado 2.
pub const REPETICOES: usize = 3;

/// Os arquivos que o kernel lê, cada um pelo leitor dele.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arquivo {
    /// `/etc/duke/atualizacao`.
    Atualizacao,
    /// `/etc/duke/administradores`.
    Administradores,
    /// `/etc/duke/agentes`.
    Agentes,
    /// `/etc/duke/editores`.
    Editores,
    /// `/etc/duke/dominios`.
    Dominios,
    /// `/etc/duke/tempo`.
    Tempo,
    /// `/etc/duke/politica`.
    Politica,
    /// `/etc/duke/privado/pessoas`: um segredo.
    Pessoas,
    /// `/etc/duke/privado/chave`: um segredo.
    Chave,
    /// `/etc/duke/plataforma/iniciador`: o iniciador declarado.
    Iniciador,
    /// `/etc/duke/plataforma/variaveis/PK`: a variável declarada.
    VariavelPk,
    /// `/etc/duke/plataforma/variaveis/KEK`: a variável declarada.
    VariavelKek,
    /// `/etc/duke/plataforma/variaveis/db`: a variável declarada.
    VariavelDb,
    /// `/etc/duke/plataforma/variaveis/dbx`: a variável declarada.
    VariavelDbx,
}

impl Arquivo {
    /// Todos.
    pub const TODOS: [Arquivo; 14] = [
        Arquivo::Atualizacao,
        Arquivo::Administradores,
        Arquivo::Agentes,
        Arquivo::Editores,
        Arquivo::Dominios,
        Arquivo::Tempo,
        Arquivo::Politica,
        Arquivo::Pessoas,
        Arquivo::Chave,
        Arquivo::Iniciador,
        Arquivo::VariavelPk,
        Arquivo::VariavelKek,
        Arquivo::VariavelDb,
        Arquivo::VariavelDbx,
    ];

    /// O caminho, para o log.
    pub const fn caminho(self) -> &'static str {
        match self {
            Arquivo::Atualizacao => CAMINHO_DAS_CHAVES_DE_ATUALIZACAO,
            Arquivo::Administradores => CAMINHO_DOS_ADMINISTRADORES,
            Arquivo::Agentes => CAMINHO_DOS_AGENTES,
            Arquivo::Editores => CAMINHO_DOS_EDITORES,
            Arquivo::Dominios => CAMINHO_DOS_DOMINIOS,
            Arquivo::Tempo => CAMINHO_DAS_FONTES_DE_HORA,
            Arquivo::Politica => CAMINHO_DA_POLITICA,
            Arquivo::Pessoas => CAMINHO_DAS_PESSOAS,
            Arquivo::Chave => CAMINHO_DA_CHAVE,
            Arquivo::Iniciador => CAMINHO_DO_INICIADOR,
            Arquivo::VariavelPk => CAMINHO_DO_PK,
            Arquivo::VariavelKek => CAMINHO_DO_KEK,
            Arquivo::VariavelDb => CAMINHO_DO_DB,
            Arquivo::VariavelDbx => CAMINHO_DO_DBX,
        }
    }

    /// A variável do Secure Boot que o arquivo declara, se é uma (a I6.4).
    pub const fn variavel(self) -> Option<atualizacao::cadeia_tcg::Variavel> {
        use atualizacao::cadeia_tcg::Variavel;
        match self {
            Arquivo::VariavelPk => Some(Variavel::Pk),
            Arquivo::VariavelKek => Some(Variavel::Kek),
            Arquivo::VariavelDb => Some(Variavel::Db),
            Arquivo::VariavelDbx => Some(Variavel::Dbx),
            _ => None,
        }
    }

    /// O caminho relativo a [`DIRETORIO`], como a instantânea o guarda.
    pub fn relativo(self) -> &'static str {
        self.caminho()
            .strip_prefix(DIRETORIO)
            .and_then(|r| r.strip_prefix('/'))
            .expect("os caminhos da configuracao estao sob o diretorio")
    }

    /// Se é um segredo: só [`tomar_segredo`] o entrega.
    pub const fn segredo(self) -> bool {
        matches!(self, Arquivo::Pessoas | Arquivo::Chave)
    }

    /// O arquivo de um caminho relativo, se o kernel o lê.
    pub fn do_relativo(relativo: &str) -> Option<Arquivo> {
        Arquivo::TODOS
            .into_iter()
            .find(|a| a.relativo() == relativo)
    }
}

/// Uma entrada da instantânea.
struct Guardada {
    /// Relativo a [`DIRETORIO`].
    caminho: String,
    tipo: Tipo,
    estado: Estado,
    /// O erro do sistema de arquivos, se ilegível — o que o leitor vê.
    erro: Option<crate::vfs::Erro>,
    /// Os bytes, só dos arquivos que o kernel lê ([`Arquivo`]), até um
    /// segredo ser tomado.
    bytes: Option<Vec<u8>>,
}

impl Drop for Guardada {
    fn drop(&mut self) {
        if let Some(b) = self.bytes.as_mut() {
            b.zeroize();
        }
    }
}

/// A instantânea de um boot.
enum Instantanea {
    /// A raiz não existe.
    Ausente,
    /// A raiz se listou, as entradas na ordem dos bytes do caminho.
    Listada(Vec<Guardada>),
    /// A raiz não se leu: o código e o erro que os leitores veem.
    Ilegivel(u8, crate::vfs::Erro),
}

impl Instantanea {
    /// O `C` desta instantânea, dos resumos que ela guarda.
    fn c(&self) -> Result<[u8; 32], forma::Erro> {
        match self {
            Instantanea::Ausente => forma::canonica(&forma::Raiz::Ausente),
            Instantanea::Ilegivel(c, _) => forma::canonica(&forma::Raiz::Ilegivel(*c)),
            Instantanea::Listada(g) => {
                let entradas: Vec<forma::Entrada> = g
                    .iter()
                    .map(|e| forma::Entrada {
                        caminho: e.caminho.as_bytes(),
                        tipo: e.tipo,
                        estado: e.estado,
                    })
                    .collect();
                forma::canonica(&forma::Raiz::Listada(&entradas))
            }
        }
    }
}

/// O que aconteceu com o evento do PCR 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evento {
    /// A medição ainda não rodou.
    Pendente,
    /// Sem TPM: não há PCR.
    SemTpm,
    /// Estendido e conferido: o PCR 8 de antes e o de depois.
    Estendido {
        /// O PCR 8 antes.
        antes: [u8; 32],
        /// O PCR 8 depois: o de antes estendido pelo evento.
        depois: [u8; 32],
    },
    /// O TPM recusou, ou a conferência falhou.
    Falhou(&'static str),
}

impl Evento {
    fn em_ingles(self) -> &'static str {
        match self {
            Evento::Pendente => "pending",
            Evento::SemTpm => "no_tpm",
            Evento::Estendido { .. } => "extended",
            Evento::Falhou(_) => "failed",
        }
    }
}

/// O que a medição deste boot deu: o `C` e o evento. O estado da raiz e as
/// entradas estão na instantânea ([`relatar`]).
#[derive(Clone, Copy, Debug)]
pub struct Medida {
    /// O `C` medido.
    pub c: [u8; 32],
    /// O evento no PCR 8.
    pub evento: Evento,
}

static INSTANTANEA: Mutex<Option<Instantanea>> = Mutex::new(None);
static MEDIDA: Mutex<Option<Medida>> = Mutex::new(None);
/// Se [`medir`] já rodou neste boot: a segunda chamada não relê o disco,
/// não entrega os segredos de novo e não estende o PCR 8 outra vez.
static MEDIDO: AtomicBool = AtomicBool::new(false);

/// Solta as travas deste módulo, para a falha fatal: o `system.info` do
/// post-mortem relata a configuração. Ver `traps::fatal`.
///
/// # Safety
///
/// Só no caminho da falha fatal, com os outros núcleos parados: quem tinha
/// a trava não volta a usá-la.
pub unsafe fn destravar() {
    unsafe {
        INSTANTANEA.force_unlock();
        MEDIDA.force_unlock();
    }
}

/// O código do estado 2 de um erro do sistema de arquivos.
fn codigo_do(e: crate::vfs::Erro) -> u8 {
    use crate::vfs::Erro as E;
    match e {
        E::NaoEhArquivo | E::NaoEhDiretorio => codigo::NAO_E_DO_TIPO,
        E::GrandeDemais => codigo::GRANDE_DEMAIS,
        E::SemMemoria => codigo::SEM_MEMORIA,
        E::DoDispositivo => codigo::DO_DISPOSITIVO,
        E::SemMontagem => codigo::SEM_MONTAGEM,
        _ => codigo::OUTRO,
    }
}

/// `f`, repetida até [`REPETICOES`] vezes num erro passageiro (A11).
fn com_repeticao<T>(
    mut f: impl FnMut() -> Result<T, crate::vfs::Erro>,
) -> Result<T, crate::vfs::Erro> {
    let mut r = f();
    for _ in 0..REPETICOES {
        match r {
            Err(crate::vfs::Erro::SemMemoria | crate::vfs::Erro::DoDispositivo) => r = f(),
            _ => break,
        }
    }
    r
}

/// O caminho absoluto de um relativo.
fn absoluto(relativo: &str) -> String {
    if relativo.is_empty() {
        String::from(DIRETORIO)
    } else {
        alloc::format!("{DIRETORIO}/{relativo}")
    }
}

/// Os filhos de um diretório da configuração: o nome e o tipo. Sob o
/// diretório reservado, pela listagem dos segredos.
fn listar(relativo: &str) -> Result<Vec<(String, Tipo)>, crate::vfs::Erro> {
    let caminho = absoluto(relativo);
    com_repeticao(|| {
        let mut filhos = Vec::new();
        let anotar = |e: &crate::vfs::Entrada| {
            let tipo = match e.tipo {
                crate::vfs::Tipo::Arquivo => Tipo::Arquivo,
                crate::vfs::Tipo::Diretorio => Tipo::Diretorio,
            };
            filhos.push((e.nome.clone(), tipo));
        };
        if crate::vfs::reservado(&caminho) {
            crate::vfs::listar_segredo(&caminho, anotar)?;
        } else {
            crate::vfs::listar(&caminho, anotar)?;
        }
        Ok(filhos)
    })
}

/// Os bytes de um arquivo da configuração. Sob o diretório reservado, pela
/// leitura dos segredos.
fn ler(relativo: &str) -> Result<Vec<u8>, crate::vfs::Erro> {
    let caminho = absoluto(relativo);
    com_repeticao(|| {
        if crate::vfs::reservado(&caminho) {
            crate::vfs::ler_segredo(&caminho)
        } else {
            crate::vfs::ler_tudo(&caminho)
        }
    })
}

/// Lê a subárvore inteira: a listagem, e o resumo de cada arquivo, com os
/// bytes dos que o kernel lê. Para na primeira entrada além do limite.
fn ler_a_arvore() -> Instantanea {
    let filhos = match listar("") {
        Ok(f) => f,
        // Ausente só quando a raiz mesma não existe. O btrfs também diz
        // `NaoEncontrado` de uma entrada da listagem que ele não descreve —
        // um link, um nó de dispositivo, um item de diretório sem inode
        // (`vfs/btrfs/mod.rs`, `no_de`) —, e a listagem inteira para ali:
        // essa raiz não está ausente, está ilegível (o estado 2, que nada
        // sela — A11).
        Err(crate::vfs::Erro::NaoEncontrado)
            if matches!(
                crate::vfs::resolver(DIRETORIO),
                Err(crate::vfs::Erro::NaoEncontrado)
            ) =>
        {
            return Instantanea::Ausente;
        }
        Err(e) => return Instantanea::Ilegivel(codigo_do(e), e),
    };
    let mut guardadas: Vec<Guardada> = Vec::new();
    // Os diretórios a percorrer, com os filhos já listados.
    let mut pendentes: Vec<(String, Vec<(String, Tipo)>)> = alloc::vec![(String::new(), filhos)];
    let mut medidas = 0usize;
    while let Some((dir, filhos)) = pendentes.pop() {
        for (nome, tipo) in filhos {
            let caminho = if dir.is_empty() {
                nome
            } else {
                alloc::format!("{dir}/{nome}")
            };
            if forma::e_excecao(caminho.as_bytes()) {
                continue;
            }
            medidas += 1;
            if medidas > forma::MAIOR_NUMERO_DE_ENTRADAS {
                return Instantanea::Ilegivel(codigo::DEMAIS, crate::vfs::Erro::GrandeDemais);
            }
            let profundidade = caminho.split('/').count();
            let (estado, erro, bytes) = match tipo {
                Tipo::Arquivo => match ler(&caminho) {
                    Ok(mut b) => {
                        let estado = Estado::Legivel {
                            tamanho: b.len() as u32,
                            resumo: forma::resumo_do_arquivo(&b),
                        };
                        if Arquivo::do_relativo(&caminho).is_some() {
                            (estado, None, Some(b))
                        } else {
                            b.zeroize();
                            (estado, None, None)
                        }
                    }
                    Err(e) => (Estado::Ilegivel(codigo_do(e)), Some(e), None),
                },
                Tipo::Diretorio if profundidade > forma::MAIOR_PROFUNDIDADE => {
                    // Fundo demais: a forma o conta como o estado 2 da raiz,
                    // e ninguém o lista.
                    (
                        Estado::Legivel {
                            tamanho: 0,
                            resumo: [0; 32],
                        },
                        None,
                        None,
                    )
                }
                Tipo::Diretorio => match listar(&caminho) {
                    Ok(netos) => {
                        pendentes.push((caminho.clone(), netos));
                        (
                            Estado::Legivel {
                                tamanho: 0,
                                resumo: [0; 32],
                            },
                            None,
                            None,
                        )
                    }
                    Err(e) => (Estado::Ilegivel(codigo_do(e)), Some(e), None),
                },
            };
            guardadas.push(Guardada {
                caminho,
                tipo,
                estado,
                erro,
                bytes,
            });
        }
    }
    guardadas.sort_unstable_by(|a, b| a.caminho.as_bytes().cmp(b.caminho.as_bytes()));
    Instantanea::Listada(guardadas)
}

/// Lê a subárvore e põe a forma no lugar: com os limites passados, ou um
/// caminho que a forma não aceita, a raiz ilegível — os leitores não veem
/// arquivo nenhum. Devolve a instantânea e o `C`.
fn instantanea_e_c() -> (Instantanea, [u8; 32]) {
    let mut inst = ler_a_arvore();
    let mut c = inst.c();
    // A forma diz DEMAIS pelos níveis ou pelo tamanho de um caminho: a raiz
    // fica ilegível também para os leitores, que não interpretam o que não
    // se mediu.
    let demais = forma::canonica(&forma::Raiz::Ilegivel(codigo::DEMAIS)).ok();
    if c.is_ok() && c.ok() == demais {
        inst = Instantanea::Ilegivel(codigo::DEMAIS, crate::vfs::Erro::GrandeDemais);
    }
    if c.is_err() {
        // Um nome que o sistema de arquivos deu e a forma recusa: o estado 2
        // da raiz, com o código do resto.
        inst = Instantanea::Ilegivel(codigo::OUTRO, crate::vfs::Erro::CaminhoInvalido);
        c = inst.c();
    }
    let c = c.expect("a raiz ilegivel com um codigo da tabela sempre tem forma");
    (inst, c)
}

/// A medição do boot: lê `/etc/duke`, guarda a instantânea, calcula o `C` e
/// estende o PCR 8 com o evento dele. Uma vez por boot, antes de qualquer
/// leitor da configuração e de qualquer selo, com a raiz ou sem ela.
///
/// Idempotente, como o [`crate::fecho::fechar`]: a segunda chamada só
/// avisa. Ela releria o disco por cima da instantânea do boot, entregaria
/// os dois segredos de novo e estenderia um segundo `ev(C)` no PCR 8 (o B5
/// (d) do adversário do lote 1 da R13-I4).
pub fn medir() {
    if MEDIDO
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        crate::log_warn!(
            "configuracao",
            "a medicao ja foi feita neste boot: a segunda nao rele o disco nem estende o PCR {}",
            crate::fecho::PCR
        );
        return;
    }
    let (inst, c) = instantanea_e_c();
    let (raiz, entradas) = match &inst {
        Instantanea::Ausente => (0, 0),
        Instantanea::Listada(g) => (1, g.len()),
        Instantanea::Ilegivel(..) => (2, 0),
    };
    crate::arch::sem_interrupcoes(|| *INSTANTANEA.lock() = Some(inst));
    let evento = if !crate::tpm::presente() {
        Evento::SemTpm
    } else {
        let ev = atualizacao::medicao::evento_do_kernel(
            atualizacao::medicao::OrigemDoKernel::Configuracao,
            crate::slots::ARQUITETURA,
            &c,
        );
        // Numa sessão salgada para a EK deste boot — a da área do selo, se
        // há uma —, e não para a que responder (o I1). Sem área, a EK que
        // respondeu fica fixada para o nascimento.
        let ek = crate::selo::ek_do_boot();
        match crate::fecho::estender_evento_com_recuo(crate::fecho::PCR, ev.bytes(), ek.as_ref()) {
            Ok((antes, depois, vista)) => {
                crate::selo::anotar_a_ek_vista(vista);
                Evento::Estendido { antes, depois }
            }
            Err(e) => Evento::Falhou(e.motivo()),
        }
    };
    let medida = Medida { c, evento };
    crate::arch::sem_interrupcoes(|| *MEDIDA.lock() = Some(medida));
    let hex = crate::slots::hex(&c);
    match evento {
        Evento::Falhou(motivo) => crate::log_error!(
            "configuracao",
            "C = {} (raiz {}, {} entradas); o evento no PCR {} falhou: {}",
            hex,
            raiz,
            entradas,
            crate::fecho::PCR,
            motivo
        ),
        _ => crate::log_info!(
            "configuracao",
            "C = {} (raiz {}, {} entradas); o evento no PCR {}: {}",
            hex,
            raiz,
            entradas,
            crate::fecho::PCR,
            evento.em_ingles()
        ),
    }
    #[cfg(feature = "modo-teste")]
    crate::vfs::contar_leituras_da_configuracao(true);
}

/// A medição deste boot, depois de [`medir`].
pub fn medida() -> Option<Medida> {
    crate::arch::sem_interrupcoes(|| *MEDIDA.lock())
}

/// Só para a suíte: põe `nova` no lugar da medida deste boot — um evento
/// que falhou com o mesmo `C`, ou nenhuma medida —, para refazer a conta do
/// PCR 8 (`registro_tcg::classificar_o_pcr8_de_teste`). Devolve a de antes,
/// que a suíte põe de volta pelo mesmo caminho. Não toca o TPM nem a
/// instantânea.
#[cfg(feature = "modo-teste")]
pub fn trocar_a_medida_de_teste(nova: Option<Medida>) -> Option<Medida> {
    crate::arch::sem_interrupcoes(|| core::mem::replace(&mut *MEDIDA.lock(), nova))
}

/// Só para a suíte: o evento que a medição estendeu no PCR 8, se estendeu.
/// A conferência do registro usa [`evento_medido`].
#[cfg(feature = "modo-teste")]
pub fn evento_estendido() -> Option<atualizacao::medicao::Evento> {
    let m = medida()?;
    matches!(m.evento, Evento::Estendido { .. }).then(|| {
        atualizacao::medicao::evento_do_kernel(
            atualizacao::medicao::OrigemDoKernel::Configuracao,
            crate::slots::ARQUITETURA,
            &m.c,
        )
    })
}

/// O evento da medição deste boot, **estendido ou não**: o que o PCR 8 tem
/// de ter entre o `ev(M)` e o fecho. A fórmula do PCR 8 é uma só (§1.3,
/// "um evento por boot, sempre"): um `ev(C)` que não se estendeu deixa o PCR
/// 8 diferente da conta, e não "esperado" por uma conta sem ele. `None` só
/// antes de [`medir`].
pub fn evento_medido() -> Option<atualizacao::medicao::Evento> {
    let m = medida()?;
    Some(evento_de(&m.c))
}

/// O `ev(C)` da configuração de resumo `c`, nesta arquitetura: o deste boot
/// ([`evento_medido`]) ou o de uma configuração aprovada, para a previsão do
/// conjunto vivo (R13-I4, §3.1). Só se estende o deste boot, aqui.
pub fn evento_de(c: &[u8; 32]) -> atualizacao::medicao::Evento {
    atualizacao::medicao::evento_do_kernel(
        atualizacao::medicao::OrigemDoKernel::Configuracao,
        crate::slots::ARQUITETURA,
        c,
    )
}

/// O que a instantânea tem de `arquivo`, para `f`: os bytes, ou o erro que
/// o leitor vê — `NaoEncontrado` se ausente, ou sem instantânea; o do
/// sistema de arquivos, se ilegível; `NaoEhArquivo` se é um diretório;
/// `Reservado` se é um segredo já tomado.
fn com_a_entrada<R>(
    arquivo: Arquivo,
    f: impl FnOnce(&mut Guardada) -> Result<R, crate::vfs::Erro>,
) -> Result<R, crate::vfs::Erro> {
    crate::arch::sem_interrupcoes(|| {
        let mut inst = INSTANTANEA.lock();
        match inst.as_mut() {
            None | Some(Instantanea::Ausente) => Err(crate::vfs::Erro::NaoEncontrado),
            Some(Instantanea::Ilegivel(_, e)) => Err(*e),
            Some(Instantanea::Listada(g)) => {
                let relativo = arquivo.relativo();
                let e = g
                    .iter_mut()
                    .find(|e| e.caminho == relativo)
                    .ok_or(crate::vfs::Erro::NaoEncontrado)?;
                if let Some(erro) = e.erro {
                    return Err(erro);
                }
                if e.tipo != Tipo::Arquivo {
                    return Err(crate::vfs::Erro::NaoEhArquivo);
                }
                f(e)
            }
        }
    })
}

/// O que a lista da instantânea diz de um arquivo — e não o erro do leitor
/// (o B4 do adversário do lote 1 da R13-I4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presenca {
    /// Fora da lista, e nenhum ancestral ilegível: não existe — ou a raiz
    /// não existe, ou a medição não rodou.
    Ausente,
    /// Na lista, legível, de qualquer tipo.
    Listada,
    /// No estado 2: a entrada, um diretório acima dela, ou a raiz. A medida
    /// diz "ilegível", e quem decide pela presença não a trata como
    /// ausente.
    Ilegivel,
}

/// A [`Presenca`] de `arquivo` na instantânea deste boot. Uma entrada
/// abaixo de um diretório no estado 2 não se listou, e não é ausente: é
/// ilegível, como o diretório. A decisão sobre a chave em arquivo vem
/// daqui ([`crate::identidade`]), e não do erro do leitor: com estado 2, o
/// erro não é função do `C`.
pub fn presenca(arquivo: Arquivo) -> Presenca {
    crate::arch::sem_interrupcoes(|| match INSTANTANEA.lock().as_ref() {
        None | Some(Instantanea::Ausente) => Presenca::Ausente,
        Some(Instantanea::Ilegivel(..)) => Presenca::Ilegivel,
        Some(Instantanea::Listada(g)) => presenca_na_lista(g, arquivo.relativo()),
    })
}

/// A presença de `relativo` nas entradas `g` (ver [`presenca`]).
fn presenca_na_lista(g: &[Guardada], relativo: &str) -> Presenca {
    let ilegivel = |e: &Guardada| matches!(e.estado, Estado::Ilegivel(_));
    if let Some(e) = g.iter().find(|e| e.caminho == relativo) {
        return if ilegivel(e) {
            Presenca::Ilegivel
        } else {
            Presenca::Listada
        };
    }
    // Os ancestrais: cada prefixo que termina antes de uma barra.
    let acima_ilegivel = relativo
        .match_indices('/')
        .map(|(i, _)| &relativo[..i])
        .any(|ancestral| g.iter().any(|e| e.caminho == ancestral && ilegivel(e)));
    if acima_ilegivel {
        Presenca::Ilegivel
    } else {
        Presenca::Ausente
    }
}

/// Se a configuração medida tem o estado 2 em algum lugar: a raiz
/// ilegível, ou uma entrada ilegível. Sem medição, também — não se sabe.
/// O nascimento recusa uma configuração assim (A11): o operador conserta o
/// disco e reinicia.
pub fn tem_estado_2() -> bool {
    crate::arch::sem_interrupcoes(|| match INSTANTANEA.lock().as_ref() {
        None | Some(Instantanea::Ilegivel(..)) => true,
        Some(Instantanea::Ausente) => false,
        Some(Instantanea::Listada(g)) => g.iter().any(|e| matches!(e.estado, Estado::Ilegivel(_))),
    })
}

/// Os bytes medidos de `arquivo`, que não é segredo: uma cópia, a mesma em
/// cada pedido. Ver [`com_a_entrada`] para os erros.
pub fn bytes(arquivo: Arquivo) -> Result<Vec<u8>, crate::vfs::Erro> {
    debug_assert!(!arquivo.segredo(), "um segredo sai por tomar_segredo");
    if arquivo.segredo() {
        return Err(crate::vfs::Erro::Reservado);
    }
    com_a_entrada(arquivo, |e| {
        e.bytes.clone().ok_or(crate::vfs::Erro::Reservado)
    })
}

/// Os bytes medidos do segredo `arquivo`, entregues uma vez: a instantânea
/// não guarda cópia — só o resumo, que o `C` usa. O segundo pedido é
/// `Reservado`. Quem recebe zera os bytes depois de usá-los.
pub fn tomar_segredo(arquivo: Arquivo) -> Result<Vec<u8>, crate::vfs::Erro> {
    if !arquivo.segredo() {
        return Err(crate::vfs::Erro::CaminhoInvalido);
    }
    com_a_entrada(arquivo, |e| {
        e.bytes.take().ok_or(crate::vfs::Erro::Reservado)
    })
}

/// Uma troca encenada de um arquivo da configuração (R13-I4, I5.2): o
/// caminho relativo a [`DIRETORIO`] e, se o arquivo fica presente, o tamanho
/// e o resumo dos bytes dele; `None` é ausente.
#[derive(Clone, Copy, Debug)]
pub struct Troca<'a> {
    /// O caminho, relativo a [`DIRETORIO`].
    pub caminho: &'a str,
    /// O tamanho e o resumo dos bytes, ou `None` para ausente.
    pub arquivo: Option<(u32, [u8; 32])>,
}

/// Uma troca que muda a instantânea: o caminho e, se o arquivo fica
/// presente, o tamanho e o resumo.
pub type Trocada = (String, Option<(u32, [u8; 32])>);

/// A instantânea deste boot com as trocas por cima ([`vista_com`]).
pub struct Vista {
    /// O `C` da vista: o da configuração alvo.
    pub c: [u8; 32],
    /// Onde a vista tem um estado 2 — uma entrada, ou a raiz —, se tem.
    pub ilegivel: Option<String>,
    /// As trocas que mudam a instantânea, na ordem dos caminhos: o caminho
    /// e, se presente, o tamanho e o resumo.
    pub trocadas: Vec<Trocada>,
}

/// A listagem da instantânea, copiada para a conta da [`vista_com`].
enum Base {
    Ausente,
    Ilegivel(u8),
    Listada(Vec<(String, Tipo, Estado)>),
}

/// O estado de um diretório legível na listagem: sem tamanho nem resumo.
const DIRETORIO_LEGIVEL: Estado = Estado::Legivel {
    tamanho: 0,
    resumo: [0; 32],
};

/// O `C` da instantânea deste boot com `trocas` por cima (R13-I4, I5.2, A6
/// e A7): pelos resumos guardados de cada arquivo — os segredos já tomados
/// entram pelo resumo —, **sem reler o disco**. Um arquivo novo traz os
/// diretórios do caminho que faltam (como o operador os cria); um ausente
/// sai da listagem, e os diretórios ficam. A raiz ausente com um arquivo
/// novo passa a listada.
///
/// Recusa: sem instantânea (a medição não rodou), um caminho encenado que é
/// um diretório na instantânea, e um caminho abaixo de um arquivo. A vista
/// diz onde tem um estado 2 — a raiz ilegível, uma entrada ilegível que fica,
/// ou mais entradas que a forma mede —: a conferência a recusa (A11).
pub fn vista_com(trocas: &[Troca]) -> Result<Vista, &'static str> {
    // Uma cópia curta da listagem: a conta não segura a trava.
    let base = crate::arch::sem_interrupcoes(|| match INSTANTANEA.lock().as_ref() {
        None => Err("sem a instantanea da configuracao: a medicao nao rodou"),
        Some(Instantanea::Ausente) => Ok(Base::Ausente),
        Some(Instantanea::Ilegivel(c, _)) => Ok(Base::Ilegivel(*c)),
        Some(Instantanea::Listada(g)) => Ok(Base::Listada(
            g.iter()
                .map(|e| (e.caminho.clone(), e.tipo, e.estado))
                .collect(),
        )),
    })?;
    let mut lista = match base {
        Base::Ilegivel(codigo) => {
            let c = forma::canonica(&forma::Raiz::Ilegivel(codigo))
                .map_err(|_| "a raiz ilegivel sem forma")?;
            return Ok(Vista {
                c,
                ilegivel: Some(String::from("a raiz")),
                trocadas: Vec::new(),
            });
        }
        Base::Ausente => None,
        Base::Listada(l) => Some(l),
    };
    let mut trocadas: Vec<Trocada> = Vec::new();
    for t in trocas {
        let tipo_de = |l: &Option<Vec<(String, Tipo, Estado)>>, c: &str| {
            l.as_ref()
                .and_then(|l| l.iter().find(|e| e.0 == c).map(|e| (e.1, e.2)))
        };
        if matches!(tipo_de(&lista, t.caminho), Some((Tipo::Diretorio, _))) {
            return Err("o caminho encenado e um diretorio na configuracao de agora");
        }
        let acima: Vec<&str> = t
            .caminho
            .match_indices('/')
            .map(|(i, _)| &t.caminho[..i])
            .collect();
        if acima
            .iter()
            .any(|a| matches!(tipo_de(&lista, a), Some((Tipo::Arquivo, _))))
        {
            return Err("um nome acima do caminho encenado e um arquivo na configuracao de agora");
        }
        let antes = tipo_de(&lista, t.caminho).map(|(_, e)| e);
        match t.arquivo {
            Some((tamanho, resumo)) => {
                let estado = Estado::Legivel { tamanho, resumo };
                if antes == Some(estado) {
                    continue;
                }
                let l = lista.get_or_insert_with(Vec::new);
                for a in &acima {
                    if !l.iter().any(|e| e.0 == *a) {
                        l.push((String::from(*a), Tipo::Diretorio, DIRETORIO_LEGIVEL));
                    }
                }
                l.retain(|e| e.0 != t.caminho);
                l.push((String::from(t.caminho), Tipo::Arquivo, estado));
                trocadas.push((String::from(t.caminho), Some((tamanho, resumo))));
            }
            None => {
                if antes.is_none() {
                    continue;
                }
                if let Some(l) = lista.as_mut() {
                    l.retain(|e| e.0 != t.caminho);
                }
                trocadas.push((String::from(t.caminho), None));
            }
        }
    }
    trocadas.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    trocadas.dedup_by(|a, b| a.0 == b.0);
    let Some(mut lista) = lista else {
        let c = forma::canonica(&forma::Raiz::Ausente).map_err(|_| "a raiz ausente sem forma")?;
        return Ok(Vista {
            c,
            ilegivel: None,
            trocadas,
        });
    };
    lista.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let medidas = lista
        .iter()
        .filter(|e| !forma::e_excecao(e.0.as_bytes()))
        .count();
    let ilegivel = if medidas > forma::MAIOR_NUMERO_DE_ENTRADAS {
        Some(String::from("a raiz (entradas demais)"))
    } else {
        lista
            .iter()
            .find(|e| matches!(e.2, Estado::Ilegivel(_)))
            .map(|e| e.0.clone())
    };
    let entradas: Vec<forma::Entrada> = lista
        .iter()
        .map(|e| forma::Entrada {
            caminho: e.0.as_bytes(),
            tipo: e.1,
            estado: e.2,
        })
        .collect();
    let c = forma::canonica(&forma::Raiz::Listada(&entradas))
        .map_err(|_| "a configuracao encenada nao tem a forma canonica")?;
    Ok(Vista {
        c,
        ilegivel,
        trocadas,
    })
}

/// Só para a suíte: põe o estado `novo` na entrada `relativo` da
/// instantânea — um ilegível, para o caso do estado 2 —, e devolve o de
/// antes, que a suíte põe de volta pelo mesmo caminho. Não toca os bytes
/// nem o erro que o leitor vê: só o que a forma canônica conta.
#[cfg(feature = "modo-teste")]
pub fn estado_de_teste(relativo: &str, novo: Estado) -> Option<Estado> {
    crate::arch::sem_interrupcoes(|| match INSTANTANEA.lock().as_mut() {
        Some(Instantanea::Listada(g)) => g
            .iter_mut()
            .find(|e| e.caminho == relativo)
            .map(|e| core::mem::replace(&mut e.estado, novo)),
        _ => None,
    })
}

/// Só para a suíte: a instantânea de agora com `trocas` aplicadas — os
/// bytes de cada arquivo (`None`, ausente), com os diretórios do caminho
/// que faltam —, como se o operador tivesse escrito a raiz e o boot a
/// medisse: o boot sob a configuração nova, para a confirmação dela. Não
/// toca o PCR nem a medida ([`trocar_a_medida_de_teste`]). A suíte guarda
/// a de antes com [`trocar_de_teste`] e a devolve com [`devolver_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn aplicar_de_teste(trocas: &[(&str, Option<&[u8]>)]) {
    crate::arch::sem_interrupcoes(|| {
        let mut inst = INSTANTANEA.lock();
        let Some(Instantanea::Listada(l)) = inst.as_mut() else {
            return;
        };
        for (caminho, bytes) in trocas {
            l.retain(|e| e.caminho != *caminho);
            let Some(b) = bytes else {
                continue;
            };
            for (i, _) in caminho.match_indices('/') {
                let acima = &caminho[..i];
                if !l.iter().any(|e| e.caminho == acima) {
                    l.push(Guardada {
                        caminho: String::from(acima),
                        tipo: Tipo::Diretorio,
                        estado: DIRETORIO_LEGIVEL,
                        erro: None,
                        bytes: None,
                    });
                }
            }
            l.push(Guardada {
                caminho: String::from(*caminho),
                tipo: Tipo::Arquivo,
                estado: Estado::Legivel {
                    tamanho: b.len() as u32,
                    resumo: forma::resumo_do_arquivo(b),
                },
                erro: None,
                bytes: Arquivo::do_relativo(caminho).map(|_| b.to_vec()),
            });
        }
        l.sort_unstable_by(|a, b| a.caminho.as_bytes().cmp(b.caminho.as_bytes()));
    });
}

/// Só para a suíte: o `C` recalculado da instantânea de agora — dos
/// resumos guardados, sem os segredos já tomados. É o medido enquanto a
/// instantânea é a do boot (A7).
#[cfg(feature = "modo-teste")]
pub fn recalcular() -> Option<[u8; 32]> {
    crate::arch::sem_interrupcoes(|| INSTANTANEA.lock().as_ref().map(|i| i.c().ok()))?
}

/// O objeto `configuration` do `measured_boot` do `system.info`: o `C`, a
/// raiz, o evento, e cada entrada — sob `privado/`, só o caminho e o
/// estado.
pub fn relatar(w: &mut crate::agent::json::JsonWriter) -> core::fmt::Result {
    let m = medida();
    w.key("configuration")?;
    w.begin_object()?;
    w.key("digest")?;
    match m {
        Some(m) => w.str_value(&crate::slots::hex(&m.c))?,
        None => w.null_value()?,
    }
    w.field_str(
        "pcr8_event",
        m.map_or(Evento::Pendente, |m| m.evento).em_ingles(),
    )?;
    match m.map(|m| m.evento) {
        Some(Evento::Falhou(motivo)) => w.field_str("pcr8_event_error", motivo)?,
        Some(Evento::Estendido { antes, depois }) => {
            w.field_str("pcr8_before_event", &crate::slots::hex(&antes))?;
            w.field_str("pcr8_after_event", &crate::slots::hex(&depois))?;
        }
        _ => {}
    }
    // A raiz e as entradas, numa cópia curta: o que se escreve não segura a
    // trava.
    let mut linhas: Vec<(String, Tipo, Estado)> = Vec::new();
    let raiz = crate::arch::sem_interrupcoes(|| match INSTANTANEA.lock().as_ref() {
        None => ("pending", None),
        Some(Instantanea::Ausente) => ("absent", None),
        Some(Instantanea::Ilegivel(c, _)) => ("unreadable", Some(*c)),
        Some(Instantanea::Listada(g)) => {
            linhas = g
                .iter()
                .map(|e| (e.caminho.clone(), e.tipo, e.estado))
                .collect();
            ("listed", None)
        }
    });
    w.field_str("root", raiz.0)?;
    if let Some(c) = raiz.1 {
        w.field_u64("root_code", u64::from(c))?;
    }
    w.key("entries")?;
    w.begin_array()?;
    for (caminho, tipo, estado) in &linhas {
        w.begin_object()?;
        w.field_str("path", caminho)?;
        let privado = caminho == "privado" || caminho.starts_with("privado/");
        if !privado {
            w.field_str(
                "type",
                match tipo {
                    Tipo::Arquivo => "file",
                    Tipo::Diretorio => "directory",
                },
            )?;
        }
        match estado {
            Estado::Legivel { tamanho, resumo } => {
                w.field_str("state", "readable")?;
                if !privado && *tipo == Tipo::Arquivo {
                    w.field_u64("size", u64::from(*tamanho))?;
                    w.field_str("digest", &crate::slots::hex(resumo))?;
                }
            }
            Estado::Ilegivel(c) => {
                w.field_str("state", "unreadable")?;
                if !privado {
                    w.field_u64("code", u64::from(*c))?;
                }
            }
        }
        w.end_object()?;
    }
    w.end_array()?;
    w.end_object()
}

/// Só para a suíte: a instantânea guardada de lado por
/// [`trocar_de_teste`], para [`devolver_de_teste`].
#[cfg(feature = "modo-teste")]
pub struct Guardado(Option<Instantanea>);

/// Só para a suíte: lê `/etc/duke` de novo, agora — com o que a suíte
/// montou por cima dele —, e troca a instantânea por essa, sem estender o
/// PCR 8 (o boot já o fechou) e sem contar as leituras dela no contador do
/// VFS. Devolve a de antes, para [`devolver_de_teste`], e o `C` novo.
#[cfg(feature = "modo-teste")]
pub fn trocar_de_teste() -> (Guardado, [u8; 32]) {
    crate::vfs::contar_leituras_da_configuracao(false);
    let (inst, c) = instantanea_e_c();
    crate::vfs::contar_leituras_da_configuracao(true);
    let antiga = crate::arch::sem_interrupcoes(|| INSTANTANEA.lock().replace(inst));
    (Guardado(antiga), c)
}

/// Só para a suíte: põe de volta a instantânea de antes de
/// [`trocar_de_teste`].
#[cfg(feature = "modo-teste")]
pub fn devolver_de_teste(antiga: Guardado) {
    let trocada =
        crate::arch::sem_interrupcoes(|| core::mem::replace(&mut *INSTANTANEA.lock(), antiga.0));
    drop(trocada);
}
