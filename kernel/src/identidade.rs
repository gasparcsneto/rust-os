//! Quem é quem: a chave do Duke, os agentes autorizados e os administradores.
//!
//! # De onde vem
//!
//! Do disco, no boot — provisionado pelo `xtask` na imagem, como as chaves de
//! um servidor e o `authorized_keys` dos usuários dele:
//!
//! - `/etc/duke/privado/chave`: a chave privada do Duke, que só o kernel lê
//!   — ver [`crate::vfs::DIRETORIO_RESERVADO`] —, só nas compilações de
//!   bancada (R13-I4, A2 (a)): na de produção o arquivo presente é recusa,
//!   e a chave nasce no primeiro boot, selada no TPM — ver [`crate::selo`] e
//!   [`decidir_a_chave`];
//! - `/etc/duke/agentes`: as chaves públicas dos agentes que podem abrir uma
//!   porta, com o nome de cada um;
//! - `/etc/duke/administradores`: as dos administradores, que podem provar
//!   uma operação administrativa — ver [`crate::agent::administracao`];
//! - `/etc/duke/editores`: as chaves públicas Ed25519 dos editores de
//!   código, com o nome de cada um — ver `sigilo::codigo`. O registro diz
//!   **quem** selou; em quem cada papel confia é da política, na linha
//!   `editores`. Só a imagem o escreve: não há editor registrado em tempo
//!   de execução.
//! - `/etc/duke/tempo`: as fontes de hora — o nome, o destino UDP e a raiz
//!   Ed25519 de cada uma — e o quórum e os tetos — ver `hora::registro`. O
//!   registro diz **em quem** o relógio civil confia; com quem o serviço de
//!   hora fala é da política, no `net.connect` do papel dele. Só a imagem o
//!   escreve, e qualquer erro o recusa inteiro: sem registro, não há fonte.
//!
//! # Por que fora do canal do agente
//!
//! O canal do agente não tem `unsafe` — é o código que lê o que vem de fora
//! —, e uma trava estática precisa de um `destravar` para o caminho fatal,
//! que é `unsafe`. O registro é um serviço do sistema que o canal consulta,
//! e mora aqui. A política, quando vier, consulta o mesmo.
//!
//! E, em tempo de execução, de `agent.register`: um agente registrado por um
//! administrador. A imagem é só de leitura; o que muda em tempo de execução
//! vai para o journal da partição de estado, e o boot o reaplica por cima da
//! imagem — ver [`crate::persistencia`].
//!
//! # O que o registro decide, e o que não
//!
//! Ele decide **quem pode entrar**: uma chave fora do registro não completa
//! o aperto de mão. O que cada agente pode fazer depois de entrar — a
//! política — é da etapa seguinte; hoje todo agente registrado pode o que a
//! serial pode.

use alloc::string::String;
use alloc::vec::Vec;

use crate::trava::Mutex;
use sigilo::TAM_CHAVE;
use sigilo::registro;

// Onde estão a chave privada do Duke, os agentes, os administradores, os
// editores de código e as fontes de hora: na configuração medida
// (R13-I4). Os bytes vêm da instantânea do boot, e não do disco — ver
// [`crate::configuracao`].
use crate::configuracao::{Arquivo, Presenca};

/// Quantos agentes o registro guarda. Um teto para que `agent.register` não
/// seja um jeito de esgotar a memória do kernel.
pub const MAIOR_REGISTRO: usize = 64;

/// De onde veio uma entrada do registro.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origem {
    /// Do arquivo na imagem, lido no boot.
    Imagem,
    /// De um `agent.register` provado por um administrador.
    Administracao,
}

impl Origem {
    /// O nome que vai para o relatório.
    pub const fn como_str(self) -> &'static str {
        match self {
            Origem::Imagem => "image",
            Origem::Administracao => "admin",
        }
    }
}

/// De onde veio a chave do Duke neste boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrigemDaChave {
    /// Do arquivo da imagem: a da bancada, ou a de uma máquina de produção
    /// provisionada antes do selo.
    Imagem,
    /// Do selo no TPM, nascida num boot anterior.
    Selada,
    /// Nascida neste boot, e selada.
    Nascida,
}

impl OrigemDaChave {
    /// O nome que vai para o relatório.
    pub const fn como_str(self) -> &'static str {
        match self {
            OrigemDaChave::Imagem => "image",
            OrigemDaChave::Selada => "sealed",
            OrigemDaChave::Nascida => "born",
        }
    }
}

/// A chave do Duke neste boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SituacaoDaChave {
    /// A imagem não traz a chave, e o selo ainda não decidiu — ou o boot
    /// ainda não chegou lá.
    Pendente,
    /// Em uso, vinda daqui.
    Em(OrigemDaChave),
    /// Nenhuma chave neste boot, por este motivo.
    Sem(&'static str),
}

/// Um agente que pode entrar.
#[derive(Clone)]
pub struct Agente {
    pub chave: [u8; TAM_CHAVE],
    pub nome: String,
    pub origem: Origem,
    /// O papel, que a política define. Sem papel, o agente entra e não pode
    /// nada: `DENY_ROLE`.
    pub papel: Option<String>,
}

/// Um administrador.
#[derive(Clone)]
pub struct Administrador {
    pub chave: [u8; TAM_CHAVE],
    pub nome: String,
    /// O papel dele: o teto do que ele delega, e as operações
    /// administrativas que pode. Só a imagem o define — não muda em tempo
    /// de execução.
    pub papel: Option<String>,
    /// Revogada por `admin.revoke`, com quórum. A credencial fica no
    /// registro — continua membro do grupo de N, e o nome dela continua
    /// nomeando o que ela fez na auditoria —, mas não prova mais nada, não
    /// assina quórum e não recebe mensagem. A lápide vai para o journal, e
    /// vence a imagem em todo boot — ver [`aplicar_lapide`].
    pub revogado: bool,
    /// A chave **pública** Ed25519 com que a credencial assina um quórum —
    /// ver [`sigilo::quorum`]. A privada fica com quem assina; o Duke só
    /// confere. Sem ela, a credencial prova operações de uma credencial só e
    /// não assina quórum.
    pub assinatura: Option<[u8; TAM_CHAVE]>,
}

/// Um editor de código: a chave pública Ed25519 com que ele sela, e o nome
/// com que a política e a auditoria o chamam.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Editor {
    pub chave: [u8; TAM_CHAVE],
    pub nome: String,
}

struct Identidade {
    /// A chave privada do Duke. Nunca sai deste módulo: quem precisa dela
    /// pede uma operação em [`com_chave_do_duke`].
    chave: Option<[u8; TAM_CHAVE]>,
    /// De onde ela veio, ou por que não há uma.
    situacao: SituacaoDaChave,
    agentes: Vec<Agente>,
    administradores: Vec<Administrador>,
    /// Os editores de código, da imagem.
    editores: Vec<Editor>,
    /// As fontes de hora, da imagem: o registro inteiro, ou nenhum — ver
    /// [`ler_fontes_de_hora`].
    fontes_de_hora: Option<hora::registro::Registro>,
    /// As lápides: as credenciais administrativas revogadas por quórum,
    /// desta execução ou de antes dela, lidas do journal.
    ///
    /// Ficam aqui, e não só na marca de cada administrador, porque a marca
    /// mora numa entrada que vem da imagem — e a imagem não sabe de
    /// revogação nenhuma. Toda vez que o registro da imagem é lido, a
    /// lápide é aplicada por cima dele: **a lápide vence a imagem**. Uma
    /// imagem que traga de volta a chave revogada não a reabilita.
    lapides: Vec<[u8; TAM_CHAVE]>,
}

static IDENTIDADE: Mutex<Identidade> = Mutex::new(Identidade {
    chave: None,
    situacao: SituacaoDaChave::Pendente,
    agentes: Vec::new(),
    administradores: Vec::new(),
    editores: Vec::new(),
    fontes_de_hora: None,
    lapides: Vec::new(),
});

/// Lê as chaves do disco. No boot, depois de a raiz estar montada.
///
/// A chave do Duke daqui é só a da imagem. Sem o arquivo, ela fica
/// pendente, e quem decide é o selo — ver [`crate::selo`] —, logo antes da
/// persistência. Um arquivo que existe e não tem uma chave não deixa o selo
/// decidir: a imagem diz que a chave é dela, e ela não está lá.
pub fn carregar() {
    let (chave, situacao) = ler_a_chave();
    #[cfg(feature = "modo-teste")]
    crate::arch::sem_interrupcoes(|| *CHAVE_DA_IMAGEM_DE_TESTE.lock() = Some((chave, situacao)));
    carregar_com(chave, situacao);
}

/// Só para a suíte: a chave da imagem como o boot a leu, para
/// [`esquecer_registrados`] devolvê-la. A instantânea da configuração
/// entrega a chave uma vez só ([`crate::configuracao::tomar_segredo`]): a
/// suíte, que volta ao registro da imagem a cada caso, guarda aqui a cópia
/// que fora dela não existe.
#[cfg(feature = "modo-teste")]
static CHAVE_DA_IMAGEM_DE_TESTE: Mutex<Option<(Option<[u8; TAM_CHAVE]>, SituacaoDaChave)>> =
    Mutex::new(None);

/// A recusa da chave em arquivo na compilação de produção (A2 (a)).
pub const CHAVE_EM_ARQUIVO_NA_PRODUCAO: &str =
    "a chave em arquivo nao vale nesta compilacao: a identidade e a do selo";

/// O que o boot faz com `/etc/duke/privado/chave`, pela presença dela na
/// lista da instantânea medida — e nunca pelo erro do leitor (o B4 do
/// adversário do lote 1 da R13-I4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaChaveEmArquivo {
    /// Ler a chave: uma compilação de bancada, com a chave na lista.
    Ler,
    /// Nenhuma chave em arquivo: a identidade vem do selo.
    DoSelo,
    /// Nenhuma identidade neste boot, por este motivo.
    Recusar(&'static str),
}

/// A decisão sobre a chave em arquivo (R13-I4, A2 (a) e o B4).
///
/// - **Na compilação de produção** (`de_bancada` falso), a precedência da
///   chave em arquivo não existe: o arquivo presente — listado, ou ilegível
///   por ele ou por um diretório acima — é recusa, antes do selo e do
///   nascimento. Isso fecha a variante barata da injeção: os índices
///   apagados, o estado zerado e uma chave conhecida no arquivo.
/// - **Nas de bancada**, a chave listada se lê; ilegível não é ausente, e
///   recusa; ausente, o selo decide.
pub fn decidir_a_chave(de_bancada: bool, presenca: Presenca) -> DaChaveEmArquivo {
    match (de_bancada, presenca) {
        (_, Presenca::Ausente) => DaChaveEmArquivo::DoSelo,
        (false, _) => DaChaveEmArquivo::Recusar(CHAVE_EM_ARQUIVO_NA_PRODUCAO),
        (true, Presenca::Listada) => DaChaveEmArquivo::Ler,
        (true, Presenca::Ilegivel) => DaChaveEmArquivo::Recusar("a chave da imagem nao foi lida"),
    }
}

/// A chave do Duke da imagem, da instantânea medida — entregue uma vez —,
/// pela [`decidir_a_chave`].
fn ler_a_chave() -> (Option<[u8; TAM_CHAVE]>, SituacaoDaChave) {
    let presenca = crate::configuracao::presenca(Arquivo::Chave);
    match decidir_a_chave(crate::boot_medido::DE_BANCADA, presenca) {
        DaChaveEmArquivo::DoSelo => {
            crate::log_info!(
                "agent",
                "a imagem nao traz a chave do Duke: ela vem do selo"
            );
            (None, SituacaoDaChave::Pendente)
        }
        DaChaveEmArquivo::Recusar(motivo) => {
            // Os bytes, se a instantânea os tem, saem dela e da memória sem
            // ser lidos.
            if let Ok(mut b) = crate::configuracao::tomar_segredo(Arquivo::Chave) {
                sigilo::zeroize::Zeroize::zeroize(&mut b);
            }
            crate::log_error!(
                "agent",
                "{} ({:?}): {}",
                Arquivo::Chave.caminho(),
                presenca,
                motivo
            );
            (None, SituacaoDaChave::Sem(motivo))
        }
        DaChaveEmArquivo::Ler => ler_a_chave_listada(),
    }
}

/// A chave listada na instantânea, numa compilação de bancada.
fn ler_a_chave_listada() -> (Option<[u8; TAM_CHAVE]>, SituacaoDaChave) {
    match crate::configuracao::tomar_segredo(Arquivo::Chave) {
        Ok(bytes) => {
            let texto = core::str::from_utf8(&bytes).unwrap_or("");
            let chave = sigilo::de_hex(texto);
            // O texto lido tinha a chave; ele não fica por aí.
            let mut bytes = bytes;
            sigilo::zeroize::Zeroize::zeroize(&mut bytes);
            match chave {
                Some(c) => (Some(c), SituacaoDaChave::Em(OrigemDaChave::Imagem)),
                None => {
                    crate::log_error!(
                        "agent",
                        "{} nao tem uma chave valida",
                        Arquivo::Chave.caminho()
                    );
                    (None, SituacaoDaChave::Sem("a chave da imagem nao e valida"))
                }
            }
        }
        // Listada e legível, o leitor dá os bytes: um erro aqui é de um
        // arquivo que não se leu — um diretório no lugar dele, um segredo já
        // tomado —, e não autoriza o selo a decidir.
        Err(motivo) => {
            crate::log_error!(
                "agent",
                "{} nao foi lido: {}",
                Arquivo::Chave.caminho(),
                motivo.motivo()
            );
            (None, SituacaoDaChave::Sem("a chave da imagem nao foi lida"))
        }
    }
}

/// Os registros da imagem — os agentes, os administradores, os editores e
/// as fontes de hora, da instantânea medida —, com a `chave` e a
/// `situacao` dadas.
fn carregar_com(chave: Option<[u8; TAM_CHAVE]>, situacao: SituacaoDaChave) {
    let agentes: Vec<Agente> = ler_arquivo(Arquivo::Agentes, false)
        .into_iter()
        .map(|(chave, nome, papel, _)| Agente {
            chave,
            nome,
            origem: Origem::Imagem,
            papel,
        })
        .collect();
    let administradores: Vec<Administrador> = ler_arquivo(Arquivo::Administradores, true)
        .into_iter()
        .map(|(chave, nome, papel, assinatura)| Administrador {
            chave,
            nome,
            papel,
            revogado: false,
            assinatura,
        })
        .collect();

    let editores = ler_editores();
    let fontes_de_hora = ler_fontes_de_hora();

    crate::log_info!(
        "agent",
        "{} agentes, {} administradores, {} editores de codigo, {} fontes de hora",
        agentes.len(),
        administradores.len(),
        editores.len(),
        fontes_de_hora.as_ref().map_or(0, |r| r.fontes().len())
    );
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        id.chave = chave;
        id.situacao = situacao;
        id.agentes = agentes;
        id.administradores = administradores;
        id.editores = editores;
        id.fontes_de_hora = fontes_de_hora;
        // A lápide vence a imagem: o que já foi revogado continua.
        let lapides = id.lapides.clone();
        for a in id.administradores.iter_mut() {
            if lapides.contains(&a.chave) {
                a.revogado = true;
            }
        }
    });
}

/// Põe a lápide de uma credencial administrativa: ela fica revogada agora e
/// em toda leitura futura do registro da imagem. É o que o journal reaplica
/// no boot, e o que a persistência reafirma quando uma gravação falha.
pub fn aplicar_lapide(chave: &[u8; TAM_CHAVE]) {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        if !id.lapides.contains(chave) {
            id.lapides.push(*chave);
        }
        for a in id.administradores.iter_mut() {
            if a.chave == *chave {
                a.revogado = true;
            }
        }
    });
    crate::mensagens::anular_titular(
        politica::mensagens::Dono::Administrador(*chave),
        "com a credencial revogada",
    );
}

/// As credenciais administrativas revogadas: as marcadas no registro e as
/// das lápides.
pub fn administradores_revogados() -> Vec<[u8; TAM_CHAVE]> {
    crate::arch::sem_interrupcoes(|| {
        let id = IDENTIDADE.lock();
        let mut v = id.lapides.clone();
        for a in id.administradores.iter().filter(|a| a.revogado) {
            if !v.contains(&a.chave) {
                v.push(a.chave);
            }
        }
        v
    })
}

/// A chave pública Ed25519 de assinatura de um administrador, se houver.
pub fn assinatura_do_administrador(chave: &[u8; TAM_CHAVE]) -> Option<[u8; TAM_CHAVE]> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .administradores
            .iter()
            .find(|a| a.chave == *chave)
            .and_then(|a| a.assinatura)
    })
}

/// Troca o registro de agentes inteiro: o que a persistência faz para
/// desfazer uma operação cuja gravação falhou.
pub fn restaurar_agentes(agentes: &[Agente]) {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().agentes = agentes.to_vec());
    crate::barra::atualizar_indicador();
}

/// Põe de volta um agente que o journal registrou: substitui qualquer
/// entrada com a mesma chave ou o mesmo nome.
pub fn restaurar_agente(chave: [u8; TAM_CHAVE], nome: &str, papel: Option<&str>) {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        id.agentes.retain(|a| a.chave != chave && a.nome != nome);
        id.agentes.push(Agente {
            chave,
            nome: String::from(nome),
            origem: Origem::Administracao,
            papel: papel.map(String::from),
        });
    });
}

/// Uma entrada de um arquivo de chaves: a chave, o nome, o papel e — só no
/// dos administradores — a chave pública de assinatura.
pub(crate) type EntradaDeChave = (
    [u8; TAM_CHAVE],
    String,
    Option<String>,
    Option<[u8; TAM_CHAVE]>,
);

/// O que o interpretador de um arquivo de chaves leu: as entradas, e as
/// linhas que ele pula — o número, contado de 1, e o porquê.
pub(crate) struct Lidas {
    pub(crate) entradas: Vec<EntradaDeChave>,
    pub(crate) puladas: Vec<(usize, &'static str)>,
}

/// O interpretador de um arquivo de chaves — o dos agentes, ou, com
/// `administradores`, o dos administradores, com a chave de assinatura: o
/// do boot ([`ler_arquivo`]) e o da conferência de uma configuração nova
/// (R13-I4, I5.2), o mesmo. Uma linha errada, uma chave repetida e as que
/// passam do teto são puladas, e ficam ditas em [`Lidas::puladas`]: o boot
/// as avisa, e a conferência recusa o arquivo que não se lê inteiro.
pub(crate) fn interpretar_chaves(texto: &str, administradores: bool) -> Lidas {
    let mut lidas = Lidas {
        entradas: Vec::new(),
        puladas: Vec::new(),
    };
    for (i, linha) in texto.lines().enumerate() {
        let lida = if administradores {
            registro::ler_linha_de_administrador(linha)
        } else {
            registro::ler_linha(linha).map(|e| e.map(|(c, n, p)| (c, n, p, None)))
        };
        match lida {
            Ok(Some((chave, nome, papel, assinatura))) => {
                if lidas.entradas.len() >= MAIOR_REGISTRO {
                    lidas
                        .puladas
                        .push((i + 1, "mais chaves que o teto do registro"));
                    break;
                }
                if lidas.entradas.iter().any(|e| e.0 == chave) {
                    lidas.puladas.push((i + 1, "chave repetida"));
                    continue;
                }
                lidas.entradas.push((
                    chave,
                    String::from(nome),
                    papel.map(String::from),
                    assinatura,
                ));
            }
            Ok(None) => {}
            Err(e) => lidas.puladas.push((i + 1, e.motivo())),
        }
    }
    lidas
}

/// As entradas de um arquivo de chaves; com `administradores`, no formato
/// do arquivo dos administradores, com a chave de assinatura.
///
/// Uma linha errada é pulada com um aviso dizendo qual e por quê, e as
/// outras entram. Recusar o arquivo inteiro por uma linha deixaria todo
/// agente de fora por um erro de digitação em outro — e um arquivo ausente é
/// um registro vazio, e não um erro: é o estado de uma máquina sem agentes.
fn ler_arquivo(arquivo: Arquivo, administradores: bool) -> Vec<EntradaDeChave> {
    let caminho = arquivo.caminho();
    let Ok(bytes) = crate::configuracao::bytes(arquivo) else {
        crate::log_info!("agent", "{} nao existe: nenhuma chave dali", caminho);
        return Vec::new();
    };
    let Ok(texto) = core::str::from_utf8(&bytes) else {
        crate::log_error!("agent", "{} nao e texto", caminho);
        return Vec::new();
    };
    let lidas = interpretar_chaves(texto, administradores);
    for (linha, motivo) in &lidas.puladas {
        crate::log_warn!("agent", "{}:{}: {}, ignorada", caminho, linha, motivo);
    }
    lidas.entradas
}

/// Os editores de código do arquivo da imagem. Como os outros registros:
/// uma linha errada — uma chave que não é de editor, um nome fora da regra
/// ou o reservado (`sigilo::registro::EDITOR_DESCONHECIDO`) — é pulada com
/// um aviso, uma chave ou um nome repetidos também, e um arquivo ausente é
/// um registro vazio: a máquina que só roda o código da imagem. A linha de
/// antes da reserva com o nome reservado some assim, e o código daquele
/// editor deixa de rodar até a linha ganhar outro nome — falha fechada.
fn ler_editores() -> Vec<Editor> {
    let Ok(bytes) = crate::configuracao::bytes(Arquivo::Editores) else {
        crate::log_info!(
            "agent",
            "{} nao existe: so o codigo da imagem roda",
            Arquivo::Editores.caminho()
        );
        return Vec::new();
    };
    let Ok(texto) = core::str::from_utf8(&bytes) else {
        crate::log_error!("agent", "{} nao e texto", Arquivo::Editores.caminho());
        return Vec::new();
    };
    let (editores, puladas) = interpretar_editores(texto);
    for (linha, motivo) in &puladas {
        crate::log_warn!(
            "agent",
            "{}:{}: {}, ignorada",
            Arquivo::Editores.caminho(),
            linha,
            motivo
        );
    }
    editores
}

/// O interpretador do registro de editores, o do boot ([`ler_editores`]) e
/// o da conferência de uma configuração nova (R13-I4, I5.2): os editores, e
/// as linhas puladas — o número e o porquê.
pub(crate) fn interpretar_editores(texto: &str) -> (Vec<Editor>, Vec<(usize, &'static str)>) {
    let mut puladas = Vec::new();
    let mut editores: Vec<Editor> = Vec::new();
    for (i, linha) in texto.lines().enumerate() {
        match registro::ler_linha_de_editor(linha) {
            Ok(Some((chave, nome))) => {
                if editores.len() >= MAIOR_REGISTRO {
                    puladas.push((i + 1, "mais editores que o teto do registro"));
                    break;
                }
                // Duas chaves com um nome seriam um editor que a política
                // não sabe distinguir; um nome para duas chaves, também.
                if editores.iter().any(|e| e.chave == chave || e.nome == nome) {
                    puladas.push((i + 1, "editor repetido"));
                    continue;
                }
                editores.push(Editor {
                    chave,
                    nome: String::from(nome),
                });
            }
            Ok(None) => {}
            Err(e) => puladas.push((i + 1, e.motivo())),
        }
    }
    (editores, puladas)
}

/// As fontes de hora do arquivo da imagem. Diferente dos outros registros,
/// uma linha errada não é pulada: o registro inteiro é recusado, com a
/// linha — o quórum e os tetos são regras de segurança, e um registro meio
/// lido seria uma confiança que ninguém escreveu. Ausente ou recusado: sem
/// fonte nenhuma, e o relógio civil fica no RTC. Ver `hora::registro`.
fn ler_fontes_de_hora() -> Option<hora::registro::Registro> {
    let Ok(bytes) = crate::configuracao::bytes(Arquivo::Tempo) else {
        crate::log_info!(
            "agent",
            "{} nao existe: sem fontes de hora, o relogio civil fica no RTC",
            Arquivo::Tempo.caminho()
        );
        return None;
    };
    let Ok(texto) = core::str::from_utf8(&bytes) else {
        crate::log_error!(
            "agent",
            "{} nao e texto: sem fontes de hora",
            Arquivo::Tempo.caminho()
        );
        return None;
    };
    match hora::registro::Registro::ler(texto) {
        Ok(r) => {
            if !r.move_o_relogio() {
                crate::log_warn!(
                    "agent",
                    "{}: quorum {} com {} fontes: as respostas sao conferidas e registradas, e o relogio nunca se move",
                    Arquivo::Tempo.caminho(),
                    r.quorum(),
                    r.fontes().len()
                );
            }
            Some(r)
        }
        Err(e) => {
            crate::log_error!(
                "agent",
                "{}: {}; registro recusado inteiro, sem fontes de hora",
                Arquivo::Tempo.caminho(),
                e
            );
            None
        }
    }
}

/// O registro de fontes de hora, se há um. Em caixa: ele tem perto de
/// 1 KiB, e quem o pede está às vezes no fundo do despacho do gate, numa
/// pilha de fio — ver a pilha em `crate::hora::rodada`.
pub fn fontes_de_hora() -> Option<alloc::boxed::Box<hora::registro::Registro>> {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().fontes_de_hora.map(alloc::boxed::Box::new))
}

/// Troca o registro de fontes de hora, e devolve o de antes — a suíte põe
/// o do caso, e repõe o da imagem no fim.
#[cfg(feature = "modo-teste")]
pub fn trocar_fontes_de_hora_de_teste(
    fontes: Option<hora::registro::Registro>,
) -> Option<hora::registro::Registro> {
    crate::arch::sem_interrupcoes(|| {
        core::mem::replace(&mut IDENTIDADE.lock().fontes_de_hora, fontes)
    })
}

/// Os oito primeiros dígitos de uma chave pública: o bastante para
/// reconhecer, curto o bastante para o log.
pub fn impressao(chave: &[u8; TAM_CHAVE]) -> String {
    let mut s = sigilo::hex(chave);
    s.truncate(8);
    s
}

/// Roda `f` com a chave privada do Duke, se houver.
///
/// A chave sai da trava como cópia, e a cópia é apagada depois: `f` faz um
/// aperto de mão inteiro, que não precisa acontecer com as interrupções
/// desligadas.
pub fn com_chave_do_duke<R>(f: impl FnOnce(&[u8; TAM_CHAVE]) -> R) -> Option<R> {
    let mut chave = crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().chave)?;
    let r = f(&chave);
    sigilo::zeroize::Zeroize::zeroize(&mut chave);
    Some(r)
}

/// A chave pública do Duke: o que um agente precisa ter para o aperto.
pub fn publica_do_duke() -> Option<[u8; TAM_CHAVE]> {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().chave.map(|c| sigilo::publica_de(&c)))
}

/// De onde veio a chave do Duke neste boot, ou por que não há uma.
pub fn situacao_da_chave() -> SituacaoDaChave {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().situacao)
}

/// Por que não há chave do Duke, se não há: o motivo da recusa, ou o de
/// uma chave que o boot ainda não estabeleceu.
pub fn sem_chave_porque() -> Option<&'static str> {
    match situacao_da_chave() {
        SituacaoDaChave::Em(_) => None,
        SituacaoDaChave::Pendente => Some("a identidade do Duke ainda nao foi estabelecida"),
        SituacaoDaChave::Sem(m) => Some(m),
    }
}

/// A chave do Duke deste boot, aberta do selo ou nascida nele. Só o selo
/// chama, e só com a chave da imagem pendente: nenhuma chave em uso é
/// trocada por outra.
pub(crate) fn adotar_a_chave(
    chave: [u8; TAM_CHAVE],
    origem: OrigemDaChave,
) -> Result<(), &'static str> {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        if id.situacao != SituacaoDaChave::Pendente || id.chave.is_some() {
            return Err("a chave do Duke deste boot ja foi estabelecida");
        }
        id.chave = Some(chave);
        id.situacao = SituacaoDaChave::Em(origem);
        Ok(())
    })
}

/// Nenhuma chave do Duke neste boot, por este motivo. Só o selo chama.
pub(crate) fn ficar_sem_chave(motivo: &'static str) {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        if id.situacao == SituacaoDaChave::Pendente {
            id.situacao = SituacaoDaChave::Sem(motivo);
        }
    })
}

/// A chave do Duke deste boot sai da memória, zerada, por este motivo: o
/// boot fora do conjunto vivo, depois de o avanço da geração se completar
/// (R13-I4, A4 (b) e (c)). Só o selo chama.
pub(crate) fn largar_a_chave(motivo: &'static str) {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        if let Some(c) = id.chave.as_mut() {
            sigilo::zeroize::Zeroize::zeroize(c);
        }
        id.chave = None;
        id.situacao = SituacaoDaChave::Sem(motivo);
    })
}

/// O nome do agente com esta chave, se ele estiver no registro.
pub fn agente(chave: &[u8; TAM_CHAVE]) -> Option<String> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .agentes
            .iter()
            .find(|a| a.chave == *chave)
            .map(|a| a.nome.clone())
    })
}

/// A chave e o papel do administrador com este nome — o destinatário
/// `admin:<nome>` de uma mensagem.
pub fn administrador_por_nome(nome: &str) -> Option<([u8; TAM_CHAVE], Option<String>)> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .administradores
            .iter()
            .find(|a| a.nome == nome && !a.revogado)
            .map(|a| (a.chave, a.papel.clone()))
    })
}

/// O nome do editor de código com esta chave, se ele estiver no registro.
pub fn editor(chave: &[u8; TAM_CHAVE]) -> Option<String> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .editores
            .iter()
            .find(|e| e.chave == *chave)
            .map(|e| e.nome.clone())
    })
}

/// Troca os editores do registro, e devolve os de antes — a suíte põe os
/// do caso, e repõe os da imagem no fim.
#[cfg(feature = "modo-teste")]
pub fn trocar_editores_de_teste(editores: Vec<Editor>) -> Vec<Editor> {
    crate::arch::sem_interrupcoes(|| core::mem::replace(&mut IDENTIDADE.lock().editores, editores))
}

/// Se esta chave é de um administrador: o nome dele.
pub fn administrador(chave: &[u8; TAM_CHAVE]) -> Option<String> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .administradores
            .iter()
            .find(|a| a.chave == *chave)
            .map(|a| a.nome.clone())
    })
}

/// O papel do agente com esta chave. `None` se a chave não está no
/// registro — foi revogada — ou não tem papel.
pub fn papel_do_agente(chave: &[u8; TAM_CHAVE]) -> Option<String> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .agentes
            .iter()
            .find(|a| a.chave == *chave)
            .and_then(|a| a.papel.clone())
    })
}

/// O nome e o papel do administrador com esta chave. `None` também para a
/// credencial revogada: ela não prova mais nada — ver
/// [`administrador_revogado`] para dizer por quê.
pub fn papel_do_administrador(chave: &[u8; TAM_CHAVE]) -> Option<(String, Option<String>)> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .administradores
            .iter()
            .find(|a| a.chave == *chave && !a.revogado)
            .map(|a| (a.nome.clone(), a.papel.clone()))
    })
}

/// Se esta chave é de um administrador revogado.
pub fn administrador_revogado(chave: &[u8; TAM_CHAVE]) -> bool {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .administradores
            .iter()
            .any(|a| a.chave == *chave && a.revogado)
    })
}

/// O grupo de administradores: todas as credenciais do registro, as
/// revogadas também — o N de um quórum é o grupo da imagem, e uma
/// revogação não o encolhe.
pub fn grupo_de_administradores() -> Vec<Administrador> {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().administradores.clone())
}

/// Por que uma credencial de administrador não pôde ser revogada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecusaDaRevogacao {
    /// Não há administrador com esta chave.
    Desconhecido,
    /// Já foi revogada.
    JaRevogado,
    /// Restariam menos credenciais ativas que o quórum: ninguém mais
    /// conseguiria revogar, nem a próxima credencial perdida.
    AbaixoDoQuorum,
}

impl RecusaDaRevogacao {
    pub const fn motivo(self) -> &'static str {
        match self {
            RecusaDaRevogacao::Desconhecido => "administrador desconhecido",
            RecusaDaRevogacao::JaRevogado => "a credencial ja foi revogada",
            RecusaDaRevogacao::AbaixoDoQuorum => {
                "restariam menos credenciais ativas que o quorum exige"
            }
        }
    }
}

/// Revoga a credencial de administrador `chave`, se depois dela restarem
/// pelo menos `m` ativas. Conferir e marcar acontecem na mesma seção, com
/// o registro travado: duas revogações ao mesmo tempo não passam as duas
/// pela conta do que resta. As mensagens vivas da credencial são anuladas,
/// como as de um agente revogado. Devolve o nome.
pub fn revogar_administrador(chave: &[u8; TAM_CHAVE], m: u8) -> Result<String, RecusaDaRevogacao> {
    let nome = marcar_revogado(chave, m)?;
    crate::mensagens::anular_titular(
        politica::mensagens::Dono::Administrador(*chave),
        "com a credencial revogada",
    );
    Ok(nome)
}

fn marcar_revogado(chave: &[u8; TAM_CHAVE], m: u8) -> Result<String, RecusaDaRevogacao> {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        let ativas = id.administradores.iter().filter(|a| !a.revogado).count();
        let alvo = id
            .administradores
            .iter_mut()
            .find(|a| a.chave == *chave)
            .ok_or(RecusaDaRevogacao::Desconhecido)?;
        if alvo.revogado {
            return Err(RecusaDaRevogacao::JaRevogado);
        }
        if ativas.saturating_sub(1) < usize::from(m) {
            return Err(RecusaDaRevogacao::AbaixoDoQuorum);
        }
        alvo.revogado = true;
        let nome = alvo.nome.clone();
        if !id.lapides.contains(chave) {
            id.lapides.push(*chave);
        }
        Ok(nome)
    })
}

/// Os papéis dos administradores: os que nenhuma mudança em tempo de
/// execução pode tocar.
pub fn papeis_dos_administradores() -> Vec<String> {
    crate::arch::sem_interrupcoes(|| {
        let mut papeis: Vec<String> = IDENTIDADE
            .lock()
            .administradores
            .iter()
            .filter_map(|a| a.papel.clone())
            .collect();
        papeis.sort();
        papeis.dedup();
        papeis
    })
}

/// A chave do agente com este nome.
pub fn chave_do_agente(nome: &str) -> Option<[u8; TAM_CHAVE]> {
    crate::arch::sem_interrupcoes(|| {
        IDENTIDADE
            .lock()
            .agentes
            .iter()
            .find(|a| a.nome == nome)
            .map(|a| a.chave)
    })
}

/// Por que um registro foi recusado.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recusa {
    /// O nome não segue a regra de [`sigilo::registro::nome_valido`].
    Nome,
    /// A chave já está registrada.
    ChaveRepetida,
    /// O nome já é de outra chave: dois agentes com o mesmo nome seriam o
    /// mesmo para quem lê o log.
    NomeRepetido,
    /// O registro está no teto.
    Cheio,
    /// Não há agente com esta chave, ou com este nome.
    Desconhecido,
    /// A chave é de um dispositivo relacionado, ou tem lápide de um: uma
    /// chave, uma espécie de principal — um dispositivo não vira agente.
    Dispositivo,
}

impl Recusa {
    pub const fn motivo(self) -> &'static str {
        match self {
            Recusa::Nome => "nome fora da regra",
            Recusa::ChaveRepetida => "chave ja registrada",
            Recusa::NomeRepetido => "nome ja usado por outra chave",
            Recusa::Cheio => "registro cheio",
            Recusa::Desconhecido => "agente desconhecido",
            Recusa::Dispositivo => "a chave e de um dispositivo: um dispositivo nao e um agente",
        }
    }
}

/// Registra um agente. Só [`crate::agent::administracao`] chama, depois de a
/// prova conferir.
pub fn registrar(chave: [u8; TAM_CHAVE], nome: &str, papel: &str) -> Result<(), Recusa> {
    if !registro::nome_valido(nome) {
        return Err(Recusa::Nome);
    }
    // Fora da trava daqui: a do registro de dispositivos não entra debaixo
    // desta. Quem registra tem a ordem das gravações na mão, e um registro
    // de dispositivo da mesma chave não passa no meio.
    if crate::dispositivos::conhecida(&chave) {
        return Err(Recusa::Dispositivo);
    }
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        if id.agentes.iter().any(|a| a.chave == chave) {
            return Err(Recusa::ChaveRepetida);
        }
        if id.agentes.iter().any(|a| a.nome == nome) {
            return Err(Recusa::NomeRepetido);
        }
        if id.agentes.len() >= MAIOR_REGISTRO {
            return Err(Recusa::Cheio);
        }
        id.agentes.push(Agente {
            chave,
            nome: String::from(nome),
            origem: Origem::Administracao,
            papel: Some(String::from(papel)),
        });
        Ok(())
    })
}

/// Tira um agente do registro. Devolve o nome dele. As sessões vivas da
/// chave quem encerra é quem chama — ver [`crate::agent::administracao`].
pub fn revogar(chave: &[u8; TAM_CHAVE]) -> Result<String, Recusa> {
    let nome = crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        let i = id
            .agentes
            .iter()
            .position(|a| a.chave == *chave)
            .ok_or(Recusa::Desconhecido)?;
        Ok(id.agentes.remove(i).nome)
    })?;
    // Os arrendamentos da chave acabam com ela, na hora — em qualquer sessão.
    crate::coordenacao::invalidar_chave(chave, "a chave foi revogada");
    // A revogação é o definitivo: a suspensão de antes some, e uma chave
    // registrada de novo não a herda.
    crate::contencao::esquecer_chave(chave);
    // E as mensagens dela: as que mandou e as que ia receber. Nenhuma é
    // entregue depois — nem se a mesma chave voltar ao registro.
    crate::mensagens::anular_titular(
        politica::mensagens::Dono::Agente(*chave),
        "com a chave revogada",
    );
    // E na malha: os endpoints dos programas que ela lançou fecham, e as
    // entregas vivas entre eles são anuladas.
    crate::malha::anular_titular(
        politica::malha::Titular::Agente(*chave),
        "com a chave revogada",
    );
    // E as chaves de assinatura dele: anuladas, com a lápide. A mesma chave
    // registrada de novo não as recupera.
    crate::chaves::identidade_revogada(&alloc::format!("agente:{}", sigilo::hex(chave)));
    // A chave revogada não conta mais como agente conectado, mesmo antes de
    // a porta cair: a barra diz isso na hora.
    crate::barra::atualizar_indicador();
    Ok(nome)
}

/// Troca o papel de um agente, pelo nome.
pub fn atribuir(nome: &str, papel: &str) -> Result<(), Recusa> {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        let agente = id
            .agentes
            .iter_mut()
            .find(|a| a.nome == nome)
            .ok_or(Recusa::Desconhecido)?;
        agente.papel = Some(String::from(papel));
        Ok(())
    })
}

/// Quantos administradores há. Só o número: as chaves deles não vão para
/// relatório nenhum.
pub fn quantos_administradores() -> usize {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().administradores.len())
}

/// Uma cópia do registro de agentes, para o relatório.
pub fn agentes() -> Vec<Agente> {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().agentes.clone())
}

/// O nome com que a suíte registra os administradores dela.
#[cfg(feature = "modo-teste")]
pub const ADMINISTRADOR_DE_TESTE: &str = "administrador-de-teste";

/// Registra um administrador, para a suíte: ela não tem a chave privada do
/// administrador da imagem — e não deveria ter —, e precisa de uma para
/// provar operações.
#[cfg(feature = "modo-teste")]
pub fn registrar_administrador_de_teste(chave: [u8; TAM_CHAVE], papel: &str) {
    crate::arch::sem_interrupcoes(|| {
        let mut id = IDENTIDADE.lock();
        if !id.administradores.iter().any(|a| a.chave == chave) {
            id.administradores.push(Administrador {
                chave,
                nome: String::from(ADMINISTRADOR_DE_TESTE),
                papel: Some(String::from(papel)),
                revogado: false,
                assinatura: None,
            });
        }
    });
}

/// Um membro do grupo de teste: a credencial, o nome, o papel e a chave
/// pública de assinatura.
#[cfg(feature = "modo-teste")]
pub type MembroDeTeste<'a> = ([u8; TAM_CHAVE], &'a str, &'a str, Option<[u8; TAM_CHAVE]>);

/// Troca o grupo de administradores inteiro, para a suíte: o quórum é
/// sobre o grupo, e a suíte precisa de um cujas chaves privadas ela tem —
/// do lado de quem assina; o registro guarda só as públicas, como o da
/// imagem. [`esquecer_registrados`] volta ao da imagem.
#[cfg(feature = "modo-teste")]
pub fn substituir_administradores_de_teste(grupo: &[MembroDeTeste]) {
    let grupo: Vec<Administrador> = grupo
        .iter()
        .map(|(chave, nome, papel, assinatura)| Administrador {
            chave: *chave,
            nome: String::from(*nome),
            papel: Some(String::from(*papel)),
            revogado: false,
            assinatura: *assinatura,
        })
        .collect();
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().administradores = grupo);
}

/// Registra um agente direto, sem prova, para a suíte montar as sessões
/// dela. O caminho com prova tem os casos próprios.
#[cfg(feature = "modo-teste")]
pub fn registrar_agente_de_teste(chave: [u8; TAM_CHAVE], nome: &str, papel: &str) {
    let _ = registrar(chave, nome, papel);
}

/// Só para a suíte: esquece as lápides — a revogação por quórum de um
/// caso não alcança o seguinte. Fora da suíte, uma lápide é para sempre.
#[cfg(feature = "modo-teste")]
pub fn esquecer_lapides_de_teste() {
    crate::arch::sem_interrupcoes(|| IDENTIDADE.lock().lapides.clear());
}

/// Devolve o registro ao que a imagem diz: relê os arquivos. O que a suíte
/// registrou, revogou ou mudou de papel volta ao que era. O caso seguinte
/// encontra o registro da imagem.
#[cfg(feature = "modo-teste")]
pub fn esquecer_registrados() {
    let (chave, situacao) = crate::arch::sem_interrupcoes(|| *CHAVE_DA_IMAGEM_DE_TESTE.lock())
        .unwrap_or((None, SituacaoDaChave::Pendente));
    carregar_com(chave, situacao);
}

/// Só para a suíte: uma impressão do registro — os agentes, os
/// administradores, os editores, as fontes de hora e as lápides —, que o
/// executor da suíte tira no começo e confere depois de cada caso
/// (`testes::estado_da_suite_devolvido`). Um caso que registra alguém, ou
/// revoga, ou muda um papel, e não devolve o registro da imagem, deixa a
/// mudança para os casos seguintes da mesma parte — a chave de teste como
/// administradora, por exemplo (o achado 2 do adversário do lote ICACHE-2).
///
/// É o FNV-1a de 64 bits de cada campo, na ordem do registro, com o
/// tamanho antes de cada campo de tamanho variável — menos as fontes de
/// hora, que entram inteiras pela forma de depuração —: a ordem conta,
/// porque a busca por chave e por nome acha a primeira. A chave do Duke fica
/// de fora, e a situação dela também: ela não é do registro de quem entra,
/// nem um resumo dela sai daqui; e só a leitura da imagem e o selo as mudam
/// — na suíte, a imagem traz a chave. A impressão serve só para comparar, e
/// não vai para log nenhum.
#[cfg(feature = "modo-teste")]
pub fn impressao_do_registro_de_teste() -> u64 {
    /// O FNV-1a de 64 bits, que também recebe texto formatado.
    struct Impressao(u64);
    impl Impressao {
        fn bytes(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.0 ^= u64::from(b);
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        /// Um campo de tamanho variável, com o tamanho antes: dois campos
        /// seguidos não se confundem com outros dois.
        fn campo(&mut self, bytes: &[u8]) {
            self.bytes(&(bytes.len() as u64).to_le_bytes());
            self.bytes(bytes);
        }
        fn opcional(&mut self, campo: Option<&[u8]>) {
            match campo {
                None => self.bytes(&[0]),
                Some(c) => {
                    self.bytes(&[1]);
                    self.campo(c);
                }
            }
        }
    }
    impl core::fmt::Write for Impressao {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            self.bytes(s.as_bytes());
            Ok(())
        }
    }

    crate::arch::sem_interrupcoes(|| {
        let id = IDENTIDADE.lock();
        let mut h = Impressao(0xcbf2_9ce4_8422_2325);
        h.bytes(&(id.agentes.len() as u64).to_le_bytes());
        for a in &id.agentes {
            h.bytes(&a.chave);
            h.campo(a.nome.as_bytes());
            h.bytes(&[u8::from(a.origem == Origem::Imagem)]);
            h.opcional(a.papel.as_deref().map(str::as_bytes));
        }
        h.bytes(&(id.administradores.len() as u64).to_le_bytes());
        for a in &id.administradores {
            h.bytes(&a.chave);
            h.campo(a.nome.as_bytes());
            h.opcional(a.papel.as_deref().map(str::as_bytes));
            h.bytes(&[u8::from(a.revogado)]);
            h.opcional(a.assinatura.as_ref().map(|c| &c[..]));
        }
        h.bytes(&(id.editores.len() as u64).to_le_bytes());
        for e in &id.editores {
            h.bytes(&e.chave);
            h.campo(e.nome.as_bytes());
        }
        // As fontes de hora: o registro inteiro, pela forma de depuração
        // dele, que tem todos os campos — o quórum e os tetos também.
        match &id.fontes_de_hora {
            None => h.bytes(&[0]),
            Some(r) => {
                h.bytes(&[1]);
                let _ = core::fmt::Write::write_fmt(&mut h, format_args!("{r:?}"));
            }
        }
        h.bytes(&(id.lapides.len() as u64).to_le_bytes());
        for l in &id.lapides {
            h.bytes(l);
        }
        h.0
    })
}

/// Só para a suíte: o registro em números — os agentes, os administradores
/// e quantos deles estão revogados, os editores, as fontes de hora e as
/// lápides —, que o executor diz no log no começo da suíte e quando a
/// impressão ([`impressao_do_registro_de_teste`]) muda: o que mudou, para
/// quem lê.
#[cfg(feature = "modo-teste")]
pub fn resumo_do_registro_de_teste() -> [usize; 6] {
    crate::arch::sem_interrupcoes(|| {
        let id = IDENTIDADE.lock();
        [
            id.agentes.len(),
            id.administradores.len(),
            id.administradores.iter().filter(|a| a.revogado).count(),
            id.editores.len(),
            id.fontes_de_hora.as_ref().map_or(0, |r| r.fontes().len()),
            id.lapides.len(),
        ]
    })
}

// ---------------------------------------------------------------------------
// Os desafios das operações administrativas
// ---------------------------------------------------------------------------

/// Quanto tempo um desafio vale, em milissegundos.
///
/// O bastante para um cliente calcular a prova e mandá-la — milissegundos —
/// com folga para uma pessoa que esteja fazendo isso à mão pela serial. Um
/// desafio que vale para sempre é um desafio que espera, guardado, alguém
/// conseguir a chave.
pub const VALIDADE_DO_DESAFIO_MS: u64 = 30_000;

/// Quanto tempo vale um desafio de quórum: mais que o de uma credencial só,
/// porque as provas de M credenciais precisam ser juntadas — cada uma
/// calculada por quem a tem — antes de o pedido sair. Ainda curto: o
/// desafio é de uma operação, e não uma autorização guardada.
pub const VALIDADE_DO_DESAFIO_DE_QUORUM_MS: u64 = 120_000;

/// Um desafio pendente. Um por sessão: pedir outro descarta o anterior.
struct Desafio {
    id: u64,
    sessao: u8,
    efemera: [u8; TAM_CHAVE],
    nonce: [u8; 32],
    criado_ms: u64,
    /// A operação de quórum para que foi pedido; `None`, o de uma
    /// credencial só. Um não serve para o outro.
    quorum: Option<&'static str>,
    /// A versão da política quando foi emitido.
    versao_da_politica: u64,
    /// A geração administrativa quando foi emitido — ver
    /// [`crate::persistencia::geracao`].
    geracao: u64,
}

impl Drop for Desafio {
    fn drop(&mut self) {
        sigilo::zeroize::Zeroize::zeroize(&mut self.efemera);
    }
}

static DESAFIOS: Mutex<Vec<Desafio>> = Mutex::new(Vec::new());

/// O número do próximo desafio. Só identifica; quem dá a segurança é o nonce.
static PROXIMO_DESAFIO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// O que um desafio mostra a quem o pediu.
pub struct DesafioPublico {
    pub id: u64,
    pub nonce: [u8; 32],
    /// A parte pública da efêmera.
    pub efemera: [u8; TAM_CHAVE],
    pub versao_da_politica: u64,
    pub geracao: u64,
    pub valido_ms: u64,
}

/// O que sobra de um desafio para conferir a prova: a efêmera privada e o
/// nonce. Apagado ao sair de uso.
pub struct DesafioConsumido {
    pub efemera: [u8; TAM_CHAVE],
    pub nonce: [u8; 32],
    pub quorum: Option<&'static str>,
    pub versao_da_politica: u64,
    pub geracao: u64,
}

impl Drop for DesafioConsumido {
    fn drop(&mut self) {
        sigilo::zeroize::Zeroize::zeroize(&mut self.efemera);
    }
}

/// Um desafio novo para a sessão `sessao`, no lugar de qualquer anterior
/// dela — de uma credencial só, ou, com `quorum`, para aquela operação de
/// quórum.
pub fn desafiar(
    sessao: u8,
    quorum: Option<&'static str>,
) -> Result<DesafioPublico, crate::aleatorio::SemEntropia> {
    let efemera = crate::aleatorio::chave()?;
    let nonce = crate::aleatorio::chave()?;
    let id = PROXIMO_DESAFIO.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let versao_da_politica = crate::autorizacao::versao_da_politica();
    let geracao = crate::persistencia::geracao();
    let publico = DesafioPublico {
        id,
        nonce,
        efemera: sigilo::publica_de(&efemera),
        versao_da_politica,
        geracao,
        valido_ms: validade(quorum),
    };
    let desafio = Desafio {
        id,
        sessao,
        efemera,
        nonce,
        criado_ms: agora_dos_desafios(),
        quorum,
        versao_da_politica,
        geracao,
    };
    let anterior = crate::arch::sem_interrupcoes(|| {
        let mut desafios = DESAFIOS.lock();
        let anterior = desafios
            .iter()
            .position(|d| d.sessao == sessao)
            .map(|i| desafios.swap_remove(i));
        desafios.push(desafio);
        anterior
    });
    drop(anterior);
    Ok(publico)
}

/// Por que um desafio não pôde ser usado.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesafioRecusado {
    /// Não há desafio com este número **nesta sessão**: nunca houve, já foi
    /// usado, ou é de outra sessão.
    Desconhecido,
    /// Venceu.
    Vencido,
}

impl DesafioRecusado {
    pub const fn motivo(self) -> &'static str {
        match self {
            DesafioRecusado::Desconhecido => "desafio desconhecido nesta sessao",
            DesafioRecusado::Vencido => "desafio vencido",
        }
    }
}

/// Tira o desafio `id` da sessão `sessao`, para conferir uma prova.
///
/// Sai da lista acerte a prova ou erre: um desafio vale **uma** tentativa.
/// Sem isso, quem tivesse o desafio poderia testar provas até acertar.
///
/// Um desafio de outra sessão não é tocado: responder "desconhecido" sem
/// tirá-lo impede que uma sessão queime, pelo número, os desafios de outra.
pub fn consumir(sessao: u8, id: u64) -> Result<DesafioConsumido, DesafioRecusado> {
    let desafio = crate::arch::sem_interrupcoes(|| {
        let mut desafios = DESAFIOS.lock();
        desafios
            .iter()
            .position(|d| d.id == id && d.sessao == sessao)
            .map(|i| desafios.swap_remove(i))
    })
    .ok_or(DesafioRecusado::Desconhecido)?;
    if agora_dos_desafios().saturating_sub(desafio.criado_ms) > validade(desafio.quorum) {
        return Err(DesafioRecusado::Vencido);
    }
    Ok(DesafioConsumido {
        efemera: desafio.efemera,
        nonce: desafio.nonce,
        quorum: desafio.quorum,
        versao_da_politica: desafio.versao_da_politica,
        geracao: desafio.geracao,
    })
}

fn validade(quorum: Option<&'static str>) -> u64 {
    if quorum.is_some() {
        VALIDADE_DO_DESAFIO_DE_QUORUM_MS
    } else {
        VALIDADE_DO_DESAFIO_MS
    }
}

/// O relógio dos desafios: o do sistema — e, na suíte, adiantado pelo que
/// `envelhecer_desafios_de_teste` pediu.
fn agora_dos_desafios() -> u64 {
    let agora = crate::tempo::uptime_ms();
    #[cfg(feature = "modo-teste")]
    let agora = agora + ADIANTO_DE_TESTE.load(core::sync::atomic::Ordering::SeqCst);
    agora
}

/// Quanto a suíte adiantou o relógio dos desafios. Só cresce.
#[cfg(feature = "modo-teste")]
static ADIANTO_DE_TESTE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Adianta o relógio dos desafios em `ms`: os pendentes envelhecem, para a
/// suíte conferir o vencimento sem esperar dois minutos. Subtrair da hora
/// de criação não serviria: no começo da suíte o relógio tem segundos, e a
/// conta pararia no zero.
#[cfg(feature = "modo-teste")]
pub fn envelhecer_desafios_de_teste(ms: u64) {
    ADIANTO_DE_TESTE.fetch_add(ms, core::sync::atomic::Ordering::SeqCst);
}

/// Descarta todos os desafios pendentes, de todas as sessões. Uma
/// revogação de administrador chama: os desafios não são de uma chave —
/// qualquer um pendente podia estar com a credencial revogada, ou com uma
/// operação de quórum calculada sobre o grupo de antes. Quem estava no
/// meio pede outro, e calcula sobre o estado novo. Devolve quantos eram.
pub fn descartar_desafios() -> usize {
    let descartados = crate::arch::sem_interrupcoes(|| core::mem::take(&mut *DESAFIOS.lock()));
    descartados.len()
}

/// Destrava o registro à força, para uso exclusivo do caminho de falha fatal.
///
/// # Safety
///
/// Só pode ser chamada quando o kernel já está em falha irrecuperável e não
/// há outro núcleo em execução. Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe {
        IDENTIDADE.force_unlock();
        DESAFIOS.force_unlock();
    }
}
