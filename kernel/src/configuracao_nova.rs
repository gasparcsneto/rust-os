//! A configuração nova pelo quórum `system.update` (R13-I4, I5.2: a (b1)
//! da configuração e a atualização conjunta): a encenação, a conferência
//! sobre o efetivo `f(M_a, C_c, J)` e as três ações — `configure`,
//! `confirm-configuration` e o `cancel` da configuração —, e o pedido
//! conjunto (a instalação com `configuration`).
//!
//! # O caminho
//!
//! 1. **Encenar** (`configuration.stage`, um comando de agente pelo Gate,
//!    com `system.update` e sem quórum): os bytes de um arquivo de
//!    `/etc/duke`, ou a ausência dele, ficam **só em memória** —
//!    [`encenar`]. Nada vai ao journal, nada se concede: é o rascunho do que
//!    o quórum vai aprovar pelo resumo.
//! 2. **Aprovar** (`{"action":"configure","configuration":"<C_c>"}`, pelo
//!    quórum): o kernel calcula `C_c` da instantânea medida deste boot com o
//!    encenado por cima — pelos resumos de cada arquivo, sem reler o disco e
//!    sem os segredos já tomados (A6, A7, [`crate::configuracao::vista_com`])
//!    —, confere que é o `C_c` assinado, roda a conferência ([`conferir`]) e
//!    só então anota o `C_c` no estado da atualização do registro da
//!    operação. A área sela o produto `{M_a, M_c?} × {C_a, C_c}` pelo
//!    crescimento (G1–G2), como a instalação de uma versão.
//! 3. **Escrever a raiz**: o kernel não grava a partição de dados. O
//!    operador escreve os mesmos bytes, fora do sistema (`cargo xtask
//!    configuracao escrever`), e reinicia. Só os bytes **exatos** que o
//!    quórum aprovou abrem o selo.
//! 4. **Confirmar** (`{"action":"confirm-configuration","configuration":"<C_c>"}`),
//!    outra execução do quórum, só num boot cuja `C` medida é o `C_c` —
//!    condição da operação, e não decisão de autoridade pela raiz —, com a
//!    conferência refeita sobre o efetivo de agora. `C_a := C_c`, e o
//!    conjunto vivo encolhe pelo avanço da geração (A1–A6).
//! 5. **Cancelar** (`{"action":"cancel","configuration":"<C_c>"}`): o `C_c`
//!    sai, e o conjunto vivo encolhe. Num boot sob a `C_c`, o avanço revoga a
//!    medição dele (A4 (c)): a máquina reinicia, e o boot seguinte, ainda
//!    com a raiz em `C_c`, não abre nada até o operador escrever `C_a`.
//!
//! # A conferência não decide autoridade
//!
//! Quem decide é o quórum, pelo Gate e pela Policy, antes de tudo isto. A
//! conferência recusa um pedido que **não teria o efeito aprovado** — um
//! arquivo que não se interpreta, uma mudança que o journal desfaria — ou
//! que trancaria a governança da máquina — a política sem a linha do
//! quórum, um grupo sem o N, um registro de atualização que não confere as
//! versões do conjunto vivo. Os interpretadores são os do boot, os mesmos
//! (nenhum segundo interpretador); a sobreposição do journal é a citação
//! das entradas que o replay reaplica ([`crate::persistencia::Sobreposicao`]).
//!
//! # As configurações aprovadas no journal só servem para selar
//!
//! O `C_a`/`C_c` do estado da atualização ([`crate::slots::Configuracoes`])
//! diz para que medições a área sela. Nenhum caminho aceita ou recusa uma
//! configuração comparando a raiz com eles — a única comparação é a da
//! confirmação, que aceita a **operação** só no boot que roda sob a `C_c`,
//! como a confirmação da versão só roda na tentativa dela.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use atualizacao::cadeia_tcg::{ErroDaPrevisao, Variavel};
use atualizacao::estado::Estado;
use politica::{Codigo, Permissao};
use sigilo::zeroize::Zeroize;

use crate::configuracao::{Arquivo, Troca};
use crate::registro_tcg::Declarado;
use crate::slots::{Configuracoes, Plataforma, Plataformas};
use crate::trava::Mutex;

/// Uma falha: o código e o motivo, como as das operações de atualização.
pub type Falha = (Codigo, String);

fn falha(codigo: Codigo, motivo: impl Into<String>) -> Falha {
    (codigo, motivo.into())
}

/// O caminho que nunca se encena: a chave do Duke em arquivo. Trocar a
/// origem da identidade por um arquivo seria migrá-la (o desenho, §1.2).
const CHAVE_EM_ARQUIVO: Arquivo = Arquivo::Chave;

/// O maior número de arquivos encenados de uma vez: o das entradas medidas.
const MAIS_ENCENADOS: usize = atualizacao::configuracao::MAIOR_NUMERO_DE_ENTRADAS;

// ---------------------------------------------------------------------------
// A encenação
// ---------------------------------------------------------------------------

/// Um arquivo encenado: o caminho relativo a `/etc/duke` e os bytes, ou
/// `None` para ausente. Zerado ao sair: o registro de pessoas é segredo.
struct Encenado {
    caminho: String,
    bytes: Option<Vec<u8>>,
}

impl Drop for Encenado {
    fn drop(&mut self) {
        if let Some(b) = self.bytes.as_mut() {
            b.zeroize();
        }
    }
}

static ENCENADOS: Mutex<Vec<Encenado>> = Mutex::new(Vec::new());

/// Solta a trava deste módulo, para a falha fatal — ver `traps::fatal`.
///
/// # Safety
///
/// Só no caminho da falha fatal, com os outros núcleos parados: quem tinha
/// a trava não volta a usá-la.
pub unsafe fn destravar() {
    unsafe {
        ENCENADOS.force_unlock();
    }
}

/// Se um caminho pode ser encenado: um caminho da forma (os nomes não
/// vazios, sem `.` nem `..`, até a profundidade e o tamanho medidos), fora
/// das exceções (`rede`, `imagem`) — o que não se mede não se aprova — e
/// nunca a chave em arquivo (A4 da revisão da C-2: a origem da identidade
/// não se troca), nem nada abaixo dela: um caminho abaixo faria de
/// `privado/chave` um diretório, que a lista da instantânea traz — e o boot
/// decide a chave em arquivo pela presença na lista
/// ([`crate::configuracao::presenca`]): presente, a compilação de produção
/// recusa a identidade em todo boot sob a configuração (a revisão
/// adversarial do lote da troca; o pedido conjunto aceita um caminho sem
/// leitor).
pub(crate) fn caminho_encenavel(caminho: &str) -> Result<(), Falha> {
    if !atualizacao::configuracao::caminho_aceito(caminho.as_bytes()) {
        return Err(falha(
            Codigo::InvalidArgument,
            "o caminho nao e um caminho da configuracao medida: relativo, sem barra no comeco ou no fim, sem . nem .., ate 4 niveis",
        ));
    }
    if atualizacao::configuracao::e_excecao(caminho.as_bytes()) {
        return Err(falha(
            Codigo::InvalidArgument,
            "o caminho e de uma excecao da medida (rede, imagem): nao se aprova pelo quorum",
        ));
    }
    let chave = CHAVE_EM_ARQUIVO.relativo();
    if caminho == chave {
        return Err(falha(
            Codigo::DenyPolicy,
            "a chave do Duke em arquivo nunca se encena: trocar a origem da identidade seria migra-la",
        ));
    }
    if caminho
        .strip_prefix(chave)
        .is_some_and(|resto| resto.starts_with('/'))
    {
        return Err(falha(
            Codigo::DenyPolicy,
            "nada se encena abaixo da chave do Duke em arquivo: privado/chave presente na raiz e a recusa da identidade em todo boot",
        ));
    }
    Ok(())
}

/// `configuration.stage`: encena `bytes` em `caminho` — ou a ausência dele,
/// com `None` —, só em memória. Recusado sem a autoridade de mudar a
/// atualização (os slots, a persistência, o journal com o estado), com uma
/// versão nova ou uma configuração armadas, e nos caminhos que não se
/// encenam ([`caminho_encenavel`]). Devolve quantos arquivos estão
/// encenados.
pub fn encenar(caminho: &str, bytes: Option<&[u8]>) -> Result<usize, Falha> {
    caminho_encenavel(caminho)?;
    let e = crate::slots::exigir_para_mudar()?;
    sem_nada_armado(&e)?;
    crate::arch::sem_interrupcoes(|| {
        let mut v = ENCENADOS.lock();
        let novo = Encenado {
            caminho: caminho.to_string(),
            bytes: bytes.map(<[u8]>::to_vec),
        };
        match v.iter().position(|x| x.caminho == caminho) {
            Some(i) => v[i] = novo,
            None => {
                if v.len() >= MAIS_ENCENADOS {
                    return Err(falha(
                        Codigo::InvalidArgument,
                        "arquivos encenados demais: descarte com clear e encene de novo",
                    ));
                }
                v.push(novo);
            }
        }
        Ok(v.len())
    })
}

/// `{"clear": true}`: descarta o encenado.
pub fn descartar() {
    let velhos = crate::arch::sem_interrupcoes(|| core::mem::take(&mut *ENCENADOS.lock()));
    drop(velhos);
}

/// Nenhuma versão nova armada e nenhuma configuração candidata: a
/// encenação e o `configure` sozinho pedem as duas coisas.
fn sem_nada_armado(e: &Estado) -> Result<(), Falha> {
    if let Some(c) = e.candidato {
        return Err(falha(
            Codigo::Conflict,
            format!(
                "ha uma versao nova armada no slot {}: confirme-a ou cancele-a antes, ou peca a atualizacao conjunta",
                c.slot.nome()
            ),
        ));
    }
    if crate::slots::configuracoes_do_journal().is_some_and(|c| c.candidata.is_some()) {
        return Err(falha(
            Codigo::Conflict,
            "ha uma configuracao nova armada: confirme-a ou cancele-a antes",
        ));
    }
    Ok(())
}

/// As trocas encenadas, com o tamanho e o resumo de cada arquivo: o que a
/// forma canônica usa (A7).
fn trocas(encenados: &[Encenado]) -> Vec<Troca<'_>> {
    encenados
        .iter()
        .map(|e| Troca {
            caminho: &e.caminho,
            arquivo: e.bytes.as_ref().map(|b| {
                (
                    b.len() as u32,
                    atualizacao::configuracao::resumo_do_arquivo(b),
                )
            }),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// A conferência sobre o efetivo
// ---------------------------------------------------------------------------

/// O que se confere, e contra o quê.
pub(crate) enum Modo {
    /// O `configure` — ou o pedido conjunto, com `conjunto` —: o encenado
    /// por cima da instantânea deste boot (a `C_a`), contra todo o journal.
    Configurar { conjunto: bool },
    /// A confirmação: a instantânea deste boot, que é a `C_c`, contra o
    /// journal **depois** do registro do `configure` (`depois_de`, a
    /// posição dele — ver [`crate::persistencia::Sobreposicao`]).
    Confirmar { depois_de: Option<u64> },
}

/// A configuração conferida: o `C` dela e as trocas que de fato mudam a
/// instantânea — o caminho e, presente, o tamanho e o resumo.
pub(crate) struct Conferida {
    pub(crate) c: [u8; 32],
    pub(crate) trocadas: Vec<crate::configuracao::Trocada>,
    /// Os bytes de `plataforma/iniciador` da mesma cópia do encenado, se o
    /// pedido o troca: a previsão do PCR 4 usa o que se conferiu, e não uma
    /// encenação de depois.
    pub(crate) iniciador: Option<Vec<u8>>,
    /// As variáveis do Secure Boot que o pedido declara de novo — presentes
    /// e trocadas —, com os bytes da mesma cópia do encenado: a previsão do
    /// PCR 7 (a I6.4).
    pub(crate) variaveis: Vec<(Variavel, Vec<u8>)>,
    /// As variáveis que a configuração alvo declara sem trocá-las — as da
    /// `C_a` —, com os bytes medidos deste boot: a linha de base do PCR 7,
    /// conferida quando ele se prevê (o adversário da I6.4). Só no
    /// `configure`.
    pub(crate) herdadas: Vec<(Variavel, Vec<u8>)>,
}

/// Os bytes que vão vigorar para `arquivo`: os encenados, se o pedido o
/// troca (`Some(None)` é ausente); senão, os medidos deste boot.
fn os_que_vigoram(encenados: &[Encenado], arquivo: Arquivo) -> Option<Option<Vec<u8>>> {
    encenados
        .iter()
        .find(|e| e.caminho == arquivo.relativo())
        .map(|e| e.bytes.clone())
}

/// Os bytes medidos deste boot de um arquivo que não é segredo, ou `None`
/// se ausente — um erro de leitura é ausente para o leitor, e o estado 2 a
/// conferência já recusou antes.
fn medidos(arquivo: Arquivo) -> Option<Vec<u8>> {
    crate::configuracao::bytes(arquivo).ok()
}

/// O texto de um arquivo, ou a recusa: nada cai num padrão em silêncio.
fn texto(arquivo: Arquivo, b: &[u8]) -> Result<&str, Falha> {
    core::str::from_utf8(b).map_err(|_| {
        falha(
            Codigo::DenyPolicy,
            format!("{} nao e texto", arquivo.relativo()),
        )
    })
}

/// A recusa de uma linha que o interpretador da versão ativa pula.
fn linha_que_nao_se_le(arquivo: Arquivo, linha: usize, motivo: &str) -> Falha {
    falha(
        Codigo::DenyPolicy,
        format!(
            "{}:{}: {}; o arquivo nao se interpreta inteiro, e nada cai num padrao em silencio",
            arquivo.relativo(),
            linha,
            motivo
        ),
    )
}

/// As entradas de um arquivo de chaves (os agentes, os administradores), por
/// inteiro: o interpretador do boot ([`crate::identidade::interpretar_chaves`]),
/// e uma linha que ele pularia é a recusa.
fn chaves_inteiras(
    arquivo: Arquivo,
    b: &[u8],
    administradores: bool,
) -> Result<Vec<crate::identidade::EntradaDeChave>, Falha> {
    let lidas = crate::identidade::interpretar_chaves(texto(arquivo, b)?, administradores);
    if let Some((linha, motivo)) = lidas.puladas.first() {
        return Err(linha_que_nao_se_le(arquivo, *linha, motivo));
    }
    Ok(lidas.entradas)
}

/// As pessoas de um registro, por inteiro, com o resumo da linha de cada
/// uma ([`crate::pessoas::interpretar`]).
fn pessoas_inteiras(b: &[u8]) -> Result<Vec<crate::pessoas::Resumida>, Falha> {
    let lidas = crate::pessoas::interpretar(texto(Arquivo::Pessoas, b)?);
    if let Some((linha, motivo)) = lidas.1.first() {
        return Err(linha_que_nao_se_le(Arquivo::Pessoas, *linha, motivo));
    }
    Ok(lidas.0)
}

/// Confere que cada arquivo trocado se interpreta inteiro pelos
/// interpretadores da versão ativa — os do boot —, e devolve os
/// administradores e a política que vão vigorar pelos arquivos (antes do
/// journal).
fn interpretar_os_trocados(encenados: &[Encenado]) -> Result<(), Falha> {
    for e in encenados {
        let Some(b) = e.bytes.as_deref() else {
            continue;
        };
        let Some(arquivo) = Arquivo::do_relativo(&e.caminho) else {
            continue;
        };
        match arquivo {
            Arquivo::Atualizacao => {
                for (i, linha) in texto(arquivo, b)?.lines().enumerate() {
                    if let Err(m) = sigilo::registro::ler_linha_de_atualizacao(linha) {
                        return Err(linha_que_nao_se_le(arquivo, i + 1, m.motivo()));
                    }
                }
            }
            Arquivo::Administradores => drop(chaves_inteiras(arquivo, b, true)?),
            Arquivo::Agentes => drop(chaves_inteiras(arquivo, b, false)?),
            Arquivo::Editores => {
                let lidos = crate::identidade::interpretar_editores(texto(arquivo, b)?);
                if let Some((linha, motivo)) = lidos.1.first() {
                    return Err(linha_que_nao_se_le(arquivo, *linha, motivo));
                }
            }
            Arquivo::Dominios => {
                sigilo::chaves::Dominios::ler(texto(arquivo, b)?).map_err(|m| {
                    falha(Codigo::DenyPolicy, format!("{}: {}", arquivo.relativo(), m))
                })?;
            }
            Arquivo::Tempo => {
                hora::registro::Registro::ler(texto(arquivo, b)?).map_err(|m| {
                    falha(Codigo::DenyPolicy, format!("{}: {}", arquivo.relativo(), m))
                })?;
            }
            // A política se interpreta com os administradores que vão
            // vigorar, adiante ([`governanca`]).
            Arquivo::Politica => {}
            Arquivo::Pessoas => drop(pessoas_inteiras(b)?),
            Arquivo::Chave => {
                return Err(falha(
                    Codigo::DenyPolicy,
                    "a chave do Duke em arquivo nunca se aprova",
                ));
            }
            // O Authenticode do iniciador aprovado: a grafia única do
            // `cargo xtask plataforma` — 64 dígitos hexadecimais minúsculos e
            // uma quebra de linha —, a mesma que o nascimento lê
            // ([`crate::boot_medido::ler_o_declarado`]). A previsão do PCR 4
            // da troca é a C-3 (p) ([`plataformas_previstas`]).
            Arquivo::Iniciador => {
                if !matches!(crate::boot_medido::ler_o_declarado(b), Declarado::Lido(_)) {
                    return Err(falha(
                        Codigo::DenyPolicy,
                        format!(
                            "{}: {}",
                            arquivo.relativo(),
                            crate::registro_tcg::INICIADOR_DECLARADO_ILEGIVEL
                        ),
                    ));
                }
            }
            // As variáveis do Secure Boot declaradas: os bytes exatos, como o
            // firmware as guarda e mede — qualquer forma. O que se confere é a
            // previsão do PCR 7 delas (a C-3 (p), [`plataformas_previstas`]):
            // uma que o firmware não aceite só deixa a `C_c` sem abrir.
            Arquivo::VariavelPk
            | Arquivo::VariavelKek
            | Arquivo::VariavelDb
            | Arquivo::VariavelDbx => {}
        }
    }
    Ok(())
}

/// Um administrador do grupo que vai vigorar: a chave e o papel.
type Membro = ([u8; 32], Option<String>);

/// Um par do conjunto vivo, `(M, C)`, como o pedido conjunto o assina.
pub(crate) type Par = ([u8; 32], [u8; 32]);

/// O que o journal sobrepõe e o pedido muda (a tabela da §1.5): recusado,
/// com o motivo — a mudança não vigoraria.
fn contra_o_journal(
    encenados: &[Encenado],
    j: &crate::persistencia::Sobreposicao,
) -> Result<(), Falha> {
    // A política inteira: com uma `POLITICA` no journal, a do arquivo não
    // vigora (a (b1), A5).
    if let Some(e) = encenados
        .iter()
        .find(|e| e.caminho == Arquivo::Politica.relativo())
        && j.politica.is_some()
        && e.bytes != medidos(Arquivo::Politica)
    {
        return Err(falha(
            Codigo::DenyPolicy,
            "a politica em vigor e a do journal: mude-a pelo policy.write, e nao pela configuracao",
        ));
    }
    // Os agentes: a entrada cuja chave ou nome o journal cita não muda,
    // não entra e não sai.
    if let Some(novo) = os_que_vigoram(encenados, Arquivo::Agentes) {
        let novo = novo.unwrap_or_default();
        let antes = medidos(Arquivo::Agentes)
            .map(|b| {
                crate::identidade::interpretar_chaves(core::str::from_utf8(&b).unwrap_or(""), false)
                    .entradas
            })
            .unwrap_or_default();
        let depois = chaves_inteiras(Arquivo::Agentes, &novo, false)?;
        let citada = |e: &crate::identidade::EntradaDeChave| j.cita_o_agente(&e.0, &e.1, None);
        let a: Vec<_> = antes.iter().filter(|e| citada(e)).collect();
        let d: Vec<_> = depois.iter().filter(|e| citada(e)).collect();
        if a.len() != d.len() || a.iter().any(|x| !d.contains(x)) {
            return Err(falha(
                Codigo::DenyPolicy,
                "uma entrada de agente que o journal cita muda: ela segue pelo registro, pela revogacao ou pelo policy.assign",
            ));
        }
    }
    // Os administradores: uma chave com lápide não entra (o R1 vence).
    if let Some(Some(novo)) = os_que_vigoram(encenados, Arquivo::Administradores) {
        let antes: Vec<[u8; 32]> = medidos(Arquivo::Administradores)
            .map(|b| {
                crate::identidade::interpretar_chaves(core::str::from_utf8(&b).unwrap_or(""), true)
                    .entradas
                    .into_iter()
                    .map(|e| e.0)
                    .collect()
            })
            .unwrap_or_default();
        for e in chaves_inteiras(Arquivo::Administradores, &novo, true)? {
            if j.lapides.contains(&e.0) && !antes.contains(&e.0) {
                return Err(falha(
                    Codigo::DenyPolicy,
                    format!(
                        "o administrador {} tem lapide no journal: a chave fica revogada, e nao entra de novo",
                        e.1
                    ),
                ));
            }
        }
    }
    // As pessoas: a entrada cujo id ou nome o journal cita não muda.
    if let Some(novo) = os_que_vigoram(encenados, Arquivo::Pessoas) {
        let antes = crate::pessoas::resumidas_do_arquivo();
        // A cópia do registro de pessoas encenado se zera, como o encenado
        // (a revisão adversarial da I5.2, B-2).
        let depois = match novo {
            Some(mut b) => {
                let lidas = pessoas_inteiras(&b);
                b.zeroize();
                lidas?
            }
            None => Vec::new(),
        };
        let citada = |p: &crate::pessoas::Resumida| j.cita_a_pessoa(&p.id, &p.nome, None);
        let a: Vec<_> = antes.iter().filter(|p| citada(p)).collect();
        let d: Vec<_> = depois.iter().filter(|p| citada(p)).collect();
        if a.len() != d.len() || a.iter().any(|x| !d.contains(x)) {
            return Err(falha(
                Codigo::DenyPolicy,
                "uma pessoa que o journal cita muda: ela segue pelo caminho de hoje (o registro, a rotacao, a revogacao)",
            ));
        }
    }
    Ok(())
}

/// A confirmação: o journal **depois** do `configure` (a posição
/// `depois_de`) que cita o que a `C_c` traz desfaz, ou pode desfazer, uma
/// mudança aprovada — a recusa, com o motivo; o operador cancela ou
/// configura de novo. A conta é conservadora: a instantânea da `C_a` não
/// está mais neste boot, e uma citação nova do que a `C_c` traz recusa sem
/// saber se a mudança aprovada a tocava.
///
/// `j` é a sobreposição **do replay** deste boot
/// ([`crate::persistencia::sobreposicao_do_replay`]), e não a de agora (a
/// revisão adversarial do lote da troca, M-1): a confirmação só roda num
/// boot sob a `C_c`, e o que ele mesmo citou — a troca da própria senha de
/// uma pessoa da `C_c`, um `policy.write` — parte do efetivo `f(M, C_c, J)`
/// e não desfaz nenhuma mudança aprovada; contado, trancaria a confirmação
/// para sempre. O que um boot da `C_a` citou depois do `configure` está na
/// fotografia, mesmo que um boot sob a `C_c` o tenha citado de novo: a
/// posição só cresce, e continua depois do `configure`. Um boot anterior
/// sob a `C_c` também está nela: a conta é conservadora, e a recusa pede
/// confirmar logo no primeiro boot sob a `C_c`.
///
/// A compactação depois do `configure` guarda a ordem (a C-COMPACTA-ORDEM):
/// a base leva o estado no lugar do registro dele, marcado
/// ([`crate::persistencia::MOTIVO_NA_ORDEM`]), e a conta é a mesma. Mas a
/// base sem a marca — de uma versão de antes, ou que não achou o registro —
/// recusa sempre (a revisão adversarial da I5.2, M-1): na leitura dela, o
/// que o journal citou entre o `configure` e a compactação fica na posição
/// do `configure` ou antes, e "depois" não se sabe mais
/// ([`crate::persistencia::Sobreposicao`]). O operador cancela e configura
/// de novo: o `configure` novo confere todo o journal, a base inteira. A
/// marca vale na fotografia e na de agora (`na_base_agora`).
fn contra_o_journal_depois(
    j: &crate::persistencia::Sobreposicao,
    depois_de: Option<u64>,
    na_base_agora: bool,
) -> Result<(), Falha> {
    let Some(p) = depois_de else {
        return Ok(());
    };
    if j.configure_na_base || na_base_agora {
        return Err(falha(
            Codigo::DenyPolicy,
            "o journal foi compactado depois do configure, e a ordem do que ele citou depois se perdeu: cancele e configure de novo",
        ));
    }
    if j.politica.is_some_and(|q| q > p) {
        return Err(falha(
            Codigo::DenyPolicy,
            "o journal gravou uma politica depois do configure: ela vigora por cima da aprovada; cancele, ou configure de novo",
        ));
    }
    if let Some(b) = medidos(Arquivo::Agentes) {
        let agentes =
            crate::identidade::interpretar_chaves(core::str::from_utf8(&b).unwrap_or(""), false)
                .entradas;
        if agentes.iter().any(|e| j.cita_o_agente(&e.0, &e.1, Some(p))) {
            return Err(falha(
                Codigo::DenyPolicy,
                "o journal mudou depois do configure um agente que a configuracao nova traz; cancele, ou configure de novo",
            ));
        }
    }
    let do_arquivo = crate::pessoas::resumidas_do_arquivo();
    if do_arquivo
        .iter()
        .any(|q| j.cita_a_pessoa(&q.id, &q.nome, Some(p)))
    {
        return Err(falha(
            Codigo::DenyPolicy,
            "o journal mudou depois do configure uma pessoa que a configuracao nova traz; cancele, ou configure de novo",
        ));
    }
    // A pessoa de um arquivo que a `C_c` não tem e que o journal citou pela
    // primeira vez depois do `configure`, ativa neste boot: a que a `C_c`
    // tirou e que o journal trouxe de volta — a troca da própria senha num
    // boot da `C_a` grava a linha inteira dela, e o replay a repõe por cima
    // do arquivo (a revisão adversarial das correções do lote da troca).
    // Tirada, ela nunca foi citada antes do `configure`: ele teria recusado.
    // A citada antes, e a que o journal registrou — só dele, que nenhum
    // arquivo traz —, não contam.
    if j.pessoas_citadas_primeiro_depois(p).any(|id| {
        !j.pessoas_registradas.contains(&id)
            && !do_arquivo.iter().any(|q| q.id.0 == id)
            && crate::pessoas::papel_ativo(sigilo::pessoas::IdPessoa(id)).is_some()
    }) {
        return Err(falha(
            Codigo::DenyPolicy,
            "o journal trouxe depois do configure uma pessoa ativa que a configuracao nova nao tem: ela ficaria por cima da aprovada; cancele, ou configure de novo",
        ));
    }
    Ok(())
}

/// A governança que vai vigorar (A5, o cenário A): a política — a do
/// journal, quando há uma `POLITICA` nele; senão, a dos arquivos —, a linha
/// `quorum system.update`, o N do grupo que vai vigorar, e `system.update`
/// enumerada para pelo menos M dos administradores ativos dele. Isso impede
/// o quórum de trancar a governança da máquina.
fn governanca(
    encenados: &[Encenado],
    j: &crate::persistencia::Sobreposicao,
    modo: &Modo,
) -> Result<(), Falha> {
    // O grupo que vai vigorar: os administradores dos arquivos, com as
    // lápides do journal; na confirmação, o deste boot.
    let (grupo, papeis): (Vec<Membro>, Vec<String>) = match modo {
        Modo::Confirmar { .. } => {
            let g = crate::identidade::grupo_de_administradores();
            (
                g.iter().map(|a| (a.chave, a.papel.clone())).collect(),
                crate::identidade::papeis_dos_administradores(),
            )
        }
        Modo::Configurar { .. } => {
            let entradas = match os_que_vigoram(encenados, Arquivo::Administradores) {
                Some(Some(b)) => chaves_inteiras(Arquivo::Administradores, &b, true)?,
                Some(None) => Vec::new(),
                None => medidos(Arquivo::Administradores)
                    .map(|b| {
                        crate::identidade::interpretar_chaves(
                            core::str::from_utf8(&b).unwrap_or(""),
                            true,
                        )
                        .entradas
                    })
                    .unwrap_or_default(),
            };
            let mut papeis: Vec<String> = entradas.iter().filter_map(|e| e.2.clone()).collect();
            papeis.sort();
            papeis.dedup();
            (entradas.into_iter().map(|e| (e.0, e.2)).collect(), papeis)
        }
    };
    // A política que vai vigorar.
    let politica = match modo {
        Modo::Confirmar { .. } => crate::autorizacao::com_politica(|p| p.clone()),
        Modo::Configurar { .. } if j.politica.is_some() => {
            crate::autorizacao::com_politica(|p| p.clone())
        }
        Modo::Configurar { .. } => {
            let bytes = match os_que_vigoram(encenados, Arquivo::Politica) {
                Some(b) => b,
                None => medidos(Arquivo::Politica),
            };
            let Some(bytes) = bytes else {
                return Err(falha(
                    Codigo::DenyPolicy,
                    "sem o arquivo da politica, vigora a de emergencia, que nao tem o quorum system.update",
                ));
            };
            crate::autorizacao::politica_que_vigora_com(&bytes, &papeis).map_err(|m| {
                falha(
                    Codigo::DenyPolicy,
                    format!("a politica que vai vigorar nao vale: {m}"),
                )
            })?
        }
    };
    // As invariantes que nenhuma imagem desliga — o alcance aos
    // administradores e os tetos —, com os papéis do grupo que vai vigorar.
    // A política do arquivo já passou por elas acima; a do journal, o boot a
    // repõe sem conferir nada, e o grupo novo pode dar a um administrador o
    // papel da serial ou um papel que outro alcança (a revisão adversarial
    // da I5.2, M-2).
    crate::autorizacao::conferir_diante_dos_administradores(&politica, &papeis).map_err(|m| {
        falha(
            Codigo::DenyPolicy,
            format!("a politica que vai vigorar nao vale com o grupo que vai vigorar: {m}"),
        )
    })?;
    let Some(q) = politica.quorum("system.update") else {
        return Err(falha(
            Codigo::DenyPolicy,
            "a politica que vai vigorar nao tem a linha quorum system.update: o quorum trancaria a governanca",
        ));
    };
    if grupo.len() != usize::from(q.n) {
        return Err(falha(
            Codigo::DenyPolicy,
            format!(
                "o grupo de administradores que vai vigorar tem {} e a politica que vai vigorar diz N = {}{}",
                grupo.len(),
                q.n,
                if j.politica.is_some() {
                    " (a do journal: com uma politica nele, o tamanho do grupo fica fixo)"
                } else {
                    ""
                }
            ),
        ));
    }
    let podem = grupo
        .iter()
        .filter(|(chave, _)| !j.lapides.contains(chave))
        .filter(|(_, papel)| {
            politica
                .decidir(papel.as_deref(), Permissao::SystemUpdate, None)
                .permite()
        })
        .count();
    if podem < usize::from(q.m) {
        return Err(falha(
            Codigo::DenyPolicy,
            format!(
                "a politica que vai vigorar da system.update a {} administradores ativos, e o quorum pede {}",
                podem, q.m
            ),
        ));
    }
    Ok(())
}

/// O registro de atualização que vai vigorar confere toda versão do
/// conjunto vivo (A9): `assinantes` são as chaves que assinaram o `M_a` e,
/// com uma candidata, o `M_c`.
fn o_registro_confere(encenados: &[Encenado], assinantes: &[[u8; 32]]) -> Result<(), Falha> {
    let bytes = match os_que_vigoram(encenados, Arquivo::Atualizacao) {
        Some(b) => b,
        None => medidos(Arquivo::Atualizacao),
    }
    .unwrap_or_default();
    let texto = texto(Arquivo::Atualizacao, &bytes)?;
    for publica in assinantes {
        match sigilo::registro::chave_de_atualizacao(texto, publica) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(falha(
                    Codigo::DenyPolicy,
                    format!(
                        "o registro de atualizacao que vai vigorar nao tem a chave {} que assinou uma versao do conjunto vivo (A9)",
                        crate::identidade::impressao(publica)
                    ),
                ));
            }
            Err((linha, m)) => {
                return Err(linha_que_nao_se_le(Arquivo::Atualizacao, linha, m.motivo()));
            }
        }
    }
    Ok(())
}

/// A conferência sobre o efetivo `f(M_a, C_c, J)` (o desenho, §3.2 e
/// §1.5), com o encenado de agora: o `C` da instantânea com ele por cima, o
/// estado 2 (A11), o caminho sem leitor fora do pedido conjunto, cada
/// arquivo trocado interpretado inteiro, a sobreposição do journal, a
/// governança e o registro de atualização (A9). `assinantes`: as chaves das
/// versões do conjunto vivo.
pub(crate) fn conferir(modo: Modo, assinantes: &[[u8; 32]]) -> Result<Conferida, Falha> {
    let j = crate::persistencia::sobreposicao();
    // Uma cópia, para não conferir com a trava na mão; zerada ao sair.
    let copia = match modo {
        Modo::Configurar { .. } => copiar_o_encenado(),
        Modo::Confirmar { .. } => Vec::new(),
    };
    conferir_com(&modo, &copia, &j, assinantes)
}

/// Uma cópia do encenado de agora.
fn copiar_o_encenado() -> Vec<Encenado> {
    crate::arch::sem_interrupcoes(|| {
        ENCENADOS
            .lock()
            .iter()
            .map(|e| Encenado {
                caminho: e.caminho.clone(),
                bytes: e.bytes.clone(),
            })
            .collect()
    })
}

fn conferir_com(
    modo: &Modo,
    encenados: &[Encenado],
    j: &crate::persistencia::Sobreposicao,
    assinantes: &[[u8; 32]],
) -> Result<Conferida, Falha> {
    if let Modo::Configurar { .. } = modo
        && encenados.is_empty()
    {
        return Err(falha(
            Codigo::InvalidArgument,
            "nada encenado: encene a configuracao nova com configuration.stage antes",
        ));
    }
    for e in encenados {
        caminho_encenavel(&e.caminho)?;
    }
    let vista = crate::configuracao::vista_com(&trocas(encenados))
        .map_err(|m| falha(Codigo::InvalidArgument, m))?;
    // Nenhum selo para uma `C` com estado 2 (A11).
    if let Some(onde) = &vista.ilegivel {
        return Err(falha(
            Codigo::DenyPolicy,
            format!(
                "a configuracao alvo tem um estado 2 (ilegivel) em {onde}: nada se sela para ela; conserte o disco"
            ),
        ));
    }
    if let Modo::Configurar { .. } = modo {
        plataforma_conhecida(&vista.trocadas)?;
    }
    // Um caminho que esta versão não lê entra só no pedido conjunto: quem o
    // interpreta, na confirmação, é a versão nova.
    if let Modo::Configurar { conjunto: false } = modo
        && let Some((c, _)) = vista
            .trocadas
            .iter()
            .find(|(c, _)| Arquivo::do_relativo(c).is_none())
    {
        return Err(falha(
            Codigo::DenyPolicy,
            format!(
                "{c} nao tem leitor nesta versao: so entra no pedido conjunto, com a versao que o le"
            ),
        ));
    }
    if let Modo::Configurar { .. } = modo
        && vista.trocadas.is_empty()
    {
        return Err(falha(
            Codigo::InvalidArgument,
            "o encenado nao muda nada: a configuracao nova e a de agora",
        ));
    }
    interpretar_os_trocados(encenados)?;
    match modo {
        Modo::Configurar { .. } => contra_o_journal(encenados, j)?,
        Modo::Confirmar { depois_de } => {
            interpretar_os_medidos()?;
            // Contra o que o replay deste boot citou, e não contra o de
            // agora: este boot roda sob a `C_c`, e o que ele citou não
            // desfaz nada (a revisão adversarial do lote da troca, M-1). Sem
            // a fotografia, a de agora — que é mais.
            let do_replay = crate::persistencia::sobreposicao_do_replay();
            contra_o_journal_depois(
                do_replay.as_ref().unwrap_or(j),
                *depois_de,
                j.configure_na_base,
            )?
        }
    }
    governanca(encenados, j, modo)?;
    o_registro_confere(encenados, assinantes)?;
    let iniciador = os_que_vigoram(encenados, Arquivo::Iniciador).flatten();
    let variaveis = Arquivo::TODOS
        .into_iter()
        .filter_map(|a| {
            let v = a.variavel()?;
            let trocada = vista
                .trocadas
                .iter()
                .any(|(c, arquivo)| c == a.relativo() && arquivo.is_some());
            if !trocada {
                return None;
            }
            os_que_vigoram(encenados, a).flatten().map(|b| (v, b))
        })
        .collect();
    // As declaradas que o pedido não troca: as medidas deste boot — a `C_a`,
    // sob a qual o `configure` roda.
    let herdadas = match modo {
        Modo::Configurar { .. } => Arquivo::TODOS
            .into_iter()
            .filter_map(|a| {
                let v = a.variavel()?;
                if vista.trocadas.iter().any(|(c, _)| c == a.relativo()) {
                    return None;
                }
                medidos(a).map(|b| (v, b))
            })
            .collect(),
        Modo::Confirmar { .. } => Vec::new(),
    };
    Ok(Conferida {
        c: vista.c,
        trocadas: vista.trocadas,
        iniciador,
        variaveis,
        herdadas,
    })
}

/// Onde mora a plataforma aprovada na configuração medida (a C-3 (p)).
const DIRETORIO_DA_PLATAFORMA: &str = "plataforma";

/// Onde moram as variáveis declaradas, em `plataforma/` (a I6.4).
const DIRETORIO_DAS_VARIAVEIS: &str = "plataforma/variaveis";

/// Se `caminho` é `dir` ou está abaixo dele.
fn em(caminho: &str, dir: &str) -> bool {
    caminho == dir
        || caminho
            .strip_prefix(dir)
            .is_some_and(|r| r.starts_with('/'))
}

/// Em `plataforma/`, só se troca o que a (p) prevê: `plataforma/iniciador`
/// (o PCR 4, a I6.3), e nunca para ausente — a plataforma aprovada declara
/// sempre o iniciador, e sem a linha de base declarada nenhuma troca se
/// prevê —; e `plataforma/variaveis/<PK|KEK|db|dbx>` (o PCR 7, a I6.4), cuja
/// remoção só tira a declaração: a variável omitida fica como a de agora
/// (o desenho, §3.1). O `SecureBoot` declarado é a recusa da C-c (mudá-lo
/// muda as autoridades, que não se preveem); outra variável é desconhecida;
/// qualquer outro arquivo ali é estranho — também no pedido conjunto.
fn plataforma_conhecida(trocadas: &[crate::configuracao::Trocada]) -> Result<(), Falha> {
    let estranho = |caminho: &str, o_que: &str| {
        falha(
            Codigo::DenyPolicy,
            format!(
                "{caminho}: {o_que}: nesta versao so plataforma/iniciador e plataforma/variaveis/<PK|KEK|db|dbx> se aprovam"
            ),
        )
    };
    for (caminho, arquivo) in trocadas {
        if !em(caminho, DIRETORIO_DA_PLATAFORMA) {
            continue;
        }
        if caminho == Arquivo::Iniciador.relativo() {
            if arquivo.is_none() {
                return Err(falha(
                    Codigo::DenyPolicy,
                    "plataforma/iniciador nao se remove: a plataforma aprovada declara sempre o iniciador",
                ));
            }
            continue;
        }
        if Arquivo::do_relativo(caminho).is_some_and(|a| a.variavel().is_some()) {
            continue;
        }
        let Some(nome) = caminho
            .strip_prefix(DIRETORIO_DAS_VARIAVEIS)
            .and_then(|r| r.strip_prefix('/'))
        else {
            return Err(estranho(caminho, "um arquivo estranho em plataforma/"));
        };
        if nome == Variavel::SecureBoot.nome() {
            return Err(falha(
                Codigo::DenyPolicy,
                format!(
                    "{caminho}: {}: ligar ou desligar o Secure Boot muda as autoridades, e prever as autoridades e a C-c",
                    ErroDaPrevisao::SecureBoot.motivo()
                ),
            ));
        }
        return Err(estranho(
            caminho,
            "uma variavel desconhecida em plataforma/variaveis/",
        ));
    }
    Ok(())
}

/// As plataformas previstas da `C_a` e da `C_c` de um `configure` (a C-3
/// (p), a I6.3 e a I6.4; o desenho, §3.3): a configuração que **não** muda a
/// plataforma — nem o iniciador, nem uma variável declarada — copia a da
/// `C_a` do journal — a de agora, num journal sem ela —, sem precisar do
/// registro. A que muda prevê, pelo registro deste boot conferido depois do
/// fecho ([`crate::registro_tcg::plataforma_depois_do_fecho`], uma cópia
/// só):
///
/// - o PCR 4, sempre: o de agora para a `C_a`, num boot que abriu sob ela,
///   e para a `C_c` o com a imagem trocada pelo Authenticode novo — ou o de
///   agora, se o iniciador fica ([`crate::boot_medido::prever_o_pcr4`] com o
///   declarado, que confere a linha de base);
/// - o PCR 7, se uma variável se declara de novo: o de agora para a `C_a` e
///   para a `C_c` o com as variáveis trocadas
///   ([`crate::boot_medido::prever_o_pcr7`]), e as declaradas que ficam —
///   a linha de base — têm de ser as deste boot
///   ([`crate::boot_medido::VARIAVEL_NAO_E_A_DECLARADA`]); se nenhuma, o da `C_a` do
///   journal, nas duas — a forma única do campo
///   ([`crate::slots::Configuracoes`]).
///
/// O que não se prevê, a recusa.
fn plataformas_previstas(conferida: &Conferida) -> Result<Plataformas, Falha> {
    let da_ativa = crate::slots::configuracoes_do_journal()
        .map_or(Plataforma::DE_AGORA, |c| c.plataformas.ativa);
    let troca4 = conferida
        .trocadas
        .iter()
        .any(|(c, _)| c == Arquivo::Iniciador.relativo());
    if !troca4 && conferida.variaveis.is_empty() {
        return Ok(Plataformas {
            ativa: da_ativa,
            candidata: da_ativa,
        });
    }
    let recusa4 = |m: &str| {
        falha(
            Codigo::DenyPolicy,
            format!("a troca do iniciador nao se preve: {m}"),
        )
    };
    let recusa7 = |m: &dyn core::fmt::Display| {
        falha(
            Codigo::DenyPolicy,
            format!("a troca das variaveis do Secure Boot nao se preve: {m}"),
        )
    };
    // O iniciador declarado que se lê é o da configuração medida: o da
    // `C_a`, porque sem candidata a identidade deste boot só abre sob ela (o
    // único `C` do conjunto vivo), e sem a identidade nada se arma. Sem a
    // troca do iniciador, o novo é ele mesmo: a previsão confere a linha de
    // base e dá o PCR 4 de agora.
    let declarado = crate::boot_medido::iniciador_declarado();
    let novo = if troca4 {
        conferida
            .iniciador
            .as_deref()
            .map(crate::boot_medido::ler_o_declarado)
    } else {
        Some(declarado)
    };
    let novo = match novo {
        Some(Declarado::Lido(d)) => d,
        _ => return Err(recusa4(crate::registro_tcg::INICIADOR_DECLARADO_ILEGIVEL)),
    };
    let producao = !crate::boot_medido::DE_BANCADA;
    let registro = crate::registro_tcg::plataforma_depois_do_fecho();
    let p4 = crate::boot_medido::prever_o_pcr4(registro.as_ref(), declarado, &novo, producao)
        .map_err(recusa4)?;
    let medido = |pcr: u32| crate::selo::ativo().and_then(|a| a.medicao.valor(pcr).copied());
    // O PCR 4 de agora que a `C_a` passa a guardar é o da medição com que a
    // identidade deste boot abriu, quando a seleção dela o tem: o mesmo para
    // que a área já sela a `C_a` (o adversário da I6.3). Um PCR 4 estendido
    // depois da abertura não entra na plataforma aprovada.
    if medido(4).is_some_and(|m| m != p4.agora) {
        return Err(recusa4(
            "o PCR 4 que o registro reproduz nao e o da medicao com que a identidade abriu",
        ));
    }
    let (pcr7_da_ativa, pcr7_da_candidata) = if conferida.variaveis.is_empty() {
        // O PCR 7 herdado, sem o reler: o mesmo cruzamento, com a medição com
        // que a identidade abriu (o adversário da I6.4). O selo da `C_a` só
        // abriu com o do journal; um que não seja o dela não se perpetua na
        // `C_c`.
        if let (Some(herdado), Some(m)) = (da_ativa.pcr7, medido(7))
            && herdado != m
        {
            return Err(recusa7(
                &"o PCR 7 que o journal guarda para a configuracao ativa nao e o da medicao com que a identidade abriu",
            ));
        }
        (da_ativa.pcr7, da_ativa.pcr7)
    } else {
        let novas: Vec<(Variavel, &[u8])> = conferida
            .variaveis
            .iter()
            .map(|(v, b)| (*v, b.as_slice()))
            .collect();
        let p7 = crate::boot_medido::prever_o_pcr7(registro.as_ref(), &novas, producao)
            .map_err(|e| recusa7(&e))?;
        // A linha de base do PCR 7 (o adversário da I6.4), como a do PCR 4:
        // cada variável que a configuração alvo declara sem trocar — herdada
        // da `C_a`, do nascimento ou de uma versão que aprovava `plataforma/`
        // sem a ler — é a deste boot. Senão a `C_c` declararia um valor que
        // o selo dela não exige, e o quórum o leria como em vigor. Conserta-se
        // no mesmo `configure`: declarando a de agora, ou tirando a
        // declaração.
        if !conferida.herdadas.is_empty() {
            let herdadas: Vec<(Variavel, &[u8])> = conferida
                .herdadas
                .iter()
                .map(|(v, b)| (*v, b.as_slice()))
                .collect();
            let base = crate::boot_medido::prever_o_pcr7(registro.as_ref(), &herdadas, producao)
                .map_err(|e| recusa7(&e))?;
            if base.previsto != base.agora {
                return Err(recusa7(&crate::boot_medido::VARIAVEL_NAO_E_A_DECLARADA));
            }
        }
        // O mesmo cruzamento, para o PCR 7.
        if medido(7).is_some_and(|m| m != p7.agora) {
            return Err(recusa7(
                &"o PCR 7 que o registro reproduz nao e o da medicao com que a identidade abriu",
            ));
        }
        crate::log_info!(
            "configuracao",
            "as variaveis do Secure Boot previstas: o PCR 7 de agora {}, o previsto {}",
            crate::slots::hex(&p7.agora),
            crate::slots::hex(&p7.previsto)
        );
        (Some(p7.agora), Some(p7.previsto))
    };
    if troca4 {
        crate::log_info!(
            "configuracao",
            "a troca do iniciador prevista: o PCR 4 de agora {}, o previsto {}",
            crate::slots::hex(&p4.agora),
            crate::slots::hex(&p4.previsto)
        );
    }
    Ok(Plataformas {
        ativa: Plataforma {
            pcr4: Some(p4.agora),
            pcr7: pcr7_da_ativa,
        },
        candidata: Plataforma {
            pcr4: Some(p4.previsto),
            pcr7: pcr7_da_candidata,
        },
    })
}

/// Na confirmação, a plataforma da `C_c` se confere se ela muda a da
/// `C_a`: o registro deste boot — que roda sob a `C_c` — reproduz o PCR 4 e
/// o PCR 7 previstos dela, e a imagem do PCR 4 é o iniciador declarado dela
/// (a C-3 (p); o desenho, §3.3). A configuração que não muda a plataforma
/// confirma sem o registro.
fn conferir_a_plataforma_da_candidata(p: &Plataformas) -> Result<(), Falha> {
    if p.candidata == p.ativa {
        return Ok(());
    }
    let producao = !crate::boot_medido::DE_BANCADA;
    let registro = crate::registro_tcg::plataforma_depois_do_fecho();
    if let Some(previsto) = p.candidata.pcr4 {
        crate::boot_medido::conferir_a_plataforma_nova(
            registro.as_ref(),
            crate::boot_medido::iniciador_declarado(),
            &previsto,
            producao,
        )
        .map_err(|m| {
            falha(
                Codigo::DenyPolicy,
                format!("a troca do iniciador nao se confirma: {m}"),
            )
        })?;
    }
    if let Some(previsto) = p.candidata.pcr7 {
        crate::boot_medido::conferir_o_pcr7_novo(registro.as_ref(), &previsto, producao).map_err(
            |m| {
                falha(
                    Codigo::DenyPolicy,
                    format!("a troca das variaveis do Secure Boot nao se confirma: {m}"),
                )
            },
        )?;
    }
    Ok(())
}

/// Na confirmação, a instantânea deste boot — a `C_c` — inteira pelos
/// interpretadores, como se cada arquivo fosse trocado: os que não são
/// segredo pelos bytes medidos, e as pessoas pelo que o boot leu delas.
fn interpretar_os_medidos() -> Result<(), Falha> {
    let medidos_de = medidos;
    let medidos: Vec<Encenado> = Arquivo::TODOS
        .into_iter()
        .filter(|a| !a.segredo())
        .filter_map(|a| {
            medidos_de(a).map(|b| Encenado {
                caminho: a.relativo().to_string(),
                bytes: Some(b),
            })
        })
        .collect();
    interpretar_os_trocados(&medidos)?;
    if let Some(b) = medidos_de(Arquivo::Politica) {
        crate::autorizacao::politica_que_vigora(&b).map_err(|m| {
            falha(
                Codigo::DenyPolicy,
                format!("a politica da configuracao de agora nao vale: {m}"),
            )
        })?;
    }
    if let Some((linha, motivo)) = crate::pessoas::puladas_do_arquivo() {
        return Err(linha_que_nao_se_le(Arquivo::Pessoas, linha, motivo));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// As ações
// ---------------------------------------------------------------------------

/// A auditoria da configuração aprovada, no registro da operação: cada
/// arquivo trocado — o caminho, o estado, o tamanho e o resumo; sob
/// `privado/`, só o caminho e o estado.
fn auditar_as_trocas(c: &Conferida) {
    for (caminho, arquivo) in &c.trocadas {
        let privado = caminho == "privado" || caminho.starts_with("privado/");
        let detalhe = match arquivo {
            None => String::from("ausente"),
            Some(_) if privado => String::from("trocado"),
            Some((tamanho, resumo)) => format!("{tamanho} bytes, {}", crate::slots::hex(resumo)),
        };
        crate::autorizacao::auditar_do_kernel(
            "system.update.configuration",
            caminho,
            Codigo::Allow,
            &detalhe,
        );
    }
}

/// O `C` em hexadecimal de um parâmetro, ou a recusa.
fn c_do_parametro(c: &str) -> Result<[u8; 32], Falha> {
    atualizacao::resumo_do_hex(c).ok_or_else(|| {
        falha(
            Codigo::InvalidArgument,
            "configuration precisa ser o C em 64 digitos hexadecimais minusculos",
        )
    })
}

/// As chaves que assinaram as versões de `e`: a da ativa — a deste boot,
/// que a conferência do slot leu —, e a da candidata, se `candidata` a dá.
fn assinantes(e: &Estado, candidata: Option<[u8; 32]>) -> Result<Vec<[u8; 32]>, Falha> {
    let deste_boot = crate::slots::arranque().map(|a| a.manifesto);
    if deste_boot != Some(e.ativo.manifesto) {
        return Err(falha(
            Codigo::Conflict,
            "a versao ativa nao e a deste boot: a chave dela nao se confere",
        ));
    }
    let a = crate::slots::assinada_por_publica()
        .ok_or_else(|| falha(Codigo::Error, "a chave que assinou este boot nao se sabe"))?;
    Ok(core::iter::once(a).chain(candidata).collect())
}

/// Os caminhos dos parâmetros (`paths`), se vieram: têm de ser os das
/// trocas, sem tirar nem pôr — quem assinou leu essa lista.
fn conferir_os_caminhos(caminhos: Option<&[String]>, c: &Conferida) -> Result<(), Falha> {
    let Some(caminhos) = caminhos else {
        return Ok(());
    };
    let mut a: Vec<&str> = caminhos.iter().map(String::as_str).collect();
    let mut b: Vec<&str> = c.trocadas.iter().map(|(c, _)| c.as_str()).collect();
    a.sort_unstable();
    b.sort_unstable();
    if a != b {
        return Err(falha(
            Codigo::DenyPolicy,
            "os caminhos assinados nao sao os do encenado",
        ));
    }
    Ok(())
}

/// `configure`: a configuração encenada, conferida contra o `c` assinado,
/// vira a candidata no registro da operação — o estado da atualização de
/// agora, com o `C_c` ao lado do `C_a`. Com a ordem das gravações na mão.
/// Devolve o detalhe da auditoria.
pub(crate) fn configurar(c: &str, caminhos: Option<&[String]>) -> Result<String, Falha> {
    let assinado = c_do_parametro(c)?;
    let e = crate::slots::exigir_para_mudar()?;
    sem_nada_armado(&e)?;
    let conferida = conferir(Modo::Configurar { conjunto: false }, &assinantes(&e, None)?)?;
    // O quórum assinou **este** encenado: outro `C` é outro pedido (A6).
    if conferida.c != assinado {
        return Err(falha(
            Codigo::DenyPolicy,
            "o C assinado nao e o do encenado: o encenado mudou, ou o quorum assinou outra configuracao",
        ));
    }
    conferir_os_caminhos(caminhos, &conferida)?;
    let ativa = crate::slots::configuracao_ativa().ok_or_else(|| {
        falha(
            Codigo::Error,
            "a configuracao ativa nao se sabe: sem medicao",
        )
    })?;
    let plataformas = plataformas_previstas(&conferida)?;
    let configuracoes = Configuracoes {
        ativa,
        candidata: Some(conferida.c),
        plataformas,
    };
    crate::slots::anotar_com_as_configuracoes(&e, configuracoes, "configuracao armada por quorum")?;
    auditar_as_trocas(&conferida);
    Ok(format!(
        "configurar: {} arquivos trocados",
        conferida.trocadas.len()
    ))
}

/// O pedido conjunto (o desenho, §3.4): a versão preparada `imagem` e a
/// configuração encenada, aprovadas juntas — o `M_c` e o `C_c` no mesmo
/// registro —, com os pares assinados `pares` iguais ao conjunto vivo que o
/// registro grava (A9). `assinada_por`: a chave que assinou a candidata.
pub(crate) fn armar_junto(
    novo: &Estado,
    assinada_por: [u8; 32],
    c: &str,
    pares: &[Par],
) -> Result<Configuracoes, Falha> {
    let assinado = c_do_parametro(c)?;
    let e = crate::slots::exigir_para_mudar()?;
    if crate::slots::configuracoes_do_journal().is_some_and(|c| c.candidata.is_some()) {
        return Err(falha(
            Codigo::Conflict,
            "ha uma configuracao nova armada: confirme-a ou cancele-a antes",
        ));
    }
    let conferida = conferir(
        Modo::Configurar { conjunto: true },
        &assinantes(&e, Some(assinada_por))?,
    )?;
    if conferida.c != assinado {
        return Err(falha(
            Codigo::DenyPolicy,
            "o C assinado nao e o do encenado: o encenado mudou, ou o quorum assinou outra configuracao",
        ));
    }
    let ativa = crate::slots::configuracao_ativa().ok_or_else(|| {
        falha(
            Codigo::Error,
            "a configuracao ativa nao se sabe: sem medicao",
        )
    })?;
    let plataformas = plataformas_previstas(&conferida)?;
    let configuracoes = Configuracoes {
        ativa,
        candidata: Some(conferida.c),
        plataformas,
    };
    // Os pares assinados são o conjunto vivo que o registro grava, sem tirar
    // nem pôr (A9).
    let l = crate::selo::conjunto_vivo(Some(novo), Some(&configuracoes));
    let mut calculados: Vec<Par> = l.iter().map(|m| (m.versao, m.configuracao)).collect();
    let mut assinados = pares.to_vec();
    calculados.sort_unstable();
    assinados.sort_unstable();
    assinados.dedup();
    if calculados != assinados {
        return Err(falha(
            Codigo::DenyPolicy,
            "os pares assinados nao sao o conjunto vivo que a atualizacao conjunta sela (A9)",
        ));
    }
    auditar_as_trocas(&conferida);
    Ok(configuracoes)
}

/// `confirm-configuration`: num boot cuja `C` medida é o `C_c` — a
/// condição da operação, como a confirmação da versão só roda na tentativa
/// dela —, a conferência refeita sobre o efetivo de agora, e `C_a := C_c`.
pub(crate) fn confirmar(c: &str) -> Result<String, Falha> {
    let assinado = c_do_parametro(c)?;
    let e = crate::slots::exigir_para_mudar()?;
    let conf = crate::slots::configuracoes_do_journal()
        .ok_or_else(|| falha(Codigo::Conflict, "nao ha configuracao nova armada"))?;
    let Some(candidata) = conf.candidata else {
        return Err(falha(Codigo::Conflict, "nao ha configuracao nova armada"));
    };
    if candidata != assinado {
        return Err(falha(
            Codigo::Conflict,
            "a configuracao armada e outra: configuration nao confere",
        ));
    }
    // A condição da operação: este boot roda sob a `C_c`.
    let medida = crate::configuracao::medida().map(|m| m.c);
    if medida != Some(candidata) {
        return Err(falha(
            Codigo::Conflict,
            "este boot nao roda sob a configuracao armada: escreva-a na raiz e reinicie antes de confirmar",
        ));
    }
    let candidata_da_versao = e.candidato.map(|_| ());
    if candidata_da_versao.is_some() {
        return Err(falha(
            Codigo::Conflict,
            "ha uma versao nova armada: confirme-a antes da configuracao",
        ));
    }
    let depois_de = crate::persistencia::sobreposicao().configure;
    let conferida = conferir(Modo::Confirmar { depois_de }, &assinantes(&e, None)?)?;
    if conferida.c != candidata {
        return Err(falha(
            Codigo::Error,
            "a instantanea deste boot nao da o C medido",
        ));
    }
    // A troca da plataforma (a C-3 (p)): na produção a (g) deste boot, a
    // imagem do PCR 4 que é o iniciador da `C_c`, e o PCR 4 e o PCR 7 os
    // previstos.
    conferir_a_plataforma_da_candidata(&conf.plataformas)?;
    crate::slots::anotar_com_as_configuracoes(
        &e,
        Configuracoes {
            ativa: candidata,
            candidata: None,
            plataformas: Plataformas {
                ativa: conf.plataformas.candidata,
                candidata: Plataforma::DE_AGORA,
            },
        },
        "configuracao confirmada por quorum",
    )?;
    Ok(String::from("confirmar a configuracao"))
}

/// O motivo da recusa do `cancel` num boot sob a `C_c` que muda o PCR 7 (a
/// C-CANCEL7), com as saídas seguras.
pub const CANCELAR_SOB_O_PCR7: &str = "a configuracao armada muda o PCR 7 (as variaveis do Secure Boot) e este boot roda sob ela: cancelar aqui deixaria viva so a C_a, selada para as variaveis de antes, que o kernel nao grava. Confirme a configuracao neste boot; ou volte as variaveis do Secure Boot de antes, a raiz (cargo xtask configuracao escrever) e, se ele mudou, o iniciador, reinicie sob a C_a e cancele la";

/// A condição da C-CANCEL7, pura: o `cancel` dado num boot que roda sob a
/// candidata (`neste_boot`) recusa quando ela muda o PCR 7 — o previsto da
/// candidata não é o guardado para a ativa. A que muda só o PCR 4, ou só a
/// raiz, não recusa por aqui; nenhuma recusa num boot da ativa.
pub fn cancelar_recusa_pelo_pcr7(neste_boot: bool, p: &crate::slots::Plataformas) -> bool {
    neste_boot && p.candidata.pcr7 != p.ativa.pcr7
}

/// O `cancel` da configuração: a candidata, que tem de ser `c`, sai — e o
/// conjunto vivo encolhe pelo avanço da geração.
///
/// Num boot que roda sob a candidata, com uma versão nova armada, a recusa
/// (a revisão adversarial do lote da troca, B-4), como a confirmação: o
/// `cancel` deste boot força o reinício (A4 (c)), e o controle ainda aponta
/// a tentativa da versão, que bootaria com a raiz na configuração que saiu
/// — sem identidade, a tentativa acabaria, e a volta desfaria a versão que
/// o quórum não cancelou. O operador cancela a versão antes, ou escreve a
/// `C_a` e cancela num boot sob ela.
///
/// Num boot que roda sob a candidata que muda o PCR 7, também a recusa
/// ([`CANCELAR_SOB_O_PCR7`], a C-CANCEL7): o cancelamento só sob a `C_a`,
/// com as variáveis de antes de volta.
pub(crate) fn cancelar(c: &str) -> Result<String, Falha> {
    let assinado = c_do_parametro(c)?;
    let e = crate::slots::exigir_para_mudar()?;
    let conf = crate::slots::configuracoes_do_journal()
        .ok_or_else(|| falha(Codigo::Conflict, "nao ha configuracao nova armada"))?;
    if conf.candidata != Some(assinado) {
        return Err(falha(
            Codigo::Conflict,
            "a configuracao armada e outra, ou nao ha: configuration nao confere",
        ));
    }
    let neste_boot = crate::configuracao::medida().map(|m| m.c) == Some(assinado);
    if neste_boot && e.candidato.is_some() {
        return Err(falha(
            Codigo::Conflict,
            "ha uma versao nova armada e este boot roda sob a configuracao que sai: cancele a versao antes, ou escreva a C_a (e, se a configuracao muda o PCR 7, volte as variaveis de antes) e cancele num boot sob ela",
        ));
    }
    // A C-CANCEL7 (aprovada pelo dono em 14/12/2026, a alternativa (2)):
    // num boot sob a `C_c` que muda o PCR 7, o avanço deixaria viva só a
    // `C_a`, selada para o PCR 7 das variáveis do Secure Boot de antes — que
    // o kernel não grava, e que muitas vezes não voltam (o `dbx` de um
    // fabricante só cresce). A recusa vem antes de qualquer escrita: o
    // journal, a área e o índice ficam como estavam. A revogação e a
    // contenção não passam por aqui.
    if cancelar_recusa_pelo_pcr7(neste_boot, &conf.plataformas) {
        return Err(falha(Codigo::Conflict, CANCELAR_SOB_O_PCR7));
    }
    // Num boot sob a `C_c`, o avanço força o reinício, e o boot seguinte só
    // abre com a `C_a` inteira — a raiz e, se a `C_c` mudou a plataforma, o
    // iniciador e as variáveis do Secure Boot de antes (a C-3 (p)). O kernel
    // não grava nenhum deles: diz aqui, antes do reinício, o que volta.
    if neste_boot {
        let v = crate::selo::o_que_volta(
            Some(&conf),
            crate::selo::ativo().as_ref().map(|a| &a.medicao),
        );
        crate::log_warn!(
            "configuracao",
            "o cancelamento num boot sob a configuracao que sai: depois dele, so a C_a abre — escreva-a na raiz (cargo xtask configuracao escrever){}",
            crate::selo::texto_a_voltar(v)
        );
    }
    crate::slots::anotar_com_as_configuracoes(
        &e,
        Configuracoes {
            ativa: conf.ativa,
            candidata: None,
            plataformas: Plataformas {
                ativa: conf.plataformas.ativa,
                candidata: Plataforma::DE_AGORA,
            },
        },
        "configuracao cancelada por quorum",
    )?;
    descartar();
    Ok(String::from("cancelar a configuracao"))
}

// ---------------------------------------------------------------------------
// A suíte
// ---------------------------------------------------------------------------

/// Só para a suíte: a conferência de agora, com o encenado, no modo dado.
#[cfg(feature = "modo-teste")]
pub fn conferir_de_teste(
    conjunto: bool,
    candidata: Option<[u8; 32]>,
) -> Result<[u8; 32], (Codigo, String)> {
    let e = crate::slots::exigir_para_mudar()?;
    conferir(Modo::Configurar { conjunto }, &assinantes(&e, candidata)?).map(|c| c.c)
}

/// Só para a suíte: o `C` da instantânea com o encenado por cima, sem
/// conferir mais nada.
#[cfg(feature = "modo-teste")]
pub fn c_do_encenado_de_teste() -> Result<[u8; 32], &'static str> {
    let copia = copiar_o_encenado();
    crate::configuracao::vista_com(&trocas(&copia)).map(|x| x.c)
}
