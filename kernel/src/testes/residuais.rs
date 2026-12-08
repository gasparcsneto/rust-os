//! Os casos dos residuais C1 a C5 da DT-1 (decididos em 7/12/2026), para
//! quem **não** aperta a sequência de atenção — e a C4, para quem a aperta.
//! Cada caso prova pelo efeito: o que chegou a quem, o que a tela e a
//! árvore mostram, o que o histórico tem, o que executou; nenhum confere só
//! uma linha do log.
//!
//! - **C1 (2).** A janela de outro principal não fica acima do Terminal com
//!   o foco enquanto a linha dele pede uma credencial: ele sobe quando a
//!   linha a pede, e acima de cada janela que outro principal abre; a
//!   `FRENTE` e o `MOVER` do outro são `OCUPADO`. O clique da Pessoa no que
//!   ela vê do Terminal vai ao Terminal, e a senha também. E a corrida: a
//!   `FRENTE` em laço noutro núcleo enquanto a linha passa a pedir a senha.
//! - **C1 (4).** O dono da janela com o foco na barra: o kernel o escreve,
//!   pelo registro, e uma janela não o cobre, não o imita no lugar reservado
//!   e não o troca.
//! - **C2 (a).** Sem ninguém entrado, a tecla da Pessoa na linha de comando
//!   solta o `ui.claim` de outro — no físico e num Terminal —; com alguém
//!   entrado, a regra de sempre.
//! - **C3 (a)+(b).** O Terminal que cai no meio da senha: o resto do que a
//!   Pessoa digita, o físico engole até o Enter; e o que estava na fila da
//!   janela dele some — pela queda e pela saída em ordem.
//! - **C4 (a).** Com o console por cima, a árvore não edita a linha do
//!   físico: nem o `set_value`, nem o `cancel`, nem o `confirm`, nem o
//!   `ui.claim` de um agente — também o `confirm` que passou antes da
//!   sequência.
//! - **C5 (b).** O texto depois de `senha ` e de `login <nome> ` não ecoa,
//!   não aparece na árvore — no físico e num Terminal, com um leitor em laço
//!   noutro núcleo —, não entra no histórico, não anda a versão nem o
//!   `revision`, e os contadores ficam retidos.

use super::Resultado;
use super::caminho::{
    agente_de_teste, apertar_a_sequencia, camada_de, clicar_em, clicar_fora, clicar_na, disse,
    encerrar_o_formulario, foco_no_terminal, linha_do_fisico, linhas_do_console, o_terminal,
    onde_esta, programa, sair_do_console_por_cima, tirar_o_historico,
};
use crate::interpretador::Modo;
use crate::pessoas::Console;
use alloc::format;
use alloc::string::String;
use protocolo::usuario::superficie::{operacao, posicao};

/// Quantas linhas do log os casos olham para trás.
const LINHAS: usize = 128;

/// Quantas vezes a linha `procurada` do subsistema `console` saiu no log
/// desde `desde`.
fn no_console(desde: u64, procurada: &str) -> usize {
    let mut n = 0;
    crate::log::ultimos(LINHAS, crate::log::Level::Trace, |r| {
        n += (r.seq >= desde && r.subsistema == "console" && r.mensagem() == procurada) as usize;
    });
    n
}

/// Alguma linha de comando foi executada no físico desde `desde` —
/// `executado:` ou `negado:` no subsistema `console`, ou a resposta de um
/// comando desconhecido na tela.
fn executou_no_fisico(desde: u64) -> bool {
    let mut n = false;
    crate::log::ultimos(LINHAS, crate::log::Level::Trace, |r| {
        let m = r.mensagem();
        n |= r.seq >= desde
            && r.subsistema == "console"
            && (m.starts_with("executado:") || m.starts_with("negado:"))
            && m.ends_with("em console");
    });
    n
}

/// O formulário de um agente no ar, sobre o Terminal: a camada, a chave e o
/// dono dela, e o destino.
struct Formulario {
    camada: u32,
    chave: crate::superficies::Chave,
    dono: u64,
}

fn abrir_o_formulario_do_agente(desde: u64) -> Result<Formulario, &'static str> {
    crate::usuario::lancar_como(Some(&programa("formulario")), agente_de_teste())?;
    super::esperar_ate(|| disse(desde, "formulario: pronto"), 600)
        .map_err(|_| "o formulario do agente nao abriu")?;
    let camada = camada_de("Formulário").ok_or("a janela do formulario nao esta na tela")?;
    let (chave, dono) = crate::superficies::chave_da_camada_de_teste(camada)
        .ok_or("o formulario nao e de processo")?;
    Ok(Formulario {
        camada,
        chave,
        dono,
    })
}

impl Formulario {
    fn controlar(&self, op: u64, argumento: u64) -> Result<(), crate::superficies::Recusa> {
        crate::superficies::controlar(self.chave, self.dono, op, argumento)
    }
}

/// Espera o Terminal da `camada` terminar de desenhar o que o console
/// escreveu até o pedido da senha: a grade dele, na árvore, termina no
/// prompt.
///
/// A janela se redesenha inteira a cada linha nova da grade — a moldura
/// pinta a janela toda na cor da borda e só depois o título —, no núcleo do
/// processo, sem quadro duplo; e o que outro caminho compuser no meio disso
/// (a proteção que sobe a janela, a camada do formulário) leva o título pela
/// metade à tela, até o dano do próprio Terminal recompô-lo. A descrição é o
/// último passo do desenho, depois do dano: com o prompt nela, o desenho que
/// o mostrou já foi composto. Sem esperar, o pixel "de antes" podia ser o do
/// título pela metade (a CI 623, `Tela virtio-gpu (aarch64, 2/2)`).
fn esperar_o_terminal_desenhar_o_prompt(camada: u32) -> Resultado {
    let prompt = crate::interpretador::PROMPT_DA_SENHA.trim_end();
    super::esperar_ate(
        || {
            crate::superficies::com_descricao(camada, |d| {
                d.elementos.iter().any(|e| {
                    e.valor
                        .as_deref()
                        .is_some_and(|v| v.trim_end().ends_with(prompt))
                })
            })
            .unwrap_or(false)
        },
        600,
    )
    .map_err(|_| "o terminal nao desenhou o pedido da senha")
}

/// O pixel que o monitor mostra em `(x, y)`.
fn pixel(x: u32, y: u32) -> Result<crate::tela::Cor, &'static str> {
    crate::grafico::apresentar_pendente();
    crate::tela::tela_fisica()
        .and_then(|t| t.ler_pixel(x, y))
        .ok_or("ponto fora da tela fisica")
}

// ---------------------------------------------------------------------------
// C1 (2): nenhuma camada de outro principal acima do Terminal que pede a senha
// ---------------------------------------------------------------------------

/// O achado A do adversário do sub-lote (b), sem a sequência, invertido: o
/// Terminal com o foco pede a senha, e o `formulario` de um agente abre
/// sobre ele e tenta cobri-lo com as chamadas sem gate — MOVER, FRENTE,
/// OPACIDADE 1, e depois 255.
///
/// - O formulário abre — o `MOVER` dele é `OCUPADO`, e ele fica onde nasceu
///   —, mas abaixo do Terminal: o ponteiro sobre o título do Terminal e
///   sobre o canto do formulário acha o Terminal, e a tela nesses pontos
///   não muda quando o formulário fica opaco.
/// - A `FRENTE` e o `MOVER` dele são `OCUPADO`; a `OPACIDADE`, não — e não
///   o põe por cima.
/// - O clique da Pessoa no título do Terminal deixa o foco no Terminal, e a
///   senha que ela digita vai a ele: o formulário não recebe nada.
/// - O controle: com o foco fora do Terminal — o clique fora —, a mesma
///   `FRENTE` e o mesmo `MOVER` passam, e o formulário cobre o título: a
///   recusa era a regra da linha de credencial com o foco.
///
/// No código de antes, a `FRENTE` passava e o clique no título do Terminal
/// ia ao formulário (o caso `caminho: a sequencia tira a janela que cobre o
/// terminal` media isso e o dizia no log).
pub(super) fn caminho_a_janela_de_outro_principal_nao_cobre_o_terminal_da_senha() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, camada_t, _| {
        let desde = crate::log::total_emitidos();
        super::digitar_no_console(console, "login\nbia\n");
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0)) {
            return Err("o terminal nao pediu a senha");
        }
        if crate::superficies::protegida_de_teste() == 0 {
            return Err("a linha da senha com o foco nao protegeu a janela do terminal");
        }
        esperar_o_terminal_desenhar_o_prompt(camada_t)?;
        let (xt, yt, _, _) = onde_esta(camada_t).ok_or("o terminal nao esta na tela")?;
        let (px, py) = ((xt + 8) as u32, (yt + 4) as u32);
        let antes_do_formulario = pixel(px, py)?;
        let f = abrir_o_formulario_do_agente(desde)?;
        let (xf, yf, _, _) = onde_esta(f.camada).ok_or("o formulario nao esta na tela")?;
        let (fx, fy) = ((xf + 8) as u32, (yf + 4) as u32);
        let de_cima = |x: u32, y: u32| crate::grafico::camada_em(x, y).map(|c| c.id);
        if de_cima(px, py) != Some(camada_t) {
            return Err("o formulario que abriu ficou por cima do titulo do terminal");
        }
        if onde_esta(camada_t).is_some_and(|(x, y, l, a)| {
            fx as i32 >= x
                && fy as i32 >= y
                && (fx as i32) < x + l as i32
                && (fy as i32) < y + a as i32
        }) && de_cima(fx, fy) != Some(camada_t)
        {
            return Err("o formulario que abriu ficou por cima do terminal");
        }
        // As chamadas sem gate do agente.
        let recusadas = crate::superficies::protecoes_recusadas();
        let mover = f.controlar(operacao::MOVER, posicao(xt, yt));
        let frente = f.controlar(operacao::FRENTE, 0);
        let opaco = f.controlar(operacao::OPACIDADE, 1);
        if mover != Err(crate::superficies::Recusa::Segurado)
            || frente != Err(crate::superficies::Recusa::Segurado)
            || opaco.is_err()
            || crate::superficies::protecoes_recusadas() != recusadas + 2
        {
            crate::log_error!(
                "teste",
                "mover {:?} frente {:?} opacidade {:?}",
                mover,
                frente,
                opaco
            );
            return Err("a frente e o mover do agente nao foram recusados com a linha da senha");
        }
        let _ = f.controlar(operacao::OPACIDADE, 255);
        let depois = pixel(px, py)?;
        if de_cima(px, py) != Some(camada_t) || depois != antes_do_formulario {
            crate::log_error!(
                "teste",
                "em ({}, {}): por cima {:?}, o terminal {} e o formulario {}; antes {:?}, depois {:?}",
                px,
                py,
                de_cima(px, py),
                camada_t,
                f.camada,
                antes_do_formulario,
                depois
            );
            return Err("o formulario opaco aparece por cima do titulo do terminal");
        }
        // O clique da Pessoa no título que ela vê, e a senha.
        clicar_em(px, py)?;
        if !foco_no_terminal(console) {
            return Err("o clique no titulo do terminal deu o foco a outra janela");
        }
        super::digitar_pelo_teclado("segredo")?;
        let no_terminal = super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::linha_de_teste(console) == Some((Modo::Senha, 7))
            },
            600,
        )
        .is_ok();
        if !no_terminal || disse(desde, "formulario: agora [segredo] []") {
            return Err("a senha digitada no terminal nao chegou a ele, ou chegou ao formulario");
        }
        // O controle: sem o foco no Terminal, a regra não vale.
        clicar_fora()?;
        if crate::superficies::protegida_de_teste() != 0 {
            return Err("a protecao ficou sem o foco no terminal");
        }
        if f.controlar(operacao::MOVER, posicao(xt, yt)).is_err()
            || f.controlar(operacao::FRENTE, 0).is_err()
            || de_cima(px, py) != Some(f.camada)
        {
            return Err("sem o foco no terminal, a frente e o mover do agente nao passaram");
        }
        Ok(())
    });
    let _ = encerrar_o_formulario();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::identidade::esquecer_registrados();
    r
}

/// A `FRENTE` e o `MOVER` de um agente em laço noutro núcleo, para
/// `caminho_a_frente_em_laco_contra_a_linha_que_passa_a_pedir_a_senha`.
mod em_laco {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

    static PARAR: AtomicBool = AtomicBool::new(false);
    static PARADO: AtomicBool = AtomicBool::new(true);
    static VAGA: AtomicU64 = AtomicU64::new(0);
    static GERACAO: AtomicU64 = AtomicU64::new(0);
    static DONO: AtomicU64 = AtomicU64::new(0);
    static POSICAO: AtomicU64 = AtomicU64::new(0);
    pub static PASSARAM: AtomicU64 = AtomicU64::new(0);
    pub static RECUSADAS: AtomicU64 = AtomicU64::new(0);

    extern "C" fn insistir(_: u64) -> ! {
        let chave = crate::superficies::Chave {
            vaga: VAGA.load(SeqCst) as usize,
            geracao: GERACAO.load(SeqCst),
        };
        let dono = DONO.load(SeqCst);
        while !PARAR.load(SeqCst) {
            for (op, arg) in [
                (super::operacao::MOVER, POSICAO.load(SeqCst)),
                (super::operacao::FRENTE, 0),
            ] {
                match crate::superficies::controlar(chave, dono, op, arg) {
                    Ok(()) => PASSARAM.fetch_add(1, SeqCst),
                    Err(_) => RECUSADAS.fetch_add(1, SeqCst),
                };
            }
            for _ in 0..64 {
                core::hint::spin_loop();
            }
        }
        PARADO.store(true, SeqCst);
        crate::fios::terminar()
    }

    pub fn soltar(chave: crate::superficies::Chave, dono: u64, posicao: u64) -> super::Resultado {
        VAGA.store(chave.vaga as u64, SeqCst);
        GERACAO.store(chave.geracao, SeqCst);
        DONO.store(dono, SeqCst);
        POSICAO.store(posicao, SeqCst);
        PASSARAM.store(0, SeqCst);
        RECUSADAS.store(0, SeqCst);
        PARAR.store(false, SeqCst);
        PARADO.store(false, SeqCst);
        if let Err(motivo) = crate::fios::criar("frente-em-laco", insistir, 0) {
            PARADO.store(true, SeqCst);
            return Err(motivo);
        }
        super::super::esperar_cedendo(|| PASSARAM.load(SeqCst) > 0, 100)
            .map_err(|_| "o agente em laco nao trouxe a janela para a frente")
    }

    pub fn parar() -> super::Resultado {
        PARAR.store(true, SeqCst);
        super::super::esperar_cedendo(|| PARADO.load(SeqCst), 600)
            .map_err(|_| "o agente em laco nao parou")
    }
}

/// A corrida da C1 (2): o agente traz o formulário para a frente e o move
/// sobre o Terminal em laço, noutro núcleo, enquanto a Pessoa digita o
/// `login` e o nome. Antes do Enter que faz a linha pedir a senha, ele
/// está por cima (o controle: a regra é da linha de credencial); depois,
/// o Terminal sobe e fica — o laço continua, e é recusado: o título do
/// Terminal é dele em todas as leituras, e a senha vai a ele.
pub(super) fn caminho_a_frente_em_laco_contra_a_linha_que_passa_a_pedir_a_senha() -> Resultado {
    use core::sync::atomic::Ordering::SeqCst;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, camada_t, _| {
        let desde = crate::log::total_emitidos();
        let f = abrir_o_formulario_do_agente(desde)?;
        let (xt, yt, _, _) = onde_esta(camada_t).ok_or("o terminal nao esta na tela")?;
        let (px, py) = ((xt + 8) as u32, (yt + 4) as u32);
        let de_cima = || crate::grafico::camada_em(px, py).map(|c| c.id);
        let _ = f.controlar(operacao::OPACIDADE, 255);
        em_laco::soltar(f.chave, f.dono, posicao(xt, yt))?;
        let resultado = (|| -> Resultado {
            super::esperar_cedendo(|| de_cima() == Some(f.camada), 100)
                .map_err(|_| "com a linha pedindo um comando, o agente nao cobriu o terminal")?;
            super::digitar_no_console(console, "login\n");
            super::digitar_no_console(console, "bia\n");
            if crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0)) {
                return Err("o terminal nao pediu a senha");
            }
            let recusadas = em_laco::RECUSADAS.load(SeqCst);
            for _ in 0..200 {
                if de_cima() != Some(camada_t) {
                    return Err(
                        "com a linha da senha, a janela do agente ficou por cima do terminal",
                    );
                }
                crate::fios::ceder();
            }
            if em_laco::RECUSADAS.load(SeqCst) <= recusadas {
                return Err("o laco do agente nao foi recusado com a linha da senha");
            }
            super::digitar_pelo_teclado("qz")?;
            let no_terminal = super::esperar_ate(
                || {
                    super::atender_consoles();
                    crate::interpretador::linha_de_teste(console) == Some((Modo::Senha, 2))
                },
                600,
            )
            .is_ok();
            if !no_terminal || disse(desde, "formulario: agora [qz] []") {
                return Err("a senha nao foi ao terminal");
            }
            Ok(())
        })();
        em_laco::parar()?;
        resultado
    });
    let _ = em_laco::parar();
    let _ = encerrar_o_formulario();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::identidade::esquecer_registrados();
    r
}

// ---------------------------------------------------------------------------
// C1 (4): o dono do foco na barra
// ---------------------------------------------------------------------------

/// O dono da janela com o foco, na barra: o que ela mostra, e o que a
/// árvore publica, é o texto do kernel para `rotulo`, cortado à faixa.
fn a_barra_diz(rotulo: &str) -> Resultado {
    let faixa = crate::barra::faixa_do_dono().ok_or("sem a faixa do dono do foco")?;
    let esperado = crate::barra::caber(crate::barra::texto_do_dono(rotulo), faixa.largura);
    let desenhado = crate::barra::dono_do_foco_na_tela()
        .map(|(_, t)| t)
        .ok_or("sem o dono do foco na barra")?;
    let arvore = super::chamar("ui.tree", "{}")?;
    let na_arvore = format!(
        r#""id":{},"role":"static_text","label":"dono do foco","#,
        crate::ui::ID_DO_DONO_DO_FOCO
    );
    if crate::superficies::dono_do_foco() != rotulo
        || desenhado != esperado
        || !arvore.contains(&na_arvore)
        || !arvore.contains(&format!(r#""value":"{esperado}""#))
    {
        crate::log_error!(
            "teste",
            "dono do foco: {:?} desenhado, {:?} esperado",
            desenhado,
            esperado
        );
        return Err("a barra nao diz o dono da janela com o foco");
    }
    Ok(())
}

/// Os pixels da faixa reservada ao dono do foco, num passo de 3.
fn faixa_na_tela() -> Result<alloc::vec::Vec<crate::tela::Cor>, &'static str> {
    let m = crate::barra::faixa_do_dono().ok_or("sem a faixa do dono do foco")?;
    let mut v = alloc::vec::Vec::new();
    for y in (m.y..m.y + m.altura).step_by(3) {
        for x in (m.x..m.x + m.largura).step_by(3) {
            v.push(pixel(x, y)?);
        }
    }
    Ok(v)
}

/// O indicador do dono do foco (a C1 (4)):
///
/// - com o foco no Terminal, `foco: sistema`; no formulário de um agente —
///   pelo clique —, o nome do agente pelo registro, e não o título da
///   janela; fora de tudo, `foco: console`; na árvore, o mesmo;
/// - o formulário não o cobre: o `MOVER` para o topo para na barra, e,
///   movido à força para cima da faixa (o limite falhando), a faixa mostra
///   os mesmos pixels de antes — a barra fica acima de toda janela —, e o
///   ponteiro nela não vai à janela;
/// - não o troca nem o imita: o que o formulário faz com a janela dele — a
///   frente, a opacidade, a mistura, o movimento — não muda o texto nem os
///   pixels da faixa.
pub(super) fn caminho_o_dono_do_foco_na_barra_e_do_kernel() -> Resultado {
    use protocolo::usuario::superficie::PRIMEIRA_LINHA;
    if crate::tela::tela_fisica().is_none() || !crate::barra::ativa() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    let r = super::pareamento::com_o_terminal_de_verdade(|_, _, _| {
        let desde = crate::log::total_emitidos();
        a_barra_diz("sistema")?;
        let f = abrir_o_formulario_do_agente(desde)?;
        a_barra_diz("sistema")?;
        clicar_na(f.camada)?;
        if crate::superficies::janela_com_foco().map(|j| j.camada) != Some(f.camada) {
            return Err("o clique nao deu o foco ao formulario");
        }
        let agente = format!("agente:{}", super::nome_de_teste(1));
        a_barra_diz(&agente)?;
        let antes = faixa_na_tela()?;
        let faixa = crate::barra::faixa_do_dono().ok_or("sem a faixa")?;
        // O que o processo faz com a janela dele.
        let _ = f.controlar(operacao::OPACIDADE, 255);
        let _ = f.controlar(operacao::MOVER, posicao(faixa.x as i32, 0));
        let _ = f.controlar(operacao::FRENTE, 0);
        let _ = f.controlar(operacao::MISTURA, operacao::OPACA);
        if onde_esta(f.camada).map(|(x, y, _, _)| (x, y)) != Some((faixa.x as i32, PRIMEIRA_LINHA))
        {
            return Err("o formulario subiu acima da barra");
        }
        a_barra_diz(&agente)?;
        if faixa_na_tela()? != antes {
            return Err("a faixa do dono do foco mudou com a janela do agente");
        }
        // O limite falhando: a janela à força sobre a faixa.
        if !crate::superficies::mover_sem_limite(f.camada, faixa.x as i32, 0) {
            return Err("o formulario nao foi movido a forca");
        }
        if faixa_na_tela()? != antes {
            return Err("a janela do agente cobriu a faixa do dono do foco");
        }
        if crate::ponteiro::janela_recebe(faixa.x + 2, faixa.y + 2) {
            return Err("o ponteiro na faixa do dono do foco foi para a janela");
        }
        a_barra_diz(&agente)?;
        clicar_fora()?;
        a_barra_diz("console")?;
        Ok(())
    });
    let _ = encerrar_o_formulario();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::identidade::esquecer_registrados();
    r
}

// ---------------------------------------------------------------------------
// C2 (a): sem ninguém entrado, a tecla da Pessoa solta o ui.claim
// ---------------------------------------------------------------------------

/// Os `lease.invalidate` com `detalhe` no `recurso`, em nome de um agente,
/// depois de `seq`.
fn soltos(seq: u64, recurso: &str, detalhe: &str) -> usize {
    super::registros_depois(seq, |e| {
        e.metodo == "lease.invalidate"
            && e.recurso == recurso
            && e.detalhe == detalhe
            && e.titular == politica::auditoria::Titular::Agente
    })
    .len()
}

/// Sem ninguém entrado, a linha de comando é da Pessoa no teclado (a C2
/// (a)), sem a sequência:
///
/// - no físico, o `ui.claim` do agente na linha sem ninguém não deixa o
///   `login` em `CONFLICT`: a primeira tecla o solta, gravado em nome dele
///   (`lease.invalidate`, com o motivo), e a linha chega ao nome;
/// - o Enter da linha vazia também o solta;
/// - num Terminal sem ninguém, a mesma regra;
/// - com a Pessoa entrada no físico, a regra de sempre: o `ui.claim` do
///   agente vale, e a tecla dela é `CONFLICT` — a linha não muda.
///
/// No código de antes, cada tecla do `login` era `CONFLICT` (a primeira
/// parte do caso `caminho: a sequencia solta o ui.claim da linha do
/// fisico`).
pub(super) fn caminho_sem_ninguem_a_tecla_solta_o_ui_claim_da_linha_de_comando() -> Resultado {
    use crate::coordenacao::SOLTO_SEM_NINGUEM;
    crate::pessoas::esquecer_registradas();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    let linha = crate::ui::ID_DA_LINHA_DE_COMANDO;
    let recurso = crate::coordenacao::recurso(linha);
    let r = super::com_agentes_de_teste(|| {
        crate::interpretador::desativar_para_teste();
        crate::interpretador::abrir_console(Console::Fisico);
        let (mut agente, mut sessao) = super::conectado(1)?;
        let mut tomar = |id: u32| {
            super::pela_porta(
                &mut agente,
                &mut sessao,
                "ui.claim",
                &format!(r#"{{"id":{id},"ttl_ms":60000}}"#),
            )
        };
        // O físico, sem ninguém.
        if !tomar(linha)?.contains(r#""ok":true"#) {
            return Err("o agente nao arrendou a linha de comando sem ninguem");
        }
        let seq = super::seq_da_auditoria();
        super::digitar_pelo_teclado("login\n")?;
        super::atender_consoles();
        if crate::interpretador::modo() != Modo::Nome
            || soltos(seq, &recurso, SOLTO_SEM_NINGUEM) != 1
            || crate::coordenacao::estado(&recurso).arrendamento.is_some()
        {
            return Err("sem ninguem, a tecla da pessoa nao soltou o ui.claim do agente");
        }
        super::digitar_pelo_teclado("\n")?;
        super::atender_consoles();
        if crate::interpretador::modo() != Modo::Comando {
            return Err("o nome vazio nao devolveu a linha de comando");
        }
        // O Enter da linha vazia.
        if !tomar(linha)?.contains(r#""ok":true"#) {
            return Err("o agente nao arrendou de novo a linha");
        }
        let seq = super::seq_da_auditoria();
        super::digitar_pelo_teclado("\n")?;
        super::atender_consoles();
        if soltos(seq, &recurso, SOLTO_SEM_NINGUEM) != 1
            || crate::coordenacao::estado(&recurso).arrendamento.is_some()
        {
            return Err("o enter da linha vazia nao soltou o ui.claim do agente");
        }
        // Com a Pessoa entrada: a regra de sempre.
        crate::interpretador::entrar_para_teste(Console::Fisico, "ana", "operador");
        if !tomar(linha)?.contains(r#""ok":true"#) {
            return Err("o agente nao arrendou a linha com a pessoa entrada");
        }
        let seq = super::seq_da_auditoria();
        super::digitar_pelo_teclado("a")?;
        super::atender_consoles();
        let conflito = !super::registros_depois(seq, |e| {
            e.metodo == "keyboard" && e.recurso == recurso && e.codigo == politica::Codigo::Conflict
        })
        .is_empty();
        if !linha_do_fisico().is_empty()
            || !conflito
            || soltos(seq, &recurso, SOLTO_SEM_NINGUEM) != 0
        {
            return Err("com a pessoa entrada, a tecla dela soltou o ui.claim do agente");
        }
        // Num Terminal sem ninguém.
        crate::interpretador::desativar_para_teste();
        super::pareamento::com_o_terminal_de_verdade(|console, _, recurso_t| {
            let campo = super::campo_do_terminal().ok_or("o terminal sem o campo")?;
            let resposta = super::pela_porta(
                &mut agente,
                &mut sessao,
                "ui.claim",
                &format!(r#"{{"id":{campo},"ttl_ms":60000}}"#),
            )?;
            if !resposta.contains(r#""ok":true"#) {
                return Err("o agente nao arrendou a linha do terminal sem ninguem");
            }
            let seq = super::seq_da_auditoria();
            super::digitar_no_console(console, "login\n");
            if crate::interpretador::linha_de_teste(console) != Some((Modo::Nome, 0))
                || soltos(seq, recurso_t, SOLTO_SEM_NINGUEM) != 1
            {
                return Err("sem ninguem no terminal, a tecla nao soltou o ui.claim do agente");
            }
            super::digitar_no_console(console, "\n");
            Ok(())
        })
    });
    crate::interpretador::desativar_para_teste();
    crate::coordenacao::esquecer();
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    r
}

// ---------------------------------------------------------------------------
// C3 (a)+(b): o Terminal que cai no meio da senha
// ---------------------------------------------------------------------------

/// Como o Terminal sai em `caminho_o_terminal_que_cai_no_meio_da_senha`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Saida {
    /// Encerrado como um administrador o encerra: morre sem fechar nada, e
    /// o coletor tira a janela e o pseudo-terminal.
    Queda,
    /// Pedido de sair: fecha o pseudo-terminal e sai.
    EmOrdem,
}

/// Uma rodada: o Terminal com a linha `ate` — o `login` e o nome, ou nada
/// —, a Pessoa digita `na_fila` na janela dele sem a tarefa entregar, e ele
/// sai; depois, ela digita `depois` e o Enter, no teclado da máquina.
/// `conferir` roda no fim, ainda dentro do Terminal de verdade: a limpeza
/// dele acaba o engolir que tiver sobrado no físico.
fn uma_queda(
    saida: Saida,
    ate: &str,
    na_fila: &str,
    depois: &str,
    conferir: impl FnOnce() -> Resultado,
) -> Resultado {
    super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        let terminal = o_terminal()?;
        super::digitar_no_console(console, ate);
        if !foco_no_terminal(console) {
            return Err("o terminal sem o foco");
        }
        // O histórico começa aqui: o que vem antes — o `login` e o nome,
        // que entram nele — não é o que se confere.
        let _ = tirar_o_historico();
        super::digitar_pelo_teclado(na_fila)?;
        if !crate::teclado::teclas_para_a_janela() {
            return Err("as teclas nao ficaram na fila da janela");
        }
        match saida {
            Saida::Queda => {
                crate::contencao::encerrar_processo(terminal)?;
            }
            Saida::EmOrdem => {
                let _ = crate::eventos::publicar(
                    protocolo::usuario::evento::CANAL_DO_TERMINAL,
                    protocolo::usuario::evento::Evento {
                        tipo: protocolo::usuario::evento::tipo::ENCERRAR,
                        ..Default::default()
                    },
                );
            }
        }
        super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
            .map_err(|_| "o terminal nao saiu")?;
        super::esperar_ate(|| !crate::superficies::foco_ativo(), 600)
            .map_err(|_| "o foco ficou na janela do terminal")?;
        super::esperar_ate(
            || crate::pseudoterminal::console_do_dono(terminal).is_none(),
            600,
        )
        .map_err(|_| "o pseudo-terminal do terminal nao fechou")?;
        // Com a linha da credencial, o físico começa a engolir na saída —
        // no coletor, noutro núcleo, logo depois de o foco cair.
        if !ate.is_empty() {
            super::esperar_ate(
                || crate::interpretador::engolindo_de_teste(Console::Fisico),
                600,
            )
            .map_err(|_| "o fisico nao passou a engolir na saida do terminal")?;
        }
        super::digitar_pelo_teclado(depois)?;
        super::atender_consoles();
        conferir()
    })
}

/// O que não pode ter ido a lugar nenhum: nem a linha do físico, nem a tela,
/// nem o histórico.
fn nada_de(segredo: &str, historico: &str) -> Resultado {
    if linha_do_fisico().contains(segredo)
        || linhas_do_console().iter().any(|l| l.contains(segredo))
        || segredo.chars().any(|c| historico.contains(c))
    {
        crate::log_error!(
            "teste",
            "a linha do fisico tem {} caractere(s)",
            linha_do_fisico().len()
        );
        return Err("o que a pessoa digitou no terminal que caiu apareceu no fisico");
    }
    Ok(())
}

/// O Terminal que sai no meio da senha (a C3):
///
/// - **(a)** com a linha dele pedindo a senha e o foco na janela dele, o que
///   a Pessoa digita depois da saída vai ao físico — o foco caiu — e é
///   engolido até o Enter: não ecoa, não entra na linha do físico, na
///   árvore nem no histórico, e o Enter não executa nada; o físico diz que
///   engole (`crate::interpretador::AVISO_DA_QUEDA`), e depois do Enter a
///   linha seguinte executa como sempre. Pela queda — o processo encerrado
///   — e pela saída em ordem, que fecha o pseudo-terminal antes da janela.
/// - **(b)** o que ela digitou na janela dele e ainda estava na fila das
///   janelas some: com a linha pedindo um comando — sem o engolir do (a)
///   —, nada chega ao físico, e a tecla seguinte vai a ele normalmente. E
///   com os coletores segurados — a janela do morto ainda na tela, com o
///   foco —: sem quem escute nela, com o pseudo-terminal aberto, e depois
///   com ele fechado, a tecla dela também some.
///
/// No código de antes (a sonda D do adversário do sub-lote (b)), o resto da
/// senha e o que estava na fila iam à linha de comando do físico: ecoavam,
/// e entravam no histórico e na árvore.
pub(super) fn caminho_o_terminal_que_cai_no_meio_da_senha() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    crate::interpretador::ativar_para_teste();
    let r = (|| -> Resultado {
        for saida in [Saida::Queda, Saida::EmOrdem] {
            let desde = crate::log::total_emitidos();
            let _ = tirar_o_historico();
            uma_queda(saida, "login\nbia\n", "qz", "gredo", || {
                let historico = tirar_o_historico();
                nada_de("qz", &historico)?;
                nada_de("gredo", &historico)?;
                if !crate::interpretador::engolindo_de_teste(Console::Fisico)
                    || !linhas_do_console()
                        .iter()
                        .any(|l| l.contains("o terminal saiu no meio de uma credencial"))
                {
                    return Err("o fisico nao engole o resto da senha do terminal que saiu");
                }
                super::digitar_pelo_teclado("\n")?;
                super::atender_consoles();
                if crate::interpretador::engolindo_de_teste(Console::Fisico)
                    || executou_no_fisico(desde)
                    || !linha_do_fisico().is_empty()
                {
                    return Err("o enter nao acabou o engolir, ou executou o resto da senha");
                }
                // O normal de volta.
                super::digitar_pelo_teclado("ajuda\n")?;
                super::atender_consoles();
                if no_console(desde, "executado: ajuda (pessoa) em console") != 1 {
                    return Err("depois do enter, a linha do fisico nao executou");
                }
                Ok(())
            })?;
        }
        // (a), na outra ordem: o pseudo-terminal fecha com o foco ainda na
        // janela — o coletor das superfícies segurado —, e o físico já
        // engole antes de a janela sair.
        super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
            let desde = crate::log::total_emitidos();
            let terminal = o_terminal()?;
            super::digitar_no_console(console, "login\nbia\n");
            if !foco_no_terminal(console) {
                return Err("o terminal sem o foco");
            }
            crate::fios::segurar_o_coletor_de_teste();
            let r = (|| -> Resultado {
                crate::contencao::encerrar_processo(terminal)?;
                super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
                    .map_err(|_| "o terminal nao morreu")?;
                super::esperar_ate(
                    || crate::pseudoterminal::console_do_dono(terminal).is_none(),
                    600,
                )
                .map_err(|_| "o pseudo-terminal do morto nao fechou")?;
                // O pseudo-terminal sai da tabela antes de o console dele
                // fechar — o coletor o marca, e então fecha o console, que
                // põe o físico a engolir —: espera-se o fim disso.
                let engole = super::esperar_ate(
                    || crate::interpretador::engolindo_de_teste(Console::Fisico),
                    600,
                )
                .is_ok();
                if !crate::superficies::foco_ativo() {
                    return Err("a janela do terminal morto saiu antes da hora");
                }
                if !engole {
                    return Err(
                        "o pseudo-terminal que fechou com o foco na janela nao pos o fisico a engolir",
                    );
                }
                Ok(())
            })();
            crate::fios::soltar_o_coletor_de_teste();
            r?;
            super::esperar_ate(|| !crate::superficies::foco_ativo(), 600)
                .map_err(|_| "o foco ficou na janela do terminal")?;
            let _ = tirar_o_historico();
            super::digitar_pelo_teclado("gredo\n")?;
            super::atender_consoles();
            nada_de("gredo", &tirar_o_historico())?;
            if crate::interpretador::engolindo_de_teste(Console::Fisico)
                || executou_no_fisico(desde)
            {
                return Err("o enter nao acabou o engolir, ou executou o resto da senha");
            }
            Ok(())
        })?;
        // (a), na ordem da queda: o pseudo-terminal segurado — o coletor dele
        // pausado —, a janela sai e o foco cai antes de o console fechar, e
        // o físico já engole, pelo coletor das superfícies.
        super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
            let desde = crate::log::total_emitidos();
            let terminal = o_terminal()?;
            super::digitar_no_console(console, "login\nbia\n");
            if !foco_no_terminal(console) {
                return Err("o terminal sem o foco");
            }
            crate::pseudoterminal::pausar_o_coletor_de_teste(true);
            let r = (|| -> Resultado {
                crate::contencao::encerrar_processo(terminal)?;
                super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
                    .map_err(|_| "o terminal nao morreu")?;
                super::esperar_ate(|| !crate::superficies::foco_ativo(), 600)
                    .map_err(|_| "o foco ficou na janela do terminal morto")?;
                let engole = super::esperar_ate(
                    || crate::interpretador::engolindo_de_teste(Console::Fisico),
                    600,
                )
                .is_ok();
                if crate::pseudoterminal::console_do_dono(terminal).is_none() {
                    return Err("o pseudo-terminal do morto fechou antes da hora");
                }
                if !engole {
                    return Err("o foco que caiu da janela da senha nao pos o fisico a engolir");
                }
                Ok(())
            })();
            crate::pseudoterminal::pausar_o_coletor_de_teste(false);
            r?;
            let _ = tirar_o_historico();
            super::digitar_pelo_teclado("gredo\n")?;
            super::atender_consoles();
            nada_de("gredo", &tirar_o_historico())?;
            if crate::interpretador::engolindo_de_teste(Console::Fisico)
                || executou_no_fisico(desde)
            {
                return Err("o enter nao acabou o engolir, ou executou o resto da senha");
            }
            Ok(())
        })?;
        // (b): a linha de comando, e as teclas da fila.
        let desde = crate::log::total_emitidos();
        let _ = tirar_o_historico();
        uma_queda(Saida::Queda, "", "qz", "", || {
            let historico = tirar_o_historico();
            nada_de("qz", &historico)?;
            if crate::interpretador::engolindo_de_teste(Console::Fisico) {
                return Err("o fisico engoliu sem a linha do terminal pedir uma credencial");
            }
            Ok(())
        })?;
        super::digitar_pelo_teclado("ab")?;
        super::atender_consoles();
        if linha_do_fisico() != "ab" || executou_no_fisico(desde) {
            return Err("a tecla depois da queda nao foi ao fisico");
        }
        super::teclar(14);
        super::teclar(14);
        super::atender_consoles();
        // (b), com os coletores segurados: a janela do Terminal morto ainda
        // na tela, com o foco — primeiro sem quem escute nela e com o
        // pseudo-terminal aberto, depois com ele fechado.
        let r = super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
            let terminal = o_terminal()?;
            if !foco_no_terminal(console) {
                return Err("o terminal sem o foco");
            }
            let _ = tirar_o_historico();
            crate::fios::segurar_o_coletor_de_teste();
            crate::pseudoterminal::pausar_o_coletor_de_teste(true);
            let r = (|| -> Resultado {
                super::digitar_pelo_teclado("qz")?;
                crate::contencao::encerrar_processo(terminal)?;
                super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
                    .map_err(|_| "o terminal nao morreu")?;
                if crate::pseudoterminal::console_do_dono(terminal).is_none()
                    || !crate::superficies::foco_ativo()
                {
                    return Err("o coletor tirou o terminal antes da hora");
                }
                super::atender_consoles();
                crate::pseudoterminal::pausar_o_coletor_de_teste(false);
                super::esperar_ate(
                    || crate::pseudoterminal::console_do_dono(terminal).is_none(),
                    600,
                )
                .map_err(|_| "o pseudo-terminal do morto nao fechou")?;
                if !crate::superficies::foco_ativo() {
                    return Err("a janela do terminal morto saiu antes da hora");
                }
                super::digitar_pelo_teclado("qz")?;
                super::atender_consoles();
                Ok(())
            })();
            crate::pseudoterminal::pausar_o_coletor_de_teste(false);
            crate::fios::soltar_o_coletor_de_teste();
            r?;
            let historico = tirar_o_historico();
            nada_de("qz", &historico)?;
            if crate::interpretador::engolindo_de_teste(Console::Fisico) {
                return Err("o fisico engoliu sem a linha do terminal pedir uma credencial");
            }
            Ok(())
        });
        r?;
        if executou_no_fisico(desde) || !linha_do_fisico().is_empty() {
            return Err("a tecla da janela do terminal morto foi ao fisico");
        }
        Ok(())
    })();
    crate::fios::soltar_o_coletor_de_teste();
    crate::pseudoterminal::pausar_o_coletor_de_teste(false);
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

// ---------------------------------------------------------------------------
// C4 (a): com o console por cima, a linha do físico é da Pessoa
// ---------------------------------------------------------------------------

/// Com o console por cima, a árvore não edita a linha do físico (a C4 (a)),
/// com a Pessoa entrada nele:
///
/// - o `set_value`, o `cancel` e o `confirm` de um agente são recusados,
///   com o motivo, e a linha que a Pessoa digitou fica como está — e não
///   executa —; a versão dela não anda com as recusas;
/// - o `ui.claim` também, gravado (`CONFLICT`, com o motivo);
/// - o `confirm` que passou pela conferência antes da sequência, e chega
///   depois dela, não executa a linha;
/// - o controle: depois do `Esc`, o `set_value` do agente volta a valer.
///
/// No código de antes, o `set_value` do agente entre as teclas dela
/// reescrevia a linha: o `login` virava outra coisa (o residual do
/// sub-lote (c)).
pub(super) fn caminho_com_o_console_por_cima_a_arvore_nao_edita_a_linha_do_fisico() -> Resultado {
    use crate::interpretador::LINHA_DO_CONSOLE_POR_CIMA;
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    let linha = crate::ui::ID_DA_LINHA_DE_COMANDO;
    let recurso = crate::coordenacao::recurso(linha);
    let r = super::com_agentes_de_teste(|| {
        crate::interpretador::ativar_para_teste();
        let (mut agente, mut sessao) = super::conectado(1)?;
        let mut pedir = |metodo: &str, params: String| {
            super::pela_porta(&mut agente, &mut sessao, metodo, &params)
        };
        apertar_a_sequencia();
        super::atender_consoles();
        if !crate::superficies::console_por_cima() {
            return Err("a sequencia nao pos o console por cima");
        }
        let desde = crate::log::total_emitidos();
        super::digitar_pelo_teclado("ajud")?;
        super::atender_consoles();
        let versao = crate::coordenacao::estado(&recurso).versao;
        for (acao, valor) in [
            ("set_value", r#","value":"logout""#),
            ("cancel", ""),
            ("confirm", ""),
        ] {
            let resposta = pedir(
                "ui.act",
                format!(r#"{{"id":{linha},"action":"{acao}"{valor}}}"#),
            )?;
            if !resposta.contains(r#""ok":false"#) || !resposta.contains(LINHA_DO_CONSOLE_POR_CIMA)
            {
                crate::log_error!("teste", "{}: {}", acao, resposta);
                return Err("com o console por cima, a arvore editou a linha do fisico");
            }
        }
        let seq = super::seq_da_auditoria();
        let resposta = pedir("ui.claim", format!(r#"{{"id":{linha},"ttl_ms":60000}}"#))?;
        let gravada = super::registros_depois(seq, |e| {
            e.metodo == "ui.claim"
                && e.recurso == recurso
                && e.codigo == politica::Codigo::Conflict
                && e.detalhe == crate::interpretador::ARRENDAR_O_CONSOLE_POR_CIMA
        })
        .len();
        if !resposta.contains(r#""ok":false"#) || gravada != 1 {
            crate::log_error!("teste", "ui.claim: {}", resposta);
            return Err("com o console por cima, o ui.claim do agente nao foi recusado e gravado");
        }
        if linha_do_fisico() != "ajud"
            || crate::coordenacao::estado(&recurso).versao != versao
            || executou_no_fisico(desde)
        {
            return Err("as recusas mexeram na linha do fisico");
        }
        // A edição que passou pela conferência antes da sequência e chega
        // depois dela, na seção que edita.
        if crate::interpretador::definir("logout") != Err(LINHA_DO_CONSOLE_POR_CIMA)
            || linha_do_fisico() != "ajud"
        {
            return Err("a edicao da arvore que chegou com o console por cima mudou a linha");
        }
        // O `confirm` que passou antes da sequência e chega depois dela.
        let executado = crate::interpretador::confirmar(crate::ui::Origem::Agente(1));
        if !executado.is_empty() || linha_do_fisico() != "ajud" || executou_no_fisico(desde) {
            return Err("o confirm do agente que chegou com o console por cima executou a linha");
        }
        // A Pessoa a termina.
        super::digitar_pelo_teclado("a\n")?;
        super::atender_consoles();
        if no_console(desde, "executado: ajuda (pessoa) em console") != 1 {
            return Err("a linha da pessoa nao executou");
        }
        // O controle: sem o console por cima, a regra de sempre.
        sair_do_console_por_cima();
        let resposta = pedir(
            "ui.act",
            format!(r#"{{"id":{linha},"action":"set_value","value":"ajuda"}}"#),
        )?;
        if !resposta.contains(r#""ok":true"#) || linha_do_fisico() != "ajuda" {
            crate::log_error!("teste", "set_value depois do esc: {}", resposta);
            return Err("depois do esc, o set_value do agente nao valeu");
        }
        // O `confirm` do agente que passou pela conferência, e a sequência
        // antes da seção que copia a linha (o A4 do adversário dos
        // residuais): não executa, e a linha fica.
        fn a_sequencia_no_meio() {
            crate::superficies::trazer_o_console();
            crate::interpretador::limpar();
        }
        let desde = crate::log::total_emitidos();
        crate::interpretador::no_meio_de_teste(Some((
            crate::interpretador::NoMeio::DoConfirmar,
            a_sequencia_no_meio,
        )));
        let executado = crate::interpretador::confirmar(crate::ui::Origem::Agente(1));
        crate::interpretador::no_meio_de_teste(None);
        if !crate::superficies::console_por_cima() {
            return Err("a sequencia no meio do confirm nao pos o console por cima");
        }
        if !executado.is_empty() || executou_no_fisico(desde) || linha_do_fisico() != "ajuda" {
            return Err("o confirm do agente executou depois da sequencia");
        }
        sair_do_console_por_cima();
        Ok(())
    });
    sair_do_console_por_cima();
    crate::interpretador::desativar_para_teste();
    crate::coordenacao::esquecer();
    crate::teclado::esvaziar();
    r
}

// ---------------------------------------------------------------------------
// C5 (b): a senha junto do comando
// ---------------------------------------------------------------------------

/// Um leitor da árvore em laço noutro núcleo — o valor da linha do físico e
/// o do campo do Terminal —, para `caminho_a_senha_junto_do_comando_nao_ecoa_nem_aparece`.
mod leitor {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

    static PARAR: AtomicBool = AtomicBool::new(false);
    static PARADO: AtomicBool = AtomicBool::new(true);
    /// A camada do Terminal, se há uma a ler.
    static CAMADA: AtomicU64 = AtomicU64::new(0);
    pub static VIU: AtomicBool = AtomicBool::new(false);
    pub static LEITURAS: AtomicU64 = AtomicU64::new(0);

    fn ve(texto: &str) -> bool {
        texto.contains("qz")
    }

    extern "C" fn ler(_: u64) -> ! {
        while !PARAR.load(SeqCst) {
            let mut viu = crate::interpretador::com_valor(ve);
            let camada = CAMADA.load(SeqCst) as u32;
            if camada != 0 {
                viu |= crate::superficies::com_descricao(camada, |d| {
                    d.elementos
                        .iter()
                        .any(|e| e.valor.as_deref().is_some_and(ve))
                })
                .unwrap_or(false);
            }
            if viu {
                VIU.store(true, SeqCst);
            }
            LEITURAS.fetch_add(1, SeqCst);
            crate::fios::ceder();
        }
        PARADO.store(true, SeqCst);
        crate::fios::terminar()
    }

    pub fn soltar(camada: u32) -> super::Resultado {
        CAMADA.store(camada as u64, SeqCst);
        VIU.store(false, SeqCst);
        LEITURAS.store(0, SeqCst);
        PARAR.store(false, SeqCst);
        PARADO.store(false, SeqCst);
        if let Err(motivo) = crate::fios::criar("leitor-da-arvore", ler, 0) {
            PARADO.store(true, SeqCst);
            return Err(motivo);
        }
        super::super::esperar_cedendo(|| LEITURAS.load(SeqCst) > 0, 100)
            .map_err(|_| "o leitor da arvore nao leu")
    }

    pub fn parar() -> super::Resultado {
        PARAR.store(true, SeqCst);
        super::super::esperar_cedendo(|| PARADO.load(SeqCst), 600)
            .map_err(|_| "o leitor da arvore nao parou")
    }
}

/// Os contadores do `system.read` estão retidos agora — o `irq.stats` diz
/// `"held": true`.
fn retidos() -> Result<bool, &'static str> {
    Ok(super::chamar("irq.stats", "{}")?.contains(r#""held":true"#))
}

/// No físico, pelo teclado: `prefixo` e então o segredo `qzsegr`, tecla a
/// tecla. Depois de cada tecla do segredo: a árvore mostra só o `prefixo`,
/// a tela não o tem, a versão da linha e o `revision` não andam, e os
/// contadores estão retidos. Depois, o apagar volta até antes do espaço do
/// prefixo — a linha volta a se mostrar inteira — e o Enter da linha com o
/// segredo de novo não o deixa na tela.
fn no_fisico(prefixo: &str) -> Resultado {
    let recurso = crate::coordenacao::recurso(crate::ui::ID_DA_LINHA_DE_COMANDO);
    super::digitar_pelo_teclado(prefixo)?;
    super::atender_consoles();
    if linha_do_fisico() != prefixo {
        return Err("o prefixo nao ficou na linha do fisico");
    }
    let versao = crate::coordenacao::estado(&recurso).versao;
    let revisao = crate::ui::revisao();
    for c in "qzsegr".chars() {
        super::digitar_pelo_teclado(&format!("{c}"))?;
        super::atender_consoles();
        if linha_do_fisico() != prefixo
            || linhas_do_console().iter().any(|l| l.contains("qz"))
            || crate::coordenacao::estado(&recurso).versao != versao
            || crate::ui::revisao() != revisao
            || !retidos()?
        {
            crate::log_error!(
                "teste",
                "{:?}: versao {} -> {}, revision {} -> {}",
                prefixo,
                versao,
                crate::coordenacao::estado(&recurso).versao,
                revisao,
                crate::ui::revisao()
            );
            return Err("a senha junto do comando apareceu, ou andou um rastro");
        }
    }
    // O apagar: o segredo e o espaço.
    for _ in 0.."qzsegr".len() + 1 {
        super::teclar(14);
    }
    super::atender_consoles();
    let sem_o_espaco = &prefixo[..prefixo.len() - 1];
    let na_tela = format!("{}{sem_o_espaco}", protocolo::usuario::terminal::PROMPT);
    if linha_do_fisico() != sem_o_espaco
        || retidos()?
        || !linhas_do_console()
            .iter()
            .any(|l| l.trim_end().ends_with(na_tela.trim_end()))
    {
        return Err("o apagar nao devolveu a linha que se mostra, na arvore e na tela");
    }
    // De novo, e o Enter.
    super::digitar_pelo_teclado(" qzsegr\n")?;
    super::atender_consoles();
    if linhas_do_console().iter().any(|l| l.contains("qz")) || retidos()? {
        return Err("o enter da linha com a senha a mostrou, ou deixou os contadores retidos");
    }
    Ok(())
}

/// O texto depois de `senha ` e de `login <nome> ` (a C5 (b)):
///
/// - no físico, pelo teclado: não ecoa, a árvore mostra só o comando, a
///   versão da linha e o `revision` não andam com ele, os contadores ficam
///   retidos, e o histórico não o tem; o `senha <algo>` é recusado no Enter,
///   e o `login <nome> <algo>` também — a linha não passa a pedir a senha
///   com o segredo no nome;
/// - num Terminal, pelo console dele: o campo da linha de comando na árvore
///   — o que o Terminal desenha do eco — mostra só o comando;
/// - um leitor da árvore em laço noutro núcleo não vê o segredo em nenhuma
///   leitura.
///
/// No código de antes, o texto ecoava, ia à árvore e andava a versão a
/// cada tecla (o A2 do adversário do sub-lote (d)).
pub(super) fn caminho_a_senha_junto_do_comando_nao_ecoa_nem_aparece() -> Resultado {
    use core::sync::atomic::Ordering::SeqCst;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    crate::interpretador::ativar_para_teste();
    let r = (|| -> Resultado {
        leitor::soltar(0)?;
        let fisico = (|| -> Resultado {
            let _ = tirar_o_historico();
            no_fisico("senha ")?;
            if !linhas_do_console()
                .iter()
                .any(|l| l.contains("`senha` nao recebe nada na linha"))
            {
                return Err("o enter de senha com algo nao foi recusado");
            }
            no_fisico("login bia ")?;
            // Um aviso do pareamento no meio da senha junto do comando (o A3
            // do adversário dos residuais): os contadores continuam retidos,
            // e a linha continua mostrando só o comando.
            super::digitar_pelo_teclado("senha qz")?;
            super::atender_consoles();
            if !retidos()? {
                return Err("a senha junto do comando nao reteve os contadores");
            }
            crate::interpretador::aviso_do_pareamento(
                Console::Fisico,
                crate::interpretador::abertura_de_teste(Console::Fisico),
                // Uma cerimônia que não é a do console: o aviso só escreve
                // o texto — e o bit —, e não marca cerimônia nenhuma como
                // acabada.
                0,
                "um aviso de pareamento de outra cerimonia",
            );
            if !retidos()? || linha_do_fisico() != "senha " {
                return Err("um aviso do pareamento soltou a retencao da senha junto do comando");
            }
            for _ in 0.."senha qz".len() {
                super::teclar(14);
            }
            super::atender_consoles();
            if !linha_do_fisico().is_empty() || retidos()? {
                return Err("o apagar nao esvaziou a linha");
            }
            if crate::interpretador::modo() != Modo::Comando
                || !linhas_do_console()
                    .iter()
                    .any(|l| l.contains("`login` recebe so o nome"))
            {
                return Err("o login com algo depois do nome nao foi recusado");
            }
            let historico = tirar_o_historico();
            if historico.contains('q') || historico.contains('z') || !historico.contains("senha ") {
                crate::log_error!("teste", "o historico tem {} tecla(s)", historico.len());
                return Err("a senha junto do comando entrou no historico");
            }
            Ok(())
        })();
        let leu = leitor::LEITURAS.load(SeqCst);
        leitor::parar()?;
        fisico?;
        if leitor::VIU.load(SeqCst) {
            return Err("o leitor em laco viu a senha junto do comando no fisico");
        }
        crate::log_info!("teste", "o leitor em laco leu {} vezes o fisico", leu);
        // Num Terminal.
        super::pareamento::com_o_terminal_de_verdade(|console, camada, _| {
            let campo = super::campo_do_terminal().ok_or("o terminal sem o campo")?;
            let (_, indice) = crate::ui::elemento_de(campo).ok_or("o campo sem indice")?;
            let valor = move || {
                crate::superficies::com_descricao(camada, |d| {
                    d.elementos.get(indice).and_then(|e| e.valor.clone())
                })
                .flatten()
                .unwrap_or_default()
            };
            leitor::soltar(camada)?;
            let r = (|| -> Resultado {
                for prefixo in ["senha ", "login bia "] {
                    super::digitar_no_console(console, &format!("{prefixo}qzsegr"));
                    super::esperar_ate(|| valor().trim_end() == prefixo.trim_end(), 600).map_err(
                        |_| "o campo do terminal nao mostrou o comando, ou mostrou a senha",
                    )?;
                    if crate::interpretador::linha_de_teste(console)
                        != Some((Modo::Comando, prefixo.len() + 6))
                    {
                        return Err("a linha do terminal nao tem o que se digitou");
                    }
                    super::digitar_no_console(console, "\n");
                }
                // O que o Terminal desenha passa pelo leitor antes do fim.
                super::esperar_ate(|| valor().is_empty(), 600)
                    .map_err(|_| "o campo do terminal nao esvaziou depois do enter")?;
                Ok(())
            })();
            leitor::parar()?;
            r?;
            if leitor::VIU.load(SeqCst) {
                return Err("o leitor em laco viu a senha junto do comando no terminal");
            }
            Ok(())
        })
    })();
    let _ = leitor::parar();
    crate::interpretador::desativar_para_teste();
    crate::coordenacao::esquecer();
    crate::teclado::esvaziar();
    r
}

// ---------------------------------------------------------------------------
// O adversário dos residuais: A1 (a barra com a janela protegida) e A2 (a
// queda contra o coletor)
// ---------------------------------------------------------------------------

/// O retângulo em que as camadas `a` e `b` se cruzam na tela, e o ponto do
/// meio dele.
fn no_cruzamento(a: u32, b: u32) -> Option<(u32, u32)> {
    let (xa, ya, la, aa) = onde_esta(a)?;
    let (xb, yb, lb, ab) = onde_esta(b)?;
    let (x0, y0) = (xa.max(xb), ya.max(yb));
    let (x1, y1) = (
        (xa + la as i32).min(xb + lb as i32),
        (ya + aa as i32).min(yb + ab as i32),
    );
    (x1 > x0 && y1 > y0 && x0 >= 0 && y0 >= 0)
        .then_some((((x0 + x1) / 2) as u32, ((y0 + y1) / 2) as u32))
}

/// Quantas camadas há agora.
fn camadas() -> usize {
    let mut n = 0;
    crate::grafico::camadas(|_| n += 1);
    n
}

/// O `press` de um agente no "Sobre" e no "Terminal" da barra com uma janela
/// protegida (o A1 do adversário dos residuais):
///
/// - o controle: com o Terminal na linha de comando, o `press` do agente no
///   "Sobre" o abre;
/// - com o Terminal na linha da senha, focado pelo clique da Pessoa, o
///   Terminal sobe acima do "Sobre" — a C1 (2) —, e o `press` do agente no
///   "Sobre" e no "Terminal" é recusado (`CONFLICT`, com o motivo), gravado
///   pela coordenação; nenhuma camada nova aparece, e no cruzamento do
///   Terminal com o "Sobre" a camada de cima continua a do Terminal.
///
/// No código de antes, o servidor de janelas — do mesmo principal que o
/// Terminal — trazia o "Sobre" por cima do Terminal da senha.
pub(super) fn caminho_com_a_janela_protegida_a_barra_do_agente_e_recusada() -> Resultado {
    use crate::ui::{
        Acao, BARRA_COM_A_JANELA_PROTEGIDA, ID_DO_BOTAO_SOBRE, ID_DO_BOTAO_TERMINAL, Origem,
    };
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    super::pareamento::com_o_terminal_de_verdade(|console, camada_t, _| {
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Agente(0))?;
        super::esperar_ate(|| camada_de("Sobre o Duke").is_some(), 600)
            .map_err(|_| "com a linha de comando, o press do agente nao abriu o sobre")?;
        let sobre = camada_de("Sobre o Duke").ok_or("o sobre sumiu")?;
        clicar_na(camada_t)?;
        if !foco_no_terminal(console) {
            return Err("o clique no terminal nao lhe deu o foco");
        }
        super::digitar_no_console(console, "login\nbia\n");
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0))
            || !crate::superficies::ha_janela_protegida()
        {
            return Err("o terminal nao pediu a senha com o foco");
        }
        let (x, y) = no_cruzamento(camada_t, sobre).ok_or("o sobre nao cruza o terminal")?;
        let de_cima = || crate::grafico::camada_em(x, y).map(|c| c.id);
        if de_cima() != Some(camada_t) {
            return Err("com a linha da senha, o sobre ficou por cima do terminal");
        }
        let antes = camadas();
        let seq = super::seq_da_auditoria();
        for id in [ID_DO_BOTAO_SOBRE, ID_DO_BOTAO_TERMINAL] {
            match crate::ui::agir(id, Acao::Pressionar, None, Origem::Agente(0)) {
                Err(r)
                    if r.motivo == BARRA_COM_A_JANELA_PROTEGIDA
                        && r.codigo == Some(politica::Codigo::Conflict) => {}
                outro => {
                    crate::log_error!("teste", "press {}: {:?}", id, outro.map(|_| ()));
                    return Err("com a janela protegida, o press do agente na barra passou");
                }
            }
        }
        let gravadas = super::registros_depois(seq, |e| {
            e.metodo == "ui.act"
                && e.codigo == politica::Codigo::Conflict
                && e.detalhe == BARRA_COM_A_JANELA_PROTEGIDA
        })
        .len();
        if gravadas != 2 {
            return Err("as recusas do press na barra nao foram gravadas");
        }
        // O servidor teria atendido nesse meio-tempo.
        let _ = super::esperar_ate(|| de_cima() != Some(camada_t) || camadas() != antes, 100);
        if de_cima() != Some(camada_t) || camadas() != antes {
            return Err("o press recusado trouxe uma janela por cima do terminal da senha");
        }
        Ok(())
    })
}

/// O console do Terminal que cai, para o gancho de
/// [`caminho_a_queda_do_terminal_contra_o_coletor_nas_duas_ordens`].
static CONSOLE_QUE_CAI: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

/// O gancho de uma ordem: o coletor tira a janela do Terminal morto no meio
/// do `fechar_console`.
fn o_coletor_tira_a_janela() {
    let _ = crate::superficies::recolher_orfas();
}

/// O gancho da outra: o console do Terminal fecha entre o foco cair da
/// janela e a conferência do console dela.
fn o_console_fecha() {
    let i = CONSOLE_QUE_CAI.load(core::sync::atomic::Ordering::SeqCst);
    crate::interpretador::fechar_console(Console::Terminal(i), "o terminal anterior morreu");
}

/// A queda do Terminal no meio da senha contra o coletor, nas duas ordens
/// (o A2 do adversário dos residuais): o `fechar_console` do pseudo-terminal
/// e o `recolher_orfas` que tira a janela correm em fios diferentes, e cada
/// metade marca o console antes de olhar a outra (`interpretador::QUEDA`).
/// Com os coletores segurados, a suíte põe uma no meio da outra:
///
/// - o coletor tira a janela depois de o console marcar que fechou pedindo,
///   e antes de ele ler o foco — quem engole é o coletor, pela marca;
/// - o console fecha depois de o foco cair da janela e antes de o coletor
///   conferir o console — quem engole é o `fechar_console`, pela marca do
///   coletor.
///
/// Nas duas, o físico engole, e o Enter acaba sem executar nada. No código
/// de antes, nenhuma das duas metades engolia: o `fechar_console` achava o
/// foco já fora da janela, e o coletor, o console já fechado.
pub(super) fn caminho_a_queda_do_terminal_contra_o_coletor_nas_duas_ordens() -> Resultado {
    use crate::interpretador::NoMeio;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    crate::interpretador::ativar_para_teste();
    let r = (|| -> Resultado {
        for ordem in 0..2 {
            let desde = crate::log::total_emitidos();
            super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
                let Console::Terminal(i) = console else {
                    return Err("o terminal sem console de terminal");
                };
                CONSOLE_QUE_CAI.store(i, core::sync::atomic::Ordering::SeqCst);
                let terminal = o_terminal()?;
                super::digitar_no_console(console, "login\nbia\n");
                if !foco_no_terminal(console)
                    || crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0))
                {
                    return Err("o terminal sem o foco na linha da senha");
                }
                crate::fios::segurar_o_coletor_de_teste();
                crate::pseudoterminal::pausar_o_coletor_de_teste(true);
                let r = (|| -> Resultado {
                    crate::contencao::encerrar_processo(terminal)?;
                    super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
                        .map_err(|_| "o terminal nao morreu")?;
                    if ordem == 0 {
                        // O pseudo-terminal fecha pelo coletor dele, e o das
                        // superfícies tira a janela no meio.
                        crate::interpretador::no_meio_de_teste(Some((
                            NoMeio::DoFechar,
                            o_coletor_tira_a_janela,
                        )));
                        crate::pseudoterminal::pausar_o_coletor_de_teste(false);
                    } else {
                        // A janela sai, e o console fecha no meio.
                        crate::superficies::no_meio_da_queda_de_teste(Some(o_console_fecha));
                        let _ = crate::superficies::recolher_orfas();
                    }
                    let engole = super::esperar_ate(
                        || crate::interpretador::engolindo_de_teste(Console::Fisico),
                        600,
                    )
                    .is_ok();
                    if crate::superficies::foco_ativo() {
                        return Err("a janela do terminal morto ficou com o foco");
                    }
                    if !engole {
                        crate::log_error!("teste", "a ordem {} da queda nao engoliu", ordem);
                        return Err("a queda contra o coletor nao pos o fisico a engolir");
                    }
                    Ok(())
                })();
                crate::interpretador::no_meio_de_teste(None);
                crate::superficies::no_meio_da_queda_de_teste(None);
                crate::pseudoterminal::pausar_o_coletor_de_teste(false);
                crate::fios::soltar_o_coletor_de_teste();
                r?;
                let _ = tirar_o_historico();
                super::digitar_pelo_teclado("gredo\n")?;
                super::atender_consoles();
                nada_de("gredo", &tirar_o_historico())?;
                if crate::interpretador::engolindo_de_teste(Console::Fisico)
                    || executou_no_fisico(desde)
                {
                    return Err("o enter nao acabou o engolir, ou executou o resto da senha");
                }
                Ok(())
            })?;
        }
        Ok(())
    })();
    crate::interpretador::no_meio_de_teste(None);
    crate::superficies::no_meio_da_queda_de_teste(None);
    crate::pseudoterminal::pausar_o_coletor_de_teste(false);
    crate::fios::soltar_o_coletor_de_teste();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}
