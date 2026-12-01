//! Os rastros indiretos da tecla — a DT-1, o sub-lote (d): a 3(d) e a 3(c).
//!
//! Um processo de outro principal — um programa que um agente lançou, sem
//! permissão especial além das do papel dele — observa a Pessoa digitar uma
//! senha: no físico e num Terminal, no login (sem ninguém entrado) e na
//! troca da própria senha (com a Pessoa entrada, quando a tecla arrendaria
//! a linha). A sonda tira um retrato de tudo o que ele lê — os relatórios do
//! `system.read`, a árvore (`ui.tree`), a versão e o prazo do campo, o
//! `revision` — antes e depois de cada tecla, e compara.
//!
//! - **A sonda.** Nenhum rastro que a decisão fechou anda tecla a tecla
//!   numa linha secreta: a versão, o prazo e o `revision`, e os contadores
//!   retidos. O Enter, sim.
//! - **A medida.** O mesmo retrato com intervalos parados do mesmo
//!   tamanho: o log da suíte (`sonda`) diz, por campo, em quantos intervalos
//!   com tecla e em quantos parados ele andou, e quanto.
//!
//! - **A tabela e a leitura cortada** (o adversário do sub-lote (d)): a
//!   tabela da retenção não cresce com os fios que nascem, são lidos e
//!   morrem durante a linha secreta; e a leitura de uma lista que a linha
//!   secreta corta no meio não perde a linha de interrupção que mostrava.
//! - **A primeira leitura e as contas do teclado** (o sub-lote (e)): a
//!   primeira leitura da linha secreta não mostra um valor de dentro dela, e
//!   as contas das teclas do `keyboard.read` ficam retidas.
//!
//! Cada caso que abre o físico do zero devolve, no fim, a pessoa de teste
//! que a suíte deixa nele entre os casos — o executor confere.
//!
//! A suíte não tem interrupção de teclado de verdade (as teclas entram por
//! `teclado::evento`): a sonda conta duas interrupções na linha do teclado
//! a cada tecla, o aperto e o soltar, como o tratador do 8042 contaria.

use super::Resultado;
use crate::agent::json::Json;
use crate::interpretador::Modo;
use crate::pessoas::Console;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Os relatórios que o processo observador lê: os do `system.read` sem
/// parâmetro, e a árvore do `ui.read`.
const RELATORIOS: &[&str] = &[
    "system.info",
    "system.uptime",
    "memory.stats",
    "heap.stats",
    "tasks.stats",
    "tasks.list",
    "threads.stats",
    "threads.list",
    "user.stats",
    "process.list",
    "display.info",
    "irq.stats",
    "traps.stats",
    "net.info",
    "ui.tree",
];

/// A linha da interrupção do teclado que a sonda conta a cada tecla — a do
/// 8042 no x86; no ARM, só um número de linha.
const LINHA_DO_TECLADO: usize = 1;

/// Quantas teclas, e quantos intervalos parados, cada fase observa.
const TECLAS: usize = 8;

/// Cada folha numérica dos relatórios, pelo caminho dela.
type Retrato = BTreeMap<String, u64>;

/// Um contêiner aberto na leitura do JSON.
enum Quadro {
    /// Um objeto: a chave de agora, e quantas já passaram.
    Objeto { chave: String, contadas: usize },
    /// Uma lista: o rótulo do elemento de agora — o índice, ou o primeiro
    /// campo dele, se é o `id`, a `line`, o `device` ou o `name`.
    Lista { rotulo: String, i: usize },
}

fn caminho(raiz: &str, pilha: &[Quadro]) -> String {
    let mut s = String::from(raiz);
    for q in pilha {
        s.push('.');
        match q {
            Quadro::Objeto { chave, .. } => s.push_str(chave),
            Quadro::Lista { rotulo, .. } => s.push_str(rotulo),
        }
    }
    s
}

/// O primeiro campo de um objeto de uma lista dá nome ao elemento, se é um
/// identificador: os fios por `id`, as linhas por `line`.
fn rotular(pilha: &mut [Quadro], valor: &str) {
    let n = pilha.len();
    if n < 2 {
        return;
    }
    let (antes, ultimo) = pilha.split_at_mut(n - 1);
    if let (Some(Quadro::Lista { rotulo, .. }), Quadro::Objeto { chave, contadas }) =
        (antes.last_mut(), &ultimo[0])
        && *contadas == 1
        && matches!(chave.as_str(), "id" | "line" | "device" | "name")
    {
        *rotulo = format!("{chave}={valor}");
    }
}

/// As folhas numéricas (sem sinal) de um JSON, cada uma pelo caminho.
fn folhas(json: &str, raiz: &str, r: &mut Retrato) {
    let b = json.as_bytes();
    let mut pilha: Vec<Quadro> = Vec::new();
    let mut espera_chave = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => {
                pilha.push(Quadro::Objeto {
                    chave: String::new(),
                    contadas: 0,
                });
                espera_chave = true;
                i += 1;
            }
            b'[' => {
                pilha.push(Quadro::Lista {
                    rotulo: String::from("0"),
                    i: 0,
                });
                espera_chave = false;
                i += 1;
            }
            b'}' | b']' => {
                pilha.pop();
                espera_chave = false;
                i += 1;
            }
            b',' => {
                match pilha.last_mut() {
                    Some(Quadro::Objeto { .. }) => espera_chave = true,
                    Some(Quadro::Lista { rotulo, i: n }) => {
                        *n += 1;
                        *rotulo = format!("{n}");
                    }
                    None => {}
                }
                i += 1;
            }
            b':' => {
                espera_chave = false;
                i += 1;
            }
            b'"' => {
                let inicio = i + 1;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                let texto = json.get(inicio..i.min(b.len())).unwrap_or("");
                i += 1;
                if espera_chave {
                    if let Some(Quadro::Objeto { chave, contadas }) = pilha.last_mut() {
                        *chave = String::from(texto);
                        *contadas += 1;
                    }
                    espera_chave = false;
                } else {
                    rotular(&mut pilha, texto);
                }
            }
            b'0'..=b'9' | b'-' => {
                let inicio = i;
                while i < b.len() && matches!(b[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    i += 1;
                }
                let texto = json.get(inicio..i).unwrap_or("");
                rotular(&mut pilha, texto);
                if let Ok(v) = texto.parse::<u64>() {
                    r.insert(caminho(raiz, &pilha), v);
                }
            }
            _ => i += 1,
        }
    }
}

/// O que o observador lê agora, e a versão e o prazo do campo `recurso`.
fn retratar(recurso: &str) -> Retrato {
    let mut r = Retrato::new();
    for nome in RELATORIOS {
        if let Ok(j) = super::chamar(nome, "{}") {
            folhas(&j, nome, &mut r);
        }
    }
    let e = crate::coordenacao::estado(recurso);
    r.insert(String::from("campo.versao"), e.versao);
    r.insert(
        String::from("campo.prazo"),
        e.arrendamento.map_or(0, |a| a.expira_ms),
    );
    r.insert(String::from("arvore.revisao"), crate::ui::revisao());
    r
}

/// O que não é contador: onde o fio está agora, e a hora.
fn instantaneo(caminho: &str) -> bool {
    caminho.ends_with(".core")
        || caminho.ends_with(".pinned")
        || caminho.ends_with(".uptime_ms")
        || caminho.ends_with(".ticks")
}

/// Um rastro que a decisão fechou: não anda tecla a tecla numa linha
/// secreta — ver o módulo `crate::rastro`.
fn fechado(caminho: &str) -> bool {
    !instantaneo(caminho)
        && (caminho.starts_with("irq.stats.")
            || caminho.starts_with("tasks.stats.")
            || caminho.starts_with("threads.stats.")
            || caminho.starts_with("user.stats.")
            || caminho.starts_with("heap.stats.")
            || caminho == "system.info.core_wakeups_sent"
            || caminho.starts_with("campo.")
            || caminho.starts_with("arvore.")
            || caminho == "ui.tree.revision"
            || (caminho.starts_with("ui.tree.")
                && (caminho.ends_with(".version")
                    || caminho.ends_with(".expires_ms")
                    || caminho.ends_with(".since_ms")))
            || ((caminho.starts_with("threads.list.") || caminho.starts_with("process.list."))
                && caminho.ends_with(".scheduled")))
}

/// Por campo: em quantos intervalos com tecla ele andou e quanto, e em
/// quantos parados.
#[derive(Default, Clone, Copy)]
struct Conta {
    teclas: u64,
    soma_teclas: u64,
    parados: u64,
    soma_parados: u64,
}

fn somar(contas: &mut BTreeMap<String, Conta>, a: &Retrato, b: &Retrato, com_tecla: bool) {
    for (caminho, depois) in b {
        let antes = a.get(caminho).copied().unwrap_or(0);
        if *depois == antes || instantaneo(caminho) {
            continue;
        }
        let c = contas.entry(caminho.clone()).or_default();
        let delta = depois.abs_diff(antes);
        if com_tecla {
            c.teclas += 1;
            c.soma_teclas += delta;
        } else {
            c.parados += 1;
            c.soma_parados += delta;
        }
    }
}

/// Observa `TECLAS` teclas de `texto` — cada uma entregue por `teclar`, que
/// só volta quando o console a consumiu — e outros tantos intervalos
/// parados. Grava a medida no log (`sonda`) e devolve os rastros fechados
/// que andaram com uma tecla.
fn sondar(
    fase: &str,
    recurso: &str,
    texto: &str,
    mut teclar: impl FnMut(char) -> Resultado,
) -> Result<Vec<String>, &'static str> {
    let mut contas: BTreeMap<String, Conta> = BTreeMap::new();
    for _ in 0..TECLAS {
        let a = retratar(recurso);
        let ate = crate::tempo::ticks() + 1;
        while crate::tempo::ticks() < ate {
            core::hint::spin_loop();
        }
        let b = retratar(recurso);
        somar(&mut contas, &a, &b, false);
    }
    for c in texto.chars().take(TECLAS) {
        let a = retratar(recurso);
        crate::irq::contabilizar(LINHA_DO_TECLADO);
        crate::irq::contabilizar(LINHA_DO_TECLADO);
        teclar(c)?;
        let b = retratar(recurso);
        somar(&mut contas, &a, &b, true);
    }
    let mut andaram = Vec::new();
    for (caminho, c) in &contas {
        crate::log_info!(
            "sonda",
            "{} {} tecla {}/{} +{} parado {}/{} +{}",
            fase,
            caminho,
            c.teclas,
            TECLAS,
            c.soma_teclas,
            c.parados,
            TECLAS,
            c.soma_parados
        );
        if c.teclas > 0 && fechado(caminho) {
            andaram.push(caminho.clone());
        }
    }
    Ok(andaram)
}

/// Uma tecla no físico, pelo teclado, consumida pelo console.
fn no_fisico(c: char) -> Resultado {
    let mut um = [0u8; 4];
    super::digitar_no_fisico_pelo_teclado(c.encode_utf8(&mut um))
}

/// Uma tecla na janela do Terminal do `console`, pelo teclado, até o
/// console dela a consumir: a linha cresce de um.
fn no_terminal(console: Console, c: char) -> Resultado {
    let antes = crate::interpretador::linha_de_teste(console).map_or(0, |(_, n)| n);
    let mut um = [0u8; 4];
    super::digitar_pelo_teclado(c.encode_utf8(&mut um))?;
    super::esperar_ate(
        || {
            super::atender_consoles();
            crate::interpretador::linha_de_teste(console).map_or(0, |(_, n)| n) > antes
        },
        600,
    )
    .map_err(|_| "a tecla nao chegou ao console do terminal")
}

/// Espera o console pedir o `modo`.
fn ate_o_modo(console: Console, modo: Modo) -> Resultado {
    super::esperar_ate(
        || {
            super::atender_consoles();
            crate::interpretador::linha_de_teste(console).map(|(m, _)| m) == Some(modo)
        },
        600,
    )
    .map_err(|_| "o console nao chegou ao modo esperado")
}

fn relatar(fase: &str, andaram: &[String]) -> Resultado {
    for caminho in andaram {
        crate::log_error!("teste", "{}: anda tecla a tecla: {}", fase, caminho);
    }
    if andaram.is_empty() {
        Ok(())
    } else {
        Err("um rastro fechado anda tecla a tecla numa linha secreta")
    }
}

/// O que `irq.stats` diz agora: se retém, e a conta da linha do teclado.
fn irq_relatado() -> Result<(bool, u64), &'static str> {
    let j = super::chamar("irq.stats", "{}")?;
    let r = Json(j.as_bytes());
    let retido = r
        .member("held")
        .and_then(|v| v.as_bool())
        .ok_or("o irq.stats nao diz se retem")?;
    let linhas = r.member("lines").ok_or("o irq.stats nao tem as linhas")?;
    let mut conta = 0;
    let mut i = 0;
    while let Some(l) = linhas.item(i) {
        if l.member("line").and_then(|v| v.as_u64()) == Some(LINHA_DO_TECLADO as u64) {
            conta = l.member("count").and_then(|v| v.as_u64()).unwrap_or(0);
        }
        i += 1;
    }
    Ok((retido, conta))
}

/// Com a linha secreta: o relatório retém, e a conta dele ficou atrás da
/// de agora — as teclas da sonda contaram, e ele não as mostra.
fn retido_atras() -> Resultado {
    let (retido, conta) = irq_relatado()?;
    if !retido || conta >= crate::irq::contagem_da_linha(LINHA_DO_TECLADO) {
        crate::log_error!(
            "teste",
            "retido {} conta {} viva {}",
            retido,
            conta,
            crate::irq::contagem_da_linha(LINHA_DO_TECLADO)
        );
        return Err("com a linha secreta o irq.stats nao reteve a linha do teclado");
    }
    Ok(())
}

/// Fora dela: o relatório mostra a conta de agora.
fn ao_vivo() -> Resultado {
    let (retido, conta) = irq_relatado()?;
    if retido || conta != crate::irq::contagem_da_linha(LINHA_DO_TECLADO) {
        return Err("fora da linha secreta o irq.stats nao mostra a conta de agora");
    }
    Ok(())
}

/// O Enter da linha secreta, entregue por `enter`: a versão do campo sobe
/// exatamente `sobe` — uma vez com quem digitou, nenhuma sem ninguém —, a
/// tecla não deixou arrendamento, e (no físico) a árvore anda.
fn o_enter_anda(
    recurso: &str,
    sobe: u64,
    arvore: bool,
    enter: impl FnOnce() -> Resultado,
) -> Resultado {
    let antes = crate::coordenacao::estado(recurso);
    if antes.arrendamento.is_some() {
        return Err("a tecla da linha secreta arrendou a linha");
    }
    let revisao = crate::ui::revisao();
    enter()?;
    let depois = crate::coordenacao::estado(recurso);
    if depois.versao != antes.versao + sobe {
        crate::log_error!(
            "teste",
            "versao antes {} depois {} esperada +{}",
            antes.versao,
            depois.versao,
            sobe
        );
        return Err("o enter da linha secreta nao andou a versao uma vez");
    }
    if arvore && crate::ui::revisao() == revisao {
        return Err("o enter da linha secreta nao andou o revision");
    }
    Ok(())
}

/// A sonda no físico: a senha do login, sem ninguém entrado, e a atual da
/// troca, com a Pessoa entrada.
pub(super) fn rastro_a_tecla_secreta_no_fisico() -> Resultado {
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    let _bia = crate::pessoas::registrar_de_teste("bia", "operador", super::SENHA_DE_TESTE);
    let senha = super::senha_de_teste();
    let recurso = crate::coordenacao::recurso(crate::ui::ID_DA_LINHA_DE_COMANDO);
    crate::interpretador::abrir_console(Console::Fisico);
    let r = (|| -> Resultado {
        super::digitar_no_fisico_pelo_teclado("login\nbia\n")?;
        if crate::interpretador::linha_de_teste(Console::Fisico).map(|(m, _)| m)
            != Some(Modo::Senha)
        {
            return Err("o fisico nao pediu a senha");
        }
        let mut andaram = sondar("fisico-login", &recurso, senha, no_fisico)?;
        retido_atras()?;
        let resto: String = senha.chars().skip(TECLAS).collect();
        super::digitar_no_fisico_pelo_teclado(&resto)?;
        // Sem ninguém entrado, a versão não sobe nem no Enter.
        o_enter_anda(&recurso, 0, true, || {
            super::digitar_no_fisico_pelo_teclado("\n")
        })?;
        ao_vivo()?;
        if crate::interpretador::sessao_do_console(Console::Fisico).is_none() {
            return Err("o login no fisico nao abriu sessao");
        }
        super::digitar_no_fisico_pelo_teclado("senha\n")?;
        if crate::interpretador::linha_de_teste(Console::Fisico).map(|(m, _)| m)
            != Some(Modo::SenhaAtual)
        {
            return Err("o fisico nao pediu a senha atual");
        }
        andaram.extend(sondar(
            "fisico-troca",
            &recurso,
            "qualquer coisa",
            no_fisico,
        )?);
        retido_atras()?;
        // O Enter da atual: a versão sobe uma vez, e a linha da nova
        // continua secreta.
        o_enter_anda(&recurso, 1, true, || {
            super::digitar_no_fisico_pelo_teclado("\n")
        })?;
        retido_atras()?;
        // A nova vazia desiste: a linha volta a pedir um comando.
        super::digitar_no_fisico_pelo_teclado("\n")?;
        ao_vivo()?;
        relatar("fisico", &andaram)
    })();
    let _ = super::digitar_no_fisico_pelo_teclado("\nlogout\n");
    crate::interpretador::abrir_console(Console::Fisico);
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r
}

/// A sonda no Terminal de verdade: a tecla passa pela janela, pelo
/// programa e pelo pseudo-terminal até o console dele.
pub(super) fn rastro_a_tecla_secreta_no_terminal() -> Resultado {
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    let _bia = crate::pessoas::registrar_de_teste("bia", "operador", super::SENHA_DE_TESTE);
    let senha = super::senha_de_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, _, recurso| {
        super::digitar_pelo_teclado("login\nbia\n")?;
        ate_o_modo(console, Modo::Senha)?;
        let mut andaram = sondar("terminal-login", recurso, senha, |c| {
            no_terminal(console, c)
        })?;
        retido_atras()?;
        let resto: String = senha.chars().skip(TECLAS).collect();
        super::digitar_pelo_teclado(&resto)?;
        super::digitar_pelo_teclado("\n")?;
        super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::sessao_do_console(console).is_some()
            },
            600,
        )
        .map_err(|_| "o login no terminal nao abriu sessao")?;
        super::digitar_pelo_teclado("senha\n")?;
        ate_o_modo(console, Modo::SenhaAtual)?;
        andaram.extend(sondar("terminal-troca", recurso, "qualquer coisa", |c| {
            no_terminal(console, c)
        })?);
        retido_atras()?;
        o_enter_anda(recurso, 1, false, || {
            super::digitar_pelo_teclado("\n")?;
            ate_o_modo(console, Modo::SenhaNova)
        })?;
        retido_atras()?;
        super::digitar_pelo_teclado("\n")?;
        ate_o_modo(console, Modo::Comando)?;
        ao_vivo()?;
        super::digitar_pelo_teclado("logout\n")?;
        let _ = super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::sessao_do_console(console).is_none()
            },
            600,
        );
        relatar("terminal", &andaram)
    });
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    r
}

/// Fora de uma linha de credencial, a regra de sempre: a tecla da Pessoa
/// entrada arrenda a linha de comando, sobe a versão e renova o prazo a
/// cada caractere, a árvore anda, e os relatórios mostram a conta de agora.
/// Na linha do nome — de credencial, mas não secreta —, a versão e o prazo
/// esperam o Enter, e os contadores andam: o nome ecoa.
pub(super) fn rastro_fora_da_linha_secreta_tudo_anda_como_antes() -> Resultado {
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    let _bia = crate::pessoas::registrar_de_teste("bia", "operador", super::SENHA_DE_TESTE);
    let senha = super::senha_de_teste();
    let recurso = crate::coordenacao::recurso(crate::ui::ID_DA_LINHA_DE_COMANDO);
    crate::interpretador::abrir_console(Console::Fisico);
    let r = (|| -> Resultado {
        super::digitar_no_fisico_pelo_teclado("login\nbia\n")?;
        super::digitar_no_fisico_pelo_teclado(senha)?;
        super::digitar_no_fisico_pelo_teclado("\n")?;
        if crate::interpretador::sessao_do_console(Console::Fisico).is_none() {
            return Err("o login no fisico nao abriu sessao");
        }
        // A linha de comando, com a Pessoa entrada.
        let mut prazo = 0;
        for c in ['a', 'b', 'c'] {
            let antes = crate::coordenacao::estado(&recurso);
            let revisao = crate::ui::revisao();
            crate::irq::contabilizar(LINHA_DO_TECLADO);
            no_fisico(c)?;
            let depois = crate::coordenacao::estado(&recurso);
            let Some(a) = depois.arrendamento else {
                return Err("a tecla na linha de comando nao arrendou a linha");
            };
            if depois.versao != antes.versao + 1 || a.expira_ms < prazo {
                return Err("a tecla na linha de comando nao andou a versao e o prazo");
            }
            prazo = a.expira_ms;
            if crate::ui::revisao() == revisao {
                return Err("a tecla na linha de comando nao andou o revision");
            }
            ao_vivo()?;
        }
        super::digitar_no_fisico_pelo_teclado("\u{8}\u{8}\u{8}logout\n")?;
        if crate::interpretador::sessao_do_console(Console::Fisico).is_some() {
            return Err("o logout nao fechou a sessao");
        }
        // A linha do nome: sem ninguém entrado, nada arrenda nem sobe; o
        // nome ecoa, e a árvore e os contadores andam com ele.
        super::digitar_no_fisico_pelo_teclado("login\n")?;
        if crate::interpretador::linha_de_teste(Console::Fisico).map(|(m, _)| m) != Some(Modo::Nome)
        {
            return Err("o fisico nao pediu o nome");
        }
        let antes = crate::coordenacao::estado(&recurso);
        let revisao = crate::ui::revisao();
        crate::irq::contabilizar(LINHA_DO_TECLADO);
        no_fisico('b')?;
        if crate::coordenacao::estado(&recurso) != antes {
            return Err("a tecla na linha do nome andou a versao ou o prazo");
        }
        if crate::ui::revisao() == revisao {
            return Err("o eco do nome nao andou o revision");
        }
        ao_vivo()?;
        // Uma senha errada devolve a linha a um comando.
        super::digitar_no_fisico_pelo_teclado("ia\nx\n")?;
        if crate::interpretador::linha_de_teste(Console::Fisico).map(|(m, _)| m)
            != Some(Modo::Comando)
        {
            return Err("a senha errada nao devolveu a linha a um comando");
        }
        ao_vivo()
    })();
    crate::interpretador::abrir_console(Console::Fisico);
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r
}

/// Os leitores dos relatórios em vários núcleos, contra a Pessoa digitando:
/// cada um lê o `irq.stats` sem parar e, numa sequência de leituras que
/// dizem `held`, a conta da linha do teclado não muda — menos a última,
/// que pode ter lido a conta já depois do Enter.
mod leitores {
    use core::sync::atomic::Ordering::SeqCst;
    use core::sync::atomic::{AtomicBool, AtomicU64};

    pub const FIOS: u64 = 3;
    pub static PARAR: AtomicBool = AtomicBool::new(false);
    pub static FEITOS: AtomicU64 = AtomicU64::new(0);
    pub static LEITURAS: AtomicU64 = AtomicU64::new(0);
    pub static RETIDAS: AtomicU64 = AtomicU64::new(0);
    pub static ANDOU: AtomicU64 = AtomicU64::new(0);
    pub static FALHAS: AtomicU64 = AtomicU64::new(0);
    /// As leituras de cada leitor fora da retenção: entre uma linha secreta
    /// e a seguinte, cada um lê ao vivo — a sequência de leituras retidas
    /// é a de uma linha só.
    pub static VIVAS: [AtomicU64; FIOS as usize] = [const { AtomicU64::new(0) }; FIOS as usize];

    pub extern "C" fn leitor(i: u64) -> ! {
        // A sequência de leituras retidas de agora: a conta da primeira, a
        // da anterior, e se a anterior já mudou.
        let mut primeira: Option<u64> = None;
        let mut mudou_antes = false;
        while !PARAR.load(SeqCst) {
            let Ok((retido, conta)) = super::irq_relatado() else {
                FALHAS.fetch_add(1, SeqCst);
                continue;
            };
            LEITURAS.fetch_add(1, SeqCst);
            if retido {
                RETIDAS.fetch_add(1, SeqCst);
                match primeira {
                    None => primeira = Some(conta),
                    Some(p) => {
                        // Uma mudança só vale como a última da sequência:
                        // a seguinte retida a denuncia.
                        if mudou_antes {
                            ANDOU.fetch_add(1, SeqCst);
                        }
                        mudou_antes = conta != p;
                    }
                }
            } else {
                primeira = None;
                mudou_antes = false;
                if let Some(v) = VIVAS.get(i as usize) {
                    v.fetch_add(1, SeqCst);
                }
            }
        }
        FEITOS.fetch_add(1, SeqCst);
        crate::fios::terminar()
    }

    pub fn soltar() -> super::Resultado {
        for c in [&FEITOS, &LEITURAS, &RETIDAS, &ANDOU, &FALHAS] {
            c.store(0, SeqCst);
        }
        for v in &VIVAS {
            v.store(0, SeqCst);
        }
        PARAR.store(false, SeqCst);
        for i in 0..FIOS {
            crate::fios::criar("teste-rastro", leitor, i)?;
        }
        Ok(())
    }

    /// Espera cada leitor ler ao vivo de novo.
    pub fn ate_lerem_ao_vivo() -> super::Resultado {
        let antes: [u64; FIOS as usize] = core::array::from_fn(|i| VIVAS[i].load(SeqCst));
        super::super::esperar_ate(
            || (0..FIOS as usize).all(|i| VIVAS[i].load(SeqCst) > antes[i]),
            600,
        )
        .map_err(|_| "um leitor nao leu ao vivo entre as linhas secretas")
    }

    pub fn parar() -> super::Resultado {
        PARAR.store(true, SeqCst);
        super::super::esperar_ate(|| FEITOS.load(SeqCst) == FIOS, 600)
            .map_err(|_| "um leitor dos relatorios nao parou")
    }
}

/// A tecla e o Enter contra a leitura em vários núcleos, e a linha que
/// vira secreta no meio: três fios leem o `irq.stats` sem parar enquanto a
/// Pessoa entra, pede a troca da senha, digita a atual — cada tecla com as
/// duas interrupções dela —, confirma e desiste. Nenhuma sequência de
/// leituras retidas vê a conta andar; elas existem; e, no fim, a conta de
/// agora volta.
pub(super) fn rastro_a_retencao_contra_leitores_em_varios_nucleos() -> Resultado {
    use core::sync::atomic::Ordering::SeqCst;
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    let _bia = crate::pessoas::registrar_de_teste("bia", "operador", super::SENHA_DE_TESTE);
    let senha = super::senha_de_teste();
    crate::interpretador::abrir_console(Console::Fisico);
    let r = (|| -> Resultado {
        super::digitar_no_fisico_pelo_teclado("login\nbia\n")?;
        super::digitar_no_fisico_pelo_teclado(senha)?;
        super::digitar_no_fisico_pelo_teclado("\n")?;
        leitores::soltar()?;
        let r = (|| -> Resultado {
            leitores::ate_lerem_ao_vivo()?;
            for rodada in 0..3 {
                // A linha vira secreta com os leitores no meio.
                super::digitar_no_fisico_pelo_teclado("senha\n")?;
                for c in "qualquer".chars() {
                    crate::irq::contabilizar(LINHA_DO_TECLADO);
                    crate::irq::contabilizar(LINHA_DO_TECLADO);
                    no_fisico(c)?;
                    let ate = leitores::LEITURAS.load(SeqCst) + leitores::FIOS;
                    super::esperar_ate(|| leitores::LEITURAS.load(SeqCst) >= ate, 200)
                        .map_err(|_| "os leitores pararam de ler")?;
                }
                super::digitar_no_fisico_pelo_teclado("\n\n")?;
                leitores::ate_lerem_ao_vivo()?;
                crate::log_info!("teste", "rodada {} feita", rodada);
            }
            Ok(())
        })();
        leitores::parar()?;
        r?;
        if leitores::FALHAS.load(SeqCst) > 0 {
            return Err("um leitor nao conseguiu ler o irq.stats");
        }
        if leitores::RETIDAS.load(SeqCst) == 0 {
            return Err("nenhum leitor leu com a linha secreta");
        }
        if leitores::ANDOU.load(SeqCst) > 0 {
            crate::log_error!(
                "teste",
                "{} leituras retidas viram a conta andar ({} de {})",
                leitores::ANDOU.load(SeqCst),
                leitores::RETIDAS.load(SeqCst),
                leitores::LEITURAS.load(SeqCst)
            );
            return Err("um leitor viu a conta andar com a linha secreta");
        }
        ao_vivo()
    })();
    let _ = super::digitar_no_fisico_pelo_teclado("logout\n");
    crate::interpretador::abrir_console(Console::Fisico);
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r
}

// ---------------------------------------------------------------------------
// A tabela do rastro: sem teto para o que morre, e a leitura cortada pela
// linha secreta (o adversário do sub-lote (d))
// ---------------------------------------------------------------------------

/// Os fios de vida curta do caso da tabela: cada um espera a vez de acabar.
mod efemeros {
    use core::sync::atomic::AtomicU64;
    use core::sync::atomic::Ordering::SeqCst;

    /// Os fios de número até este acabam.
    pub static SOLTOS_ATE: AtomicU64 = AtomicU64::new(0);

    pub extern "C" fn efemero(n: u64) -> ! {
        while SOLTOS_ATE.load(SeqCst) < n {
            crate::fios::ceder();
        }
        crate::fios::terminar()
    }
}

/// O fio `id` ainda ocupa uma vaga do escalonador — vivo, ou acabado e
/// ainda não recolhido.
fn existe_o_fio(id: u64) -> bool {
    let mut achou = false;
    crate::fios::com_inscricoes(|i| achou |= i.id == id);
    achou
}

/// A tabela do rastro com a linha secreta aberta: fios que nascem, são
/// lidos pelo `threads.list` e morrem — o que qualquer principal que lança
/// processos e lê os relatórios consegue fazer em laço — não a fazem
/// crescer. Sem teto, a memória do kernel acabava enquanto uma linha
/// secreta ficasse aberta.
pub(super) fn rastro_a_tabela_nao_cresce_com_fios_efemeros() -> Resultado {
    use core::sync::atomic::Ordering::SeqCst;
    const FIOS: u64 = 48;
    crate::teclado::esvaziar();
    crate::interpretador::abrir_console(Console::Fisico);
    let base = efemeros::SOLTOS_ATE.load(SeqCst);
    let r = (|| -> Resultado {
        super::digitar_no_fisico_pelo_teclado("login\nninguem\n")?;
        if !crate::rastro::retidos() {
            return Err("a linha da senha nao reteve os contadores");
        }
        super::chamar("threads.list", "{}")?;
        super::chamar("process.list", "{}")?;
        let antes = crate::rastro::quantos_de_teste();
        for n in 1..=FIOS {
            let id =
                crate::fios::criar("teste-rastro-efemero", efemeros::efemero, base + n)?.numero();
            super::chamar("threads.list", "{}")?;
            efemeros::SOLTOS_ATE.store(base + n, SeqCst);
            super::esperar_ate(|| !existe_o_fio(id), 600)
                .map_err(|_| "o coletor nao recolheu o fio efemero")?;
        }
        super::chamar("threads.list", "{}")?;
        let depois = crate::rastro::quantos_de_teste();
        crate::log_info!(
            "teste",
            "mostrados antes {} depois {} com {} fios efemeros",
            antes,
            depois,
            FIOS
        );
        if depois > antes + 4 {
            return Err(
                "a tabela do rastro cresce com cada fio que nasce e morre na linha secreta",
            );
        }
        Ok(())
    })();
    efemeros::SOLTOS_ATE.store(base + FIOS, SeqCst);
    crate::interpretador::abrir_console(Console::Fisico);
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r
}

/// Uma leitura de lista começada antes da linha secreta, e outra durante
/// ela: a linha de interrupção que a lista mostrava continua mostrada, com
/// o valor de antes — e não some da lista retida porque a primeira leitura
/// a tirou da tabela para pô-la de novo.
pub(super) fn rastro_a_linha_nao_some_numa_leitura_cortada() -> Resultado {
    const LISTA: &str = "teste.rastro.linhas";
    crate::teclado::esvaziar();
    crate::interpretador::abrir_console(Console::Fisico);
    let r = (|| -> Resultado {
        if crate::rastro::retidos() {
            return Err("os contadores ja estavam retidos");
        }
        let p = crate::rastro::ler_a_lista(LISTA);
        if crate::rastro::mostrado_na_lista(LISTA, 7, 10, p) != Some(10) {
            return Err("fora da linha secreta a lista nao mostrou o valor de agora");
        }
        // O leitor A começa outra leitura, ainda fora da retenção...
        let pa = crate::rastro::ler_a_lista(LISTA);
        // ...e a linha vira secreta antes de ele chegar à linha 7.
        super::digitar_no_fisico_pelo_teclado("login\nninguem\n")?;
        if !crate::rastro::retidos() {
            return Err("a linha da senha nao reteve os contadores");
        }
        // O leitor B, com a linha secreta.
        let pb = crate::rastro::ler_a_lista(LISTA);
        let b = crate::rastro::mostrado_na_lista(LISTA, 7, 15, pb);
        let a = crate::rastro::mostrado_na_lista(LISTA, 7, 12, pa);
        crate::log_info!("teste", "a linha 7 retida: B {:?} A {:?}", b, a);
        if b != Some(10) || a != Some(10) {
            return Err("uma leitura cortada pela linha secreta mudou a lista retida");
        }
        Ok(())
    })();
    crate::interpretador::abrir_console(Console::Fisico);
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r
}

// ---------------------------------------------------------------------------
// O sub-lote (e): a primeira leitura e as contas do teclado
// ---------------------------------------------------------------------------

/// O fio do caso da primeira leitura: dorme e acorda sem parar, e o
/// escalonamento dele anda sozinho.
mod girante {
    use core::sync::atomic::AtomicBool;
    use core::sync::atomic::Ordering::SeqCst;

    pub static PARAR: AtomicBool = AtomicBool::new(false);
    pub static FEITO: AtomicBool = AtomicBool::new(false);

    pub extern "C" fn girar(_: u64) -> ! {
        // Dorme um pouco a cada volta: sozinho num núcleo, o `ceder` volta
        // a ele mesmo sem uma troca, e o `scheduled` não anda.
        while !PARAR.load(SeqCst) {
            crate::fios::bloquear_em(crate::tarefas::relogio::por_ms(10));
        }
        FEITO.store(true, SeqCst);
        crate::fios::terminar()
    }
}

/// Quantas vezes o fio `id` foi escalonado, pelo escalonador.
fn escalonamentos_de(id: u64) -> u64 {
    let mut n = 0;
    crate::fios::com_inscricoes(|i| {
        if i.id == id {
            n = i.escalonamentos;
        }
    });
    n
}

/// O que o `threads.list` diz do `scheduled` do fio `id`.
fn escalonamentos_relatados(id: u64) -> Result<u64, &'static str> {
    let j = super::chamar("threads.list", "{}")?;
    let r = Json(j.as_bytes());
    let fios = r
        .member("threads")
        .ok_or("o threads.list nao tem os fios")?;
    let mut i = 0;
    while let Some(f) = fios.item(i) {
        if f.member("id").and_then(|v| v.as_u64()) == Some(id) {
            return f
                .member("scheduled")
                .and_then(|v| v.as_u64())
                .ok_or("o fio nao diz o scheduled");
        }
        i += 1;
    }
    Err("o threads.list nao mostra o fio")
}

/// O `total` que o `irq.stats` mostra agora.
fn total_relatado() -> Result<u64, &'static str> {
    let j = super::chamar("irq.stats", "{}")?;
    Json(j.as_bytes())
        .member("total")
        .and_then(|v| v.as_u64())
        .ok_or("o irq.stats nao diz o total")
}

/// Com a linha secreta, a primeira leitura de um contador não mostra o
/// valor de dentro da linha: quem escolhe quando lê não fixa a conta das
/// teclas na hora que quer (o A5 do adversário do sub-lote (d) da DT-1).
/// O caso refaz o boot — a tabela vazia, nenhum contador lido, e a
/// semeadura do fim do boot —; então um contador global que ninguém leu
/// desde ela mostra o valor semeado, e um fio que nasceu depois da última
/// leitura da lista mostra o do nascimento, zero. Sem a semeadura, o total
/// das interrupções se fixava no da primeira leitura, com as da linha; sem
/// o zero do nascimento, o `scheduled` do fio também.
pub(super) fn rastro_a_primeira_leitura_nao_mostra_o_de_dentro() -> Resultado {
    use core::sync::atomic::Ordering::SeqCst;
    if !crate::rastro::semeada() {
        return Err("o boot nao semeou a tabela do rastro");
    }
    crate::teclado::esvaziar();
    crate::interpretador::abrir_console(Console::Fisico);
    if crate::rastro::retidos() {
        return Err("os contadores ja estavam retidos");
    }
    crate::rastro::esquecer_de_teste();
    crate::agent::commands::semear_o_rastro();
    girante::PARAR.store(false, SeqCst);
    girante::FEITO.store(false, SeqCst);
    let mut id = None;
    let r = (|| -> Resultado {
        let fio = crate::fios::criar("teste-rastro-girante", girante::girar, 0)?.numero();
        id = Some(fio);
        super::esperar_ate(|| escalonamentos_de(fio) > 2, 600)
            .map_err(|_| "o fio girante nao rodou")?;
        super::digitar_no_fisico_pelo_teclado("login\nninguem\n")?;
        if !crate::rastro::retidos() {
            return Err("a linha da senha nao reteve os contadores");
        }
        // As interrupções de dentro da linha: a semeada ficou antes delas.
        let vivo = crate::irq::total();
        for _ in 0..3 {
            crate::irq::contabilizar(LINHA_DO_TECLADO);
        }
        let mostrado = total_relatado()?;
        // O fio: o que ele tinha quando a linha virou secreta, e o que ele
        // anda dentro dela.
        let no_comeco = escalonamentos_de(fio);
        super::esperar_ate(|| escalonamentos_de(fio) > no_comeco + 20, 600)
            .map_err(|_| "o fio girante parou de rodar")?;
        let relatado = escalonamentos_relatados(fio)?;
        crate::log_info!(
            "teste",
            "primeira leitura: total {} (vivo {} antes das da linha); fio {}: no comeco {} relatado {} agora {}",
            mostrado,
            vivo,
            fio,
            no_comeco,
            relatado,
            escalonamentos_de(fio)
        );
        if mostrado > vivo {
            return Err("a primeira leitura com a linha secreta mostrou o valor de dentro dela");
        }
        if relatado > no_comeco {
            return Err(
                "a primeira leitura da lista com a linha secreta fixou um valor de dentro dela",
            );
        }
        // E fica: a leitura seguinte, ainda na linha, não o troca.
        crate::irq::contabilizar(LINHA_DO_TECLADO);
        if total_relatado()? != mostrado || escalonamentos_relatados(fio)? != relatado {
            return Err("o valor retido andou numa segunda leitura dentro da linha");
        }
        // O zero do nascimento, direto: um elemento que a tabela não guarda.
        const NASCIDO: &str = "teste.rastro.nascido";
        let a = crate::rastro::mostrado_desde_o_nascimento(NASCIDO, 77, 50);
        let b = crate::rastro::mostrado_desde_o_nascimento(NASCIDO, 77, 60);
        if a != 0 || b != 0 {
            return Err("o elemento nascido depois da lista nao mostrou o zero do nascimento");
        }
        // Fora da linha, tudo volta a ser o de agora.
        crate::interpretador::abrir_console(Console::Fisico);
        if crate::rastro::mostrado_desde_o_nascimento(NASCIDO, 77, 61) != 61
            || total_relatado()? < vivo + 4
        {
            return Err("fora da linha secreta o contador nao voltou ao de agora");
        }
        Ok(())
    })();
    girante::PARAR.store(true, SeqCst);
    let parou = id.map_or(Ok(()), |_| {
        super::esperar_ate(|| girante::FEITO.load(SeqCst), 600)
            .map_err(|_| "o fio girante nao parou")
    });
    crate::interpretador::abrir_console(Console::Fisico);
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r.and(parou)
}

/// O que o `keyboard.read` diz agora: se retém, e quantas teclas contou.
fn teclado_relatado() -> Result<(bool, u64), &'static str> {
    let j = super::chamar("keyboard.read", "{\"max\":1}")?;
    let r = Json(j.as_bytes());
    let retido = r
        .member("held")
        .and_then(|v| v.as_bool())
        .ok_or("o keyboard.read nao diz se retem")?;
    let teclas = r
        .member("pressed")
        .and_then(|v| v.as_u64())
        .ok_or("o keyboard.read nao diz pressed")?;
    Ok((retido, teclas))
}

/// O `keyboard.read` com a linha secreta: o histórico não guarda a senha, e
/// a conta das teclas que ele dá também não anda com ela — era o
/// comprimento e o ritmo da senha, ao vivo, para quem lê o teclado (o A4 do
/// adversário do sub-lote (d) da DT-1). Fora dela, a conta de agora, com
/// as teclas da linha.
pub(super) fn rastro_o_teclado_nao_conta_a_senha() -> Resultado {
    crate::teclado::esvaziar();
    crate::interpretador::abrir_console(Console::Fisico);
    let r = (|| -> Resultado {
        let (retido, vivo) = teclado_relatado()?;
        if retido || vivo != crate::teclado::pressionadas() {
            return Err("antes da linha secreta o keyboard.read nao mostra a conta de agora");
        }
        super::digitar_no_fisico_pelo_teclado("login\nninguem\n")?;
        if !crate::rastro::retidos() {
            return Err("a linha da senha nao reteve os contadores");
        }
        let (retido, antes) = teclado_relatado()?;
        if !retido {
            return Err("com a linha secreta o keyboard.read nao diz que retem");
        }
        let vivo_antes = crate::teclado::pressionadas();
        super::digitar_no_fisico_pelo_teclado("abc")?;
        let (_, depois) = teclado_relatado()?;
        crate::log_info!(
            "teste",
            "keyboard.read com a linha secreta: antes {} depois {} vivo {} -> {}",
            antes,
            depois,
            vivo_antes,
            crate::teclado::pressionadas()
        );
        if crate::teclado::pressionadas() < vivo_antes + 3 {
            return Err("as teclas da senha nao chegaram ao teclado");
        }
        if depois != antes {
            return Err("o keyboard.read conta as teclas da senha");
        }
        crate::interpretador::abrir_console(Console::Fisico);
        let (retido, vivo) = teclado_relatado()?;
        if retido || vivo != crate::teclado::pressionadas() || vivo < vivo_antes + 3 {
            return Err("fora da linha secreta o keyboard.read nao mostra a conta de agora");
        }
        Ok(())
    })();
    crate::interpretador::abrir_console(Console::Fisico);
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r
}
