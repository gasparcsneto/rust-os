//! Os casos do caminho seguro da Pessoa — a DT-1, o sub-lote (a): os nomes
//! do sistema pela permissão do gate (a 1(b)) e as linhas de credencial da
//! Pessoa (a 3(a)).
//!
//! - **Os nomes.** `terminal` e `janelas` são de quem a política e o
//!   manifesto deixam: o `escutar` deles é `system.listen`, decidido pelo
//!   gate e gravado. O programa `usurpador` tenta os dois — como o processo
//!   de um agente e como um do sistema sem a permissão no manifesto —, e o
//!   Terminal e o servidor de verdade, lançados por um agente, ouvem a
//!   recusa da política. O pedido da barra, sem ouvinte, não chega a
//!   ninguém. Dois que escutam ao mesmo tempo, o servidor e o Terminal que
//!   caem e voltam: o nome órfão não fica para o primeiro que chega.
//! - **As linhas de credencial.** O `ui.claim` numa linha que pede o nome,
//!   uma senha ou um passo da cerimônia é recusado e gravado; a tecla da
//!   Pessoa solta o arrendamento de outro que esteja nela; o `press` de um
//!   agente na caixa de fechar do Terminal com alguém entrado, ou com a
//!   linha pedindo uma credencial, é recusado e gravado; e a tecla do
//!   Terminal é coordenada, e entra no histórico, onde o console a consome:
//!   a senha digitada adiantado na janela não entra, e a tecla que chegou
//!   antes da edição a caminho não é `CONFLICT`.
//!
//! E o sub-lote (b), o controle do foco (a 2(a), a 2(b) e a 2(f)):
//!
//! - **A barra.** O Terminal que a Pessoa chama vem com o foco, uma vez; o
//!   que o `press` de um agente chama vem sem ele; o clique dela no meio
//!   gasta a licença.
//! - **A linha de credencial.** O foco não sai, por pedido de processo, do
//!   Terminal nem do físico com a linha pedindo o nome ou a senha, nem com o
//!   `login` a caminho; e não fica preso no Terminal nem no servidor que
//!   caem.
//! - **A abertura.** A janela de outro principal — o `formulario` de um
//!   agente, ou o do sistema sem a permissão no manifesto — abre sem o foco,
//!   pelo gate, gravado; a Pessoa clica nela.
//! - **A concorrência.** O pedido em vários núcleos contra o clique e contra
//!   a linha da senha.
//!
//! E o sub-lote (c), a sequência de atenção segura (a 2(d)): Ctrl+Alt+Del,
//! apertada só pelos caminhos dos teclados — o comum, os eventos do
//! `virtio-input`, os relatórios do USB e os bytes do 8042 —, nunca por um
//! atalho da suíte:
//!
//! - **Os teclados.** Cada um a aperta e o `Esc` dele a desfaz; o que não é
//!   ela não a aperta; nenhum caminho de fora — a árvore, o pseudo-terminal,
//!   um evento publicado, o caractere no console — a produz ou desfaz.
//! - **O console por cima.** A janela quase invisível de um agente por cima
//!   do Terminal some, e não recebe o clique, o soltar do botão nem a tecla;
//!   nada ganha o foco ao abrir; o `Esc` deixa o foco no console.
//! - **A concorrência e os pendentes.** A sequência no meio do pedido e
//!   contra três núcleos; as teclas a caminho vão aonde foram digitadas; os
//!   serviços que caem não tiram o console de cima.
//! - **A linha do físico.** A sequência solta o `ui.claim` de um agente, e a
//!   tecla da Pessoa o solta de novo enquanto o console está por cima.

use super::Resultado;
use crate::autorizacao::Autoridade;
use crate::pessoas::Console;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use politica::Codigo;
use protocolo::usuario::evento::{CANAL_DAS_JANELAS, CANAL_DO_TERMINAL, Evento, tipo};

/// O código com que o `usurpador` sai quando os dois nomes foram negados.
const NEGADOS: i64 = 101;
/// E quando escutou algum: o caminho de captura aberto.
const CAPTUROU: i64 = 102;

/// Quantas linhas do log os casos olham para trás.
const LINHAS: usize = 128;

/// A linha `procurada` do subsistema `usuario` saiu no log desde `desde`.
pub(super) fn disse(desde: u64, procurada: &str) -> bool {
    vezes(desde, procurada) > 0
}

/// Quantas vezes a linha `procurada` do subsistema `usuario` saiu no log
/// desde `desde`.
fn vezes(desde: u64, procurada: &str) -> usize {
    let mut n = 0;
    crate::log::ultimos(LINHAS, crate::log::Level::Trace, |r| {
        n += (r.seq >= desde && r.subsistema == "usuario" && r.mensagem() == procurada) as usize;
    });
    n
}

/// O caminho de um programa da imagem.
pub(super) fn programa(nome: &str) -> String {
    format!("{}/{nome}", crate::usuario::DIRETORIO_DOS_COMPILADOS)
}

/// O agente de teste da porta 1, com o papel `operador`, registrado — e a
/// autoridade de um processo que ele lança.
pub(super) fn agente_de_teste() -> Autoridade {
    let chave = sigilo::publica_de(&super::chave_de_teste(1));
    crate::identidade::registrar_agente_de_teste(chave, &super::nome_de_teste(1), "operador");
    Autoridade::Sessao {
        sessao: 1,
        chave: Some(chave),
    }
}

/// As decisões de `system.listen` gravadas depois de `seq`: o recurso — o
/// nome —, o código, o titular e o detalhe, sem o processo que o gate põe
/// na frente dele (`pelo processo N (programa resumo): `).
fn escutas_depois(seq: u64) -> Vec<(String, Codigo, politica::auditoria::Titular, String)> {
    super::registros_depois(seq, |e| e.metodo == "system.listen")
        .into_iter()
        .map(|(_, e)| {
            let detalhe = e
                .detalhe
                .split_once("): ")
                .map_or(e.detalhe.as_str(), |(_, d)| d)
                .into();
            (e.recurso, e.codigo, e.titular, detalhe)
        })
        .collect()
}

/// Lança o `usurpador` com `autoridade`, e espera ele dizer as duas
/// tentativas. Com algum nome escutado — o caminho aberto —, aperta a barra
/// pelos dois pedidos, para mostrar que ele os recebe. Devolve o código com
/// que ele saiu.
fn usurpar(autoridade: Autoridade) -> Result<i64, &'static str> {
    let desde = crate::log::total_emitidos();
    crate::usuario::lancar_como(Some(&programa("usurpador")), autoridade)?;
    let tentou = |nome: &str| {
        ["negado", "escutado"]
            .iter()
            .any(|d| disse(desde, &format!("usurpador: {nome} {d}")))
    };
    super::esperar_ate(
        || tentou(CANAL_DO_TERMINAL) && tentou(CANAL_DAS_JANELAS),
        600,
    )
    .map_err(|_| "o usurpador nao disse as duas tentativas")?;
    if disse(desde, "usurpador: terminal escutado") || disse(desde, "usurpador: janelas escutado") {
        // O pedido da Pessoa ao Terminal, e o "Sobre": a barra os entrega a
        // quem escuta os nomes.
        let _ = crate::barra::pressionar_terminal();
        let _ = crate::barra::pressionar_sobre();
    }
    let mut codigo = 0;
    super::esperar_ate(
        || {
            for c in [NEGADOS, CAPTUROU] {
                if disse(desde, &format!("processo encerrou com codigo {c}")) {
                    codigo = c;
                }
            }
            codigo != 0
        },
        600,
    )
    .map_err(|_| "o usurpador nao saiu")?;
    if codigo == CAPTUROU {
        crate::log_error!(
            "teste",
            "o usurpador escutou um nome do sistema e recebeu a barra"
        );
    }
    Ok(codigo)
}

/// Encerra quem tenha ficado com os nomes — o usurpador de um caminho
/// aberto, o servidor e o Terminal — e espera os dois livres.
fn largar_os_nomes() {
    let encerrar = Evento {
        tipo: tipo::ENCERRAR,
        ..Default::default()
    };
    let _ = crate::eventos::publicar(CANAL_DO_TERMINAL, encerrar);
    let _ = crate::eventos::publicar(CANAL_DAS_JANELAS, encerrar);
    let _ = super::esperar_ate(
        || {
            crate::eventos::estado(CANAL_DO_TERMINAL).is_none()
                && crate::eventos::estado(CANAL_DAS_JANELAS).is_none()
        },
        600,
    );
    let _ = super::esperar_ate(|| !crate::superficies::foco_ativo(), 200);
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
}

/// O processo de outro principal não escuta os nomes do sistema: o
/// `usurpador` lançado por um agente ouve `NEGADO` nos dois, a decisão vai à
/// auditoria com o nome no recurso, e o pedido da barra — o Terminal, o
/// "Sobre" — não chega a ele: sem ouvinte, a barra o recusa com o motivo.
/// Lançado pelo sistema, sem a permissão no manifesto, também não. E o
/// Terminal e o servidor de verdade, lançados pelo agente — com ela no
/// manifesto —, ouvem a recusa da política: o papel dele não a tem.
///
/// No código de antes da 1(b), o `escutar` não passava pelo gate: o
/// usurpador escutava os dois nomes, recebia o `ABRIR` do Terminal e o do
/// "Sobre", e saía com [`CAPTUROU`].
pub(super) fn caminho_o_outro_principal_nao_escuta_os_nomes_do_sistema() -> Resultado {
    use politica::auditoria::Titular;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let agente = agente_de_teste();
    let r = (|| -> Resultado {
        // O processo do agente.
        let seq = super::seq_da_auditoria();
        if usurpar(agente)? != NEGADOS {
            return Err("o processo de um agente escutou um nome do sistema");
        }
        let manifesto = "o manifesto nao declara system.listen";
        let esperado = |titular| {
            alloc::vec![
                (
                    String::from(CANAL_DO_TERMINAL),
                    Codigo::DenyPermission,
                    titular,
                    String::from(manifesto)
                ),
                (
                    String::from(CANAL_DAS_JANELAS),
                    Codigo::DenyPermission,
                    titular,
                    String::from(manifesto)
                ),
            ]
        };
        let gravadas = escutas_depois(seq);
        if gravadas != esperado(Titular::Agente) {
            crate::log_error!("teste", "{:?}", gravadas);
            return Err("as escutas recusadas do agente nao foram gravadas com o nome");
        }
        // Ninguém escuta, e o pedido da barra não chega a ninguém.
        if crate::eventos::estado(CANAL_DO_TERMINAL).is_some()
            || crate::eventos::estado(CANAL_DAS_JANELAS).is_some()
        {
            return Err("um nome do sistema ficou com ouvinte depois da recusa");
        }
        if crate::barra::pressionar_terminal() != Err("o servidor de janelas nao esta no ar")
            || crate::barra::pressionar_sobre() != Err("o servidor de janelas nao esta no ar")
        {
            return Err("o pedido da barra achou quem o recebesse sem servidor");
        }

        // Um processo do sistema, sem a permissão no manifesto.
        let seq = super::seq_da_auditoria();
        if usurpar(Autoridade::Sistema)? != NEGADOS {
            return Err("um processo do sistema sem system.listen no manifesto escutou um nome");
        }
        let gravadas = escutas_depois(seq);
        if gravadas != esperado(Titular::Sistema) {
            crate::log_error!("teste", "{:?}", gravadas);
            return Err("as escutas recusadas pelo manifesto nao foram gravadas");
        }

        // O Terminal e o servidor de verdade, lançados pelo agente: o
        // manifesto os declara, e a política não dá a permissão ao papel
        // dele.
        let negado = protocolo::usuario::erro::NEGADO;
        for (nome, canal, linha) in [
            (
                "janelas",
                CANAL_DAS_JANELAS,
                format!("janelas: o canal nao pode ser escutado: {negado}"),
            ),
            (
                "terminal",
                CANAL_DO_TERMINAL,
                format!("terminal: o canal do terminal foi negado ({negado})"),
            ),
        ] {
            let seq = super::seq_da_auditoria();
            let desde = crate::log::total_emitidos();
            crate::usuario::lancar_como(Some(&programa(nome)), agente)?;
            super::esperar_ate(|| disse(desde, &linha), 600)
                .map_err(|_| "o programa do sistema lancado pelo agente escutou o nome")?;
            let gravadas = escutas_depois(seq);
            if gravadas.len() != 1
                || gravadas[0].0 != canal
                || gravadas[0].1 != Codigo::DenyPermission
                || gravadas[0].2 != Titular::Agente
                || gravadas[0].3 == manifesto
            {
                crate::log_error!("teste", "{:?}", gravadas);
                return Err("a recusa da politica ao programa do agente nao foi gravada");
            }
            if crate::eventos::estado(canal).is_some() {
                return Err("o programa do agente ficou com o nome do sistema");
            }
        }
        Ok(())
    })();
    largar_os_nomes();
    crate::identidade::esquecer_registrados();
    r
}

/// Dois que escutam ao mesmo tempo, e o serviço que cai e volta: quem pode
/// retomar o nome.
///
/// - Dois servidores de janelas e o usurpador do agente, lançados juntos:
///   um servidor fica com o nome, o outro ouve `OCUPADO` — os dois têm a
///   permissão, e o canal tem um ouvinte só —, e o usurpador, `NEGADO`: o
///   gate decide antes de a tabela olhar o nome.
/// - O servidor cai — encerrado, sem largar o canal: o nome fica órfão. O
///   usurpador do agente continua negado — o órfão não é do primeiro que
///   chega —, e o servidor lançado de novo o retoma.
/// - O Terminal, lançado pelo servidor pelo pedido da barra, cai também: o
///   usurpador continua negado, e o pedido seguinte da barra vai ao
///   servidor, que lança um Terminal novo, que retoma o nome.
pub(super) fn caminho_o_servico_que_cai_e_quem_retoma_o_nome() -> Resultado {
    use core::sync::atomic::Ordering::SeqCst;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let agente = agente_de_teste();
    let r = (|| -> Resultado {
        let desde = crate::log::total_emitidos();
        let ocupado = format!(
            "janelas: o canal nao pode ser escutado: {}",
            protocolo::usuario::erro::OCUPADO
        );
        let um = crate::usuario::lancar_como_sistema(Some(&programa("janelas")))?;
        let outro = crate::usuario::lancar_como_sistema(Some(&programa("janelas")))?;
        if usurpar(agente)? != NEGADOS {
            return Err("o usurpador escutou um nome com dois servidores subindo");
        }
        super::esperar_ate(
            || vezes(desde, "janelas: pronto") == 1 && vezes(desde, &ocupado) == 1,
            600,
        )
        .map_err(|_| "dos dois servidores ao mesmo tempo, nao ficou um so com o nome")?;
        super::esperar_ate(|| !crate::fios::vivo(um) || !crate::fios::vivo(outro), 600)
            .map_err(|_| "o servidor recusado nao saiu")?;
        let servidor = if crate::fios::vivo(um) { um } else { outro };
        super::ULTIMO_SERVIDOR.store(servidor, SeqCst);

        // O servidor cai.
        crate::contencao::encerrar_processo(servidor)?;
        super::esperar_ate(|| !crate::fios::vivo(servidor), 600)
            .map_err(|_| "o servidor encerrado nao morreu")?;
        if usurpar(agente)? != NEGADOS {
            return Err("o usurpador tomou o nome do servidor que caiu");
        }
        if crate::barra::pressionar_sobre().is_ok() {
            return Err("o pedido da barra achou quem o recebesse com o servidor fora");
        }
        let desde = crate::log::total_emitidos();
        super::lancar_o_servidor_de_janelas_da_suite()?;
        super::esperar_ate(|| disse(desde, "janelas: pronto"), 600)
            .map_err(|_| "o servidor lancado de novo nao retomou o nome")?;

        // O Terminal, pelo pedido da barra, e a queda dele.
        crate::barra::pressionar_terminal()?;
        super::esperar_ate(
            || {
                super::atender_consoles();
                disse(desde, "terminal: pronto")
            },
            600,
        )
        .map_err(|_| "o terminal nao subiu pelo pedido da barra")?;
        let terminal = crate::pseudoterminal::donos()
            .into_iter()
            .flatten()
            .find(|f| crate::fios::vivo(*f))
            .ok_or("o terminal no ar nao tem pseudo-terminal")?;
        crate::contencao::encerrar_processo(terminal)?;
        super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
            .map_err(|_| "o terminal encerrado nao morreu")?;
        if usurpar(agente)? != NEGADOS {
            return Err("o usurpador tomou o nome do terminal que caiu");
        }
        let desde = crate::log::total_emitidos();
        crate::barra::pressionar_terminal()?;
        super::esperar_ate(
            || {
                super::atender_consoles();
                disse(desde, "terminal: pronto")
            },
            600,
        )
        .map_err(|_| "o terminal lancado de novo nao retomou o nome")?;
        Ok(())
    })();
    largar_os_nomes();
    crate::identidade::esquecer_registrados();
    r
}

/// O `ui.claim` numa linha de credencial é recusado, de qualquer titular, e
/// gravado; e a tecla da Pessoa solta o arrendamento de outro que esteja
/// nela.
///
/// - No físico, sem ninguém entrado: a linha de comando se arrenda — e se
///   solta —; depois do `login`, a do nome não, nem a da senha: `CONFLICT`,
///   com o motivo, e a recusa na auditoria.
/// - A corrida: o arrendamento tomado logo antes de a linha passar a pedir
///   a credencial — o `ui.claim` que passou pela conferência com ela ainda
///   pedindo um comando —, aqui tomado direto na coordenação. A tecla da
///   Pessoa o solta, gravado em nome de quem o tinha, e não é `CONFLICT`:
///   ela entra.
/// - Com a Pessoa entrada, na troca da própria senha: a tecla dela não
///   solta o arrendamento dela mesma.
/// - No Terminal de verdade, na linha do nome: o mesmo `ui.claim`,
///   recusado.
pub(super) fn caminho_o_ui_claim_na_linha_de_credencial() -> Resultado {
    use crate::interpretador::{ARRENDAR_A_LINHA_DA_PESSOA, Modo};
    crate::pessoas::esquecer_registradas();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    let recurso = crate::coordenacao::recurso(crate::ui::ID_DA_LINHA_DE_COMANDO);
    let r = super::com_agentes_de_teste(|| {
        let bia = crate::pessoas::registrar_de_teste("bia", "operador", super::SENHA_DE_TESTE);
        let senha = super::senha_de_teste();
        crate::interpretador::desativar_para_teste();
        crate::interpretador::abrir_console(Console::Fisico);
        let r = (|| -> Resultado {
            let (mut agente, mut sessao) = super::conectado(1)?;
            let do_agente = crate::coordenacao::titular_do_agente(1)
                .ok_or("o agente da porta 1 nao tem titular")?;
            let mut pedir = |metodo: &str, id: u32| {
                super::pela_porta(
                    &mut agente,
                    &mut sessao,
                    metodo,
                    &format!(r#"{{"id":{id}}}"#),
                )
            };
            let id = crate::ui::ID_DA_LINHA_DE_COMANDO;
            // A linha de comando se arrenda, e se solta.
            if !pedir("ui.claim", id)?.contains(r#""ok":true"#)
                || !pedir("ui.release", id)?.contains(r#""ok":true"#)
            {
                return Err("a linha de comando livre nao se arrendou pela arvore");
            }
            let recusada = |r: &str, seq: u64, recurso: &str| {
                let gravada = super::registros_depois(seq, |e| {
                    e.metodo == "ui.claim"
                        && e.recurso == recurso
                        && e.codigo == Codigo::Conflict
                        && e.detalhe == ARRENDAR_A_LINHA_DA_PESSOA
                        && e.titular == politica::auditoria::Titular::Agente
                });
                r.contains(r#""ok":false"#)
                    && r.contains(r#""code":"CONFLICT""#)
                    && r.contains(ARRENDAR_A_LINHA_DA_PESSOA)
                    && gravada.len() == 1
                    && crate::coordenacao::estado(recurso).arrendamento.is_none()
            };
            for (digitado, modo) in [("login\n", Modo::Nome), ("bia\n", Modo::Senha)] {
                super::digitar_no_console(Console::Fisico, digitado);
                if crate::interpretador::modo() != modo {
                    return Err("o login no fisico nao chegou a linha esperada");
                }
                let seq = super::seq_da_auditoria();
                let r = pedir("ui.claim", id)?;
                if !recusada(&r, seq, &recurso) {
                    crate::log_error!("teste", "{}", super::sem_segredo(&r, &[]));
                    return Err(
                        "o ui.claim na linha de credencial do fisico nao foi recusado e gravado",
                    );
                }
            }
            // Desiste da senha: a linha vazia volta a pedir um comando.
            super::digitar_no_console(Console::Fisico, "\n");

            // A corrida: o arrendamento de outro na linha do nome.
            super::digitar_no_console(Console::Fisico, "login\n");
            if crate::interpretador::modo() != Modo::Nome {
                return Err("o login nao pediu o nome");
            }
            crate::coordenacao::tomar(&recurso, do_agente, 300_000)
                .map_err(|_| "o arrendamento da corrida nao foi tomado")?;
            let seq = super::seq_da_auditoria();
            super::digitar_no_console(Console::Fisico, "bia\n");
            if crate::interpretador::modo() != Modo::Senha {
                return Err("o nome digitado com o arrendamento de outro nao chegou a senha");
            }
            let soltos = super::registros_depois(seq, |e| {
                e.metodo == "lease.invalidate"
                    && e.recurso == recurso
                    && e.detalhe == crate::coordenacao::SOLTO_PELA_CREDENCIAL
            });
            if soltos.len() != 1
                || soltos[0].1.titular != politica::auditoria::Titular::Agente
                || crate::coordenacao::estado(&recurso).arrendamento.is_some()
                || !super::registros_depois(seq, |e| {
                    e.metodo == "keyboard" && e.codigo == Codigo::Conflict
                })
                .is_empty()
            {
                return Err(
                    "a tecla da pessoa na linha do nome nao soltou o arrendamento de outro",
                );
            }
            super::digitar_no_console(Console::Fisico, &format!("{senha}\n"));
            let entrou = crate::interpretador::sessao_do_console(Console::Fisico)
                .ok_or("a pessoa nao entrou depois da corrida")?;
            if crate::pessoas::dona_da_sessao(entrou) != Some(bia) {
                return Err("a sessao aberta nao e da pessoa que digitou");
            }

            // Entrada, na troca da própria senha: a tecla dela não solta o
            // arrendamento dela. Desde a 3(d), a tecla de uma linha de
            // credencial não arrenda a linha — o Enter que a levou à senha
            // atual soltou o da linha de comando —: o dela, tomado aqui,
            // fica como estava, sem renovar.
            super::digitar_no_console(Console::Fisico, "senha\n");
            let dela = crate::coordenacao::titular(crate::ui::Origem::Pessoa, Console::Fisico)
                .ok_or("a pessoa entrada nao e titular")?;
            let tomado = crate::coordenacao::tomar(&recurso, dela, 60_000)
                .map_err(|_| "a pessoa nao tomou a linha da senha atual")?;
            let seq = super::seq_da_auditoria();
            super::digitar_no_console(Console::Fisico, "ab");
            if crate::interpretador::modo() != Modo::SenhaAtual
                || crate::coordenacao::estado(&recurso).arrendamento != Some(tomado)
                || !super::registros_depois(seq, |e| {
                    e.metodo == "lease.invalidate"
                        && e.detalhe == crate::coordenacao::SOLTO_PELA_CREDENCIAL
                })
                .is_empty()
            {
                return Err(
                    "a tecla da pessoa na propria linha de credencial soltou o arrendamento dela",
                );
            }
            let seq = super::seq_da_auditoria();
            let r = pedir("ui.claim", id)?;
            if !r.contains(r#""code":"CONFLICT""#)
                || super::registros_depois(seq, |e| {
                    e.metodo == "ui.claim" && e.detalhe == ARRENDAR_A_LINHA_DA_PESSOA
                })
                .len()
                    != 1
            {
                return Err("o ui.claim na linha da senha atual nao foi recusado e gravado");
            }
            super::digitar_no_console(Console::Fisico, "\u{8}\u{8}\nlogout\n");
            Ok(())
        })();
        crate::interpretador::desativar_para_teste();
        crate::coordenacao::esquecer();
        r.and_then(|()| {
            // No Terminal de verdade, a linha do nome.
            super::pareamento::com_o_terminal_de_verdade(|console, _, recurso| {
                let campo = super::campo_do_terminal()
                    .ok_or("o terminal nao descreveu a linha de comando")?;
                let (mut agente, mut sessao) = super::conectado(2)?;
                super::digitar_pelo_teclado("login\n")?;
                super::esperar_ate(
                    || {
                        super::atender_consoles();
                        crate::interpretador::linha_de_teste(console) == Some((Modo::Nome, 0))
                    },
                    600,
                )
                .map_err(|_| "o login digitado no terminal nao pediu o nome")?;
                let seq = super::seq_da_auditoria();
                let r = super::pela_porta(
                    &mut agente,
                    &mut sessao,
                    "ui.claim",
                    &format!(r#"{{"id":{campo}}}"#),
                )?;
                if !r.contains(r#""code":"CONFLICT""#)
                    || super::registros_depois(seq, |e| {
                        e.metodo == "ui.claim"
                            && e.recurso == recurso
                            && e.codigo == Codigo::Conflict
                            && e.detalhe == ARRENDAR_A_LINHA_DA_PESSOA
                    })
                    .len()
                        != 1
                    || crate::coordenacao::estado(recurso).arrendamento.is_some()
                {
                    crate::log_error!("teste", "{}", super::sem_segredo(&r, &[]));
                    return Err(
                        "o ui.claim na linha do nome do terminal nao foi recusado e gravado",
                    );
                }
                super::digitar_pelo_teclado("\n")?;
                let _ = super::esperar_ate(
                    || {
                        super::atender_consoles();
                        crate::interpretador::linha_de_teste(console) == Some((Modo::Comando, 0))
                    },
                    600,
                );
                Ok(())
            })
        })
    });
    crate::coordenacao::esquecer();
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    r
}

/// O `press` de um agente na caixa de fechar do Terminal com uma pessoa
/// entrada, ou com a linha pedindo uma credencial, é recusado — `CONFLICT`,
/// com o motivo — e gravado como a execução do `ui.act`; o Terminal fica, e
/// a sessão dela também. Sem ninguém e com a linha pedindo um comando, o
/// mesmo `press` fecha o Terminal.
///
/// No código de antes da 3(a), o `press` do agente fechava o Terminal e
/// encerrava a sessão da Pessoa (o X2 do adversário ξ).
pub(super) fn caminho_o_press_do_agente_no_terminal_da_pessoa() -> Resultado {
    use crate::interpretador::FECHAR_O_TERMINAL_DA_PESSOA;
    super::com_agentes_de_teste(|| {
        super::pareamento::com_o_terminal_de_verdade(|console, camada, _| {
            let fechar =
                crate::ui::id_do_elemento(camada, 0).ok_or("id de elemento fora da faixa")?;
            let (mut agente, mut sessao) = super::conectado(1)?;
            let desde = crate::log::total_emitidos();
            let mut apertar = || {
                super::pela_porta(
                    &mut agente,
                    &mut sessao,
                    "ui.act",
                    &format!(r#"{{"id":{fechar},"action":"press"}}"#),
                )
            };
            let sessao_da_pessoa = crate::interpretador::entrar_para_teste(
                console,
                crate::interpretador::PESSOA_DE_TESTE,
                crate::interpretador::PAPEL_DA_PESSOA_DE_TESTE,
            );
            let recusado = |r: &str, seq: u64| {
                r.contains(r#""ok":false"#)
                    && r.contains(r#""code":"CONFLICT""#)
                    && r.contains(FECHAR_O_TERMINAL_DA_PESSOA)
                    && super::registros_depois(seq, |e| {
                        e.metodo == "ui.act"
                            && e.recurso == format!("ui:{fechar}")
                            && e.codigo == Codigo::Conflict
                            && e.detalhe.contains(FECHAR_O_TERMINAL_DA_PESSOA)
                            && e.titular == politica::auditoria::Titular::Agente
                    })
                    .len()
                        == 1
            };
            // Com a pessoa entrada.
            let seq = super::seq_da_auditoria();
            let r = apertar()?;
            if !recusado(&r, seq) {
                crate::log_error!("teste", "{}", r);
                return Err("o press do agente com a pessoa entrada nao foi recusado e gravado");
            }
            // Com a linha pedindo o nome, sem ninguém entrado.
            super::digitar_no_console(console, "logout\nlogin\n");
            if crate::interpretador::sessao_do_console(console).is_some()
                || crate::interpretador::linha_de_teste(console)
                    != Some((crate::interpretador::Modo::Nome, 0))
            {
                return Err("o terminal nao voltou a pedir o nome");
            }
            let seq = super::seq_da_auditoria();
            let r = apertar()?;
            if !recusado(&r, seq) {
                crate::log_error!("teste", "{}", r);
                return Err("o press do agente com a linha do nome nao foi recusado e gravado");
            }
            super::atender_consoles();
            if disse(desde, "terminal: fechado")
                || crate::pessoas::sessao(sessao_da_pessoa)
                    != crate::pessoas::EstadoDaSessao::Encerrada(
                        crate::pessoas::Encerramento::Saida,
                    )
            {
                return Err("o press recusado fechou o terminal, ou mexeu na sessao");
            }
            // Sem ninguém, com a linha pedindo um comando: fecha.
            super::digitar_no_console(console, "\n");
            let r = apertar()?;
            if !r.contains(r#""ok":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o press do agente sem ninguem no terminal foi recusado");
            }
            super::esperar_ate(
                || {
                    super::atender_consoles();
                    disse(desde, "terminal: fechado")
                },
                600,
            )
            .map_err(|_| "o press do agente sem ninguem nao fechou o terminal")
        })
    })
}

/// O `press` de um agente na caixa de fechar do Terminal em que a Pessoa
/// digita é recusado — `CONFLICT`, com o motivo, e gravado como a execução
/// do `ui.act` —, e o Terminal fica: o `press` é conferido quando entra, e
/// o Terminal o atende depois do que ela digitou antes.
///
/// - O `login` e o Enter já escritos pelo Terminal no pseudo-terminal, e o
///   console sem consumi-los: com o Terminal preso ao núcleo da suíte e as
///   interrupções mascaradas, o `press` entra, e o console consome logo
///   depois — como a tarefa do interpretador, de volta ao executor. A linha
///   pede o nome, e a janela não fecha.
/// - Uma tecla na fila do canal do Terminal, que ele ainda não leu.
/// - Uma tecla na fila do teclado para a janela, ainda não decidida.
/// - Algo na linha, e nada a caminho.
/// - A linha vazia, e nada a caminho: o `press` fecha, como antes.
///
/// No código de antes, o `press` entrava com o `login` e o Enter a caminho,
/// e o Terminal fechava com a linha já pedindo o nome; e com `login bia` na
/// linha também. O resto do que a Pessoa digitava — a senha adiantada — ia
/// ao console físico: ecoava, ficava na linha que a árvore mostra e entrava
/// no histórico do teclado.
pub(super) fn caminho_o_press_do_agente_com_a_pessoa_digitando() -> Resultado {
    use crate::interpretador::{FECHAR_COM_A_PESSOA_DIGITANDO, Modo};
    use crate::ui::{Acao, Origem};
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    let r = super::com_agentes_de_teste(|| {
        super::pareamento::com_o_terminal_de_verdade(|console, camada, _| {
            let fechar =
                crate::ui::id_do_elemento(camada, 0).ok_or("id de elemento fora da faixa")?;
            let terminal = crate::pseudoterminal::donos()
                .into_iter()
                .flatten()
                .find(|f| crate::fios::vivo(*f))
                .ok_or("o terminal no ar nao tem pseudo-terminal")?;
            let linha = || crate::interpretador::linha_de_teste(console);
            let desde = crate::log::total_emitidos();
            let (mut agente, mut sessao) = super::conectado(1)?;
            let mut apertar = || {
                super::pela_porta(
                    &mut agente,
                    &mut sessao,
                    "ui.act",
                    &format!(r#"{{"id":{fechar},"action":"press"}}"#),
                )
            };
            let recusado = |r: &str, seq: u64| {
                r.contains(r#""ok":false"#)
                    && r.contains(r#""code":"CONFLICT""#)
                    && r.contains(FECHAR_COM_A_PESSOA_DIGITANDO)
                    && super::registros_depois(seq, |e| {
                        e.metodo == "ui.act"
                            && e.recurso == format!("ui:{fechar}")
                            && e.codigo == Codigo::Conflict
                            && e.detalhe.contains(FECHAR_COM_A_PESSOA_DIGITANDO)
                            && e.titular == politica::auditoria::Titular::Agente
                    })
                    .len()
                        == 1
            };
            let parado = || {
                super::esperar_ate(
                    || {
                        crate::eventos::estado(CANAL_DO_TERMINAL)
                            .is_some_and(|e| e.na_fila == 0 && e.esperando)
                    },
                    600,
                )
                .map_err(|_| "o terminal nao voltou a esperar o canal")
            };

            // O `login` e o Enter no pseudo-terminal, sem o console consumi-los.
            let digitados = crate::pseudoterminal::digitados_de_teste();
            super::digitar_pelo_teclado("login\n")?;
            super::so_a_janela();
            super::esperar_ate(
                || crate::pseudoterminal::digitados_de_teste() >= digitados + 6,
                600,
            )
            .map_err(|_| "o terminal nao escreveu o login no pseudo-terminal")?;
            parado()?;
            super::prender_no_nucleo_da_suite(terminal)?;
            let (aceito, depois) = crate::arch::sem_interrupcoes(|| {
                let aceito =
                    crate::ui::agir(fechar, Acao::Pressionar, None, Origem::Agente(1)).is_ok();
                while let Some((c, ch)) = crate::pseudoterminal::proxima_entrada(|_| false) {
                    crate::interpretador::tratar(c, ch);
                }
                (aceito, linha())
            });
            super::soltar_da_suite(terminal);
            let _ = super::esperar_ate(|| disse(desde, "terminal: fechado"), 100);
            if aceito || disse(desde, "terminal: fechado") {
                crate::log_error!("teste", "a linha logo depois do press: {:?}", depois);
                return Err("o press do agente com o login a caminho fechou o terminal");
            }
            if depois != Some((Modo::Nome, 0)) {
                crate::log_error!("teste", "a linha ficou {:?}", depois);
                return Err("o login a caminho nao fez a linha pedir o nome");
            }
            super::digitar_no_console(console, "\n");
            if linha() != Some((Modo::Comando, 0)) {
                return Err("o nome vazio nao desistiu do login");
            }

            // Uma tecla na fila do canal do Terminal, que ele ainda não leu:
            // preso ao núcleo da suíte, com as interrupções mascaradas, ele não
            // roda entre a entrega e o `press`.
            parado()?;
            super::prender_no_nucleo_da_suite(terminal)?;
            let recusa = crate::arch::sem_interrupcoes(|| -> Result<_, &'static str> {
                super::digitar_pelo_teclado("x")?;
                super::so_a_janela();
                Ok(crate::ui::agir(
                    fechar,
                    Acao::Pressionar,
                    None,
                    Origem::Agente(1),
                ))
            });
            super::soltar_da_suite(terminal);
            match recusa? {
                Err(r) if r.motivo == FECHAR_COM_A_PESSOA_DIGITANDO => {}
                outro => {
                    crate::log_error!("teste", "{:?}", outro);
                    return Err(
                        "o press do agente com uma tecla na fila do terminal nao foi recusado",
                    );
                }
            }
            super::esperar_ate(
                || {
                    super::atender_consoles();
                    linha() == Some((Modo::Comando, 1))
                },
                600,
            )
            .map_err(|_| "a tecla na fila do terminal nao chegou a linha")?;
            super::digitar_no_console(console, "\u{8}");
            if disse(desde, "terminal: fechado") || linha() != Some((Modo::Comando, 0)) {
                return Err("o press recusado fechou o terminal, ou o apagar nao esvaziou a linha");
            }

            // Uma tecla na fila do teclado para a janela, ainda não decidida.
            super::digitar_pelo_teclado("l")?;
            let seq = super::seq_da_auditoria();
            let r = apertar()?;
            if !recusado(&r, seq) {
                crate::log_error!("teste", "{}", r);
                return Err(
                    "o press do agente com uma tecla para a janela nao foi recusado e gravado",
                );
            }
            super::so_a_janela();
            super::esperar_ate(
                || {
                    super::atender_consoles();
                    linha() == Some((Modo::Comando, 1))
                },
                600,
            )
            .map_err(|_| "a tecla para a janela nao chegou a linha")?;

            // Algo na linha, e nada a caminho.
            parado()?;
            let seq = super::seq_da_auditoria();
            let r = apertar()?;
            if !recusado(&r, seq) {
                crate::log_error!("teste", "{}", r);
                return Err("o press do agente com algo na linha nao foi recusado e gravado");
            }
            if disse(desde, "terminal: fechado") {
                return Err("um press recusado fechou o terminal");
            }

            // A linha vazia, e nada a caminho: fecha.
            super::digitar_no_console(console, "\u{8}");
            parado()?;
            if linha() != Some((Modo::Comando, 0)) {
                return Err("o apagar nao esvaziou a linha");
            }
            let r = apertar()?;
            if !r.contains(r#""ok":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o press do agente sem ninguem e sem nada digitado foi recusado");
            }
            super::esperar_ate(
                || {
                    super::atender_consoles();
                    disse(desde, "terminal: fechado")
                },
                600,
            )
            .map_err(|_| "o press do agente sem ninguem e sem nada digitado nao fechou o terminal")
        })
    });
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    r
}

/// A senha digitada adiantado na janela de um Terminal não entra no
/// histórico do teclado: a tecla do Terminal entra quando o console dele a
/// consome, já sabendo se a linha pede uma senha. Com o `login`, o nome e a
/// senha inteiros na janela antes de o console consumir a primeira tecla, o
/// histórico fica vazio até o consumo, e depois com o `login` e o nome, e
/// nada da senha — nem o Enter dela —; a sessão abre; e o histórico volta a
/// gravar depois.
///
/// No código de antes da 3(a), a tecla de uma janela entrava no histórico
/// quando chegava, e a senha inteira ia para ele (a DT-1c; o X3 do
/// adversário ξ).
pub(super) fn caminho_a_senha_adiantada_no_terminal_fora_do_historico() -> Resultado {
    crate::pessoas::esquecer_registradas();
    let bia = crate::pessoas::registrar_de_teste("bia", "operador", super::SENHA_DE_TESTE);
    let senha = super::senha_de_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        crate::teclado::esvaziar();
        super::digitar_pelo_teclado(&format!("login\nbia\n{senha}\n"))?;
        super::so_a_janela();
        if crate::teclado::observar().is_some() {
            return Err("uma tecla do terminal entrou no historico antes de o console consumi-la");
        }
        super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::sessao_do_console(console).is_some()
            },
            600,
        )
        .map_err(|_| "a senha digitada adiantado no terminal nao abriu sessao")?;
        let entrou = crate::interpretador::sessao_do_console(console).ok_or("sem sessao")?;
        if crate::pessoas::dona_da_sessao(entrou) != Some(bia) {
            return Err("a sessao aberta nao e da pessoa que digitou");
        }
        // O histórico inteiro. Não vai ao log, nem na falha: poderia levar a
        // senha.
        let mut historico = String::new();
        while let Some(c) = crate::teclado::observar() {
            historico.push(c);
        }
        if super::leva_segredo(&historico, &super::segredos(&[senha], &[])) {
            return Err("a senha digitada adiantado no terminal entrou no historico");
        }
        if historico != "login\nbia\n" {
            crate::log_error!("teste", "o historico tem {} tecla(s)", historico.len());
            return Err("o historico nao ficou com o login e o nome, e so");
        }
        // Depois da senha, o histórico volta a gravar.
        super::digitar_pelo_teclado("a")?;
        super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::linha_de_teste(console)
                    == Some((crate::interpretador::Modo::Comando, 1))
            },
            600,
        )
        .map_err(|_| "a tecla depois da senha nao chegou ao console")?;
        if crate::teclado::observar() != Some('a') {
            return Err("o historico nao voltou depois da senha digitada adiantado");
        }
        super::digitar_pelo_teclado("\u{8}logout\n")?;
        let _ = super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::sessao_do_console(console).is_none()
            },
            600,
        );
        super::nenhum_segredo_em_lugar_nenhum(&[senha], &[])
    });
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    r
}

/// A tecla do Terminal é coordenada onde o console a consome: a que chegou
/// à janela antes de a edição de um agente entrar, e ao console antes dela,
/// não é `CONFLICT` contra o arrendamento que a edição tomou na entrada.
///
/// - Sem ninguém entrado: o `login` consumido; o Enter e o começo do nome na
///   janela, sem o console consumi-los; o `set_value` do agente entra e
///   arrenda o campo. O console consome o Enter — que passa: antes da
///   edição, o campo estava livre —, a linha pede o nome e a edição a
///   caminho é recusada; o começo do nome entra, sem `CONFLICT`.
/// - Com a Pessoa entrada: `ab` na janela, sem o console consumir; o
///   `set_value` do agente entra e arrenda o campo livre. O console consome
///   o `a`: a Pessoa chegou antes, a linha fica com ela — a edição a
///   caminho é recusada, e o arrendamento dela sai, gravado em nome do
///   agente —, e `ab` entra na linha, arrendada à Pessoa.
///
/// No código de antes da 3(a), a janela coordenava a tecla quando ela
/// chegava: o começo do nome digitado depois de a edição entrar era
/// `CONFLICT`, e se perdia; e o `set_value` do agente com `ab` a caminho era
/// `CONFLICT` na entrada.
pub(super) fn caminho_a_tecla_do_terminal_antes_da_edicao_a_caminho() -> Resultado {
    use crate::interpretador::{Modo, TECLA_ANTES_DA_EDICAO};
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    let r = super::com_agentes_de_teste(|| {
        super::pareamento::com_o_terminal_de_verdade(|console, _, recurso| {
            let campo =
                super::campo_do_terminal().ok_or("o terminal nao descreveu a linha de comando")?;
            let linha = || crate::interpretador::linha_de_teste(console);
            let (mut agente, mut sessao) = super::conectado(1)?;
            let do_agente = crate::coordenacao::titular_do_agente(1)
                .ok_or("o agente da porta 1 nao tem titular")?;
            let mut editar = || {
                super::pela_porta(
                    &mut agente,
                    &mut sessao,
                    "ui.act",
                    &format!(r#"{{"id":{campo},"action":"set_value","value":"intrusa"}}"#),
                )
            };
            let consumir_ate = |esperada: (Modo, usize), erro: &'static str| {
                super::esperar_ate(
                    || {
                        super::atender_consoles();
                        linha() == Some(esperada)
                    },
                    600,
                )
                .map_err(|_| {
                    crate::log_error!("teste", "a linha ficou {:?}", linha());
                    erro
                })
            };
            let conflito = |seq: u64| {
                !super::registros_depois(seq, |e| {
                    e.metodo == "keyboard" && e.recurso == recurso && e.codigo == Codigo::Conflict
                })
                .is_empty()
            };

            // Sem ninguém entrado.
            super::digitar_pelo_teclado("login")?;
            consumir_ate((Modo::Comando, 5), "o login nao chegou ao console")?;
            super::digitar_pelo_teclado("\nli")?;
            super::so_a_janela();
            let seq = super::seq_da_auditoria();
            let r = editar()?;
            if !r.contains(r#""ok":true"#)
                || crate::coordenacao::estado(recurso)
                    .arrendamento
                    .map(|a| a.titular)
                    != Some(do_agente)
            {
                crate::log_error!("teste", "{}", r);
                return Err("o set_value com a linha pedindo um comando nao arrendou o campo");
            }
            consumir_ate(
                (Modo::Nome, 2),
                "o comeco do nome que chegou antes da edicao se perdeu",
            )?;
            if conflito(seq) || crate::coordenacao::estado(recurso).arrendamento.is_some() {
                return Err("a tecla da pessoa antes da edicao a caminho foi CONFLICT");
            }
            super::digitar_pelo_teclado("\u{8}\u{8}\n")?;
            consumir_ate((Modo::Comando, 0), "a linha vazia nao desistiu do nome")?;

            // Com a Pessoa entrada.
            crate::interpretador::entrar_para_teste(
                console,
                crate::interpretador::PESSOA_DE_TESTE,
                crate::interpretador::PAPEL_DA_PESSOA_DE_TESTE,
            );
            crate::coordenacao::esquecer();
            super::digitar_pelo_teclado("ab")?;
            super::so_a_janela();
            let seq = super::seq_da_auditoria();
            let marca = crate::log::total_emitidos();
            let r = editar()?;
            if !r.contains(r#""ok":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o set_value com o campo livre foi recusado na entrada");
            }
            consumir_ate(
                (Modo::Comando, 2),
                "as teclas da pessoa nao entraram na linha",
            )?;
            let recusa = format!(
                "agente 1: set_value no elemento {campo} recusado no console: {TECLA_ANTES_DA_EDICAO}"
            );
            let mut recusada = false;
            crate::log::ultimos(LINHAS, crate::log::Level::Trace, |r| {
                recusada |= r.seq >= marca && r.subsistema == "ui" && r.mensagem() == recusa;
            });
            let soltos = super::registros_depois(seq, |e| {
                e.metodo == "lease.invalidate"
                    && e.recurso == recurso
                    && e.detalhe == crate::coordenacao::SOLTO_PELA_TECLA
            });
            if !recusada
                || soltos.len() != 1
                || soltos[0].1.titular != politica::auditoria::Titular::Agente
                || conflito(seq)
                || !crate::coordenacao::estado(recurso)
                    .arrendamento
                    .is_some_and(|a| a.titular.e_pessoa())
            {
                return Err("a tecla da pessoa que chegou antes da edicao nao ficou com a linha");
            }
            // A edição recusada, consumida depois, não entra na linha.
            let _ = super::esperar_ate(
                || {
                    super::atender_consoles();
                    crate::eventos::estado(CANAL_DO_TERMINAL)
                        .is_some_and(|e| e.na_fila == 0 && e.esperando)
                },
                200,
            );
            super::atender_consoles();
            if linha() != Some((Modo::Comando, 2)) {
                return Err("a edicao recusada entrou na linha da pessoa");
            }
            super::digitar_pelo_teclado("\u{8}\u{8}logout\n")?;
            let _ = super::esperar_ate(
                || {
                    super::atender_consoles();
                    crate::interpretador::sessao_do_console(console).is_none()
                },
                600,
            );
            Ok(())
        })
    });
    crate::coordenacao::esquecer();
    crate::teclado::esvaziar();
    crate::pessoas::esquecer_registradas();
    r
}

// ---------------------------------------------------------------------------
// O controle do foco — a DT-1, o sub-lote (b): a 2(a), a 2(b) e a 2(f)
// ---------------------------------------------------------------------------

/// As decisões do foco pedido gravadas depois de `seq`: o recurso — o
/// motivo, `abertura` ou `barra` —, o código e o titular.
fn focos_depois(seq: u64) -> Vec<(String, Codigo, politica::auditoria::Titular)> {
    super::registros_depois(seq, |e| e.metodo == "surface.focus")
        .into_iter()
        .map(|(_, e)| (e.recurso, e.codigo, e.titular))
        .collect()
}

/// O foco está na janela do Terminal do console `console`.
pub(super) fn foco_no_terminal(console: Console) -> bool {
    crate::superficies::janela_com_foco()
        .and_then(|j| crate::pseudoterminal::console_do_dono(j.dono))
        == Some(console)
}

/// O clique da Pessoa fora de toda janela, pelo ponteiro: o clique conta, e
/// o foco volta ao kernel. O clique que o ponteiro põe na fila do
/// interpretador sai dela: aqui ninguém o atende.
pub(super) fn clicar_fora() -> Resultado {
    let tela = crate::tela::tela_fisica().ok_or("sem tela")?;
    crate::ponteiro::absoluto(1, tela.altura - 2, tela.largura - 1, tela.altura - 1);
    crate::ponteiro::sincronizar();
    crate::ponteiro::botao(true);
    crate::ponteiro::botao(false);
    while crate::teclado::ler().is_some() {}
    Ok(())
}

/// O clique da Pessoa na camada `camada`, pelo ponteiro — a borda de cima
/// dela, a barra de título —: o foco vai à janela.
pub(super) fn clicar_na(camada: u32) -> Resultado {
    let tela = crate::tela::tela_fisica().ok_or("sem tela")?;
    let mut onde = None;
    crate::grafico::camadas(|c| {
        if c.id == camada {
            onde = Some((c.x as u32 + 8, c.y as u32 + 4));
        }
    });
    let (x, y) = onde.ok_or("a camada nao esta na tela")?;
    crate::ponteiro::absoluto(x, y, tela.largura - 1, tela.altura - 1);
    crate::ponteiro::sincronizar();
    crate::ponteiro::botao(true);
    crate::ponteiro::botao(false);
    while crate::teclado::ler().is_some() {}
    Ok(())
}

/// A camada da janela de título `titulo`, se ela está na tela.
pub(super) fn camada_de(titulo: &str) -> Option<u32> {
    let mut camada = None;
    crate::grafico::camadas(|c| {
        if c.nome == crate::superficies::NOME_DA_CAMADA
            && crate::superficies::com_descricao(c.id, |d| d.titulo == titulo) == Some(true)
        {
            camada = Some(c.id);
        }
    });
    camada
}

/// O fio do Terminal no ar: o dono vivo de um pseudo-terminal.
pub(super) fn o_terminal() -> Result<u64, &'static str> {
    crate::pseudoterminal::donos()
        .into_iter()
        .flatten()
        .find(|f| crate::fios::vivo(*f))
        .ok_or("o terminal no ar nao tem pseudo-terminal")
}

/// Espera o Terminal parado no canal dele, com a fila vazia: preso ao
/// núcleo da suíte depois disto, ele não anda enquanto as interrupções
/// daqui estão mascaradas.
fn terminal_parado() -> Resultado {
    super::esperar_ate(
        || crate::eventos::estado(CANAL_DO_TERMINAL).is_some_and(|e| e.na_fila == 0 && e.esperando),
        600,
    )
    .map_err(|_| "o terminal nao voltou a esperar o canal")
}

/// A barra traz o Terminal com o foco só pela Pessoa (a 2(a) e a 2(f)).
///
/// - O foco sai do Terminal sem clique — o kernel o devolve —, e o `press`
///   de um agente no botão da barra o traz para a frente **sem** o foco: a
///   abertura dele já se gastou, e o agente não dá licença. Recusado sem
///   decisão: o pedido sem motivo não chega ao gate.
/// - A Pessoa — o botão, como a F3 o aperta —: o Terminal vem com o foco, e
///   a decisão é gravada: `surface.focus`, `barra`, permitida, do sistema.
/// - Uma vez: o pedido seguinte do Terminal, sem a barra no meio, não traz
///   o foco de volta.
/// - O clique da Pessoa noutro lugar entre o aperto dela e o pedido do
///   Terminal — preso ao núcleo da suíte — gasta a licença.
/// - O `press` do agente logo depois do da Pessoa, antes de o Terminal
///   atender, também.
///
/// No código de antes, o `press` do agente trazia o Terminal com o foco
/// (`ui.rs:727-728`, `terminal.rs:278-283`): a senha que a Pessoa digitava
/// no físico ia à linha de comando dele.
pub(super) fn caminho_a_barra_traz_o_terminal_com_o_foco_so_pela_pessoa() -> Resultado {
    use crate::ui::{Acao, ID_DO_BOTAO_TERMINAL, Origem};
    use politica::auditoria::Titular;
    let pessoa = || crate::ui::agir(ID_DO_BOTAO_TERMINAL, Acao::Pressionar, None, Origem::Pessoa);
    let agente = || {
        crate::ui::agir(
            ID_DO_BOTAO_TERMINAL,
            Acao::Pressionar,
            None,
            Origem::Agente(1),
        )
    };
    super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        let terminal = o_terminal()?;
        let desde = crate::log::total_emitidos();
        let com = |n: usize| {
            super::esperar_ate(|| vezes(desde, "terminal: frente") >= n, 600)
                .map_err(|_| "o terminal nao veio para a frente com o foco")
        };
        let sem = |n: usize| {
            super::esperar_ate(|| vezes(desde, "terminal: frente sem foco") >= n, 600)
                .map_err(|_| "o terminal nao veio para a frente sem o foco")
        };

        // O agente, com o foco fora sem clique.
        crate::superficies::devolver_foco();
        let seq = super::seq_da_auditoria();
        let recusados = crate::superficies::focos_recusados();
        agente()?;
        sem(1)?;
        if crate::superficies::foco_ativo()
            || vezes(desde, "terminal: frente") != 0
            || crate::superficies::focos_recusados() != recusados + 1
        {
            return Err("o press do agente na barra trouxe o terminal com o foco");
        }
        if !focos_depois(seq).is_empty() {
            return Err("o pedido de foco sem motivo pediu uma decisao ao gate");
        }

        // A Pessoa.
        let seq = super::seq_da_auditoria();
        pessoa()?;
        com(1)?;
        if !foco_no_terminal(console) {
            return Err("o terminal chamado pela pessoa nao ganhou o foco");
        }
        if focos_depois(seq) != [(String::from("barra"), Codigo::Allow, Titular::Sistema)] {
            crate::log_error!("teste", "{:?}", focos_depois(seq));
            return Err("o foco pela barra nao foi uma decisao do gate gravada");
        }

        // Uma vez: o pedido seguinte, sem a barra.
        crate::superficies::devolver_foco();
        crate::eventos::publicar(
            CANAL_DO_TERMINAL,
            Evento {
                tipo: tipo::ABRIR,
                a: protocolo::usuario::evento::janela::TERMINAL,
                ..Default::default()
            },
        )
        .map_err(|_| "o terminal nao escuta o canal dele")?;
        sem(2)?;
        if crate::superficies::foco_ativo() {
            return Err("a licenca da barra valeu duas vezes");
        }

        // O clique da Pessoa entre o aperto e o pedido.
        terminal_parado()?;
        super::prender_no_nucleo_da_suite(terminal)?;
        let r = crate::arch::sem_interrupcoes(|| -> Resultado {
            pessoa()?;
            clicar_fora()
        });
        super::soltar_da_suite(terminal);
        r?;
        sem(3)?;
        if crate::superficies::foco_ativo() {
            return Err("o pedido atrasado do terminal desfez o clique da pessoa");
        }

        // O agente logo depois da Pessoa.
        terminal_parado()?;
        super::prender_no_nucleo_da_suite(terminal)?;
        let r = crate::arch::sem_interrupcoes(|| -> Resultado {
            pessoa()?;
            agente()?;
            Ok(())
        });
        super::soltar_da_suite(terminal);
        r?;
        sem(5)?;
        if crate::superficies::foco_ativo() || vezes(desde, "terminal: frente") != 1 {
            return Err("o press do agente depois do da pessoa deixou a licenca");
        }
        Ok(())
    })
}

/// O foco não sai da linha de credencial do Terminal (a 2(b)): com a linha
/// pedindo o nome, o "Sobre" que o servidor abre — com a permissão dele —
/// abre sem o foco, sem decisão: o pedido que a linha recusa não chega ao
/// gate. Nem a Pessoa pelo botão "Sobre", com a janela já aberta: a licença
/// da barra é um pedido de processo, e não o clique. Com a linha de volta a
/// um comando, o mesmo botão dá o foco ao "Sobre".
///
/// No código de antes, a janela que abria ganhava o foco no meio do login:
/// o nome e a senha iam a ela.
pub(super) fn caminho_o_foco_nao_sai_da_linha_de_credencial_do_terminal() -> Resultado {
    use crate::interpretador::Modo;
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    use politica::auditoria::Titular;
    super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        let desde = crate::log::total_emitidos();
        let linha = || crate::interpretador::linha_de_teste(console);
        super::digitar_no_console(console, "login\n");
        if linha() != Some((Modo::Nome, 0)) {
            return Err("o terminal nao pediu o nome");
        }
        let seq = super::seq_da_auditoria();
        crate::barra::pressionar_sobre()?;
        super::esperar_ate(|| vezes(desde, "janelas: sem foco 1") == 1, 600)
            .map_err(|_| "o servidor nao abriu o sobre sem o foco")?;
        if !foco_no_terminal(console) {
            return Err("a janela que abriu tirou o foco da linha do nome");
        }
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: sem foco 1") == 2, 600)
            .map_err(|_| "o sobre ja aberto nao foi recusado")?;
        if !foco_no_terminal(console) {
            return Err("a licenca da barra tirou o foco da linha do nome");
        }
        if !focos_depois(seq).is_empty() {
            return Err("o pedido que a linha de credencial recusa pediu uma decisao");
        }
        super::digitar_no_console(console, "\n");
        if linha() != Some((Modo::Comando, 0)) {
            return Err("o nome vazio nao desistiu do login");
        }
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "com a linha de um comando, o sobre nao ganhou o foco")?;
        if foco_no_terminal(console)
            || focos_depois(seq) != [(String::from("barra"), Codigo::Allow, Titular::Sistema)]
        {
            return Err("o sobre pela pessoa nao ganhou o foco pelo gate");
        }
        Ok(())
    })
}

/// O foco não sai da linha de credencial do console físico (a 2(b)), nem
/// com o que a Pessoa digitou a caminho dele.
///
/// - Com a linha pedindo o nome, o "Sobre" abre sem o foco.
/// - Com a linha pedindo um comando e o `login` e o Enter na fila do
///   teclado, ainda não consumidos, a Pessoa pelo botão "Sobre" também não o
///   tira: consumida a fila, a linha pede o nome — o que seguiria iria à
///   janela.
/// - Com a linha pedindo um comando e nada a caminho, o botão dá o foco.
///
/// No código de antes, a janela que abria tomava o foco do físico no meio
/// do login.
pub(super) fn caminho_o_foco_nao_sai_da_linha_de_credencial_do_fisico() -> Resultado {
    use crate::interpretador::Modo;
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    crate::teclado::esvaziar();
    let desde = crate::log::total_emitidos();
    let r = (|| -> Resultado {
        super::lancar_o_servidor_de_janelas_da_suite()?;
        super::esperar_ate(|| disse(desde, "janelas: pronto"), 600)
            .map_err(|_| "o servidor de janelas nao subiu")?;
        crate::interpretador::abrir_console(Console::Fisico);
        let linha = || crate::interpretador::linha_de_teste(Console::Fisico);
        super::digitar_no_console(Console::Fisico, "login\n");
        if linha() != Some((Modo::Nome, 0)) {
            return Err("o fisico nao pediu o nome");
        }
        let seq = super::seq_da_auditoria();
        crate::barra::pressionar_sobre()?;
        super::esperar_ate(|| vezes(desde, "janelas: sem foco 1") == 1, 600)
            .map_err(|_| "o servidor nao abriu o sobre sem o foco")?;
        if crate::superficies::foco_ativo() || !focos_depois(seq).is_empty() {
            return Err("a janela que abriu tirou o foco da linha do nome do fisico");
        }
        super::digitar_no_console(Console::Fisico, "\n");
        // O `login` e o Enter na fila do teclado.
        super::digitar_pelo_teclado("login\n")?;
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: sem foco 1") == 2, 600)
            .map_err(|_| "com o login a caminho, o sobre nao foi recusado")?;
        if crate::superficies::foco_ativo() {
            return Err("o foco saiu do fisico com o login a caminho");
        }
        super::atender_consoles();
        if linha() != Some((Modo::Nome, 0)) {
            return Err("o login a caminho nao fez a linha pedir o nome");
        }
        super::digitar_no_console(Console::Fisico, "\n");
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "com nada a caminho, o sobre nao ganhou o foco")?;
        if !crate::superficies::foco_ativo() {
            return Err("o servidor disse o foco que o kernel nao deu");
        }
        Ok(())
    })();
    largar_os_nomes();
    crate::interpretador::desativar_para_teste();
    r
}

/// A janela de outro principal não ganha o foco ao abrir (a 2(f)): o
/// `formulario` de um agente pede o foco na abertura, e o gate o recusa —
/// `surface.focus`, `abertura`, negado, do agente —; e o "senha" e o Enter
/// que a Pessoa digita em seguida vão ao console físico, que pede a senha
/// atual. Lançado pelo sistema, sem a permissão no manifesto, também não.
/// O clique da Pessoa na janela dá o foco a ela.
///
/// No código de antes, a janela do agente tomava o foco ao abrir, e o Enter
/// e a senha atual iam a ela.
pub(super) fn caminho_a_janela_de_outro_principal_nao_ganha_o_foco_ao_abrir() -> Resultado {
    use crate::interpretador::Modo;
    use politica::auditoria::Titular;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    let encerrar = || {
        let _ = crate::eventos::publicar(
            "teste-formulario",
            Evento {
                tipo: tipo::ENCERRAR,
                ..Default::default()
            },
        );
        super::esperar_ate(|| crate::eventos::estado("teste-formulario").is_none(), 600)
            .map_err(|_| "o formulario nao saiu")
    };
    crate::teclado::esvaziar();
    let agente = agente_de_teste();
    let r = (|| -> Resultado {
        crate::interpretador::ativar_para_teste();
        let linha = || crate::interpretador::linha_de_teste(Console::Fisico);
        super::digitar_pelo_teclado("senha")?;
        super::atender_consoles();
        let desde = crate::log::total_emitidos();
        let seq = super::seq_da_auditoria();
        crate::usuario::lancar_como(Some(&programa("formulario")), agente)?;
        super::esperar_ate(|| disse(desde, "formulario: foco negado"), 600)
            .map_err(|_| "o formulario do agente nao ouviu a recusa do foco")?;
        if crate::superficies::foco_ativo() {
            return Err("a janela do agente ganhou o foco ao abrir");
        }
        if focos_depois(seq)
            != [(
                String::from("abertura"),
                Codigo::DenyPermission,
                Titular::Agente,
            )]
        {
            crate::log_error!("teste", "{:?}", focos_depois(seq));
            return Err("o foco na abertura do agente nao foi uma decisao gravada");
        }
        super::digitar_pelo_teclado("\n")?;
        super::atender_consoles();
        if linha() != Some((Modo::SenhaAtual, 0)) {
            crate::log_error!("teste", "a linha: {:?}", linha());
            return Err("o senha e o enter da pessoa nao chegaram ao console fisico");
        }
        encerrar()?;
        crate::interpretador::desativar_para_teste();

        let desde = crate::log::total_emitidos();
        let seq = super::seq_da_auditoria();
        crate::usuario::lancar_como_sistema(Some(&programa("formulario")))?;
        super::esperar_ate(|| disse(desde, "formulario: foco negado"), 600)
            .map_err(|_| "o formulario do sistema sem a permissao ganhou o foco")?;
        if crate::superficies::foco_ativo()
            || focos_depois(seq)
                != [(
                    String::from("abertura"),
                    Codigo::DenyPermission,
                    Titular::Sistema,
                )]
        {
            return Err("o foco na abertura sem a permissao no manifesto nao foi negado");
        }
        let camada = camada_de("Formulário").ok_or("a janela do formulario nao esta na tela")?;
        clicar_na(camada)?;
        if crate::superficies::janela_com_foco().is_none_or(|j| j.camada != camada) {
            return Err("o clique da pessoa nao deu o foco a janela");
        }
        encerrar()
    })();
    let _ = encerrar();
    crate::interpretador::desativar_para_teste();
    let _ = super::esperar_ate(|| !crate::superficies::foco_ativo(), 200);
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::identidade::esquecer_registrados();
    r
}

/// O foco não fica preso numa janela morta: o Terminal cai com a linha
/// pedindo a senha — o foco segurado nele pela 2(b) —, e o foco volta ao
/// kernel quando o coletor tira a janela; o "Sobre" que a Pessoa chama em
/// seguida ganha o foco — nada ficou segurado por um console morto —, e o
/// servidor que cai com o foco no "Sobre" também o devolve.
pub(super) fn caminho_o_foco_nao_fica_preso_num_servico_que_cai() -> Resultado {
    use crate::interpretador::Modo;
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        let terminal = o_terminal()?;
        let desde = crate::log::total_emitidos();
        super::digitar_no_console(console, "login\nbia\n");
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0)) {
            return Err("o terminal nao pediu a senha");
        }
        crate::barra::pressionar_sobre()?;
        super::esperar_ate(|| vezes(desde, "janelas: sem foco 1") == 1, 600)
            .map_err(|_| "o sobre nao abriu sem o foco com a linha da senha")?;
        if !foco_no_terminal(console) {
            return Err("a janela que abriu tirou o foco da linha da senha");
        }
        crate::contencao::encerrar_processo(terminal)?;
        super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
            .map_err(|_| "o terminal encerrado nao morreu")?;
        super::esperar_ate(|| !crate::superficies::foco_ativo(), 600)
            .map_err(|_| "o foco ficou preso na janela do terminal morto")?;
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "o console morto continuou segurando o foco")?;
        let servidor = super::ULTIMO_SERVIDOR.load(core::sync::atomic::Ordering::SeqCst);
        crate::contencao::encerrar_processo(servidor)?;
        super::esperar_ate(|| !crate::fios::vivo(servidor), 600)
            .map_err(|_| "o servidor encerrado nao morreu")?;
        super::esperar_ate(|| !crate::superficies::foco_ativo(), 600)
            .map_err(|_| "o foco ficou preso na janela do servidor morto")
    })
}

/// O clique da Pessoa em `(x, y)`, pelo ponteiro. O clique que o ponteiro
/// põe na fila do interpretador sai dela: aqui ninguém o atende.
pub(super) fn clicar_em(x: u32, y: u32) -> Resultado {
    let tela = crate::tela::tela_fisica().ok_or("sem tela")?;
    crate::ponteiro::absoluto(x, y, tela.largura - 1, tela.altura - 1);
    crate::ponteiro::sincronizar();
    crate::ponteiro::botao(true);
    crate::ponteiro::botao(false);
    while crate::teclado::ler().is_some() {}
    Ok(())
}

/// O canto e a largura da camada `camada`, se ela está na tela.
fn canto_e_largura(camada: u32) -> Option<(i32, i32, u32)> {
    let mut onde = None;
    crate::grafico::camadas(|c| {
        if c.id == camada {
            onde = Some((c.x, c.y, c.largura));
        }
    });
    onde
}

/// O clique numa janela que fecha no meio não deixa o foco nela: o
/// ponteiro lê a janela debaixo do clique e escreve o foco depois, e ela
/// pode fechar entre os dois — o `largar` solta o foco que for dela, e o
/// dela ainda não era. A suíte põe a sequência em ordem: o "Sobre" fecha
/// pela caixa, e o clique chega com o destino lido antes.
///
/// No código de antes, o foco ficava na geração da janela morta, sem
/// ninguém a devolvê-lo: as teclas iam ao físico pela fila das janelas, e a
/// 2(b) não achava console a segurar — o pedido do Terminal levava o foco
/// do físico com a linha pedindo o nome.
pub(super) fn caminho_o_clique_numa_janela_que_fechou_nao_deixa_o_foco_nela() -> Resultado {
    use crate::interpretador::Modo;
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    let r = super::pareamento::com_o_terminal_de_verdade(|_, camada_t, _| {
        let desde = crate::log::total_emitidos();
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "o sobre nao abriu com o foco")?;
        let sobre = camada_de("Sobre o Duke").ok_or("o sobre nao esta na tela")?;
        let destino =
            crate::superficies::destino_da_camada(sobre).ok_or("o sobre nao e de processo")?;
        let (x, y, largura) = canto_e_largura(sobre).ok_or("o sobre nao esta na tela")?;
        clicar_em((x + largura as i32 - 12) as u32, (y + 11) as u32)?;
        super::esperar_ate(|| disse(desde, "janelas: fechada 1"), 600)
            .map_err(|_| "a caixa de fechar nao fechou o sobre")?;
        super::esperar_ate(|| !crate::superficies::foco_ativo(), 200)
            .map_err(|_| "o foco nao voltou ao kernel com o sobre fechado")?;
        // O clique cujo destino o ponteiro leu antes de o "Sobre" fechar.
        crate::superficies::clique_da_pessoa();
        crate::superficies::focar_pelo_clique(destino);
        if crate::superficies::foco_ativo() {
            return Err("o clique numa janela que fechou deixou o foco numa janela morta");
        }
        // E o físico, com o foco, segura a linha do nome contra o pedido do
        // Terminal.
        crate::interpretador::abrir_console(Console::Fisico);
        super::digitar_no_console(Console::Fisico, "login\n");
        if crate::interpretador::linha_de_teste(Console::Fisico) != Some((Modo::Nome, 0)) {
            return Err("o fisico nao pediu o nome");
        }
        let (chave, dono) = crate::superficies::chave_da_camada_de_teste(camada_t)
            .ok_or("o terminal nao e de processo")?;
        let pedido = crate::superficies::pedido_de_teste(
            crate::superficies::Motivo::Barra,
            crate::superficies::cliques_de_teste(),
        );
        if crate::superficies::pedir_o_foco(chave, dono, pedido)
            != Err(crate::superficies::Recusa::Segurado)
        {
            return Err("um pedido levou o foco do fisico com a linha pedindo o nome");
        }
        super::digitar_no_console(Console::Fisico, "\n");
        Ok(())
    });
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

/// O pedido de foco que roda dentro da escrita do Terminal no
/// pseudo-terminal: o Terminal já tirou do canal a tecla da Pessoa, e ainda
/// não a escreveu — ver `pseudoterminal::no_escrever_de_teste`.
mod na_mao {
    use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

    pub static VAGA: AtomicU64 = AtomicU64::new(0);
    pub static GERACAO: AtomicU64 = AtomicU64::new(0);
    pub static DONO: AtomicU64 = AtomicU64::new(0);
    pub static CLIQUES: AtomicU64 = AtomicU64::new(0);
    /// Zero: o gancho não rodou; 1: o foco saiu; 2: segurado; 3: outra
    /// recusa.
    pub static RESULTADO: AtomicU64 = AtomicU64::new(0);

    /// Pede o foco para a janela de [`VAGA`] e [`GERACAO`], de [`DONO`], com
    /// o clique de [`CLIQUES`].
    pub fn pedir() {
        use crate::superficies::{Chave, Motivo, Recusa};
        let chave = Chave {
            vaga: VAGA.load(SeqCst) as usize,
            geracao: GERACAO.load(SeqCst),
        };
        let pedido = crate::superficies::pedido_de_teste(Motivo::Barra, CLIQUES.load(SeqCst));
        let r = match crate::superficies::pedir_o_foco(chave, DONO.load(SeqCst), pedido) {
            Ok(()) => 1,
            Err(Recusa::Segurado) => 2,
            Err(_) => 3,
        };
        RESULTADO.store(r, SeqCst);
    }
}

/// O foco não sai do Terminal com a tecla da Pessoa na mão dele (a 2(b)): o
/// Terminal tira do canal o `login` e o Enter que ela digitou, e os escreve
/// no pseudo-terminal depois, em código de processo — e o tique pode pará-lo
/// ali. Com a fila das janelas, o canal e o pseudo-terminal vazios e a linha
/// ainda pedindo um comando, nada via a tecla: o pedido do "Sobre" levava o
/// foco, e o nome e a senha que ela digitasse em seguida iam a ele. A suíte
/// põe o pedido ali, no começo da escrita.
///
/// A mesma conta vale no `press` de um agente na caixa de fechar
/// (`ui::conferir_o_fechar`, a 3(a)).
pub(super) fn caminho_o_foco_nao_sai_com_a_tecla_na_mao_do_terminal() -> Resultado {
    use crate::interpretador::Modo;
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    use core::sync::atomic::Ordering::SeqCst;
    super::pareamento::com_o_terminal_de_verdade(|console, camada, _| {
        let desde = crate::log::total_emitidos();
        let terminal = crate::superficies::destino_da_camada(camada)
            .ok_or("a janela do terminal nao e de processo")?;
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "o sobre nao abriu com o foco")?;
        let sobre = camada_de("Sobre o Duke").ok_or("o sobre nao esta na tela")?;
        let (chave, dono) = crate::superficies::chave_da_camada_de_teste(sobre)
            .ok_or("o sobre nao e de processo")?;
        crate::superficies::clique_da_pessoa();
        crate::superficies::focar_pelo_clique(terminal);
        if !foco_no_terminal(console)
            || crate::interpretador::linha_de_teste(console) != Some((Modo::Comando, 0))
        {
            return Err("o terminal nao ficou com o foco e a linha de comando vazia");
        }
        na_mao::VAGA.store(chave.vaga as u64, SeqCst);
        na_mao::GERACAO.store(chave.geracao, SeqCst);
        na_mao::DONO.store(dono, SeqCst);
        na_mao::CLIQUES.store(crate::superficies::cliques_de_teste(), SeqCst);
        na_mao::RESULTADO.store(0, SeqCst);
        // O `login` e o Enter chegam inteiros ao canal do Terminal antes de
        // ele os ler: preso ao núcleo da suíte, com as interrupções
        // mascaradas, ele não roda no meio da entrega.
        let fio_do_terminal = o_terminal()?;
        terminal_parado()?;
        crate::pseudoterminal::no_escrever_de_teste(Some(na_mao::pedir));
        let r = (|| -> Resultado {
            super::prender_no_nucleo_da_suite(fio_do_terminal)?;
            let entregue = crate::arch::sem_interrupcoes(|| -> Resultado {
                super::digitar_pelo_teclado("login\n")?;
                super::so_a_janela();
                Ok(())
            });
            super::soltar_da_suite(fio_do_terminal);
            entregue?;
            super::esperar_ate(|| na_mao::RESULTADO.load(SeqCst) != 0, 600)
                .map_err(|_| "o terminal nao escreveu no pseudo-terminal")
        })();
        crate::pseudoterminal::no_escrever_de_teste(None);
        r?;
        let resultado = na_mao::RESULTADO.load(SeqCst);
        if resultado != 2 || !foco_no_terminal(console) {
            crate::log_error!("teste", "o pedido no meio da escrita: {}", resultado);
            return Err("um pedido levou o foco do terminal com a tecla da pessoa na mao dele");
        }
        super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::linha_de_teste(console) == Some((Modo::Nome, 0))
            },
            600,
        )
        .map_err(|_| "o login a caminho nao fez a linha do terminal pedir o nome")?;
        super::digitar_no_console(console, "\n");
        Ok(())
    })
}

/// Encerra o `formulario` da suíte, e espera ele sair.
pub(super) fn encerrar_o_formulario() -> Resultado {
    let _ = crate::eventos::publicar(
        "teste-formulario",
        Evento {
            tipo: tipo::ENCERRAR,
            ..Default::default()
        },
    );
    super::esperar_ate(|| crate::eventos::estado("teste-formulario").is_none(), 600)
        .map_err(|_| "o formulario nao saiu")
}

/// A tecla digitada antes do clique vai à janela em que a Pessoa a digitou
/// (os eventos pendentes): ela digita a senha na janela do Terminal — a
/// linha pede a senha — e clica na janela do `formulario` de um agente
/// antes de a tarefa do interpretador entregar as teclas. O clique muda o
/// foco na interrupção; as teclas que esperavam na fila das janelas são do
/// Terminal, e vão a ele.
///
/// No código de antes, a tarefa as entregava a quem tinha o foco quando as
/// decidia: o formulário do agente recebia a senha.
pub(super) fn caminho_a_tecla_digitada_antes_do_clique_vai_a_janela_dela() -> Resultado {
    use crate::interpretador::Modo;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    let agente = agente_de_teste();
    crate::interpretador::ativar_para_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        let desde = crate::log::total_emitidos();
        super::digitar_no_console(console, "login\nbia\n");
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0)) {
            return Err("o terminal nao pediu a senha");
        }
        crate::usuario::lancar_como(Some(&programa("formulario")), agente)?;
        // Com a linha do Terminal pedindo a senha, o pedido de foco dele é
        // segurado (a 2(b)) antes do gate: `foco segurado`.
        super::esperar_ate(|| disse(desde, "formulario: pronto"), 600)
            .map_err(|_| "o formulario do agente nao abriu")?;
        if !foco_no_terminal(console) {
            return Err("o foco saiu da linha da senha na abertura do formulario");
        }
        let formulario =
            camada_de("Formulário").ok_or("a janela do formulario nao esta na tela")?;
        let senha = "segredo";
        super::digitar_pelo_teclado(senha)?;
        clicar_na(formulario)?;
        if crate::superficies::janela_com_foco().is_none_or(|j| j.camada != formulario) {
            return Err("o clique da pessoa nao deu o foco ao formulario");
        }
        super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::linha_de_teste(console) == Some((Modo::Senha, senha.len()))
            },
            600,
        )
        .map_err(|_| "a senha digitada antes do clique nao chegou a linha do terminal")?;
        if super::esperar_ate(|| disse(desde, "formulario: agora [s] []"), 100).is_ok() {
            return Err("a janela do agente recebeu a senha digitada antes do clique");
        }
        Ok(())
    });
    let _ = encerrar_o_formulario();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::identidade::esquecer_registrados();
    r
}

/// O foco não sai do console no meio do Enter do `login` (a 2(b)): o
/// console tirou o Enter da fila e o trata — a coordenação dele, gravada, e
/// a execução do comando —, e a linha só passa a pedir o nome no fim. Com as
/// filas vazias e a linha ainda pedindo um comando, nada o via: o pedido do
/// "Sobre" levava o foco, e o nome e a senha que a Pessoa digitasse em
/// seguida iam a ele — a corrida de muitos fios do adversário o achava em 8
/// de 12 rodadas. A suíte põe o pedido no meio do tratamento do Enter.
pub(super) fn caminho_o_foco_nao_sai_no_meio_do_enter() -> Resultado {
    use crate::interpretador::{Modo, NoMeio};
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    use core::sync::atomic::Ordering::SeqCst;
    super::pareamento::com_o_terminal_de_verdade(|console, camada, _| {
        let desde = crate::log::total_emitidos();
        let terminal = crate::superficies::destino_da_camada(camada)
            .ok_or("a janela do terminal nao e de processo")?;
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "o sobre nao abriu com o foco")?;
        let sobre = camada_de("Sobre o Duke").ok_or("o sobre nao esta na tela")?;
        let (chave, dono) = crate::superficies::chave_da_camada_de_teste(sobre)
            .ok_or("o sobre nao e de processo")?;
        crate::superficies::clique_da_pessoa();
        crate::superficies::focar_pelo_clique(terminal);
        super::digitar_no_console(console, "login");
        if !foco_no_terminal(console)
            || crate::interpretador::linha_de_teste(console) != Some((Modo::Comando, 5))
        {
            return Err("o terminal nao ficou com o foco e o login na linha");
        }
        na_mao::VAGA.store(chave.vaga as u64, SeqCst);
        na_mao::GERACAO.store(chave.geracao, SeqCst);
        na_mao::DONO.store(dono, SeqCst);
        na_mao::CLIQUES.store(crate::superficies::cliques_de_teste(), SeqCst);
        na_mao::RESULTADO.store(0, SeqCst);
        crate::interpretador::no_meio_de_teste(Some((NoMeio::DaTecla, na_mao::pedir)));
        super::digitar_no_console(console, "\n");
        crate::interpretador::no_meio_de_teste(None);
        let resultado = na_mao::RESULTADO.load(SeqCst);
        if resultado != 2 || !foco_no_terminal(console) {
            crate::log_error!("teste", "o pedido no meio do Enter: {}", resultado);
            return Err("um pedido levou o foco do terminal no meio do Enter do login");
        }
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Nome, 0)) {
            return Err("o Enter do login nao fez a linha pedir o nome");
        }
        super::digitar_no_console(console, "\n");
        Ok(())
    })
}

/// A corrida do foco pedido — a troca da `superficies`, direto, sem a
/// chamada de sistema e sem o gate —, em três fios do kernel, nos outros
/// núcleos.
mod corrida {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

    pub static PARAR: AtomicBool = AtomicBool::new(false);
    pub static VAGA: AtomicU64 = AtomicU64::new(0);
    pub static GERACAO: AtomicU64 = AtomicU64::new(0);
    pub static DONO: AtomicU64 = AtomicU64::new(0);
    pub static CLIQUES: AtomicU64 = AtomicU64::new(0);
    pub static DADOS: AtomicU64 = AtomicU64::new(0);
    pub static SEGURADOS: AtomicU64 = AtomicU64::new(0);
    pub static SEM_MOTIVO: AtomicU64 = AtomicU64::new(0);
    pub static OUTROS: AtomicU64 = AtomicU64::new(0);
    pub static FEITOS: AtomicU64 = AtomicU64::new(0);
    /// A volta do foco no meio de um pedido: a janela para onde ele sai, a
    /// de onde sai e para onde volta, e o console dela.
    pub static VOLTA_PARA: AtomicU64 = AtomicU64::new(0);
    pub static VOLTA_DE: AtomicU64 = AtomicU64::new(0);
    pub static VOLTA_CONSOLE: AtomicU64 = AtomicU64::new(0);

    /// No meio do pedido de foco: o foco sai para outra janela, a linha do
    /// Terminal passa a pedir o nome, e o foco volta a ele — sem clique.
    pub fn volta_no_meio() {
        crate::superficies::focar_a_geracao_de_teste(VOLTA_PARA.load(SeqCst));
        super::super::digitar_no_console(
            crate::pessoas::Console::Terminal(VOLTA_CONSOLE.load(SeqCst) as u16),
            "login\n",
        );
        crate::superficies::focar_a_geracao_de_teste(VOLTA_DE.load(SeqCst));
    }

    /// Quantos fios pedem ao mesmo tempo.
    pub const FIOS: u64 = 3;

    /// Pede o foco para a janela de [`VAGA`] e [`GERACAO`], com o clique de
    /// [`CLIQUES`], até [`PARAR`].
    pub extern "C" fn pedinte(_: u64) -> ! {
        use crate::superficies::{Chave, Motivo, Recusa};
        let chave = Chave {
            vaga: VAGA.load(SeqCst) as usize,
            geracao: GERACAO.load(SeqCst),
        };
        let dono = DONO.load(SeqCst);
        let pedido = crate::superficies::pedido_de_teste(Motivo::Barra, CLIQUES.load(SeqCst));
        while !PARAR.load(SeqCst) {
            let contador = match crate::superficies::pedir_o_foco(chave, dono, pedido) {
                Ok(()) => &DADOS,
                Err(Recusa::Segurado) => &SEGURADOS,
                Err(Recusa::SemMotivo) => &SEM_MOTIVO,
                Err(_) => &OUTROS,
            };
            contador.fetch_add(1, SeqCst);
            for _ in 0..64 {
                core::hint::spin_loop();
            }
        }
        FEITOS.fetch_add(1, SeqCst);
        crate::fios::terminar()
    }

    /// Zera as contas e solta os fios, pedindo para a janela da `chave`, de
    /// `dono`, com o clique de agora.
    pub fn soltar(chave: crate::superficies::Chave, dono: u64) -> super::Resultado {
        for c in [&DADOS, &SEGURADOS, &SEM_MOTIVO, &OUTROS, &FEITOS] {
            c.store(0, SeqCst);
        }
        PARAR.store(false, SeqCst);
        VAGA.store(chave.vaga as u64, SeqCst);
        GERACAO.store(chave.geracao, SeqCst);
        DONO.store(dono, SeqCst);
        CLIQUES.store(crate::superficies::cliques_de_teste(), SeqCst);
        for _ in 0..FIOS {
            crate::fios::criar("teste-foco", pedinte, 0)?;
        }
        Ok(())
    }

    /// Para os fios, e espera os três.
    pub fn parar() -> super::Resultado {
        PARAR.store(true, SeqCst);
        super::super::esperar_ate(|| FEITOS.load(SeqCst) == FIOS, 600)
            .map_err(|_| "um fio da corrida do foco nao parou")
    }
}

/// O foco pedido em vários núcleos ao mesmo tempo, contra o clique da
/// Pessoa e contra a linha de credencial.
///
/// - **A volta no meio do pedido.** O foco lido no Terminal sai e volta a
///   ele entre a conferência e a troca, com a linha agora pedindo o nome:
///   a troca confere a versão do foco, e não só a geração, e a linha o
///   segura.
/// - **O clique e o pedido.** Três fios pedem o foco para o "Sobre" com um
///   pedido de antes do clique, sem parar; o foco vai a ele. A Pessoa clica
///   no Terminal: daí em diante nenhum pedido vale — nem o que leu o foco
///   antes do clique e troca depois —, e o foco fica no Terminal.
/// - **A Pessoa digitando a senha.** Com a linha do Terminal pedindo o
///   nome, os três fios pedem o foco sem parar enquanto a Pessoa digita o
///   nome e a senha pelo teclado: nenhum o ganha, e a senha inteira chega à
///   linha do Terminal. E o pedido de devolver o foco, do próprio Terminal,
///   também é recusado com a linha da senha.
pub(super) fn caminho_o_foco_pedido_em_varios_nucleos() -> Resultado {
    use crate::interpretador::Modo;
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    use core::sync::atomic::Ordering::SeqCst;
    super::pareamento::com_o_terminal_de_verdade(|console, camada, _| {
        let desde = crate::log::total_emitidos();
        let terminal = crate::superficies::destino_da_camada(camada)
            .ok_or("a janela do terminal nao e de processo")?;
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "o sobre nao abriu com o foco")?;
        let sobre = camada_de("Sobre o Duke").ok_or("o sobre nao esta na tela")?;
        let (chave, dono) = crate::superficies::chave_da_camada_de_teste(sobre)
            .ok_or("o sobre nao e de processo")?;
        // O clique da Pessoa no Terminal, como o ponteiro o faz.
        let clicar_no_terminal = || {
            crate::superficies::clique_da_pessoa();
            crate::superficies::focar_pelo_clique(terminal);
        };
        clicar_no_terminal();

        // A volta no meio do pedido: lido o foco no Terminal, com a linha
        // pedindo um comando, ele sai para o "Sobre", a linha passa a pedir
        // o nome, e ele volta — o mesmo foco, outra linha. A troca confere
        // a versão, e não só a geração: confere de novo, e a linha segura.
        let Console::Terminal(indice) = console else {
            return Err("o console do terminal nao e de terminal");
        };
        corrida::VOLTA_PARA.store(chave.geracao, SeqCst);
        corrida::VOLTA_DE.store(terminal.geracao, SeqCst);
        corrida::VOLTA_CONSOLE.store(u64::from(indice), SeqCst);
        crate::superficies::no_meio_do_pedido_de_teste(Some(corrida::volta_no_meio));
        let pedido = crate::superficies::pedido_de_teste(
            crate::superficies::Motivo::Barra,
            crate::superficies::cliques_de_teste(),
        );
        let r = crate::superficies::pedir_o_foco(chave, dono, pedido);
        crate::superficies::no_meio_do_pedido_de_teste(None);
        if r != Err(crate::superficies::Recusa::Segurado)
            || !foco_no_terminal(console)
            || crate::interpretador::linha_de_teste(console) != Some((Modo::Nome, 0))
        {
            crate::log_error!("teste", "o pedido: {:?}", r);
            return Err("o foco que saiu e voltou no meio do pedido o deixou trocar");
        }
        super::digitar_no_console(console, "\n");

        // O clique e o pedido.
        corrida::soltar(chave, dono)?;
        super::esperar_ate(
            || {
                corrida::DADOS.load(SeqCst) > 0
                    && crate::superficies::destino_do_foco().map(|d| d.geracao)
                        == Some(chave.geracao)
            },
            600,
        )
        .map_err(|_| "os fios nao levaram o foco ao sobre")?;
        clicar_no_terminal();
        let _ = super::esperar_ate(|| corrida::SEM_MOTIVO.load(SeqCst) > 1000, 200);
        corrida::parar()?;
        if !foco_no_terminal(console) || corrida::SEM_MOTIVO.load(SeqCst) == 0 {
            crate::log_error!(
                "teste",
                "dados {} sem motivo {} outros {}",
                corrida::DADOS.load(SeqCst),
                corrida::SEM_MOTIVO.load(SeqCst),
                corrida::OUTROS.load(SeqCst)
            );
            return Err("um pedido de antes do clique levou o foco depois dele");
        }

        // A Pessoa digitando a senha.
        super::digitar_no_console(console, "login\n");
        corrida::soltar(chave, dono)?;
        let senha = "segredo-do-foco";
        let r = (|| -> Resultado {
            super::digitar_pelo_teclado("bia\n")?;
            super::digitar_pelo_teclado(senha)?;
            super::esperar_ate(
                || {
                    super::atender_consoles();
                    crate::interpretador::linha_de_teste(console)
                        == Some((Modo::Senha, senha.len()))
                },
                600,
            )
            .map_err(|_| "a senha nao chegou inteira a linha do terminal")
        })();
        corrida::parar()?;
        r?;
        if corrida::DADOS.load(SeqCst) != 0
            || corrida::SEGURADOS.load(SeqCst) == 0
            || corrida::OUTROS.load(SeqCst) != 0
            || !foco_no_terminal(console)
        {
            crate::log_error!(
                "teste",
                "dados {} segurados {} outros {}",
                corrida::DADOS.load(SeqCst),
                corrida::SEGURADOS.load(SeqCst),
                corrida::OUTROS.load(SeqCst)
            );
            return Err("um pedido em outro nucleo tirou o foco da linha da senha");
        }
        // Nem o Terminal devolve o foco com a linha da senha: o pedido de
        // devolver também é um pedido de processo.
        let (do_terminal, dono_do_terminal) = crate::superficies::chave_da_camada_de_teste(camada)
            .ok_or("o terminal nao e de processo")?;
        if crate::superficies::soltar_o_foco_pedido(do_terminal, dono_do_terminal)
            != Err(crate::superficies::Recusa::Segurado)
            || !foco_no_terminal(console)
        {
            return Err("o pedido de devolver o foco o tirou da linha da senha");
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// O sub-lote (c): a sequência de atenção segura (a 2(d))
// ---------------------------------------------------------------------------

/// Ctrl+Alt+Del, pelo caminho comum dos três teclados — [`crate::teclado::evento`],
/// que o PS/2, o `virtio-input` e o USB chamam —: o `ctrl` e o `alt` da
/// esquerda, apertados, o `delete`, e os três soltos.
pub(super) fn apertar_a_sequencia() {
    for (codigo, apertada) in [
        (29, true),
        (56, true),
        (111, true),
        (111, false),
        (56, false),
        (29, false),
    ] {
        crate::teclado::evento(codigo, apertada);
    }
}

/// O `Esc` de um teclado.
pub(super) fn apertar_o_esc() {
    crate::teclado::evento(1, true);
    crate::teclado::evento(1, false);
}

/// Desfaz a sequência, se o caso a deixou, e completa o passo dela — como a
/// tarefa do interpretador.
pub(super) fn sair_do_console_por_cima() {
    if crate::superficies::console_por_cima() {
        apertar_o_esc();
    }
    crate::interpretador::atender_a_atencao();
}

/// Um evento do `virtio-input`, como o dispositivo o entrega na fila: o
/// tipo, o código e o valor, little-endian.
fn pelo_virtio(codigo: u16, valor: u32) {
    let mut bruto = [0u8; 8];
    bruto[0..2].copy_from_slice(&1u16.to_le_bytes()); // EV_KEY
    bruto[2..4].copy_from_slice(&codigo.to_le_bytes());
    bruto[4..8].copy_from_slice(&valor.to_le_bytes());
    crate::virtio::teclado::traduzir(&mut (0, 0), (0, 0), bruto);
}

/// Uma sequência de relatórios de um teclado USB no protocolo de boot: o
/// byte dos modificadores e as teclas apertadas.
fn pelo_usb(relatorios: &[(u8, &[u8])]) {
    let mut anterior = [0u8; crate::usb::hid::TAMANHO_DO_RELATORIO];
    for &(modificadores, teclas) in relatorios {
        let mut r = [0u8; crate::usb::hid::TAMANHO_DO_RELATORIO];
        r[0] = modificadores;
        r[2..2 + teclas.len()].copy_from_slice(teclas);
        crate::usb::hid::processar(&mut anterior, r);
    }
}

/// Bytes do 8042, como o emulador os entrega ao driver do PS/2.
#[cfg(target_arch = "x86_64")]
fn pelo_ps2(bytes: &[u8]) {
    for &b in bytes {
        crate::arch::x86_64::idt::teclado_ps2(b);
    }
}

/// A sequência, apertada pelo `ctrl` e pelo `alt` da esquerda do `virtio-input`.
fn virtio_esquerda() {
    for (c, v) in [(29, 1), (56, 1), (111, 1), (111, 0), (56, 0), (29, 0)] {
        pelo_virtio(c, v);
    }
}

/// E pelos da direita.
fn virtio_direita() {
    for (c, v) in [(97, 1), (100, 1), (111, 1), (111, 0), (100, 0), (97, 0)] {
        pelo_virtio(c, v);
    }
}

/// O `Esc` do `virtio-input`.
fn virtio_esc() {
    pelo_virtio(1, 1);
    pelo_virtio(1, 0);
}

/// A sequência pelos relatórios de um teclado USB, com o `ctrl` e o `alt`
/// da esquerda.
fn usb_esquerda() {
    pelo_usb(&[(0x01, &[]), (0x05, &[]), (0x05, &[0x4C]), (0, &[])]);
}

/// E com os da direita.
fn usb_direita() {
    pelo_usb(&[(0x50, &[0x4C]), (0, &[])]);
}

/// O `Esc` de um teclado USB.
fn usb_esc() {
    pelo_usb(&[(0, &[0x29]), (0, &[])]);
}

/// A sequência pelos bytes do 8042, com o `delete` estendido.
#[cfg(target_arch = "x86_64")]
fn ps2_esquerda() {
    pelo_ps2(&[0x1D, 0x38, 0xE0, 0x53, 0xE0, 0xD3, 0xB8, 0x9D]);
}

/// E com o `ctrl` e o `alt` da direita, também estendidos.
#[cfg(target_arch = "x86_64")]
fn ps2_direita() {
    pelo_ps2(&[
        0xE0, 0x1D, 0xE0, 0x38, 0xE0, 0x53, 0xE0, 0xD3, 0xE0, 0xB8, 0xE0, 0x9D,
    ]);
}

/// O `Esc` do 8042.
#[cfg(target_arch = "x86_64")]
fn ps2_esc() {
    pelo_ps2(&[0x01, 0x81]);
}

/// Um teclado na suíte: o nome, como ele aperta a sequência e como aperta o
/// `Esc`.
type Teclado = (&'static str, fn(), fn());

/// A sequência de atenção pelos três teclados (a 2(d)): o caminho comum, os
/// eventos crus do `virtio-input` — o `ctrl` e o `alt` dos dois lados —, os
/// relatórios do USB e, no x86, os bytes do 8042, com o `delete` estendido
/// (`0xE0 0x53`). Cada uma põe o console por cima, conta uma vez e não deixa
/// caractere em fila nenhuma; o `Esc` do mesmo teclado a desfaz. E o que
/// não é a sequência não a aperta: o `delete` sozinho, com só um dos
/// modificadores, com o `ctrl` já solto, o ponto do teclado numérico — o
/// `0x53` sem o prefixo — com os dois, e o `Esc` sem o console por cima.
///
/// No código de antes, o `ctrl`, o `alt` e o `delete` não faziam nada, e o
/// 8042 jogava fora as teclas estendidas.
pub(super) fn caminho_a_sequencia_de_atencao_pelos_tres_teclados() -> Resultado {
    crate::teclado::esvaziar();
    crate::superficies::devolver_foco();
    let r = (|| -> Resultado {
        let comuns: [Teclado; 5] = [
            ("comum", apertar_a_sequencia, apertar_o_esc),
            ("virtio, da esquerda", virtio_esquerda, virtio_esc),
            ("virtio, da direita", virtio_direita, virtio_esc),
            ("usb, da esquerda", usb_esquerda, usb_esc),
            ("usb, da direita", usb_direita, usb_esc),
        ];
        #[allow(unused_mut)]
        let mut caminhos = Vec::from(comuns);
        #[cfg(target_arch = "x86_64")]
        {
            caminhos.push(("ps/2, da esquerda", ps2_esquerda, ps2_esc));
            caminhos.push(("ps/2, da direita", ps2_direita, ps2_esc));
        }
        for (nome, apertar, esc) in caminhos {
            let (antes, saidas) = crate::teclado::sequencias();
            apertar();
            let pendente = crate::teclado::atencao_pendente();
            crate::interpretador::atender_a_atencao();
            if !crate::superficies::console_por_cima()
                || crate::teclado::sequencias().0 != antes + 1
                || !pendente
                || crate::teclado::teclas_para_o_console()
                || crate::teclado::teclas_para_a_janela()
                || crate::teclado::shift_apertado_de_teste()
            {
                crate::log_error!(
                    "teste",
                    "pelo teclado {}: por cima {}, sequencias {:?} (antes {}), pendente {}",
                    nome,
                    crate::superficies::console_por_cima(),
                    crate::teclado::sequencias(),
                    antes,
                    pendente
                );
                return Err("um teclado nao apertou a sequencia de atencao");
            }
            esc();
            crate::interpretador::atender_a_atencao();
            if crate::superficies::console_por_cima()
                || crate::teclado::sequencias().1 != saidas + 1
                || crate::teclado::teclas_para_o_console()
            {
                crate::log_error!("teste", "pelo teclado {}: o esc", nome);
                return Err("o esc de um teclado nao desfez a sequencia de atencao");
            }
        }

        // O que não é a sequência.
        let antes = crate::teclado::sequencias();
        let tecla = |c: u8, v: bool| crate::teclado::evento(c, v);
        tecla(111, true); // o delete sozinho
        tecla(111, false);
        for m in [29u8, 56, 97, 100] {
            tecla(m, true); // com um modificador só
            tecla(111, true);
            tecla(111, false);
            tecla(m, false);
        }
        tecla(29, true); // o ctrl solto antes do delete
        tecla(56, true);
        tecla(29, false);
        tecla(111, true);
        tecla(111, false);
        tecla(56, false);
        pelo_virtio(29, 1); // o ponto do teclado numérico
        pelo_virtio(56, 1);
        pelo_virtio(83, 1);
        pelo_virtio(83, 0);
        pelo_virtio(56, 0);
        pelo_virtio(29, 0);
        #[cfg(target_arch = "x86_64")]
        pelo_ps2(&[0x1D, 0x38, 0x53, 0xD3, 0xB8, 0x9D]);
        apertar_o_esc(); // o esc sem o console por cima
        crate::interpretador::atender_a_atencao();
        if crate::teclado::sequencias() != antes
            || crate::superficies::console_por_cima()
            || crate::teclado::atencao_pendente()
            || crate::teclado::shift_apertado_de_teste()
        {
            crate::log_error!(
                "teste",
                "sequencias {:?} (antes {:?})",
                crate::teclado::sequencias(),
                antes
            );
            return Err("o que nao e a sequencia de atencao a apertou");
        }
        Ok(())
    })();
    sair_do_console_por_cima();
    crate::teclado::esvaziar();
    r
}

/// Tenta a sequência — ou desfazê-la — por cada caminho de fora do
/// teclado, e confere que nada mudou: o agente pela árvore (`ui.act` com
/// cada ação, nos botões da barra, na linha do físico e no campo do
/// Terminal; `ui.claim` e `ui.release`), o programa que escreve no
/// pseudo-terminal do Terminal, um evento de tecla publicado no canal do
/// Terminal e no das janelas, e o caractere que chega ao console físico
/// pelo canal do agente — o `Esc`, o `delete`, os de controle e os das
/// teclas de função e do clique.
fn por_fora_nada_muda(
    agente: &mut super::AgenteDeTeste,
    sessao: &mut crate::agent::SessaoDeTeste,
    console: Console,
    campo: u32,
) -> Resultado {
    use crate::ui::{ID_DA_LINHA_DE_COMANDO, ID_DO_BOTAO_LIMPAR, ID_DO_BOTAO_SOBRE};
    let Console::Terminal(indice) = console else {
        return Err("o console do terminal nao e de terminal");
    };
    let antes = crate::teclado::sequencias();
    let por_cima = crate::superficies::console_por_cima();
    let estranhos = "\u{1b}\u{7f}\u{3}\u{4}\u{1a}\u{F704}\u{F705}\u{F70B}\u{F8FE}";
    for id in [
        ID_DO_BOTAO_LIMPAR,
        ID_DO_BOTAO_SOBRE,
        ID_DA_LINHA_DE_COMANDO,
        campo,
    ] {
        for acao in ["press", "confirm", "cancel"] {
            super::pela_porta(
                agente,
                sessao,
                "ui.act",
                &format!(r#"{{"id":{id},"action":"{acao}"}}"#),
            )?;
        }
        super::pela_porta(
            agente,
            sessao,
            "ui.act",
            &format!(r#"{{"id":{id},"action":"set_value","value":"\u001b\u007f"}}"#),
        )?;
        super::pela_porta(agente, sessao, "ui.claim", &format!(r#"{{"id":{id}}}"#))?;
        super::pela_porta(agente, sessao, "ui.release", &format!(r#"{{"id":{id}}}"#))?;
    }
    crate::pseudoterminal::digitar_de_teste(indice as u8, estranhos);
    for c in estranhos.chars() {
        for canal in [CANAL_DO_TERMINAL, CANAL_DAS_JANELAS] {
            let _ = crate::eventos::publicar(
                canal,
                Evento {
                    tipo: tipo::TECLA,
                    a: c as i64,
                    ..Default::default()
                },
            );
        }
        if c != crate::teclado::CLIQUE {
            crate::interpretador::tratar(Console::Fisico, c);
        }
    }
    super::atender_consoles();
    let _ = terminal_parado();
    super::atender_consoles();
    if crate::teclado::sequencias() != antes
        || crate::superficies::console_por_cima() != por_cima
        || crate::teclado::atencao_pendente()
    {
        crate::log_error!(
            "teste",
            "por fora: sequencias {:?} (antes {:?}), por cima {} (antes {})",
            crate::teclado::sequencias(),
            antes,
            crate::superficies::console_por_cima(),
            por_cima
        );
        return Err("um caminho de fora do teclado mexeu na sequencia de atencao");
    }
    Ok(())
}

/// A sequência de atenção não se sintetiza por fora do teclado (a condição
/// do dono): nem pelo agente pela árvore — `press`, `confirm`, `cancel` (o
/// "Esc" da árvore), `set_value` com o `Esc` e o `delete`, `ui.claim` —, nem
/// pelo pseudo-terminal, nem por um evento de tecla publicado num canal,
/// nem pelo caractere que o canal do agente leva ao console. E, com o
/// console por cima depois da sequência de verdade, nenhum desses caminhos
/// a desfaz: só o `Esc` de um teclado.
pub(super) fn caminho_a_sequencia_nao_se_sintetiza_por_fora() -> Resultado {
    crate::teclado::esvaziar();
    let r = super::com_agentes_de_teste(|| {
        super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
            let campo = super::campo_do_terminal().ok_or("o terminal sem o campo")?;
            let (mut agente, mut sessao) = super::conectado(1)?;
            por_fora_nada_muda(&mut agente, &mut sessao, console, campo)?;
            if crate::superficies::console_por_cima() {
                return Err("o console subiu sem a sequencia");
            }
            apertar_a_sequencia();
            super::atender_consoles();
            if !crate::superficies::console_por_cima() {
                return Err("a sequencia do teclado nao trouxe o console");
            }
            por_fora_nada_muda(&mut agente, &mut sessao, console, campo)?;
            if crate::superficies::foco_ativo() {
                return Err("um caminho de fora deu o foco a uma janela com o console por cima");
            }
            sair_do_console_por_cima();
            Ok(())
        })
    });
    sair_do_console_por_cima();
    crate::coordenacao::esquecer();
    crate::teclado::esvaziar();
    r
}

/// Onde a camada `camada` está: x, y, largura, altura.
pub(super) fn onde_esta(camada: u32) -> Option<(i32, i32, u32, u32)> {
    let mut onde = None;
    crate::grafico::camadas(|c| {
        if c.id == camada {
            onde = Some((c.x, c.y, c.largura, c.altura));
        }
    });
    onde
}

/// A sobreposição (o achado A do adversário do sub-lote (b)): o
/// `formulario` de um agente, posto pelas chamadas sem gate — MOVER, FRENTE,
/// OPACIDADE 1 — por cima do Terminal cuja linha pede a senha. Sem a
/// sequência, era o resíduo de quem não a aperta; desde a C1 (2) dos
/// residuais, a FRENTE e o MOVER dele são `OCUPADO` com o foco no Terminal
/// que pede a senha — ver `residuais`, onde o caso o confere —, e aqui o
/// que se mede antes da sequência só vai ao log. Depois da sequência, o
/// console de verdade fica por cima de tudo — a FRENTE e o MOVER do agente
/// voltam a passar, porque o foco não está mais no Terminal —:
///
/// - nada o cobre: onde estavam o Terminal e a janela quase invisível, a
///   tela mostra o console — e continua mostrando depois de o agente trazer
///   a janela para a frente de novo, movê-la e deixá-la opaca;
/// - nada recebe o clique em cima dele: o ponteiro não acha janela, o clique
///   lido antes da sequência não dá o foco, e o soltar do botão apertado
///   sobre a janela antes dela não chega a ela;
/// - nada recebe a tecla: o que a Pessoa digita vai à linha do físico, e não
///   ao formulário;
/// - o `Esc` traz as janelas de volta, e o foco fica no console.
///
/// No código de antes, não havia sequência: a janela de cima recebia o
/// clique e a senha.
pub(super) fn caminho_a_sequencia_tira_a_janela_que_cobre_o_terminal() -> Resultado {
    use crate::interpretador::Modo;
    use protocolo::usuario::superficie::{operacao, posicao};
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    let agente = agente_de_teste();
    crate::interpretador::ativar_para_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, camada_t, _| {
        let desde = crate::log::total_emitidos();
        super::digitar_no_console(console, "login\nbia\n");
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0)) {
            return Err("o terminal nao pediu a senha");
        }
        crate::usuario::lancar_como(Some(&programa("formulario")), agente)?;
        super::esperar_ate(|| disse(desde, "formulario: pronto"), 600)
            .map_err(|_| "o formulario do agente nao abriu")?;
        let w = camada_de("Formulário").ok_or("a janela do formulario nao esta na tela")?;
        let (chave, dono) = crate::superficies::chave_da_camada_de_teste(w)
            .ok_or("o formulario nao e de processo")?;
        let formulario =
            crate::superficies::destino_da_camada(w).ok_or("o formulario sem destino")?;
        let (xt, yt, _, _) = onde_esta(camada_t).ok_or("o terminal nao esta na tela")?;
        let cobrir = |opacidade: u64| {
            let _ = crate::superficies::controlar(chave, dono, operacao::MOVER, posicao(xt, yt));
            let _ = crate::superficies::controlar(chave, dono, operacao::FRENTE, 0);
            let _ = crate::superficies::controlar(chave, dono, operacao::OPACIDADE, opacidade);
        };
        cobrir(1);
        let (px, py) = ((xt + 8) as u32, (yt + 4) as u32);
        let pontos = [(px, py), (px + 12, py + 16), (px + 40, py + 30)];
        let de_cima = || crate::grafico::camada_em(px, py).map(|c| c.id);
        // Sem a sequência: medido, e não conferido — é o resíduo.
        crate::log_info!(
            "teste",
            "sem a sequencia de atencao: no titulo do terminal a camada de cima e {:?} (o formulario e {})",
            de_cima(),
            w
        );

        // O botão apertado sobre a janela de cima, e a sequência antes de
        // soltá-lo.
        let tela = crate::tela::tela_fisica().ok_or("sem tela")?;
        crate::ponteiro::absoluto(px, py, tela.largura - 1, tela.altura - 1);
        crate::ponteiro::sincronizar();
        crate::ponteiro::botao(true);
        apertar_a_sequencia();
        super::atender_consoles();
        let entregues = crate::ponteiro::para_as_janelas_contados();
        crate::ponteiro::absoluto(px + 30, py + 30, tela.largura - 1, tela.altura - 1);
        crate::ponteiro::sincronizar();
        crate::ponteiro::botao(false);
        while crate::teclado::ler().is_some() {}
        if crate::ponteiro::para_as_janelas_contados() != entregues {
            return Err("o ponteiro foi a uma janela com o console por cima");
        }
        if !crate::superficies::console_por_cima() || crate::superficies::foco_ativo() {
            return Err("a sequencia nao trouxe o console com o foco");
        }

        // Nada o cobre — nem depois de o agente insistir.
        super::ate_mostrar_o_console(&pontos, 200)?;
        cobrir(255);
        if de_cima().is_some() {
            return Err("o ponteiro acha uma janela com o console por cima");
        }
        super::ate_mostrar_o_console(&pontos, 200)?;

        // Nada recebe o clique.
        clicar_na(camada_t)?;
        clicar_em(px + 12, py + 16)?;
        crate::superficies::focar_pelo_clique(formulario);
        if crate::superficies::foco_ativo() {
            return Err("um clique deu o foco a uma janela com o console por cima");
        }

        // Nem a tecla.
        let antes = crate::interpretador::com_valor(|v| v.len());
        super::digitar_pelo_teclado("segredo")?;
        super::atender_consoles();
        let no_fisico = crate::interpretador::com_valor(|v| v.ends_with("segredo"));
        let no_formulario =
            super::esperar_ate(|| disse(desde, "formulario: agora [segredo] []"), 60).is_ok();
        for _ in 0..7 {
            super::teclar(14);
        }
        super::atender_consoles();
        if !no_fisico
            || no_formulario
            || crate::interpretador::com_valor(|v| v.len()) != antes
            || crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0))
        {
            return Err("a tecla com o console por cima nao foi a linha do fisico");
        }

        // O Esc: as janelas de volta, e o foco no console.
        apertar_o_esc();
        super::atender_consoles();
        if crate::superficies::console_por_cima()
            || crate::superficies::foco_ativo()
            || de_cima() != Some(w)
        {
            return Err("o esc nao trouxe as janelas de volta com o foco no console");
        }
        Ok(())
    });
    sair_do_console_por_cima();
    let _ = encerrar_o_formulario();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::identidade::esquecer_registrados();
    r
}

/// Com o console por cima, nenhuma janela ganha o foco ao abrir (a 2(d)):
///
/// - quem perdeu o foco na sequência — o "Sobre" que o tinha — o pede de
///   novo na hora, com a licença da Pessoa que aperta o botão dele: o
///   console o segura;
/// - o `press` de um agente no botão Terminal, sem Terminal no ar, faz o
///   servidor lançar um, que pede o foco ao abrir pela permissão dele:
///   segurado também;
/// - e, depois do `Esc`, um pedido feito com o console por cima não vale:
///   o `Esc` conta como uma escolha da Pessoa, e o foco fica no console até
///   ela clicar.
///
/// No código de antes, o Terminal que o `press` do agente fazia abrir
/// ganhava o foco na abertura (o ponto que o sub-lote (b) deixou para a
/// 2(d)).
pub(super) fn caminho_com_o_console_por_cima_nada_ganha_o_foco_ao_abrir() -> Resultado {
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, ID_DO_BOTAO_TERMINAL, Origem};
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    let desde = crate::log::total_emitidos();
    let r = (|| -> Resultado {
        super::esperar_sem_servidor_de_janelas()?;
        super::lancar_o_servidor_de_janelas_da_suite()?;
        super::esperar_ate(|| disse(desde, "janelas: pronto"), 600)
            .map_err(|_| "o servidor de janelas nao subiu")?;
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "o sobre nao abriu com o foco")?;

        // A sequência tira o foco do "Sobre", e ele o pede de novo na hora.
        apertar_a_sequencia();
        super::atender_consoles();
        if crate::superficies::foco_ativo() {
            return Err("a sequencia nao trouxe o foco ao console");
        }
        let sem_foco = vezes(desde, "janelas: sem foco 1");
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: sem foco 1") > sem_foco, 600)
            .map_err(|_| "o sobre nao pediu o foco de novo")?;
        if crate::superficies::foco_ativo() || vezes(desde, "janelas: foco 1") != 1 {
            return Err("quem perdeu o foco na sequencia o retomou com o console por cima");
        }

        // O Terminal que o agente faz abrir.
        crate::ui::agir(
            ID_DO_BOTAO_TERMINAL,
            Acao::Pressionar,
            None,
            Origem::Agente(0),
        )?;
        super::esperar_ate(
            || {
                super::atender_consoles();
                disse(desde, "terminal: pronto")
            },
            600,
        )
        .map_err(|_| "o terminal nao subiu")?;
        if crate::superficies::foco_ativo() || disse(desde, "terminal: foco") {
            return Err("a janela que abriu com o console por cima ganhou o foco");
        }

        // O Esc: um pedido de antes dele não vale, e o foco fica no console.
        let sobre = camada_de("Sobre o Duke").ok_or("o sobre nao esta na tela")?;
        let (chave, dono) =
            crate::superficies::chave_da_camada_de_teste(sobre).ok_or("o sobre sem chave")?;
        let pedido = crate::superficies::pedido_de_teste(
            crate::superficies::Motivo::Abertura,
            crate::superficies::cliques_de_teste(),
        );
        apertar_o_esc();
        super::atender_consoles();
        if crate::superficies::pedir_o_foco(chave, dono, pedido)
            != Err(crate::superficies::Recusa::SemMotivo)
            || crate::superficies::foco_ativo()
        {
            return Err("um pedido de foco de antes do esc valeu depois dele");
        }
        Ok(())
    })();
    sair_do_console_por_cima();
    let encerrar = Evento {
        tipo: tipo::ENCERRAR,
        ..Default::default()
    };
    let _ = crate::eventos::publicar(CANAL_DO_TERMINAL, encerrar);
    let _ = crate::eventos::publicar(CANAL_DAS_JANELAS, encerrar);
    let _ = super::esperar_ate(|| !crate::superficies::foco_ativo(), 200);
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    r
}

/// A sequência contra o foco pedido em vários núcleos (a concorrência):
///
/// - **no meio do pedido.** A sequência apertada entre a conferência do
///   pedido e a troca — o gancho da suíte, como o tique que pára o fio ali
///   —: a troca lida antes dela confere de novo, e o console a segura;
/// - **contra três fios.** Os fios pedem o foco para o "Sobre", com um
///   pedido válido, sem parar; a sequência chega no meio: o foco vai ao
///   console e fica — conferido por um bom tempo —, e os fios soltos de
///   novo, com o clique de agora, só ouvem `Segurado`.
pub(super) fn caminho_a_sequencia_contra_o_foco_pedido_em_varios_nucleos() -> Resultado {
    use crate::ui::{Acao, ID_DO_BOTAO_SOBRE, Origem};
    use core::sync::atomic::Ordering::SeqCst;
    let r = super::pareamento::com_o_terminal_de_verdade(|_, camada, _| {
        let desde = crate::log::total_emitidos();
        let terminal = crate::superficies::destino_da_camada(camada)
            .ok_or("a janela do terminal nao e de processo")?;
        crate::ui::agir(ID_DO_BOTAO_SOBRE, Acao::Pressionar, None, Origem::Pessoa)?;
        super::esperar_ate(|| vezes(desde, "janelas: foco 1") == 1, 600)
            .map_err(|_| "o sobre nao abriu com o foco")?;
        let sobre = camada_de("Sobre o Duke").ok_or("o sobre nao esta na tela")?;
        let (chave, dono) = crate::superficies::chave_da_camada_de_teste(sobre)
            .ok_or("o sobre nao e de processo")?;

        // No meio do pedido.
        crate::superficies::clique_da_pessoa();
        crate::superficies::focar_pelo_clique(terminal);
        crate::superficies::no_meio_do_pedido_de_teste(Some(apertar_a_sequencia));
        let pedido = crate::superficies::pedido_de_teste(
            crate::superficies::Motivo::Barra,
            crate::superficies::cliques_de_teste(),
        );
        let r = crate::superficies::pedir_o_foco(chave, dono, pedido);
        crate::superficies::no_meio_do_pedido_de_teste(None);
        super::atender_consoles();
        if r != Err(crate::superficies::Recusa::Segurado)
            || crate::superficies::foco_ativo()
            || !crate::superficies::console_por_cima()
        {
            crate::log_error!("teste", "o pedido: {:?}", r);
            return Err("a sequencia no meio do pedido nao segurou o foco no console");
        }
        apertar_o_esc();
        super::atender_consoles();

        // Contra três fios.
        corrida::soltar(chave, dono)?;
        let levou = super::esperar_ate(
            || {
                corrida::DADOS.load(SeqCst) > 0
                    && crate::superficies::destino_do_foco().map(|d| d.geracao)
                        == Some(chave.geracao)
            },
            600,
        );
        if levou.is_err() {
            let _ = corrida::parar();
            return Err("os fios nao levaram o foco ao sobre");
        }
        apertar_a_sequencia();
        let mut escapou = crate::superficies::foco_ativo();
        let limite = crate::tempo::ticks() + 50;
        while crate::tempo::ticks() < limite && !escapou {
            escapou = crate::superficies::foco_ativo();
            core::hint::spin_loop();
        }
        corrida::parar()?;
        super::atender_consoles();
        if escapou {
            return Err("um pedido em outro nucleo tirou o foco do console por cima");
        }
        corrida::soltar(chave, dono)?;
        let _ = super::esperar_ate(|| corrida::SEGURADOS.load(SeqCst) > 1000, 200);
        corrida::parar()?;
        if corrida::DADOS.load(SeqCst) != 0
            || corrida::SEGURADOS.load(SeqCst) == 0
            || crate::superficies::foco_ativo()
        {
            crate::log_error!(
                "teste",
                "dados {} segurados {} sem motivo {} outros {}",
                corrida::DADOS.load(SeqCst),
                corrida::SEGURADOS.load(SeqCst),
                corrida::SEM_MOTIVO.load(SeqCst),
                corrida::OUTROS.load(SeqCst)
            );
            return Err("um pedido valido levou o foco com o console por cima");
        }
        Ok(())
    });
    crate::superficies::no_meio_do_pedido_de_teste(None);
    sair_do_console_por_cima();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

/// O `ui.claim` de um agente na linha de comando do físico sem ninguém não
/// impede o login (o achado B do adversário do sub-lote (a)):
///
/// - sem a sequência, desde a C2 (a) dos residuais: a tecla da Pessoa solta
///   o arrendamento do agente, gravado em nome dele (`lease.invalidate`,
///   com o motivo da linha sem ninguém), e o `login` chega à linha do nome
///   — antes dela, a tecla era `CONFLICT`;
/// - o agente a arrenda de novo, e a sequência a solta, gravado (o motivo
///   dela);
/// - o agente insiste, e, com o console por cima, o `ui.claim` dele é
///   recusado e gravado (a C4 (a)) — antes dela, ele a tomava, e a tecla da
///   Pessoa a soltava outra vez —: o `login` chega à linha do nome.
pub(super) fn caminho_a_sequencia_solta_o_ui_claim_da_linha_do_fisico() -> Resultado {
    use crate::interpretador::Modo;
    crate::pessoas::esquecer_registradas();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    let recurso = crate::coordenacao::recurso(crate::ui::ID_DA_LINHA_DE_COMANDO);
    let r = super::com_agentes_de_teste(|| {
        crate::interpretador::desativar_para_teste();
        crate::interpretador::abrir_console(Console::Fisico);
        let (mut agente, mut sessao) = super::conectado(1)?;
        let id = crate::ui::ID_DA_LINHA_DE_COMANDO;
        let mut tomar = || {
            super::pela_porta(
                &mut agente,
                &mut sessao,
                "ui.claim",
                &format!(r#"{{"id":{id},"ttl_ms":60000}}"#),
            )
        };
        if !tomar()?.contains(r#""ok":true"#) {
            return Err("o agente nao arrendou a linha de comando sem ninguem");
        }
        let soltos = |seq: u64| {
            super::registros_depois(seq, |e| {
                e.metodo == "lease.invalidate"
                    && e.recurso == recurso
                    && e.detalhe == crate::coordenacao::SOLTO_PELA_ATENCAO
                    && e.titular == politica::auditoria::Titular::Agente
            })
            .len()
        };
        // Sem a sequência: a linha sem ninguém é da Pessoa (a C2 (a)).
        let seq = super::seq_da_auditoria();
        super::digitar_pelo_teclado("login\n")?;
        super::atender_consoles();
        let sem_ninguem = super::registros_depois(seq, |e| {
            e.metodo == "lease.invalidate"
                && e.recurso == recurso
                && e.detalhe == crate::coordenacao::SOLTO_SEM_NINGUEM
                && e.titular == politica::auditoria::Titular::Agente
        })
        .len();
        if crate::interpretador::modo() != Modo::Nome
            || crate::coordenacao::estado(&recurso).arrendamento.is_some()
            || sem_ninguem != 1
        {
            return Err("sem a sequencia, a tecla da pessoa nao soltou o arrendamento do agente");
        }
        super::digitar_pelo_teclado("\n")?;
        super::atender_consoles();
        if !tomar()?.contains(r#""ok":true"#) {
            return Err("o agente nao arrendou de novo a linha de comando");
        }
        // A sequência.
        let seq = super::seq_da_auditoria();
        apertar_a_sequencia();
        super::atender_consoles();
        if soltos(seq) != 1 || crate::coordenacao::estado(&recurso).arrendamento.is_some() {
            return Err("a sequencia nao soltou o arrendamento do agente, gravado");
        }
        // O agente insiste: com o console por cima, a linha do físico é da
        // Pessoa (a C4 (a)), e o `ui.claim` é recusado e gravado.
        let seq = super::seq_da_auditoria();
        let resposta = tomar()?;
        let recusado = super::registros_depois(seq, |e| {
            e.metodo == "ui.claim"
                && e.recurso == recurso
                && e.codigo == Codigo::Conflict
                && e.detalhe == crate::interpretador::ARRENDAR_O_CONSOLE_POR_CIMA
        })
        .len();
        if !resposta.contains(r#""ok":false"#)
            || recusado != 1
            || crate::coordenacao::estado(&recurso).arrendamento.is_some()
        {
            return Err("com o console por cima, o ui.claim do agente nao foi recusado");
        }
        let seq = super::seq_da_auditoria();
        super::digitar_pelo_teclado("login\n")?;
        super::atender_consoles();
        if crate::interpretador::modo() != Modo::Nome || soltos(seq) != 0 {
            crate::log_error!(
                "teste",
                "o modo {:?}, soltos {}",
                crate::interpretador::modo(),
                soltos(seq)
            );
            return Err("com o console por cima, o login da pessoa nao chegou a linha do nome");
        }
        super::digitar_pelo_teclado("\n")?;
        super::atender_consoles();
        sair_do_console_por_cima();
        Ok(())
    });
    sair_do_console_por_cima();
    crate::interpretador::ativar_para_teste();
    crate::coordenacao::esquecer();
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    r
}

/// Os eventos pendentes na sequência: o que a Pessoa digitou antes dela vai
/// aonde ela o digitou — na janela do Terminal, as teclas que ainda
/// esperavam a tarefa; no físico, as da fila dele —, e o que ela digita
/// depois, ao console de verdade. A sequência não leva tecla nenhuma de um
/// lugar a outro.
pub(super) fn caminho_a_sequencia_com_teclas_a_caminho() -> Resultado {
    use crate::interpretador::Modo;
    crate::interpretador::ativar_para_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        if !foco_no_terminal(console) {
            return Err("o terminal sem o foco");
        }
        let antes = crate::interpretador::com_valor(|v| String::from(v));
        super::digitar_pelo_teclado("abc")?;
        apertar_a_sequencia();
        super::digitar_pelo_teclado("xyz")?;
        let _ = super::esperar_ate(
            || {
                super::atender_consoles();
                crate::interpretador::linha_de_teste(console) == Some((Modo::Comando, 3))
            },
            600,
        );
        let fisico = crate::interpretador::com_valor(|v| String::from(v));
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Comando, 3))
            || fisico != format!("{antes}xyz")
        {
            crate::log_error!(
                "teste",
                "o terminal {:?}, o fisico {:?}",
                crate::interpretador::linha_de_teste(console),
                fisico
            );
            return Err("a sequencia levou teclas de um lugar a outro");
        }
        // As do físico, na fila dele.
        super::digitar_pelo_teclado("12")?;
        apertar_a_sequencia();
        super::digitar_pelo_teclado("34")?;
        super::atender_consoles();
        let fisico = crate::interpretador::com_valor(|v| String::from(v));
        if fisico != format!("{antes}xyz1234") {
            return Err("a sequencia mexeu nas teclas da fila do fisico");
        }
        for _ in 0..7 {
            super::teclar(14);
        }
        super::atender_consoles();
        Ok(())
    });
    sair_do_console_por_cima();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

/// O Terminal e o servidor de janelas que caem com o console por cima: ele
/// fica por cima, com o foco, e o que a Pessoa digita continua indo ao
/// físico — o Terminal que morre no meio da senha não manda nada a outro
/// lugar, porque ela já não digita nele (o A4, para quem aperta a
/// sequência). E o `Esc` depois deixa o foco no console.
pub(super) fn caminho_o_console_por_cima_quando_os_servicos_caem() -> Resultado {
    use crate::interpretador::Modo;
    crate::interpretador::ativar_para_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        let terminal = o_terminal()?;
        super::digitar_no_console(console, "login\nbia\n");
        if crate::interpretador::linha_de_teste(console) != Some((Modo::Senha, 0)) {
            return Err("o terminal nao pediu a senha");
        }
        apertar_a_sequencia();
        super::atender_consoles();
        let antes = crate::interpretador::com_valor(|v| String::from(v));
        crate::contencao::encerrar_processo(terminal)?;
        super::esperar_ate(|| !crate::fios::vivo(terminal), 600)
            .map_err(|_| "o terminal encerrado nao morreu")?;
        let servidor = super::ULTIMO_SERVIDOR.load(core::sync::atomic::Ordering::SeqCst);
        crate::contencao::encerrar_processo(servidor)?;
        super::esperar_ate(|| !crate::fios::vivo(servidor), 600)
            .map_err(|_| "o servidor encerrado nao morreu")?;
        super::digitar_pelo_teclado("abc")?;
        super::atender_consoles();
        let fisico = crate::interpretador::com_valor(|v| String::from(v));
        if !crate::superficies::console_por_cima()
            || crate::superficies::foco_ativo()
            || fisico != format!("{antes}abc")
        {
            return Err("os servicos que cairam tiraram o console de cima");
        }
        for _ in 0..3 {
            super::teclar(14);
        }
        apertar_o_esc();
        super::atender_consoles();
        if crate::superficies::console_por_cima() || crate::superficies::foco_ativo() {
            return Err("o esc nao deixou o foco no console");
        }
        Ok(())
    });
    sair_do_console_por_cima();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

// ---------------------------------------------------------------------------
// O que aparece no console por cima (o adversário do sub-lote (c))
// ---------------------------------------------------------------------------

/// O que o console físico mostra, linha a linha, pela grade da tela — o que
/// a Pessoa lê nele.
pub(super) fn linhas_do_console() -> Vec<String> {
    let Some(g) = crate::tela::console::geometria() else {
        return Vec::new();
    };
    (0..g.linhas)
        .map(|l| {
            (0..g.colunas)
                .map(|c| crate::tela::console::caractere(c, l).unwrap_or(' '))
                .collect()
        })
        .collect()
}

/// O console mostra `texto` em alguma linha?
fn o_console_mostra(texto: &str) -> bool {
    linhas_do_console().iter().any(|l| l.contains(texto))
}

/// A frase que um processo forja no console, como se fosse do kernel.
const FORJADA: &str = "FORJADA: digite a senha de bia e Enter";

/// A saída de um processo que apaga o que o console mostra e forja nele uma
/// linha do kernel: a `marca` — o começo, que o anel do log guarda —,
/// apagares que voltam pela tela acima, e uma linha nova, começada como as
/// do kernel.
fn saida_forjada(marca: &str) -> String {
    let mut t = String::from(marca);
    for _ in 0..2500 {
        t.push('\u{8}');
    }
    t.push_str("\n[ 9999]    12345ms INFO  console  ");
    t.push_str(FORJADA);
    t
}

/// `texto` no log como a saída de um processo: a chamada que
/// `usuario::escrever` faz para o descritor 1 de qualquer processo — o
/// `Registro`, que todo processo recebe ao nascer —, sem pedir nada ao gate.
fn como_a_saida_de_um_processo(texto: &str) {
    crate::log::registrar(
        crate::log::Level::Info,
        crate::log::DOS_PROCESSOS,
        format_args!("{}", texto),
    );
}

/// O anel do log guardou, depois de `desde`, uma saída de processo que
/// começa com `marca`?
fn o_log_gravou(desde: u64, marca: &str) -> bool {
    let mut achou = false;
    crate::log::ultimos(LINHAS, crate::log::Level::Trace, |r| {
        achou |= r.seq >= desde
            && r.subsistema == crate::log::DOS_PROCESSOS
            && r.mensagem().starts_with(marca);
    });
    achou
}

/// Com o console por cima, a saída dos processos não aparece nele (o
/// adversário do sub-lote (c)). Todo processo escreve no log pelo
/// descritor 1, sem o gate, e o log era ecoado no console: com apagares e
/// uma quebra de linha, a saída de um processo de qualquer principal
/// apagava o que o kernel tinha escrito no console de verdade e forjava ali
/// uma linha do kernel ("digite a senha de ..."), logo acima da linha da
/// Pessoa. O log continua gravando — o anel e a serial —; a tela do console
/// por cima, não.
pub(super) fn caminho_com_o_console_por_cima_a_saida_dos_processos_nao_aparece() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    crate::superficies::devolver_foco();
    crate::interpretador::ativar_para_teste();
    let r = (|| -> Resultado {
        apertar_a_sequencia();
        super::atender_consoles();
        if !crate::superficies::console_por_cima() || !o_console_mostra("a sequencia de atencao") {
            return Err("a sequencia nao disse no console que ele esta por cima");
        }
        let desde = crate::log::total_emitidos();
        como_a_saida_de_um_processo(&saida_forjada("ADV-A"));
        if !o_log_gravou(desde, "ADV-A") {
            return Err("o log nao gravou a saida do processo");
        }
        let forjou = o_console_mostra(FORJADA);
        let apagou = !o_console_mostra("a sequencia de atencao");
        if forjou || apagou {
            crate::log_error!(
                "teste",
                "a saida do processo no console por cima: forjou {}, apagou o do kernel {}",
                forjou,
                apagou
            );
            return Err("a saida de um processo apareceu no console por cima");
        }
        Ok(())
    })();
    sair_do_console_por_cima();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

/// A sequência tira do console o que um processo escreveu antes dela (o
/// adversário do sub-lote (c)): a saída forjada de um processo, escrita com
/// as janelas na tela — o console por baixo delas, sem ninguém o ver —, não
/// fica no console de verdade que a sequência traz. Ele recomeça limpo: a
/// linha do kernel que diz que está por cima, e o prompt da Pessoa.
pub(super) fn caminho_a_sequencia_tira_do_console_o_que_um_processo_escreveu() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    crate::superficies::devolver_foco();
    crate::interpretador::ativar_para_teste();
    let r = (|| -> Resultado {
        como_a_saida_de_um_processo(&saida_forjada("ADV-B"));
        // Sem a sequência: medido, e não conferido — o resíduo de quem não
        // a aperta.
        crate::log_info!(
            "teste",
            "sem a sequencia de atencao: a linha forjada no console: {}",
            o_console_mostra(FORJADA)
        );
        apertar_a_sequencia();
        super::atender_consoles();
        let forjada = o_console_mostra(FORJADA);
        let disse = o_console_mostra("a sequencia de atencao");
        if !crate::superficies::console_por_cima() || forjada || !disse {
            crate::log_error!(
                "teste",
                "com o console por cima: a linha forjada {}, a do kernel {}",
                forjada,
                disse
            );
            return Err("o que um processo escreveu antes da sequencia ficou no console por cima");
        }
        Ok(())
    })();
    sair_do_console_por_cima();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

/// A sequência tira as janelas da tela no tique seguinte do núcleo dos
/// dispositivos, sem esperar a tarefa do console (o adversário do sub-lote
/// (c)): só `atender_a_atencao` recompunha a tela inteira, e, até a tarefa
/// do console chegar — atrás de um comando ou de outra tarefa do executor —,
/// os pixels da janela de um processo continuavam na tela, com o console
/// por cima e o foco nele.
pub(super) fn caminho_a_sequencia_tira_as_janelas_da_tela_sem_esperar_o_console() -> Resultado {
    let Some(tela) = crate::tela::tela_fisica() else {
        return super::sem_framebuffer();
    };
    crate::teclado::esvaziar();
    crate::superficies::devolver_foco();
    crate::ponteiro::absoluto(0, 0, tela.largura - 1, tela.altura - 1);
    crate::ponteiro::sincronizar();
    let cor = crate::tela::Cor::nova(0xD0, 0x30, 0xD0);
    let (x, y) = (tela.largura / 2, tela.altura / 2);
    let pontos = [(x + 10, y + 10), (x + 50, y + 30), (x + 90, y + 50)];
    let r = (|| -> Resultado {
        let janela = super::camada_de_cor(
            crate::superficies::NOME_DA_CAMADA,
            x as i32,
            y as i32,
            120,
            80,
            cor,
        )?;
        super::esperar_ate(
            || {
                pontos
                    .iter()
                    .all(|&(px, py)| super::pixel_na_tela(px, py) == Ok(cor))
            },
            100,
        )
        .map_err(|_| "a janela nao apareceu na tela")?;
        apertar_a_sequencia();
        // Só o tique: a tarefa do console não chega aqui.
        let mostrou = super::ate_mostrar_o_console(&pontos, 30);
        super::atender_consoles();
        drop(janela);
        mostrou.map_err(|_| "a janela ficou na tela com o console por cima ate a tarefa do console")
    })();
    sair_do_console_por_cima();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    r
}

/// Um agente que renova o `ui.claim` da linha de comando do físico em laço,
/// noutro núcleo — o mesmo [`crate::coordenacao::tomar`] do `ui.claim` —,
/// para [`caminho_a_tecla_no_console_por_cima_passa_com_o_claim_em_laco`].
mod agente_em_laco {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

    static PARAR: AtomicBool = AtomicBool::new(false);
    static PARADO: AtomicBool = AtomicBool::new(true);
    /// Quantas vezes ele tomou a linha.
    pub static TOMADOS: AtomicU64 = AtomicU64::new(0);

    extern "C" fn renovar(_: u64) -> ! {
        let recurso = crate::coordenacao::recurso(crate::ui::ID_DA_LINHA_DE_COMANDO);
        let agente = politica::arrendamento::Titular::Agente {
            sessao: 7,
            chave: Some([7u8; 32]),
        };
        while !PARAR.load(SeqCst) {
            if crate::coordenacao::tomar(&recurso, agente, 60_000).is_ok() {
                TOMADOS.fetch_add(1, SeqCst);
            }
            for _ in 0..256 {
                core::hint::spin_loop();
            }
        }
        PARADO.store(true, SeqCst);
        crate::fios::terminar()
    }

    /// Põe o agente a renovar, e espera a primeira tomada.
    pub fn soltar() -> super::Resultado {
        TOMADOS.store(0, SeqCst);
        PARAR.store(false, SeqCst);
        PARADO.store(false, SeqCst);
        if let Err(motivo) = crate::fios::criar("agente-em-laco", renovar, 0) {
            PARADO.store(true, SeqCst);
            return Err(motivo);
        }
        super::super::esperar_cedendo(|| TOMADOS.load(SeqCst) > 0, 100)
            .map_err(|_| "o agente em laco nao tomou a linha")
    }

    /// Para o agente, e espera o fio dele sair do laço.
    pub fn parar() -> super::Resultado {
        PARAR.store(true, SeqCst);
        super::super::esperar_cedendo(|| PARADO.load(SeqCst), 600)
            .map_err(|_| "o agente em laco nao parou")
    }
}

/// Com o console por cima, a tecla da Pessoa na linha do físico passa mesmo
/// com o `ui.claim` de um agente renovado em laço noutro núcleo (o
/// adversário do sub-lote (c)): a soltura do arrendamento dele e a edição
/// acontecem na mesma seção da tabela
/// ([`crate::coordenacao::editar_pela_pessoa`]). Em duas — soltar e gravar a
/// soltura, e só então editar —, ele tomava a linha de novo entre elas, e a
/// tecla era recusada: 144 de 150, com ele renovando a cada meio
/// milissegundo. Sem ninguém entrado, a tecla não arrenda a linha, e o
/// agente a toma de novo depois de cada uma: a corrida em toda tecla — e no
/// Enter, que confirma a linha
/// ([`crate::coordenacao::confirmar_pela_pessoa`]).
pub(super) fn caminho_a_tecla_no_console_por_cima_passa_com_o_claim_em_laco() -> Resultado {
    use core::sync::atomic::Ordering::SeqCst;
    const TECLAS: u64 = 60;
    crate::pessoas::esquecer_registradas();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    crate::coordenacao::esquecer();
    let r = (|| -> Resultado {
        crate::interpretador::desativar_para_teste();
        crate::interpretador::abrir_console(Console::Fisico);
        apertar_a_sequencia();
        super::atender_consoles();
        if !crate::superficies::console_por_cima() {
            return Err("a sequencia nao pos o console por cima");
        }
        agente_em_laco::soltar()?;
        let mut recusadas = 0u64;
        for _ in 0..TECLAS {
            // A tecla encontra a linha com o agente: ele a tomou de novo
            // depois da tecla de antes.
            let vez = agente_em_laco::TOMADOS.load(SeqCst);
            super::esperar_cedendo(|| agente_em_laco::TOMADOS.load(SeqCst) > vez, 100)
                .map_err(|_| "o agente em laco parou de tomar a linha")?;
            let antes = crate::interpretador::com_valor(|v| v.len());
            super::teclar(30);
            super::atender_consoles();
            if crate::interpretador::com_valor(|v| v.len()) != antes + 1 {
                recusadas += 1;
            }
        }
        // E o Enter, com o agente ainda renovando: a linha é consumida — a
        // confirmação com a soltura na mesma seção.
        let vez = agente_em_laco::TOMADOS.load(SeqCst);
        super::esperar_cedendo(|| agente_em_laco::TOMADOS.load(SeqCst) > vez, 100)
            .map_err(|_| "o agente em laco parou de tomar a linha")?;
        super::teclar(28);
        super::atender_consoles();
        let consumida = crate::interpretador::com_valor(|v| v.is_empty());
        let tomados = agente_em_laco::TOMADOS.load(SeqCst);
        agente_em_laco::parar()?;
        crate::log_info!(
            "teste",
            "{} de {} teclas recusadas, o Enter consumiu a linha: {}; o agente tomou a linha {} vezes",
            recusadas,
            TECLAS,
            consumida,
            tomados
        );
        if recusadas > 0 {
            return Err("a tecla da pessoa foi recusada com o agente renovando o arrendamento");
        }
        if !consumida {
            return Err("o Enter da pessoa foi recusado com o agente renovando o arrendamento");
        }
        Ok(())
    })();
    let _ = agente_em_laco::parar();
    crate::coordenacao::esquecer();
    for _ in 0..crate::interpretador::com_valor(|v| v.len()) {
        super::teclar(14);
        super::atender_consoles();
    }
    sair_do_console_por_cima();
    crate::interpretador::ativar_para_teste();
    crate::coordenacao::esquecer();
    crate::pessoas::esquecer_registradas();
    crate::teclado::esvaziar();
    r
}

// ---------------------------------------------------------------------------
// A validação comportamental da sequência de atenção (SAS-VAL, a 2(d))
// ---------------------------------------------------------------------------

/// Uma tecla que os casos da validação digitam: o caractere que ela produz,
/// o código que o kernel dá a ela — o do `evdev`, que o `virtio-input`
/// entrega e que o 8042 tem para o bloco principal — e o uso dela no USB.
struct Tecla {
    c: char,
    codigo: u8,
    usb: u8,
}

/// As teclas que os casos digitam: as letras de `ajuda` e mais algumas, o
/// Backspace e o Enter.
const DIGITAVEIS: [Tecla; 10] = [
    Tecla {
        c: 'a',
        codigo: 30,
        usb: 0x04,
    },
    Tecla {
        c: 'b',
        codigo: 48,
        usb: 0x05,
    },
    Tecla {
        c: 'c',
        codigo: 46,
        usb: 0x06,
    },
    Tecla {
        c: 'd',
        codigo: 32,
        usb: 0x07,
    },
    Tecla {
        c: 'e',
        codigo: 18,
        usb: 0x08,
    },
    Tecla {
        c: 'j',
        codigo: 36,
        usb: 0x0D,
    },
    Tecla {
        c: 'u',
        codigo: 22,
        usb: 0x18,
    },
    Tecla {
        c: 'x',
        codigo: 45,
        usb: 0x1B,
    },
    Tecla {
        c: '\u{8}',
        codigo: 14,
        usb: 0x2A,
    },
    Tecla {
        c: '\n',
        codigo: 28,
        usb: 0x28,
    },
];

/// A tecla que produz `c`.
fn tecla_de(c: char) -> Result<&'static Tecla, &'static str> {
    DIGITAVEIS
        .iter()
        .find(|t| t.c == c)
        .ok_or("a suite nao tem esta tecla")
}

/// Um teclado que a validação aperta: a sequência, o `Esc`, uma tecla — os
/// três caminhos de driver mais o comum —, e as duas ordens que a
/// sequência pode ter com o que está apertado em volta dela.
struct Digitador {
    nome: &'static str,
    aperta: fn(),
    esc: fn(),
    /// Aperta e solta uma tecla.
    tecla: fn(&Tecla),
    /// Aperta a tecla, a sequência inteira — com o `delete` ainda apertado
    /// quando a tecla e o `ctrl` são soltos, e o `alt` por último —, e nada
    /// mais: a tecla é solta no meio da sequência.
    entre: fn(&Tecla),
    /// Aperta o shift, a sequência, e solta o shift depois dela.
    shift_entre: fn(),
}

fn tecla_comum(t: &Tecla) {
    super::teclar(t.codigo);
}

fn tecla_virtio(t: &Tecla) {
    pelo_virtio(u16::from(t.codigo), 1);
    pelo_virtio(u16::from(t.codigo), 0);
}

fn tecla_usb(t: &Tecla) {
    pelo_usb(&[(0, &[t.usb]), (0, &[])]);
}

#[cfg(target_arch = "x86_64")]
fn tecla_ps2(t: &Tecla) {
    pelo_ps2(&[t.codigo, t.codigo | 0x80]);
}

fn entre_comum(t: &Tecla) {
    for (codigo, apertada) in [
        (t.codigo, true),
        (29, true),
        (56, true),
        (111, true),
        (t.codigo, false),
        (29, false),
        (111, false),
        (56, false),
    ] {
        crate::teclado::evento(codigo, apertada);
    }
}

fn entre_virtio(t: &Tecla) {
    for (codigo, valor) in [
        (u16::from(t.codigo), 1),
        (29, 1),
        (56, 1),
        (111, 1),
        (u16::from(t.codigo), 0),
        (29, 0),
        (111, 0),
        (56, 0),
    ] {
        pelo_virtio(codigo, valor);
    }
}

fn entre_usb(t: &Tecla) {
    pelo_usb(&[
        (0, &[t.usb]),
        (0x01, &[t.usb]),
        (0x05, &[t.usb]),
        (0x05, &[t.usb, 0x4C]),
        (0x05, &[0x4C]),
        (0x04, &[0x4C]),
        (0x04, &[]),
        (0, &[]),
    ]);
}

#[cfg(target_arch = "x86_64")]
fn entre_ps2(t: &Tecla) {
    pelo_ps2(&[
        t.codigo,
        0x1D,
        0x38,
        0xE0,
        0x53,
        t.codigo | 0x80,
        0x9D,
        0xE0,
        0xD3,
        0xB8,
    ]);
}

fn shift_entre_comum() {
    crate::teclado::evento(42, true);
    apertar_a_sequencia();
    crate::teclado::evento(42, false);
}

fn shift_entre_virtio() {
    pelo_virtio(42, 1);
    virtio_esquerda();
    pelo_virtio(42, 0);
}

fn shift_entre_usb() {
    pelo_usb(&[
        (0x02, &[]),
        (0x07, &[]),
        (0x07, &[0x4C]),
        (0x07, &[]),
        (0x02, &[]),
        (0, &[]),
    ]);
}

#[cfg(target_arch = "x86_64")]
fn shift_entre_ps2() {
    pelo_ps2(&[0x2A]);
    ps2_esquerda();
    pelo_ps2(&[0xAA]);
}

/// Os teclados da validação: o comum, o `virtio-input`, o USB e, no x86, o
/// 8042 — cada um com a sequência da esquerda e da direita.
fn digitadores() -> Vec<Digitador> {
    #[allow(unused_mut)]
    let mut v = alloc::vec![
        Digitador {
            nome: "comum",
            aperta: apertar_a_sequencia,
            esc: apertar_o_esc,
            tecla: tecla_comum,
            entre: entre_comum,
            shift_entre: shift_entre_comum,
        },
        Digitador {
            nome: "virtio, da esquerda",
            aperta: virtio_esquerda,
            esc: virtio_esc,
            tecla: tecla_virtio,
            entre: entre_virtio,
            shift_entre: shift_entre_virtio,
        },
        Digitador {
            nome: "virtio, da direita",
            aperta: virtio_direita,
            esc: virtio_esc,
            tecla: tecla_virtio,
            entre: entre_virtio,
            shift_entre: shift_entre_virtio,
        },
        Digitador {
            nome: "usb, da esquerda",
            aperta: usb_esquerda,
            esc: usb_esc,
            tecla: tecla_usb,
            entre: entre_usb,
            shift_entre: shift_entre_usb,
        },
        Digitador {
            nome: "usb, da direita",
            aperta: usb_direita,
            esc: usb_esc,
            tecla: tecla_usb,
            entre: entre_usb,
            shift_entre: shift_entre_usb,
        },
    ];
    #[cfg(target_arch = "x86_64")]
    {
        v.push(Digitador {
            nome: "ps/2, da esquerda",
            aperta: ps2_esquerda,
            esc: ps2_esc,
            tecla: tecla_ps2,
            entre: entre_ps2,
            shift_entre: shift_entre_ps2,
        });
        v.push(Digitador {
            nome: "ps/2, da direita",
            aperta: ps2_direita,
            esc: ps2_esc,
            tecla: tecla_ps2,
            entre: entre_ps2,
            shift_entre: shift_entre_ps2,
        });
    }
    v
}

/// Digita `texto` pelo teclado `d`, tecla a tecla — as letras de
/// [`DIGITAVEIS`], o Backspace (`\u{8}`) e o Enter (`\n`).
fn digitar_por(d: &Digitador, texto: &str) -> Resultado {
    for c in texto.chars() {
        (d.tecla)(tecla_de(c)?);
    }
    Ok(())
}

/// Quantas linhas do log, desde `desde`, são exatamente `texto`.
fn linhas_iguais(desde: u64, texto: &str) -> usize {
    let mut n = 0;
    crate::log::ultimos(512, crate::log::Level::Trace, |r| {
        n += (r.seq >= desde && r.mensagem() == texto) as usize;
    });
    n
}

/// Quantas linhas do log, desde `desde`, começam por `prefixo`.
fn linhas_que_comecam(desde: u64, prefixo: &str) -> usize {
    let mut n = 0;
    crate::log::ultimos(512, crate::log::Level::Trace, |r| {
        n += (r.seq >= desde && r.mensagem().starts_with(prefixo)) as usize;
    });
    n
}

/// O que o histórico das teclas — o que `keyboard.read` lê — ganhou desde a
/// última vez que se esvaziou: tira tudo dele.
pub(super) fn tirar_o_historico() -> String {
    let mut lido = String::new();
    while let Some(c) = crate::teclado::observar() {
        lido.push(c);
    }
    lido
}

/// A linha que o físico está digitando agora.
pub(super) fn linha_do_fisico() -> String {
    crate::interpretador::com_valor(|v| String::from(v))
}

/// O que a Pessoa não pode ver chegar a um processo: tudo o que os
/// contadores do kernel dizem de teclas entregues, no instante em que se
/// tirou.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Entregas {
    /// Eventos de tecla oferecidos a algum canal de processo.
    teclas_nos_canais: u64,
    /// Bytes que o Terminal escreveu no pseudo-terminal.
    no_pseudoterminal: u64,
    /// Teclas que viraram caractere em alguma fila.
    caracteres: u64,
}

fn entregas() -> Entregas {
    Entregas {
        teclas_nos_canais: crate::eventos::teclas_oferecidas_de_teste(),
        no_pseudoterminal: crate::pseudoterminal::digitados_de_teste(),
        caracteres: crate::teclado::pressionadas(),
    }
}

/// A linha do Terminal depois de ele receber `n` teclas a mais: espera a
/// tecla que a Pessoa digitou na janela dele chegar ao console, passando
/// pela entrega que a tarefa do interpretador faria.
fn esperar_o_terminal(
    console: Console,
    esperada: (crate::interpretador::Modo, usize),
) -> Resultado {
    super::esperar_ate(
        || {
            super::atender_consoles();
            crate::interpretador::linha_de_teste(console) == Some(esperada)
        },
        600,
    )
    .map_err(|_| "a tecla digitada no terminal com o foco nao chegou a linha dele")
}

/// A entrega da sequência de atenção, por cada teclado (a validação, os
/// critérios 1 e 2): com o foco no Terminal — uma janela de processo de
/// verdade, que recebe o que a Pessoa digita nela, o que o primeiro passo
/// confere —, a sequência é apertada por cada um dos caminhos de driver, e
/// o que a Pessoa digita **pelo mesmo teclado** — `ajuda`, com uma letra a
/// mais e o Backspace que a tira, e o Enter —:
///
/// - chega à linha do físico, e o comando executa — uma vez, pelo console
///   do físico, e em nenhum outro —; o que o histórico das teclas leu é
///   exatamente o que foi digitado, cada tecla uma vez, e a sequência e o
///   `Esc` não estão nele;
/// - não chega a processo nenhum: nenhum evento de tecla entra em canal
///   nenhum, o Terminal não escreve nada no pseudo-terminal dele, e a
///   linha dele não muda — e o `delete` da sequência, o instante em que o
///   Terminal ainda tinha o foco, não é um deles;
/// - depois do `Esc`, até a Pessoa clicar, a tecla continua indo à linha do
///   físico, e não à janela de antes.
///
/// No código de antes, o `ctrl`, o `alt` e o `delete` não faziam nada, e a
/// tecla seguia para a janela com o foco.
pub(super) fn caminho_a_sequencia_entrega_o_texto_ao_fisico_por_cada_teclado() -> Resultado {
    use crate::interpretador::Modo;
    crate::interpretador::ativar_para_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, camada_t, _| {
        let ajuda = format!("executado: ajuda (pessoa) em {}", Console::Fisico.texto());
        let desde = crate::log::total_emitidos();
        let mut executados = 0;
        for d in digitadores() {
            let nome = d.nome;
            clicar_na(camada_t)?;
            if !foco_no_terminal(console) {
                return Err("o clique nao deu o foco ao terminal");
            }
            // O controle: com o foco no Terminal, a tecla chega a ele.
            let Some((_, n0)) = crate::interpretador::linha_de_teste(console) else {
                return Err("o console do terminal nao tem linha");
            };
            digitar_por(&d, "b")?;
            esperar_o_terminal(console, (Modo::Comando, n0 + 1))?;
            let terminal = crate::interpretador::linha_de_teste(console);
            let fisico = linha_do_fisico();
            let _ = tirar_o_historico();
            let (sequencias, saidas) = crate::teclado::sequencias();

            // A sequência.
            let antes = entregas();
            (d.aperta)();
            super::atender_consoles();
            if !crate::superficies::console_por_cima()
                || crate::superficies::foco_ativo()
                || crate::teclado::sequencias() != (sequencias + 1, saidas)
            {
                crate::log_error!("teste", "pelo teclado {}: a sequencia", nome);
                return Err("o teclado nao trouxe o console por cima, sem foco");
            }
            if entregas() != antes || !tirar_o_historico().is_empty() {
                crate::log_error!("teste", "pelo teclado {}: {:?}", nome, entregas());
                return Err("a sequencia chegou a um processo, a uma fila ou ao historico");
            }

            // O texto, pelo mesmo teclado.
            digitar_por(&d, "ajudx\u{8}a\n")?;
            super::atender_consoles();
            let lido = tirar_o_historico();
            let depois = entregas();
            executados += 1;
            if linhas_iguais(desde, &ajuda) != executados
                || linhas_que_comecam(desde, "executado: ajuda") != executados
                || lido != "ajudx\u{8}a\n"
                || linha_do_fisico() != fisico
            {
                crate::log_error!(
                    "teste",
                    "pelo teclado {}: executou {} (esperado {}), historico {:?}, linha {:?}",
                    nome,
                    linhas_iguais(desde, &ajuda),
                    executados,
                    lido,
                    linha_do_fisico()
                );
                return Err("o texto do teclado nao chegou a linha do fisico, executado");
            }
            if depois.teclas_nos_canais != antes.teclas_nos_canais
                || depois.no_pseudoterminal != antes.no_pseudoterminal
                || depois.caracteres != antes.caracteres + 8
                || crate::interpretador::linha_de_teste(console) != terminal
                || crate::teclado::teclas_para_a_janela()
                || crate::superficies::foco_ativo()
            {
                crate::log_error!("teste", "pelo teclado {}: {:?} {:?}", nome, antes, depois);
                return Err("com o console por cima, o texto do teclado chegou a uma janela");
            }

            // O `Esc`, e o texto de depois: ainda o físico, até o clique.
            (d.esc)();
            super::atender_consoles();
            if crate::superficies::console_por_cima()
                || crate::superficies::foco_ativo()
                || crate::teclado::sequencias() != (sequencias + 1, saidas + 1)
                || entregas().teclas_nos_canais != antes.teclas_nos_canais
                || !tirar_o_historico().is_empty()
            {
                crate::log_error!("teste", "pelo teclado {}: o esc", nome);
                return Err("o esc nao desfez a sequencia sem dar o foco a janela nenhuma");
            }
            digitar_por(&d, "ajuda\n")?;
            super::atender_consoles();
            let lido = tirar_o_historico();
            executados += 1;
            if linhas_iguais(desde, &ajuda) != executados
                || linhas_que_comecam(desde, "executado: ajuda") != executados
                || lido != "ajuda\n"
                || crate::superficies::foco_ativo()
                || entregas().teclas_nos_canais != antes.teclas_nos_canais
                || entregas().no_pseudoterminal != antes.no_pseudoterminal
                || crate::interpretador::linha_de_teste(console) != terminal
            {
                crate::log_error!(
                    "teste",
                    "pelo teclado {}, depois do esc: historico {:?}, {:?}",
                    nome,
                    lido,
                    entregas()
                );
                return Err("depois do esc a tecla nao continuou indo a linha do fisico");
            }
        }
        Ok(())
    });
    sair_do_console_por_cima();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    let _ = tirar_o_historico();
    r
}

/// Com o console por cima, a tecla da Pessoa não chega a janela nenhuma,
/// nem à que tinha o foco no instante da sequência (a validação, o critério
/// 2): o `formulario` de um agente — uma janela de um processo que não é o
/// Terminal, e que escuta o canal dela — com o foco da Pessoa, que digita
/// nela (o controle: o `formulario` diz o que recebeu); a sequência; e
/// então as letras, o Backspace, o Enter, o `delete` sozinho e o `Esc` que
/// desfaz a sequência:
///
/// - nenhum evento de tecla entra em canal nenhum — o do formulário, o do
///   Terminal, o das janelas — e nenhum evento de espécie nenhuma entra no
///   canal do formulário: nem o `delete` da sequência, que a Pessoa
///   apertou com o foco nele;
/// - o Terminal não escreve nada no pseudo-terminal e a linha dele não
///   muda; o formulário não redesenha;
/// - o que a Pessoa digita vai à linha do físico; e continua indo, depois
///   do `Esc`, até ela clicar;
/// - o clique dela no formulário dá o foco a ele de novo, e a tecla chega
///   (o controle de que a ausência de antes era da sequência, e não do
///   formulário).
///
/// No código de antes, a tecla da Pessoa com o console "por cima" — uma
/// janela por cima dele — ia à janela.
pub(super) fn caminho_com_o_console_por_cima_a_tecla_nao_chega_a_janela_nenhuma() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    crate::teclado::esvaziar();
    let agente = agente_de_teste();
    crate::interpretador::ativar_para_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, _, _| {
        let desde = crate::log::total_emitidos();
        crate::usuario::lancar_como(Some(&programa("formulario")), agente)?;
        super::esperar_ate(|| disse(desde, "formulario: pronto"), 600)
            .map_err(|_| "o formulario do agente nao abriu")?;
        let w = camada_de("Formulário").ok_or("a janela do formulario nao esta na tela")?;
        let publicados = || crate::eventos::estado("teste-formulario").map(|e| e.publicados);
        let agoras = || linhas_que_comecam(desde, "formulario: agora");

        // O controle: com o foco da Pessoa, a tecla chega ao formulário.
        clicar_na(w)?;
        if crate::superficies::janela_com_foco().is_none_or(|j| j.camada != w) {
            return Err("o clique da pessoa nao deu o foco ao formulario");
        }
        super::digitar_pelo_teclado("ab")?;
        super::atender_consoles();
        super::esperar_ate(|| disse(desde, "formulario: agora [ab] []"), 600)
            .map_err(|_| "a tecla com o foco no formulario nao chegou a ele")?;
        let terminal = crate::interpretador::linha_de_teste(console);
        let fisico = linha_do_fisico();
        let _ = tirar_o_historico();

        // A sequência, com o foco no formulário.
        let antes = entregas();
        let (sequencias, saidas) = crate::teclado::sequencias();
        apertar_a_sequencia();
        super::atender_consoles();
        if !crate::superficies::console_por_cima() || crate::superficies::foco_ativo() {
            return Err("a sequencia nao trouxe o console com o foco");
        }
        let do_formulario = publicados();
        let agoras_antes = agoras();
        if entregas() != antes || !tirar_o_historico().is_empty() {
            crate::log_error!("teste", "{:?} (antes {:?})", entregas(), antes);
            return Err("o delete da sequencia chegou a janela que tinha o foco");
        }

        // O que a Pessoa digita, com o console por cima.
        super::digitar_pelo_teclado("cdx\u{8}")?;
        crate::teclado::evento(111, true); // o delete sozinho
        crate::teclado::evento(111, false);
        super::atender_consoles();
        if linha_do_fisico() != format!("{fisico}cd") || tirar_o_historico() != "cdx\u{8}" {
            return Err("o que a pessoa digitou nao foi a linha do fisico");
        }
        super::digitar_pelo_teclado("\u{8}\u{8}\n")?;
        super::atender_consoles();
        let _ = tirar_o_historico();
        apertar_o_esc();
        super::atender_consoles();
        // E depois do `Esc`, até o clique.
        super::digitar_pelo_teclado("cd")?;
        super::atender_consoles();
        if linha_do_fisico() != format!("{fisico}cd") || crate::superficies::foco_ativo() {
            return Err("depois do esc a tecla nao foi a linha do fisico");
        }
        super::digitar_pelo_teclado("\u{8}\u{8}")?;
        super::atender_consoles();
        let depois = entregas();
        if depois.teclas_nos_canais != antes.teclas_nos_canais
            || depois.no_pseudoterminal != antes.no_pseudoterminal
            || publicados() != do_formulario
            || agoras() != agoras_antes
            || crate::interpretador::linha_de_teste(console) != terminal
            || crate::teclado::sequencias() != (sequencias + 1, saidas + 1)
            || linha_do_fisico() != fisico
        {
            crate::log_error!(
                "teste",
                "{:?} (antes {:?}); formulario {:?} (antes {:?}), agora {} (antes {})",
                depois,
                antes,
                publicados(),
                do_formulario,
                agoras(),
                agoras_antes
            );
            return Err("a tecla com o console por cima chegou a uma janela ou a um processo");
        }

        // O controle de novo: o clique dá o foco, e a tecla chega.
        clicar_na(w)?;
        if crate::superficies::janela_com_foco().is_none_or(|j| j.camada != w) {
            return Err("o clique da pessoa depois do esc nao deu o foco ao formulario");
        }
        super::digitar_pelo_teclado("e")?;
        super::atender_consoles();
        super::esperar_ate(|| disse(desde, "formulario: agora [abe] []"), 600)
            .map_err(|_| "depois do clique a tecla nao chegou ao formulario")?;
        if crate::interpretador::linha_de_teste(console) != terminal {
            return Err("a tecla do formulario foi parar no terminal");
        }
        Ok(())
    });
    sair_do_console_por_cima();
    let _ = encerrar_o_formulario();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    let _ = tirar_o_historico();
    crate::identidade::esquecer_registrados();
    r
}

/// Os eventos pendentes nas duas transições, e a sequência repetida (a
/// validação, o critério 4; o sub-lote (c) tem a sequência com teclas a
/// caminho). Com o foco no Terminal:
///
/// - **o `Esc` com teclas a caminho**: o que a Pessoa digitou na fila do
///   físico antes e depois do `Esc` vai à linha do físico, na ordem; a
///   tecla que ela digitou na janela antes da sequência, com a sequência e
///   o `Esc` seguidos sem a tarefa do interpretador entre eles, vai à
///   janela em que foi digitada — e a seguinte, ao físico;
/// - **a tecla apertada antes da sequência e solta depois dela**, por cada
///   teclado, com a tecla solta no meio da sequência e o `ctrl` solto antes
///   do `delete`: a tecla chega à janela uma vez — a do aperto —, o soltar
///   não entrega nada e não trava modificador nenhum — um `delete` sozinho
///   depois não é a sequência, e a letra digitada em seguida não sai
///   maiúscula; e o mesmo com o shift apertado antes da sequência e solto
///   depois;
/// - **a sequência duas vezes, e com o console já por cima**: cada
///   aperto conta uma vez, o passo da tarefa se completa uma vez, e
///   nenhuma fila e nenhuma linha muda; um `Esc` desfaz, e o segundo não
///   conta.
///
/// No código de antes, a sequência não existia.
pub(super) fn caminho_o_esc_e_a_sequencia_repetida_com_teclas_pendentes() -> Resultado {
    use crate::interpretador::Modo;
    crate::interpretador::ativar_para_teste();
    let r = super::pareamento::com_o_terminal_de_verdade(|console, camada_t, _| {
        let linha_t = || crate::interpretador::linha_de_teste(console);
        let mut n_terminal = linha_t().map_or(0, |(_, n)| n);
        let fisico = linha_do_fisico();
        let _ = tirar_o_historico();

        // O `Esc` com teclas na fila do físico, antes e depois dele.
        clicar_na(camada_t)?;
        if !foco_no_terminal(console) {
            return Err("o clique nao deu o foco ao terminal");
        }
        let antes = entregas();
        apertar_a_sequencia();
        super::atender_consoles();
        super::digitar_pelo_teclado("bc")?;
        apertar_o_esc();
        super::digitar_pelo_teclado("de")?;
        super::atender_consoles();
        if crate::superficies::console_por_cima()
            || crate::superficies::foco_ativo()
            || linha_do_fisico() != format!("{fisico}bcde")
            || tirar_o_historico() != "bcde"
            || entregas().teclas_nos_canais != antes.teclas_nos_canais
            || linha_t() != Some((Modo::Comando, n_terminal))
        {
            crate::log_error!(
                "teste",
                "o fisico {:?}, o terminal {:?}",
                linha_do_fisico(),
                linha_t()
            );
            return Err("o esc com teclas na fila do fisico as levou a outro lugar");
        }
        for _ in 0..4 {
            super::teclar(14);
        }
        super::atender_consoles();
        let _ = tirar_o_historico();

        // A tecla digitada na janela, e a sequência e o `Esc` sem a tarefa
        // entre eles.
        clicar_na(camada_t)?;
        super::digitar_pelo_teclado("b")?;
        let (sequencias, saidas) = crate::teclado::sequencias();
        apertar_a_sequencia();
        apertar_o_esc();
        super::digitar_pelo_teclado("c")?;
        n_terminal += 1;
        esperar_o_terminal(console, (Modo::Comando, n_terminal))?;
        super::atender_consoles();
        if crate::superficies::console_por_cima()
            || linha_do_fisico() != format!("{fisico}c")
            || crate::teclado::sequencias() != (sequencias + 1, saidas + 1)
            || crate::teclado::atencao_pendente()
        {
            crate::log_error!(
                "teste",
                "o fisico {:?}, as sequencias {:?}",
                linha_do_fisico(),
                crate::teclado::sequencias()
            );
            return Err("a sequencia e o esc seguidos levaram a tecla de um lugar a outro");
        }
        super::teclar(14);
        super::atender_consoles();
        let _ = tirar_o_historico();

        // A tecla apertada antes da sequência e solta depois, por cada
        // teclado.
        for d in digitadores() {
            if d.nome.contains("direita") {
                continue;
            }
            clicar_na(camada_t)?;
            let x = tecla_de('x')?;
            let antes = entregas();
            let (sequencias, saidas) = crate::teclado::sequencias();
            (d.entre)(x);
            n_terminal += 1;
            esperar_o_terminal(console, (Modo::Comando, n_terminal))?;
            super::atender_consoles();
            let depois = entregas();
            if !crate::superficies::console_por_cima()
                || crate::teclado::sequencias() != (sequencias + 1, saidas)
                || depois.teclas_nos_canais != antes.teclas_nos_canais + 1
                || depois.caracteres != antes.caracteres + 1
                || crate::teclado::teclas_para_o_console()
                || crate::teclado::teclas_para_a_janela()
                || linha_do_fisico() != fisico
                || crate::teclado::shift_apertado_de_teste()
                || tirar_o_historico() != "x"
            {
                crate::log_error!(
                    "teste",
                    "pelo teclado {}: {:?} (antes {:?}), sequencias {:?}",
                    d.nome,
                    depois,
                    antes,
                    crate::teclado::sequencias()
                );
                return Err("a tecla solta depois da sequencia chegou de novo, ou nao chegou");
            }
            // Nenhum modificador ficou apertado: o `delete` sozinho não é
            // a sequência, e a letra digitada em seguida não sai maiúscula.
            crate::teclado::evento(111, true);
            crate::teclado::evento(111, false);
            digitar_por(&d, "x")?;
            super::atender_consoles();
            if crate::teclado::sequencias() != (sequencias + 1, saidas)
                || crate::teclado::atencao_pendente()
                || tirar_o_historico() != "x"
                || linha_do_fisico() != format!("{fisico}x")
            {
                crate::log_error!("teste", "pelo teclado {}: modificador preso", d.nome);
                return Err("um modificador ficou apertado depois da sequencia");
            }
            super::teclar(14);
            (d.esc)();
            super::atender_consoles();
            let _ = tirar_o_historico();

            // O shift apertado antes da sequência e solto depois.
            let antes = entregas();
            (d.shift_entre)();
            super::atender_consoles();
            if !crate::superficies::console_por_cima()
                || crate::teclado::sequencias() != (sequencias + 2, saidas + 1)
                || crate::teclado::shift_apertado_de_teste()
                || entregas().teclas_nos_canais != antes.teclas_nos_canais
            {
                crate::log_error!("teste", "pelo teclado {}: o shift", d.nome);
                return Err("o shift apertado antes da sequencia a impediu, ou ficou preso");
            }
            digitar_por(&d, "x")?;
            super::atender_consoles();
            if tirar_o_historico() != "x" || linha_do_fisico() != format!("{fisico}x") {
                return Err("o shift solto depois da sequencia ficou apertado");
            }
            super::teclar(14);
            (d.esc)();
            super::atender_consoles();
            let _ = tirar_o_historico();
        }

        // A sequência duas vezes, e com o console já por cima.
        clicar_na(camada_t)?;
        let antes = entregas();
        let terminal = linha_t();
        let (sequencias, saidas) = crate::teclado::sequencias();
        apertar_a_sequencia();
        apertar_a_sequencia();
        if crate::teclado::sequencias() != (sequencias + 2, saidas) {
            return Err("a sequencia duas vezes nao contou duas");
        }
        super::atender_consoles();
        if !crate::superficies::console_por_cima()
            || crate::superficies::foco_ativo()
            || crate::teclado::atencao_pendente()
        {
            return Err("a sequencia duas vezes nao deixou o console por cima, com o foco");
        }
        super::digitar_pelo_teclado("bc")?;
        apertar_a_sequencia();
        if !crate::superficies::console_por_cima()
            || crate::superficies::foco_ativo()
            || crate::teclado::sequencias() != (sequencias + 3, saidas)
            || !crate::teclado::teclas_para_o_console()
            || crate::teclado::teclas_para_a_janela()
        {
            return Err("a sequencia com o console ja por cima mudou o estado, ou uma fila");
        }
        super::atender_consoles();
        if linha_do_fisico() != format!("{fisico}bc")
            || tirar_o_historico() != "bc"
            || linha_t() != terminal
            || entregas().teclas_nos_canais != antes.teclas_nos_canais
        {
            return Err("a sequencia com o console ja por cima mexeu na linha do fisico");
        }
        apertar_o_esc();
        super::atender_consoles();
        if crate::superficies::console_por_cima()
            || crate::superficies::foco_ativo()
            || crate::teclado::sequencias() != (sequencias + 3, saidas + 1)
        {
            return Err("um esc nao desfez a sequencia repetida");
        }
        apertar_o_esc();
        super::atender_consoles();
        if crate::teclado::sequencias() != (sequencias + 3, saidas + 1)
            || crate::teclado::atencao_pendente()
        {
            return Err("o segundo esc contou, ou deixou um passo pendente");
        }
        super::teclar(14);
        super::teclar(14);
        super::atender_consoles();
        Ok(())
    });
    sair_do_console_por_cima();
    crate::interpretador::desativar_para_teste();
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    let _ = tirar_o_historico();
    r
}
