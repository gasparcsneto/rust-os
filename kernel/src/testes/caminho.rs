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
fn disse(desde: u64, procurada: &str) -> bool {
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
fn programa(nome: &str) -> String {
    format!("{}/{nome}", crate::usuario::DIRETORIO_DOS_COMPILADOS)
}

/// O agente de teste da porta 1, com o papel `operador`, registrado — e a
/// autoridade de um processo que ele lança.
fn agente_de_teste() -> Autoridade {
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
            // arrendamento dela.
            let seq = super::seq_da_auditoria();
            super::digitar_no_console(Console::Fisico, "senha\nab");
            if crate::interpretador::modo() != Modo::SenhaAtual
                || !crate::coordenacao::estado(&recurso)
                    .arrendamento
                    .is_some_and(|a| a.titular.e_pessoa())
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
