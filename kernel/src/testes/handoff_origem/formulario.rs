//! Os casos do `formulario` como a segunda atividade do handoff — o
//! incremento 6 do R15-HANDOFF (`docs/HANDOFF.md`): HO37 a HO44.
//!
//! São os casos da `conversa` (HO20 a HO36) com o programa trocado: o
//! `formulario` de verdade, da imagem, lançado como a Pessoa; a janela lida
//! pela árvore; o clique e as teclas, pelo ponteiro e pelo teclado; **B é a
//! suíte** (o `ParQueAceita`), e o código é lido na janela de A. Tudo o que é
//! comum — o A, o B, a descoberta no outro Duke, a Pessoa — é o do
//! [`super`]; aqui só mudam os campos, o estado e o que ele diz no log.
//!
//! # O estado
//!
//! O estado do formulário é o texto dos dois campos **como a árvore os tem**:
//! o que a Pessoa digitou, e o que um agente pôs com o `set_value` antes do
//! handoff — é dado, e viaja como está (com `?` no lugar da direção e da
//! largura zero, como na conversa). Os casos põem o `nome` pelo teclado e o
//! `sobrenome` pelo agente.
//!
//! # Por que nunca se digita num campo com mais de dez letras
//!
//! O clique da Pessoa no centro do campo põe o cursor na coluna dez: um campo
//! com até dez letras recebe o texto no fim, que é o que os casos esperam.

use super::*;
use crate::testes::handoff::janela_titulada;
use crate::ui::{Acao, Origem};
use protocolo::handoff::PRAZO_DO_CONTINUADO;

/// O código com que o `formulario` sai no fim pedido, e quando a atividade
/// continuou em outro Duke.
const SAIDA_DO_FORMULARIO: i64 = 71;
const SAIDA_CONTINUADA_DO_FORMULARIO: i64 = 72;

/// O canal que o `formulario` escuta: um nome fixo, o da suíte do toolkit.
const CANAL_DO_FORMULARIO: &str = "teste-formulario";

/// O `formulario`.
const FORMULARIO: Atv = Atv {
    nome: "formulario",
    titulo: "Formulário",
    pronta: "formulario: pronto",
    canal: Some(CANAL_DO_FORMULARIO),
    saida: SAIDA_DO_FORMULARIO,
    continuada: SAIDA_CONTINUADA_DO_FORMULARIO,
    atividade: Atividade::Formulario,
};

/// O nome, que a Pessoa digita, e o sobrenome, que o agente põe: só letras,
/// para o teclado produzi-los sem shift, e que o log não pode mostrar.
const NOME: &str = "nomexy";
const SOBRENOME: &str = "sobrexyz";

/// O estado que A deve mandar com os dois campos preenchidos.
fn estado_de(nome: &str, sobrenome: &str) -> Estado {
    Estado::Formulario {
        nome: String::from(nome),
        sobrenome: String::from(sobrenome),
    }
}

// ---------------------------------------------------------------------------
// O formulário de A, e o agente diante da árvore dele.
// ---------------------------------------------------------------------------

/// O formulário de A lançado como a Pessoa, com o par relacionado, e a espera
/// do fim dele: o canal e a janela saem antes do caso seguinte.
fn com_o_formulario(f: impl FnOnce(&A, &Ela) -> Resultado) -> Resultado {
    com_a(FORMULARIO, |a, ela| {
        let r = f(a, ela);
        // O canal é um nome fixo, e a janela tem o mesmo título: o formulário
        // do caso seguinte não pode achar os deste.
        let fim = a.encerrar().and_then(|()| {
            esperar_no_par(
                || {
                    crate::eventos::estado(CANAL_DO_FORMULARIO).is_none()
                        && camada_de("Formulário").is_none()
                },
                TETO,
            )
            .map_err(|_| "o formulario encerrado continuou na tela")
        });
        // `com_a` encerra de novo: a segunda chamada vê `saiu` e não faz nada.
        a.saiu.set(true);
        r.and(fim)
    })
}

/// O identificador do elemento `rotulo` da janela da `camada` na árvore.
fn elemento_na(camada: u32, rotulo: &str) -> Result<u32, &'static str> {
    let indice = crate::superficies::com_descricao(camada, |d| {
        d.elementos.iter().position(|e| e.rotulo == rotulo)
    })
    .flatten()
    .ok_or("a janela nao tem o elemento")?;
    crate::ui::id_do_elemento(camada, indice).ok_or("o elemento nao tem id na arvore")
}

/// O agente pede, pela árvore, a `acao` no campo `rotulo`.
fn agir(a: &A, rotulo: &str, acao: Acao, valor: Option<&str>) -> Resultado {
    agir_na(a.camada, rotulo, acao, valor)
}

/// O agente pede, pela árvore, a `acao` no campo `rotulo` da janela da
/// `camada`.
fn agir_na(camada: u32, rotulo: &str, acao: Acao, valor: Option<&str>) -> Resultado {
    let id = elemento_na(camada, rotulo)?;
    crate::ui::agir(id, acao, valor, Origem::Agente(0))
        .map(|_| ())
        .map_err(|e| {
            crate::log_error!("teste", "{}: {:?}", rotulo, e);
            "o agente nao agiu no campo"
        })
}

/// Espera o campo `rotulo` ter `texto`.
fn esperar_campo(a: &A, rotulo: &str, texto: &str) -> Resultado {
    esperar_no_par(
        || valor_de(a.camada, rotulo).as_deref() == Some(texto),
        TETO,
    )
    .map_err(|_| {
        crate::log_error!(
            "teste",
            "{}: esperava `{}`, a janela tem `{:?}`",
            rotulo,
            texto,
            valor_de(a.camada, rotulo)
        );
        "o campo nao tem o texto esperado"
    })
}

/// A Pessoa digita o [`NOME`] e o agente põe o [`SOBRENOME`]: o estado que a
/// árvore tem antes do handoff.
fn com_os_campos(a: &A) -> Resultado {
    a.digitar("nome", NOME)?;
    esperar_campo(a, "nome", NOME)?;
    agir(a, "sobrenome", Acao::DefinirValor, Some(SOBRENOME))?;
    esperar_campo(a, "sobrenome", SOBRENOME)
}

/// Os dois campos são `nome` e `sobrenome` — e só esses.
fn campos_sao(a: &A, nome: &str, sobrenome: &str) -> Resultado {
    if a.valor("nome") != nome || a.valor("sobrenome") != sobrenome {
        crate::log_error!(
            "teste",
            "nome={:?} sobrenome={:?}",
            a.valor("nome"),
            a.valor("sobrenome")
        );
        return Err("os campos do formulario nao sao os esperados");
    }
    Ok(())
}

/// O estado que A mandou é o `esperado`.
fn estado_confere(e: &Estado, esperado: &Estado, erro: &'static str) -> Resultado {
    if e != esperado {
        crate::log_error!("teste", "{:?}", e);
        return Err(erro);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HO37 — o caminho feliz
// ---------------------------------------------------------------------------

/// O caminho feliz da origem no `formulario`: a Pessoa digitou o nome e um
/// agente pôs o sobrenome pela árvore; ela digita o nome do outro Duke e
/// clica; a janela mostra o código; B o devolve no `ACEITO`; A manda o
/// `ESTADO` — os dois campos **como a árvore os tinha** —, congela a edição e
/// **continua de pé** até o `CONTINUADO`. Congelada, nem a tecla, nem o
/// `set_value` ou o `cancel` do agente mudam os campos, e a caixa de fechar
/// espera. O código não está em mensagem nenhuma de A, e nem ele nem o estado
/// estão no log depois do começo do handoff.
pub(in crate::testes) fn handoff_formulario_o_caminho_feliz() -> Resultado {
    com_o_formulario(|a, _| {
        com_os_campos(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        // O handoff está em curso: o `formulario` já disse que ofereceu, e o que
        // ele diz daqui em diante não leva os valores dos campos. (Antes, os
        // cliques e as teclas do nome do outro Duke ainda eram da suíte do
        // toolkit, que lê esse log.)
        let desde_do_handoff = crate::log::total_emitidos();
        // A situação diz o que a Pessoa deve fazer: o código e o nome do outro
        // Duke.
        let s = a.situacao();
        if !s.contains(&format!("digite {} no {NOME_DO_PAR}", texto_do(&codigo)))
            || !s.contains("tentativas: 3")
        {
            crate::log_error!("teste", "{}", s);
            return Err("a janela nao diz o codigo e o nome do outro Duke");
        }
        // A origem continua editando enquanto espera: o nome muda.
        a.digitar("nome", "ab")?;
        esperar_campo(a, "nome", &format!("{NOME}ab"))?;
        // O `ACEITO` com o código que a janela mostra.
        let desde_do_aceito = crate::log::total_emitidos();
        b.aceito(id, &codigo)?;
        let e = b.estado(id)?;
        estado_confere(
            &e,
            &estado_de(&format!("{NOME}ab"), SOBRENOME),
            "o estado de A nao e a fotografia dos campos",
        )?;
        // A edição está congelada, e A **não soltou**: a Pessoa digita, o
        // agente põe e esvazia — e nada muda.
        a.esperar_situacao("continuando em par")?;
        a.digitar("nome", "xx")?;
        // O agente tenta, e a árvore pode recusá-lo — o `nome` é da Pessoa, que
        // o editou —: o que se confere é que nenhum campo mudou.
        let _ = agir(a, "sobrenome", Acao::DefinirValor, Some("intruso"));
        let _ = agir(a, "nome", Acao::Cancelar, None);
        esperar_ms(500)?;
        campos_sao(a, &format!("{NOME}ab"), SOBRENOME)
            .map_err(|_| "a edicao nao ficou congelada")?;
        // A caixa de fechar espera: o estado está a caminho de B, e fechar
        // agora perderia a atividade nos dois.
        let moldura = crate::ui::id_do_elemento(a.camada, 0)
            .ok_or("a moldura do formulario nao tem id na arvore")?;
        let desde_do_fechar = crate::log::total_emitidos();
        crate::ui::agir(moldura, Acao::Pressionar, None, Origem::Agente(0))
            .map_err(|_| "o agente nao apertou a caixa de fechar")?;
        dito_na_malha(desde_do_fechar, "formulario: fechar espera o handoff")
            .map_err(|_| "a caixa de fechar nao esperou o handoff")?;
        a.continua(desde_do_aceito)?;
        // O `CONTINUADO`: A manda o `SOLTO` e sai.
        let desde_do_continuado = crate::log::total_emitidos();
        b.mandar(&Continuar::Continuado { id })?;
        match b.receber()? {
            Some(Continuar::Solto { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o SOLTO");
            }
        }
        a.esperar_a_saida(desde_do_continuado, SAIDA_CONTINUADA_DO_FORMULARIO)?;
        dito_na_malha(desde_do_continuado, "formulario: continuada em par")?;
        b.fim_sem_mais()?;
        // Nenhum byte de A, em mensagem nenhuma, levou o código.
        if b.visto.windows(DIGITOS).any(|w| w == codigo) {
            return Err("o codigo viajou numa mensagem de A");
        }
        // O código e o estado não estão no log de ninguém, desde que o handoff
        // começou.
        sem_no_log(desde, &texto_do(&codigo), "o codigo chegou ao log")?;
        sem_no_log(desde_do_handoff, NOME, "o nome chegou ao log")?;
        sem_no_log(desde_do_handoff, SOBRENOME, "o sobrenome chegou ao log")?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// HO38 — o RECUSADO
// ---------------------------------------------------------------------------

/// A Pessoa recusa em B: A **fica** — nenhum `ESTADO` sai, a janela diz que a
/// Pessoa recusou, e a edição volta. O `RECUSADO` do estado, mais tarde, também
/// a deixa com a atividade, com os campos como estavam.
pub(in crate::testes) fn handoff_formulario_o_recusado() -> Resultado {
    com_o_formulario(|a, _| {
        com_os_campos(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, _) = comecar(a, desde)?;
        b.mandar(&Continuar::Recusado {
            id,
            motivo: Motivo::Pessoa,
        })?;
        b.fim_sem_mais()?;
        a.esperar_situacao("a Pessoa recusou em par")?;
        a.digitar("nome", "z")?;
        esperar_campo(a, "nome", &format!("{NOME}z"))?;
        a.continua(desde)?;
        // O `RECUSADO` do retomado, depois do `ESTADO`: A fica também.
        let desde2 = crate::log::total_emitidos();
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        b2.aceito(id2, &codigo2)?;
        let e = b2.estado(id2)?;
        estado_confere(
            &e,
            &estado_de(&format!("{NOME}z"), SOBRENOME),
            "o estado de A nao leva a edicao depois da recusa",
        )?;
        b2.mandar(&Continuar::Recusado {
            id: id2,
            motivo: Motivo::Retomado,
        })?;
        b2.fim_sem_mais()?;
        a.esperar_situacao("o programa nao abriu em par")?;
        // A edição volta: a tecla é lida de novo.
        a.digitar("nome", "y")?;
        esperar_campo(a, "nome", &format!("{NOME}zy"))?;
        a.continua(desde2)
    })
}

// ---------------------------------------------------------------------------
// HO39 e HO40 — a dúvida
// ---------------------------------------------------------------------------

/// O `CONTINUADO` perdido: a dúvida. Na primeira vez B se cala, e o prazo
/// vence **sozinho** — o temporizador do formulário (`time.wake`, a HO-D1)
/// acorda o laço aos 40 s, sem aviso do fluxo, clique nem tecla; a tecla da
/// Pessoa no meio da espera é ignorada, com a edição congelada; na segunda, a
/// conexão cai. A janela diz
/// "nao sei se continuou", a edição volta, e **Conferir** abre um fluxo novo
/// ao **mesmo** acolhedor e manda a `CONSULTA` do id: com o `DESCONHECIDO`, A
/// fica; com o `CONTINUADO`, e os campos como na fotografia, solta — e o
/// `SOLTO` vai no fluxo da consulta.
pub(in crate::testes) fn handoff_formulario_a_duvida() -> Resultado {
    com_o_formulario(|a, _| {
        com_os_campos(a)?;
        // A primeira vez: B responde `DESCONHECIDO`.
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let _ = b.estado(id)?;
        // A tecla da Pessoa com a edição congelada não é lida.
        if !com_o_foco(a.camada) {
            return Err("o formulario perdeu o foco antes da tecla");
        }
        digitar_pelo_teclado("z")?;
        so_a_janela();
        // B se cala; o prazo passa com o laço dormindo, e o temporizador o
        // acorda — sem nenhum aviso do fluxo, clique nem tecla.
        esperar_ms(PRAZO_DO_CONTINUADO + 1500)?;
        a.esperar_situacao("nao sei se continuou em par")
            .map_err(|_| "o temporizador nao acordou o prazo da origem")?;
        let _ = b.fim_sem_mais();
        esperar_a_sessao_acabar()?;
        // A edição voltou — e a tecla de antes não foi lida.
        campos_sao(a, NOME, SOBRENOME).map_err(|_| "a tecla congelada mudou um campo")?;
        a.continua(desde)?;
        let desde_da_consulta = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c = DeB::aceitar(desde_da_consulta, "consulta", ENDPOINT_DE_LA)?;
        match c.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou a CONSULTA do id");
            }
        }
        c.mandar(&Continuar::Desconhecido { id })?;
        c.fim_sem_mais()?;
        a.esperar_situacao("nao tem este handoff")?;
        a.continua(desde)?;
        // A segunda: o `CONTINUADO` na consulta, sem edição depois da
        // fotografia — o estado é o mesmo.
        esperar_a_sessao_acabar()?;
        let desde2 = crate::log::total_emitidos();
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        b2.aceito(id2, &codigo2)?;
        let _ = b2.estado(id2)?;
        b2.cair()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        let desde_da_consulta2 = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c2 = DeB::aceitar(desde_da_consulta2, "consulta", ENDPOINT_DE_LA)?;
        match c2.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id2 => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou a CONSULTA do id novo");
            }
        }
        c2.mandar(&Continuar::Continuado { id: id2 })?;
        match c2.receber()? {
            Some(Continuar::Solto { id: i }) if i == id2 => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o SOLTO na consulta");
            }
        }
        a.esperar_a_saida(desde_da_consulta2, SAIDA_CONTINUADA_DO_FORMULARIO)
    })
}

/// Na dúvida a Pessoa edita um campo — as duas cópias já são diferentes: o
/// `CONTINUADO` da `CONSULTA` **não solta**. A fica, a janela diz que mudou
/// aqui depois, e nenhum `SOLTO` sai. Com o campo que **o agente** pôs é o
/// mesmo: o estado de agora é o da árvore.
pub(in crate::testes) fn handoff_formulario_a_duvida_com_edicao() -> Resultado {
    com_o_formulario(|a, _| {
        com_os_campos(a)?;
        // A edição é da Pessoa, no nome.
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let _ = b.estado(id)?;
        b.cair()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        a.digitar("nome", "depois")?;
        esperar_campo(a, "nome", &format!("{NOME}depois"))?;
        let desde_da_consulta = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c = DeB::aceitar(desde_da_consulta, "consulta", ENDPOINT_DE_LA)?;
        match c.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou a CONSULTA");
            }
        }
        c.mandar(&Continuar::Continuado { id })?;
        // A não manda o `SOLTO`: o fluxo acaba sem mais nada.
        c.fim_sem_mais()?;
        a.esperar_situacao("mudou aqui depois")?;
        a.continua(desde)?;
        // A edição do agente, no sobrenome, também muda o estado de agora.
        esperar_a_sessao_acabar()?;
        let desde2 = crate::log::total_emitidos();
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        b2.aceito(id2, &codigo2)?;
        let _ = b2.estado(id2)?;
        b2.cair()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        agir(a, "sobrenome", Acao::DefinirValor, Some("outro"))?;
        esperar_campo(a, "sobrenome", "outro")?;
        let desde_da_consulta2 = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c2 = DeB::aceitar(desde_da_consulta2, "consulta", ENDPOINT_DE_LA)?;
        match c2.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id2 => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou a CONSULTA do id novo");
            }
        }
        c2.mandar(&Continuar::Continuado { id: id2 })?;
        c2.fim_sem_mais()?;
        a.esperar_situacao("mudou aqui depois")?;
        a.continua(desde2)
    })
}

// ---------------------------------------------------------------------------
// HO41 — o estado que a árvore editou
// ---------------------------------------------------------------------------

/// O agente na árvore do formulário de A. Antes do handoff, o `set_value` põe
/// nos dois campos um texto com a marca de direção, a de largura zero e o
/// separador de linha: o campo é do agente e fica como veio, mas o estado que
/// viaja leva o texto como a janela o mostra, com `?` no lugar deles. Com a
/// edição congelada — depois do `ESTADO` — nem o `set_value` seguinte nem o
/// `cancel`, que esvazia o campo, mudam nada: nem o que B tem, nem o que A
/// guarda, divergem pela mão de um agente. (A mutação do estado velho — o
/// formulário mandar o que a Pessoa digitou, e não o que a árvore tem — é
/// morta aqui e no HO37.)
pub(in crate::testes) fn handoff_formulario_o_agente_na_janela() -> Resultado {
    com_o_formulario(|a, _| {
        let hostil = "a\u{202e}b\u{200b}c\u{2028}d";
        let outro = "e\u{200f}f";
        agir(a, "nome", Acao::DefinirValor, Some(hostil))?;
        agir(a, "sobrenome", Acao::DefinirValor, Some(outro))?;
        esperar_campo(a, "nome", hostil)?;
        esperar_campo(a, "sobrenome", outro)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let e = b.estado(id)?;
        estado_confere(
            &e,
            &estado_de("a?b?c?d", "e?f"),
            "o estado nao leva os campos como a janela os mostra",
        )?;
        // Congelada: o agente não muda os campos.
        a.esperar_situacao("continuando em par")?;
        for rotulo in ["nome", "sobrenome"] {
            let antes = a.valor(rotulo);
            agir(a, rotulo, Acao::DefinirValor, Some("intruso"))?;
            esperar_ms(400)?;
            if a.valor(rotulo) != antes {
                return Err("o agente mudou o campo com a edicao congelada");
            }
            // Nem o `cancel`, que esvazia o campo: congelado, ele fica.
            agir(a, rotulo, Acao::Cancelar, None)?;
            esperar_ms(400)?;
            if a.valor(rotulo) != antes {
                return Err("o agente esvaziou o campo com a edicao congelada");
            }
        }
        a.continua(desde)?;
        // E o que B tem continua o da fotografia: o `SOLTO` sai, e a conferência
        // do estado de agora com a fotografia não é o que decide aqui.
        b.mandar(&Continuar::Continuado { id })?;
        match b.receber()? {
            Some(Continuar::Solto { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o SOLTO");
            }
        }
        a.esperar_a_saida(desde, SAIDA_CONTINUADA_DO_FORMULARIO)
    })
}

// ---------------------------------------------------------------------------
// HO42 — o retomado, sem estado
// ---------------------------------------------------------------------------

/// O formulário lançado como a Pessoa, sem esperar a janela: o retomado pede o
/// estado **antes** de dizer `pronto`, e quem responde no lugar do acolhedor
/// precisa responder enquanto ele espera.
fn lancar_sem_esperar(autoridade: Autoridade) -> Result<u64, &'static str> {
    let caminho = format!("{}/formulario", crate::usuario::DIRETORIO_DOS_COMPILADOS);
    crate::usuario::lancar_como(Some(&caminho), autoridade)
}

/// Encerra o formulário e espera ele e a janela dele saírem da tela: o
/// próximo do caso não pode achar o canal nem a janela deste.
fn encerrar_e_esperar() -> Resultado {
    encerrar_na_malha(CANAL_DO_FORMULARIO, SAIDA_DO_FORMULARIO)?;
    esperar_no_par(
        || {
            crate::eventos::estado(CANAL_DO_FORMULARIO).is_none()
                && camada_de("Formulário").is_none()
        },
        TETO,
    )
    .map_err(|_| "o formulario encerrado continuou na tela")
}

/// Os dois campos da janela `camada` estão vazios.
fn vazio(camada: u32) -> Resultado {
    for rotulo in ["nome", "sobrenome"] {
        if !valor_de(camada, rotulo).unwrap_or_default().is_empty() {
            return Err("o formulario do retomado nao abriu vazio");
        }
    }
    Ok(())
}

/// O retomado: o formulário pede o estado ao acolhedor local **antes** da
/// janela. Sem acolhedor, abre vazio, como sempre; com o acolhedor de
/// verdade, que não tem estado — o aceite espera a DH-4 —, o `PEDIR` da
/// atividade `formulario` chega a ele, a resposta é `NADA`, e o formulário abre
/// vazio também, sem dizer `ASSUMI`.
pub(in crate::testes) fn handoff_formulario_o_retomado() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (autoridade, _, _) = bia_relacionada("dispositivo")?;
        // Sem acolhedor: abre vazio, como sempre.
        let desde = crate::log::total_emitidos();
        let (_p, _) = NaMalha::lancar("formulario", autoridade, "formulario: pronto")?;
        let camada = janela_titulada("Formulário", None)?;
        let r = vazio(camada).and_then(|()| {
            if ditas_na_malha(desde, "formulario: assumi").is_empty() {
                Ok(())
            } else {
                Err("o formulario assumiu sem estado")
            }
        });
        encerrar_e_esperar()?;
        r?;
        // Com o acolhedor de verdade, sem estado: `PEDIR` e `NADA`.
        let ac = Acolhedor::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let desde = crate::log::total_emitidos();
            let (_p, _) = NaMalha::lancar("formulario", autoridade, "formulario: pronto")?;
            let camada = janela_titulada("Formulário", None)?;
            let r = vazio(camada).and_then(|()| {
                // O acolhedor leu o `PEDIR` (tipo 21) — o formulário
                // perguntou — e o formulário não assumiu nada.
                let leu = ditas_na_malha(desde, "acolhedor: recebi ")
                    .iter()
                    .any(|l| l.contains(" tipo 21 "));
                if !leu {
                    return Err("o acolhedor nao recebeu o PEDIR do formulario");
                }
                if !ditas_na_malha(desde, "formulario: assumi").is_empty() {
                    return Err("o formulario assumiu sem estado");
                }
                Ok(())
            });
            encerrar_e_esperar()?;
            r
        })();
        let fim = ac.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// HO43 — o retomado com o TOMA
// ---------------------------------------------------------------------------

/// O retomado com um `TOMA` de verdade, como o HO36: o processo do
/// **acolhedor de verdade** tem o endpoint de `handoff.retomar` trocado por um
/// sem aviso — retirado e oferecido de novo pela suíte —, e a suíte responde
/// por esse endpoint no lugar do laço do acolhedor.
///
/// - Um programa da Pessoa que **não** é o acolhedor oferece `handoff.retomar`:
///   o formulário não o escolhe, e abre vazio.
/// - O `TOMA` com a direção e a largura zero: o formulário confere, **mostra** —
///   com `?` no lugar dos invisíveis — os **dois** campos, e só então diz
///   `ASSUMI`: quando o `ASSUMI` chega, a janela já mostra o estado — o
///   sobrenome também.
/// - O `TOMA` que não confere (um caractere de controle no sobrenome):
///   `NAO_ASSUMI`, e o formulário abre vazio.
/// - O `PEDIR` é o da atividade `formulario`.
pub(in crate::testes) fn handoff_formulario_o_retomado_com_o_toma() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (autoridade, _, _) = bia_relacionada("dispositivo")?;
        // Quem não é o acolhedor oferece `handoff.retomar`: nada chega a ele.
        let outro = Ponta::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let quem = outro.quem();
            let r = fs_pedir(
                quem,
                "fabric.offer",
                &format!(r#"{{"intent":"{RETOMAR}"}}"#),
            );
            let e = fs_texto(&r, "endpoint").ok_or_else(|| {
                crate::log_error!("teste", "{}", r);
                "o fluxos nao ofereceu handoff.retomar"
            })?;
            let desde = crate::log::total_emitidos();
            lancar_sem_esperar(autoridade)?;
            let mut aberto = false;
            let mut pronta = false;
            let mut ultimo = 0;
            let _ = esperar_no_par(
                || {
                    if aceitar_devagar(quem, &e, &mut ultimo).is_some() {
                        aberto = true;
                    }
                    pronta = !ditas_na_malha(desde, "formulario: pronto").is_empty();
                    aberto || pronta
                },
                TETO,
            );
            if aberto {
                return Err("o formulario pediu o estado a quem nao e o acolhedor");
            }
            dito_na_malha(desde, "formulario: pronto")?;
            // Depois de pronto, também nada espera no endpoint do `fluxos`.
            let tarde = fs_texto(&aceitar(quem, &e), "stream").is_some();
            let r = if tarde {
                Err("o formulario pediu o estado a quem nao e o acolhedor")
            } else if !ditas_na_malha(desde, "formulario: assumi").is_empty() {
                Err("o formulario assumiu sem acolhedor")
            } else {
                Ok(())
            };
            encerrar_e_esperar()?;
            r
        })();
        let fim = outro.encerrar();
        r?;
        fim?;
        // O acolhedor de verdade, com o endpoint do retomado trocado por um
        // sem aviso: quem aceita por ele é a suíte.
        let ac = Acolhedor::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let quem = ac.p.chamador();
            let w = fs_pedir(
                quem,
                "fabric.withdraw",
                &format!(r#"{{"endpoint":"{}"}}"#, ac.retomar),
            );
            if !fs_ok(&w) {
                crate::log_error!("teste", "{}", w);
                return Err("o endpoint do retomado nao saiu");
            }
            let r = fs_pedir(
                quem,
                "fabric.offer",
                &format!(r#"{{"intent":"{RETOMAR}"}}"#),
            );
            let e2 = fs_texto(&r, "endpoint").ok_or_else(|| {
                crate::log_error!("teste", "{}", r);
                "o acolhedor nao ofereceu de novo handoff.retomar"
            })?;
            if e2 == ac.retomar {
                return Err("a oferta nova devolveu o endpoint retirado");
            }
            // Responde um `TOMA` com `estado` a um formulário que acaba de
            // começar, e devolve a resposta dele e o instante do lançamento.
            let tomar = |estado: Vec<u8>| -> Result<(Retomar, u64), &'static str> {
                let desde = crate::log::total_emitidos();
                lancar_sem_esperar(autoridade)?;
                let mut id = None;
                let mut ultimo = 0;
                esperar_no_par(
                    || {
                        id = aceitar_devagar(quem, &e2, &mut ultimo);
                        id.is_some()
                    },
                    TETO,
                )
                .map_err(|_| "o formulario nao pediu o estado ao acolhedor")?;
                let id = id.ok_or("sem o fluxo do retomado")?;
                let mut leitor = Leitor::novo(MAIOR_CORPO);
                let mut proxima = || -> Result<Vec<u8>, &'static str> {
                    let mut achada = None;
                    esperar_no_par(
                        || {
                            if let Some((bytes, _)) = lidos(&ler(quem, &id, 4096)) {
                                leitor.juntar(&bytes);
                            }
                            if let Ok(Some(m)) = leitor.proximo() {
                                achada = Some(m);
                            }
                            achada.is_some()
                        },
                        TETO,
                    )
                    .map_err(|_| "o retomado nao mandou a mensagem esperada")?;
                    achada.ok_or("sem mensagem")
                };
                match Retomar::decodificar(&proxima()?) {
                    Ok(Retomar::Pedir {
                        atividade: Atividade::Formulario,
                    }) => {}
                    _ => return Err("o retomado nao mandou o PEDIR do formulario"),
                }
                let corpo = Retomar::Toma { estado }
                    .codificar()
                    .map_err(|_| "o TOMA nao se codifica")?;
                let q = quadro(&corpo).map_err(|_| "o TOMA nao se enquadra")?;
                if !fs_ok(&escrever(quem, &id, &q)) {
                    return Err("o TOMA nao saiu");
                }
                let resposta = Retomar::decodificar(&proxima()?)
                    .map_err(|_| "o retomado respondeu o que nao se le")?;
                let _ = sobre(quem, "stream.close", &id);
                Ok((resposta, desde))
            };
            // O estado com a direção e a largura zero, nos dois campos.
            let estado = estado_de("a\u{202e}b", "r\u{200b}s")
                .codificar()
                .map_err(|_| "o estado do caso nao se codifica")?;
            let (resposta, desde) = tomar(estado)?;
            let camada = janela_titulada("Formulário", None)?;
            // Sem esperar: o `ASSUMI` já chegou, e a janela já o mostrava.
            let mostrou = valor_de(camada, "nome").as_deref() == Some("a?b")
                && valor_de(camada, "sobrenome").as_deref() == Some("r?s");
            let r = match resposta {
                Retomar::Assumi if mostrou => dito_na_malha(desde, "formulario: assumi")
                    .map(|_| ())
                    .and_then(|()| {
                        // O retomado não diz no log o estado que recebeu — nem
                        // depois do `ASSUMI`, quando um gesto redesenha um
                        // campo: o `set_value` do agente no nome é o `agora`,
                        // que o formulário de A diz com os dois valores.
                        let desde_do_gesto = crate::log::total_emitidos();
                        agir_na(camada, "nome", Acao::DefinirValor, Some("z"))?;
                        dito_na_malha(desde_do_gesto, "formulario: agora")?;
                        sem_no_log(desde, "a?b", "o retomado disse no log o estado que recebeu")?;
                        sem_no_log(desde, "r?s", "o retomado disse no log o estado que recebeu")
                    }),
                Retomar::Assumi => {
                    crate::log_error!(
                        "teste",
                        "nome={:?} sobrenome={:?}",
                        valor_de(camada, "nome"),
                        valor_de(camada, "sobrenome")
                    );
                    Err("o retomado disse ASSUMI sem mostrar os dois campos como a janela mostra")
                }
                _ => Err("o retomado nao assumiu um estado que confere"),
            };
            encerrar_e_esperar()?;
            r?;
            // O estado que não confere: o sobrenome tem um caractere de
            // controle (o BEL).
            let ruim = alloc::vec![1, 0, b'a', 2, 0, b'b', 0x07];
            let (resposta, desde) = tomar(ruim)?;
            let camada = janela_titulada("Formulário", None)?;
            let r = match resposta {
                Retomar::NaoAssumi if vazio(camada).is_ok() => {
                    if ditas_na_malha(desde, "formulario: assumi").is_empty() {
                        Ok(())
                    } else {
                        Err("o formulario assumiu um estado que nao confere")
                    }
                }
                Retomar::NaoAssumi => Err("o formulario mostrou um estado que nao confere"),
                _ => Err("o retomado nao disse NAO_ASSUMI a um estado que nao confere"),
            };
            encerrar_e_esperar()?;
            r
        })();
        let fim = ac.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// HO44 — o retomado com o canal tomado
// ---------------------------------------------------------------------------

/// O canal do formulário é um nome fixo — o da suíte do toolkit —, e um nome
/// é do primeiro que o escuta, de qualquer principal, sem decisão
/// (`usuario::escutar`). Com o nome tomado — outro formulário no ar em B, o da
/// própria Pessoa ou o de qualquer outro —, o retomado que o acolhedor lança
/// ainda tem de subir e pedir o estado: senão o handoff do formulário para um
/// Duke com um formulário aberto acaba, sempre, no `RECUSADO` do prazo do
/// retomado. Aqui a suíte toma o nome; o formulário da Pessoa sobe com um canal
/// só dele (o do laço, `laco-<id>`), pede o estado ao acolhedor de verdade —
/// o `PEDIR` da atividade `formulario`, e o `NADA` — e abre vazio.
pub(in crate::testes) fn handoff_formulario_o_canal_tomado() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (autoridade, _, _) = bia_relacionada("dispositivo")?;
        let eu = crate::fios::id_atual();
        let tomado = crate::eventos::escutar_sem_teto(CANAL_DO_FORMULARIO.as_bytes(), eu)
            .map_err(|_| "a suite nao tomou o nome do canal do formulario")?;
        let r = (|| -> Resultado {
            let ac = Acolhedor::lancar(autoridade)?;
            let r = (|| -> Resultado {
                let desde = crate::log::total_emitidos();
                let (p, _) = NaMalha::lancar("formulario", autoridade, "formulario: pronto")?;
                let canal = format!("laco-{}", p.fio);
                if crate::eventos::estado(&canal).is_none() {
                    return Err("o formulario nao escuta o canal do laco dele");
                }
                let camada = janela_titulada("Formulário", None)?;
                let r = vazio(camada).and_then(|()| {
                    let leu = ditas_na_malha(desde, "acolhedor: recebi ")
                        .iter()
                        .any(|l| l.contains(" tipo 21 "));
                    if !leu {
                        return Err("o acolhedor nao recebeu o PEDIR do formulario");
                    }
                    Ok(())
                });
                let fim = encerrar_na_malha(&canal, SAIDA_DO_FORMULARIO).and_then(|()| {
                    esperar_no_par(|| camada_de("Formulário").is_none(), TETO)
                        .map_err(|_| "o formulario encerrado continuou na tela")
                });
                r.and(fim)
            })();
            let fim = ac.encerrar();
            r.and(fim)
        })();
        crate::eventos::largar(tomado, eu);
        r
    })
}

/// HO48 no formulário: a ação da árvore no "Continuar em" e no campo do nome
/// não começa o handoff, e o clique da Pessoa começa (a HO-A3, a (b)).
pub(in crate::testes) fn handoff_formulario_a_acao_da_arvore() -> Resultado {
    super::a_acao_da_arvore(FORMULARIO)
}
