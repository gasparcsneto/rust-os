//! O acolhedor da Pessoa: o programa dela, em B, que oferece a intenção do
//! handoff e pergunta se a atividade de A continua aqui.
//!
//! É o destino do R15-HANDOFF (`docs/HANDOFF.md`, "O destino: o acolhedor da
//! Pessoa"), com a DH-2(a): a Pessoa o lança em B, na sessão dela — no
//! Terminal, como qualquer programa dela —, e o kernel **não** o lança: nem
//! no boot, nem por pedido remoto. Sem ele no ar, a descoberta de A não acha
//! ninguém, e a atividade fica em A.
//!
//! - **Começar**: escuta o laço, oferece [`programas::handoff::CONTINUAR`] e
//!   [`programas::handoff::RETOMAR`], com o aviso, e diz `acolhedor: pronto
//!   <endpoint> <endpoint> <canal>`. Não abre janela: a janela é da
//!   pergunta, e some com ela.
//! - **A `OFERTA`** de A num fluxo de `handoff.continuar` — aceito pelo aviso
//!   `PEDIDO`, de um Duke de fora — é conferida (a versão, o id que não viu, a
//!   atividade da tabela, nenhum handoff em curso); então a janela pergunta:
//!   a atividade, o nome que o registro de B dá a A, o campo do código e as
//!   tentativas.
//!   Nenhum texto de A aparece.
//! - **Recusar** — o botão ou a caixa de fechar, pelo ponteiro — manda o
//!   `RECUSADO`; o prazo também.
//! - **O lançamento** do programa da atividade, o `handoff.retomar`, o
//!   `CONTINUADO` e a `CONSULTA` são da máquina de [`protocolo::handoff`] e
//!   do laço de [`programas::handoff`]; o caminho do programa é o da tabela
//!   fechada de lá, e nunca vem de uma mensagem.
//!
//! # O manifesto
//!
//! `fabric.offer` e `fabric.stream` — as duas intenções —, `fabric.accepted`,
//! `process.run` — o lançamento — e `time.read` — o relógio dos prazos (a HO-RELOGIO).
//! **Sem** `fabric.send` — não procura ninguém, nem manda entregas, e
//! descarta as que chegam ao endpoint —, **sem** `fabric.remote` — não abre
//! fluxo a outro Duke — e **sem** `system.listen` — não escuta nome do
//! sistema, e por isso não ganha o foco ao abrir (DT-1, 2(f)).
//!
//! O `fabric.accepted` é o da ponta que aceita (a HO-I1, a (a)): o gate o
//! decide sobre o dispositivo a cada leitura e a cada escrita do fluxo que
//! outro Duke abriu e que o acolhedor aceitou (`kernel/src/fluxo.rs`,
//! `dispositivo_do_pedido`), com o manifesto de quem lê: sem ele, a primeira
//! leitura da `OFERTA` é `DENY_PERMISSION`. Ele não abre nada: o
//! `stream.open` com `device` é `fabric.remote`, que o acolhedor não declara
//! — comprometido, ele não abre fluxo a outro Duke da Pessoa. Não é
//! política: não permite nada que o papel da Pessoa não permita.
//!
//! # O que espera a DH-4
//!
//! De onde vem o código que a Pessoa digita em B — [`codigo_do_aceite`] — é a
//! decisão DH-4 \[C\] do dono, e hoje a função não dá código nunca: **a
//! pergunta nunca se completa**, e a atividade fica em A. Nada aqui monta o
//! código das teclas, nem lê uma entrega local, nem pergunta no console; a
//! `TECLA` e a `ACAO` da janela são ignoradas.
//!
//! O fim pedido (`ENCERRAR` no canal) sai com [`programas::handoff::CODIGO`].

#![no_std]
#![no_main]

extern crate alloc;

programas::manifesto!(
    "acolhedor",
    "fabric.offer",
    "fabric.stream",
    "fabric.accepted",
    "process.run",
    "time.read"
);

use programas::escreverln;
use programas::handoff::Acolhedor;
use protocolo::handoff::Codigo;

/// De onde vem o código que a Pessoa digitou em B. **Espera a DH-4 \[C\]**
/// (`docs/HANDOFF.md`, "A decisão que espera"), que decide entre quatro
/// alternativas:
///
/// - (a) o código das teclas da janela do acolhedor;
/// - (b) uma entrega local de remetente nulo, digitada no console;
/// - (c) uma pergunta do kernel no console;
/// - (d) as duas primeiras juntas.
///
/// Hoje **não aceita nunca**: devolve `None` — "sem código" —, e a pergunta
/// fica sem resposta até a recusa da Pessoa, o prazo ou o fim do fluxo, e a
/// atividade fica em A. Falha fechada. É o único ponto do acolhedor que a
/// DH-4 muda; o protocolo, a origem, o retomado, os prazos e a regra da
/// dúvida são os mesmos em todas as alternativas.
fn codigo_do_aceite() -> Option<Codigo> {
    None
}

#[unsafe(no_mangle)]
fn principal() -> i64 {
    let mut a = match Acolhedor::novo() {
        Ok(a) => a,
        Err(codigo) => return codigo,
    };
    a.pronto();
    loop {
        let acontecimentos = match a.esperar() {
            Ok(v) => v,
            Err(e) => {
                let _ = escreverln!("acolhedor: o laco falhou: {}", e);
                return 6;
            }
        };
        for acontecimento in acontecimentos {
            if let Some(codigo) = a.acontecer(acontecimento) {
                return codigo;
            }
        }
        if a.perguntando()
            && let Some(codigo) = codigo_do_aceite()
        {
            a.digitou(codigo);
        }
    }
}
