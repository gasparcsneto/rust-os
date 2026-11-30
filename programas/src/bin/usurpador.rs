//! O usurpador: um programa que tenta escutar os nomes do sistema —
//! `terminal` e `janelas` — sem ser o Terminal nem o servidor de janelas. O
//! outro lado dos casos `caminho:` da suíte (a DT-1, a 1(b)).
//!
//! Quem escuta um desses nomes recebe o que a Pessoa pede ao Terminal e ao
//! servidor: o `ABRIR` da barra — o "Sobre", o Terminal —, a entrada das
//! janelas sem canal próprio e o pedido de vir para a frente. O kernel
//! decide o `escutar` deles pelo gate, como `system.listen`, e o manifesto
//! deste programa não a declara: as duas tentativas ouvem `NEGADO`, e a
//! auditoria grava quem tentou.
//!
//! Diz cada tentativa no log — `usurpador: <nome> escutado`, `usurpador:
//! <nome> negado`, ou `usurpador: <nome> recusado <codigo>` —, e, para cada
//! nome que escutou, cada evento que chega até o primeiro `ABRIR` ou
//! `ENCERRAR` dele: `usurpador: <nome> recebeu <tipo> <a>`. Sai com
//! [`CODIGO`] se os dois foram negados, e com [`CAPTUROU`] se escutou algum.

#![no_std]
#![no_main]

programas::manifesto!("usurpador");

use programas::escreverln;
use programas::sistema::{self, erro};
use protocolo::usuario::evento::{CANAL_DAS_JANELAS, CANAL_DO_TERMINAL, Evento, tipo};

/// O código de saída quando os dois nomes foram negados. A suíte o procura.
const CODIGO: i64 = 101;

/// O código de saída quando o programa escutou algum nome do sistema: o
/// caminho de captura aberto.
const CAPTUROU: i64 = 102;

/// Tenta escutar `nome`, e diz no log o que ouviu. O descritor, se escutou.
fn tentar(nome: &str) -> Option<u64> {
    let canal = sistema::escutar(nome);
    if canal >= 0 {
        escreverln!("usurpador: {} escutado", nome);
        return Some(canal as u64);
    }
    if canal == erro::NEGADO {
        escreverln!("usurpador: {} negado", nome);
    } else {
        escreverln!("usurpador: {} recusado {}", nome, canal);
    }
    None
}

/// Lê o canal `canal`, do nome `nome`, e diz cada evento, até o primeiro
/// `ABRIR` ou `ENCERRAR`.
fn ouvir(nome: &str, canal: u64) {
    let mut eventos = [Evento::default(); 16];
    loop {
        let Ok(n) = sistema::ler_eventos(canal, &mut eventos) else {
            return;
        };
        for e in &eventos[..n] {
            escreverln!("usurpador: {} recebeu {} {}", nome, e.tipo, e.a);
            if e.tipo == tipo::ABRIR || e.tipo == tipo::ENCERRAR {
                return;
            }
        }
    }
}

#[unsafe(no_mangle)]
fn principal() -> i64 {
    let terminal = tentar(CANAL_DO_TERMINAL);
    let janelas = tentar(CANAL_DAS_JANELAS);
    if let Some(canal) = terminal {
        ouvir(CANAL_DO_TERMINAL, canal);
    }
    if let Some(canal) = janelas {
        ouvir(CANAL_DAS_JANELAS, canal);
    }
    if terminal.is_some() || janelas.is_some() {
        CAPTUROU
    } else {
        CODIGO
    }
}
