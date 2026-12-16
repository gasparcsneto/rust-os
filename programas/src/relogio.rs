//! O temporizador do processo, do lado do programa: arma o prazo mais
//! próximo que lhe interessa e dorme no laço (HO-D1, `time.wake`).
//!
//! # O que é, daqui
//!
//! O laço do runtime ([`crate::laco`]) só acorda por evento. Um programa com
//! prazo — a pergunta de 60 s do acolhedor, os 90 s e os 40 s da origem do
//! handoff — pede ao kernel que o acorde quando o prazo vence: o kernel
//! publica no canal do laço um evento
//! [`Acontecimento::Relogio`](crate::laco::Acontecimento::Relogio), e o
//! programa lê o relógio e decide. **Um** temporizador por processo, de um
//! tiro: armar de novo troca o prazo de antes. O programa arma o mais
//! próximo, e rearma depois de cada passo.
//!
//! # O que não é
//!
//! Não é autoridade: o pedido é o `time.wake`, decidido pelo gate com o
//! manifesto do programa — `time.read`, a permissão do relógio — e o evento
//! só acorda. Cada ação depois dele é um pedido ao gate. Não é régua: a
//! resolução é a do tique do kernel, 10 ms, a do `system.uptime`.
//!
//! # Falha aberta
//!
//! Um programa que não consegue armar — o gate recusou, o teto do titular
//! chegou, a taxa do papel estourou — continua como era antes do
//! temporizador: acorda por evento, e o prazo vence no acordar seguinte.
//! O [`Despertador`] não guarda o armamento que falhou, e tenta de novo no
//! passo seguinte.
//!
//! # Como se usa
//!
//! ```ignore
//! use programas::relogio::Despertador;
//!
//! let mut despertador = Despertador::novo();
//! loop {
//!     // O prazo mais próximo, no relógio do `system.uptime`; `None` sem prazo.
//!     despertador.ate(&laco, maquina.proximo_prazo(), agora);
//!     for a in laco.esperar()? {
//!         if let Acontecimento::Relogio { geracao } = a {
//!             despertador.disparou(geracao);
//!         }
//!         /* … lê o relógio e deixa a máquina vencer o que passou … */
//!     }
//! }
//! ```

use crate::laco::Laco;
use crate::malha::Falha;
use crate::nativo;
use alloc::string::String;

/// O menor prazo que o programa arma, em milissegundos: o tique do kernel.
/// Um prazo que já passou arma este, e o laço acorda no tique seguinte.
pub const MENOR_ESPERA_MS: u64 = 10;

/// O maior prazo que o kernel aceita, em milissegundos: dez minutos.
pub const MAIOR_ESPERA_MS: u64 = 600_000;

/// Quantos milissegundos faltam de `agora` até `prazo`, no que o kernel
/// aceita: ao menos um tique, no máximo dez minutos.
pub fn ms_ate(prazo: u64, agora: u64) -> u64 {
    prazo
        .saturating_sub(agora)
        .clamp(MENOR_ESPERA_MS, MAIOR_ESPERA_MS)
}

/// O resultado de um `time.wake`, ou a recusa dele — a do gate, que vem como
/// erro do envelope, ou a do comando, que vem como `ok: false`.
fn resultado(r: &nativo::Resposta) -> Result<nativo::Json<'_>, Falha> {
    let texto = |j: nativo::Json<'_>, campo: &str| -> String {
        j.member(campo)
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_default()
    };
    match r.resultado() {
        Ok(res) if res.member("ok").and_then(|v| v.as_bool()) == Some(true) => Ok(res),
        Ok(res) => Err(Falha::Recusa {
            codigo: texto(res, "code"),
            motivo: texto(res, "error"),
        }),
        Err(recusa) => Err(Falha::Recusa {
            codigo: String::from(recusa.motivo.unwrap_or("ERROR")),
            motivo: String::from(recusa.mensagem),
        }),
    }
}

/// Arma o temporizador do processo para daqui a `ms` milissegundos, com o
/// evento no canal do `laco`. Troca o prazo de antes, se havia. Devolve a
/// geração do armamento — a que o evento leva —, ou a recusa: o gate sem
/// `time.read`, `DENY_QUOTA` no teto do titular, `INVALID_ARGUMENT` fora de
/// 1 a 600000 ms.
pub fn armar(laco: &Laco, ms: u64) -> Result<u64, Falha> {
    let r = nativo::pedir("time.wake", |w| {
        w.field_u64("ms", ms)?;
        w.field_u64("notify", laco.descritor())
    })
    .map_err(Falha::Chamada)?;
    let res = resultado(&r)?;
    res.member("generation")
        .and_then(|v| v.as_u64())
        .ok_or(Falha::Resposta)
}

/// Desarma o temporizador do processo, se havia.
pub fn desarmar() -> Result<(), Falha> {
    let r = nativo::pedir("time.wake", |w| w.field_bool("cancel", true)).map_err(Falha::Chamada)?;
    resultado(&r).map(|_| ())
}

/// O temporizador de um programa, e o prazo que ele guarda armado: arma
/// quando o prazo muda, não repete o que já está armado e desarma quando o
/// programa não tem prazo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Despertador {
    /// O prazo armado, e a geração do armamento.
    armado: Option<(u64, u64)>,
}

impl Despertador {
    /// Um despertador sem nada armado.
    pub const fn novo() -> Despertador {
        Despertador { armado: None }
    }

    /// O prazo que está armado, se há.
    pub fn armado_para(&self) -> Option<u64> {
        self.armado.map(|(prazo, _)| prazo)
    }

    /// Deixa o temporizador no `prazo` — no relógio do `system.uptime`, em
    /// milissegundos — que o programa tem agora, dado o relógio de `agora`:
    /// `None` desarma. O prazo que já está armado não se arma de novo. Uma
    /// falha não se guarda: o passo seguinte tenta outra vez, e enquanto
    /// isso o programa acorda só por evento, como antes.
    pub fn ate(&mut self, laco: &Laco, prazo: Option<u64>, agora: u64) {
        match prazo {
            None => {
                if self.armado.take().is_some() {
                    let _ = desarmar();
                }
            }
            Some(p) => {
                if self.armado_para() == Some(p) {
                    return;
                }
                self.armado = armar(laco, ms_ate(p, agora)).ok().map(|g| (p, g));
            }
        }
    }

    /// O evento `geracao` chegou: o armamento dele venceu. Um evento de um
    /// armamento mais velho — o que se trocou, e já estava na fila — não
    /// desarma o que vale.
    pub fn disparou(&mut self, geracao: u64) {
        if self.armado.is_some_and(|(_, g)| geracao >= g) {
            self.armado = None;
        }
    }
}

#[cfg(test)]
mod testes {
    // O runtime não tem testes no hospedeiro: o alvo é `none`. A conta do
    // prazo — o que a máquina de `protocolo::handoff` diz que vence quando —
    // é testada lá, e o temporizador inteiro roda na suíte (`temporizador:`).
}
