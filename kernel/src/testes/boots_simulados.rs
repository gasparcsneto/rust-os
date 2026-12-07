//! Os boots simulados no PCR 23 (R13-I4, I4.0), só na suíte.
//!
//! O PCR 23 é o da aplicação: da localidade 0 ele se reinicia
//! (`TPM2_PCR_Reset`), e nenhum boot o usa. Reiniciado e estendido com os
//! eventos de um boot — o `ev(M)` e o `ev(C)` —, ele faz o papel do PCR 8 de
//! outro boot, e a suíte troca a medição dentro de um boot só, nas duas
//! arquiteturas, sem firmware. É o que os casos dos selos medidos usam.
//!
//! Nada disto existe fora da suíte (A14): o `Ancora::reiniciar_pcr` só se
//! compila com a feature `modo-teste` da âncora, que só a `modo-teste` do
//! kernel liga, e a seleção dos selos do boot é a constante
//! [`crate::selo::PCRS_DOS_SELOS`]. O `cargo xtask invariantes` confere os
//! dois.

use ancora::medida::{self, Medicao, Selecao};

use super::Resultado;

/// O PCR dos boots simulados: o 23.
pub const PCR_SIMULADO: u32 = 23;

/// A seleção da suíte: só o [`PCR_SIMULADO`].
pub fn selecao_simulada() -> Selecao {
    Selecao::nova(&[PCR_SIMULADO]).expect("o 23 e dos 24")
}

/// Um boot simulado: reinicia o [`PCR_SIMULADO`], estende cada evento de
/// `eventos`, na ordem, pelo `TPM2_PCR_Event` da âncora, e lê o PCR pela
/// leitura autenticada. Devolve a medição lida.
pub fn simular_boot(eventos: &[&[u8]]) -> Result<Medicao, ancora::Erro> {
    crate::persistencia::com_uma_ancora(|a, t| {
        a.reiniciar_pcr(t, PCR_SIMULADO, &mut crate::persistencia::Sorteio)?;
        for ev in eventos {
            a.registrar_evento_pcr(t, PCR_SIMULADO, ev, &mut crate::persistencia::Sorteio)?;
        }
        a.ler_pcrs(t, selecao_simulada(), &mut crate::persistencia::Sorteio)
    })
}

/// A medição que os `eventos` dão no [`PCR_SIMULADO`], calculada aqui.
pub fn prevista(eventos: &[&[u8]]) -> Medicao {
    let mut v = [0u8; 32];
    for ev in eventos {
        v = medida::estendido(&v, &medida::resumo_do_evento(ev));
    }
    Medicao::nova(selecao_simulada(), &[v]).expect("um valor para um PCR")
}

/// A seleção dos selos do boot é a constante {0, 2, 4, 7, 8}, sem o 23; e
/// o PCR 23 simula boots: reiniciado e estendido, ele tem o valor previsto,
/// um selo S1 preso a ele abre na medição dele, não abre noutra — outra
/// configuração, ou os eventos em outra ordem —, e abre de novo quando a
/// simulação volta à dele, no mesmo boot. Sem TPM, nada a simular.
pub fn o_pcr_23_simula_boots() -> Resultado {
    let s = crate::selo::selecao_dos_selos();
    if crate::selo::PCRS_DOS_SELOS != [0, 2, 4, 7, 8]
        || s.pcrs().ne([0u32, 2, 4, 7, 8])
        || s.contem(PCR_SIMULADO)
    {
        return Err("a selecao dos selos do boot nao e a {0, 2, 4, 7, 8}");
    }
    if !crate::tpm::presente() {
        return Ok(());
    }
    let a: [&[u8]; 2] = [b"Duke teste M_a", b"Duke teste C_a"];
    let b: [&[u8]; 2] = [b"Duke teste M_a", b"Duke teste C_b"];
    let trocada: [&[u8]; 2] = [b"Duke teste C_a", b"Duke teste M_a"];
    let mu_a = simular_boot(&a).map_err(|e| e.motivo())?;
    if mu_a != prevista(&a) {
        return Err("o PCR 23 simulado nao tem o valor previsto");
    }
    let segredo = [0x23u8; 32];
    let selado = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|an, c, t| {
        an.selar_medido(t, c, &mu_a, &segredo, &mut crate::persistencia::Sorteio)
    })
    .map_err(|e| e.motivo())?;
    let abrir = || {
        crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|an, c, t| {
            an.abrir_medido(t, c, &mu_a, &selado, &mut crate::persistencia::Sorteio)
                .map(|s| *s.como_bytes())
        })
    };
    if abrir().map_err(|e| e.motivo())? != segredo {
        return Err("o selo do PCR 23 abriu outro segredo");
    }
    for outra in [&b, &trocada] {
        let mu = simular_boot(outra).map_err(|e| e.motivo())?;
        if mu == mu_a || mu != prevista(outra) {
            return Err("a outra simulacao nao mudou o PCR 23 como previsto");
        }
        if abrir().is_ok() {
            return Err("o selo do PCR 23 abriu noutra medicao");
        }
    }
    if simular_boot(&a).map_err(|e| e.motivo())? != mu_a {
        return Err("a simulacao de volta nao deu a mesma medicao");
    }
    if abrir().map_err(|e| e.motivo())? != segredo {
        return Err("o selo do PCR 23 nao abriu de volta na medicao dele");
    }
    Ok(())
}
