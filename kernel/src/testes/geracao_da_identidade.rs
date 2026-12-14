//! A geração com a identidade (R13-I4, I4.4): a morte de chave com o selo
//! medido ativo grava o S2 da identidade na geração seguinte, nas duas
//! cópias da área, antes do avanço do índice; a limpeza depois da
//! confirmação; e o passo R do boot, que refaz o que um corte deixou pela
//! metade — o desenho da R13-I4, §2.4.
//!
//! A identidade é a da suíte, a da imagem, com o selo ativado por
//! `selo::ativar_de_teste`: o índice é o do cofre da persistência da suíte,
//! a medição a de um boot simulado no PCR 23, e o conjunto vivo, essa
//! medição, no lugar da previsão do PCR 8 (que a fórmula pura confere). O
//! "boot" é a persistência fechada, a identidade aberta pelo selo e a
//! persistência aberta de novo — com o passo R. Os cortes são as falhas
//! provocadas em cada passo — a escrita de uma cópia, o incremento do
//! índice, a gravação da confirmação —; os cortes de energia de verdade
//! são da bancada.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use ancora::area::{self, Leitura, Tipo};
use ancora::medida::Medicao;

use super::Resultado;
use super::boots_simulados::{selecao_simulada, simular_boot};
use crate::autorizacao::Chamador;
use crate::pessoas::Console;
use crate::selo::{self, Onde};

/// Os eventos do boot simulado deste caso.
const BOOT_A: [&[u8]; 2] = [b"Duke geracao M_a", b"Duke geracao C_a"];

/// Os de outro boot simulado: outra versão, a mesma configuração.
const BOOT_B: [&[u8]; 2] = [b"Duke geracao M_b", b"Duke geracao C_a"];

/// O lugar dos selos da suíte com o índice do cofre da persistência.
fn onde() -> Onde {
    selo::onde_de_teste(selecao_simulada(), crate::persistencia::INDICE_DA_GERACAO)
}

/// O setor do começo da área do selo.
fn base_da_area() -> Result<u64, &'static str> {
    Ok(crate::persistencia::setores_do_estado_de_teste()? - diario::RESERVA_NO_FIM)
}

/// As duas cópias da área, cruas.
fn area_crua() -> Result<Vec<u8>, &'static str> {
    crate::persistencia::setores_crus_de_teste(base_da_area()?, 2 * area::SETORES_DA_COPIA as u64)
}

/// As gerações dos S2 de cada cópia, em ordem; uma cópia que não é válida
/// não tem nenhuma, e diz `None`.
fn geracoes() -> Result<[Option<Vec<u64>>; 2], &'static str> {
    let l = crate::persistencia::ler_a_area_da_identidade()?;
    let de = |c: &Leitura| match c {
        Leitura::Valida(a) => {
            let mut g: Vec<u64> = a
                .entradas()
                .filter(|e| e.tipo() == Tipo::S2)
                .map(|e| e.geracao())
                .collect();
            g.sort_unstable();
            Some(g)
        }
        _ => None,
    };
    Ok([de(&l[0]), de(&l[1])])
}

/// As duas cópias com os S2 de `gs`, cada uma.
fn as_duas_com(gs: &[u64]) -> Result<bool, &'static str> {
    let [a, b] = geracoes()?;
    Ok(a.as_deref() == Some(gs) && b.as_deref() == Some(gs))
}

/// A área é a que o conjunto vivo pede na geração `g`: as duas cópias
/// iguais, com a EK da persistência e a pública em uso, e só um S1 e um S2
/// de `g`.
fn a_area_e_a_de(g: u64) -> Resultado {
    let l = crate::persistencia::ler_a_area_da_identidade()?;
    let (Leitura::Valida(a), Leitura::Valida(b)) = (&l[0], &l[1]) else {
        return Err("uma copia da area nao e valida");
    };
    let tipos: Vec<(Tipo, u64)> = a.entradas().map(|e| (e.tipo(), e.geracao())).collect();
    if a != b
        || tipos != [(Tipo::S1, 0), (Tipo::S2, g)]
        || Some(a.publica) != crate::identidade::publica_do_duke()
        || Some(a.ek) != crate::persistencia::ek_fixada()
    {
        crate::log_error!("teste", "a area: {:?}, g {}", tipos, g);
        return Err("a area nao e a do conjunto vivo na geracao de agora");
    }
    Ok(())
}

/// A persistência fechada e aberta de novo, de volta à imagem, como o boot
/// a abre: com o passo R, sem abrir a identidade.
fn reabrir() {
    crate::persistencia::em_ordem(|| {
        crate::persistencia::fechar_de_teste();
        super::de_volta_a_imagem();
        crate::mensagens::como_na_imagem_de_teste();
        crate::persistencia::abrir();
    });
}

/// O boot: a persistência fechada, a identidade aberta pelo selo — com a
/// medição de agora no PCR 23 —, e a persistência aberta de novo, de volta
/// à imagem, como o boot a abre: com o passo R. Devolve a abertura do selo.
fn boot_de_teste() -> Result<selo::DeTeste, &'static str> {
    crate::persistencia::em_ordem(|| {
        crate::persistencia::fechar_de_teste();
        let aberta = selo::pelo_selo_de_teste(&onde(), Some(true)).map_err(|(m, d)| {
            crate::log_error!("teste", "o selo nao abriu: {} ({:?})", m, d);
            m
        });
        super::de_volta_a_imagem();
        crate::mensagens::como_na_imagem_de_teste();
        crate::persistencia::abrir();
        aberta
    })
}

/// A identidade abre pelo selo, e é a da suíte.
fn abre() -> Resultado {
    let a = boot_de_teste()?;
    if Some(a.publica) != crate::identidade::publica_do_duke() {
        return Err("o selo abriu outra identidade");
    }
    Ok(())
}

/// Desarma toda falha e todo gancho do caso.
fn desarmar() {
    crate::persistencia::falhar_a_escrita_da_area_de_teste(0);
    crate::persistencia::falhar_a_proxima_gravacao_de_teste(false);
    crate::persistencia::no_avanco_de_teste(None, None);
    crate::tpm::falhas::desarmar();
}

/// Roda `f` com o selo ativo — a medição do boot simulado e o conjunto vivo
/// só com ela —, depois de um boot de teste que faz a área pelo passo R. No
/// fim, sem o selo, outro boot, e a área do disco como era — também quando
/// `f` reprova.
fn com_o_selo_ativo(f: impl FnOnce() -> Resultado) -> Resultado {
    super::com_chaves(|| {
        super::com_o_registro_devolvido(|| {
            let antes = area_crua()?;
            // O controle de boot, que o A3 de um caso da (b1) da versão grava
            // para o estado de teste: devolvido como era no fim.
            let controle = crate::slots::controle_cru_de_teste().ok();
            let autoridade = crate::slots::guardar_a_autoridade_de_teste();
            let mu = simular_boot(&BOOT_A).map_err(|e| e.motivo())?;
            if selo::ativar_de_teste(Some((onde(), mu.clone(), alloc::vec![mu]))).is_some() {
                selo::ativar_de_teste(None);
                return Err("a suite ja tinha um selo ativo");
            }
            let r = (|| {
                // A primeira abertura com o selo: a área do disco não é a do
                // conjunto vivo, e o passo R a faz na geração de agora; e a
                // identidade abre por ela.
                reabrir();
                let g = crate::persistencia::geracao_da_selagem_de_teste()?;
                a_area_e_a_de(g)?;
                abre()?;
                f()
            })();
            desarmar();
            selo::ativar_de_teste(None);
            // Um caso que deixou o boot fora do conjunto vivo: a autoridade
            // da suíte de volta, e a próxima abertura é um boot comum.
            selo::sair_de_fora_de_teste();
            autoridade();
            reabrir();
            if let Some(c) = &controle {
                crate::slots::repor_o_controle_de_teste(c)?;
            }
            let n = area::TAM_COPIA;
            for copia in 0..2 {
                let b: &[u8; area::TAM_COPIA] = antes[copia * n..(copia + 1) * n]
                    .try_into()
                    .map_err(|_| "a copia nao tem 8 KiB")?;
                crate::persistencia::gravar_a_area_da_identidade(copia, b)?;
            }
            // A reprovação do caso vem antes da do fim, que ela pode causar.
            r?;
            if area_crua()? != antes {
                return Err("a area do selo nao voltou ao que era");
            }
            if crate::persistencia::estado() != crate::persistencia::Estado::Disponivel {
                return Err("a persistencia nao voltou disponivel");
            }
            Ok(())
        })
    })
}

/// Uma pessoa nova de nome `nome`, com uma sessão, e o texto dela.
fn pessoa(terminal: u16, nome: &str) -> Result<(crate::pessoas::IdSessao, String), &'static str> {
    let s = crate::pessoas::sessao_de_teste(Console::Terminal(terminal), nome, "operador");
    let dono = crate::pessoas::dona_da_sessao(s)
        .map(|d| d.texto())
        .ok_or("a sessao de teste nao tem dona")?;
    Ok((s, dono))
}

/// As duas chaves da pessoa da sessão `s`: a viva e a que vai morrer.
fn duas_chaves(s: crate::pessoas::IdSessao) -> Resultado {
    for chave in ["chave:bancada", "chave:bancada-2"] {
        if !super::fs_verdade(&super::criar_chave(Chamador::Pessoa(s), chave), "created") {
            return Err("uma chave do caso nao nasceu");
        }
    }
    Ok(())
}

/// A morte da `chave:bancada-2` da sessão `s`: a operação foi feita.
fn matar(s: crate::pessoas::IdSessao) -> Resultado {
    let r = super::chave_so(Chamador::Pessoa(s), "key.destroy", "chave:bancada-2");
    if !super::fs_verdade(&r, "destroyed") {
        crate::log_error!("teste", "{}", r);
        return Err("a chave nao foi destruida");
    }
    Ok(())
}

/// Se a chave `nome` da pessoa `dono` está viva.
fn viva(dono: &str, nome: &str) -> bool {
    crate::chaves::ler(dono, nome).is_ok_and(|v| v.estado == crate::chaves::Estado::Ativa)
}

/// Depois do boot: a viva da pessoa `dono` está, e a morta não voltou.
fn a_morta_ficou(dono: &str) -> Resultado {
    if !viva(dono, "bancada") {
        return Err("a viva nao voltou no boot");
    }
    if viva(dono, "bancada-2") {
        return Err("a morta voltou no boot");
    }
    Ok(())
}

/// Os detalhes dos registros do passo R que a auditoria tem agora, em
/// ordem. A abertura da persistência adota a cadeia do journal: as
/// sequências de antes dela não servem de marca, e a conta é pelo conteúdo.
fn do_passo_r() -> Vec<(u64, String)> {
    super::registros_depois(0, |e| {
        e.metodo == "system.identity" && e.detalhe.starts_with("o passo R")
    })
    .into_iter()
    .map(|(seq, e)| (seq, e.detalhe))
    .collect()
}

/// O índice no TPM e a geração do journal.
fn a_geracao_e(g: u64) -> Resultado {
    let tpm = crate::persistencia::geracao_no_tpm_de_teste()?;
    let journal = crate::persistencia::geracao_da_selagem_de_teste()?;
    if tpm != g || journal != g {
        crate::log_error!("teste", "tpm {}, journal {}, esperada {}", tpm, journal, g);
        return Err("a geracao nao e a esperada");
    }
    Ok(())
}

// O que o gancho de antes do avanço viu: as duas cópias com `k` e `k+1`, e
// o registro com a geração pendente já no journal.
static VIU_AS_DUAS: AtomicBool = AtomicBool::new(false);
static VIU_O_PENDENTE: AtomicBool = AtomicBool::new(false);
static K_DO_CASO: AtomicU64 = AtomicU64::new(0);

fn olhar_antes_do_avanco() {
    let k = K_DO_CASO.load(SeqCst);
    VIU_AS_DUAS.store(as_duas_com(&[k, k + 1]).unwrap_or(false), SeqCst);
    let seguinte = (k + 1).to_le_bytes();
    let pendente = super::registro_com_entrada(0, |c| {
        c.first().copied() == Some(&diario::estado::tipo::SELAGEM_PENDENTE.to_le_bytes()[..])
            && c.get(1).copied() == Some(&seguinte[..])
    });
    VIU_O_PENDENTE.store(matches!(pendente, Ok(Some(_))), SeqCst);
}

/// A ordem A1–A6 numa morte de chave com o selo ativo: logo antes do
/// avanço, o registro com a geração pendente está no journal (A1) e as duas
/// cópias têm o S2 de `k` e o de `k+1` (A2); depois, o índice e o journal
/// em `k+1`, e a área só com `k+1` (A6). O boot seguinte abre a identidade
/// pela geração nova, sem passo R, e uma cópia guardada de antes — com o S2
/// de `k` só — não abre mais.
pub fn a_morte_grava_a_area_antes_do_avanco() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (s, dono) = pessoa(251, "geracao-ordem")?;
        duas_chaves(s)?;
        let k = crate::persistencia::geracao_da_selagem_de_teste()?;
        let velha = area_crua()?;
        K_DO_CASO.store(k, SeqCst);
        VIU_AS_DUAS.store(false, SeqCst);
        VIU_O_PENDENTE.store(false, SeqCst);
        crate::persistencia::no_avanco_de_teste(Some(olhar_antes_do_avanco), None);
        let r = matar(s);
        crate::persistencia::no_avanco_de_teste(None, None);
        r?;
        if !VIU_O_PENDENTE.load(SeqCst) {
            return Err("antes do avanco, o registro com a geracao pendente nao estava no journal");
        }
        if !VIU_AS_DUAS.load(SeqCst) {
            return Err("antes do avanco, as duas copias nao tinham o S2 de k e o de k+1");
        }
        a_geracao_e(k + 1)?;
        a_area_e_a_de(k + 1)?;
        let antes = do_passo_r().pop().map(|(_, d)| d);
        abre()?;
        a_geracao_e(k + 1)?;
        a_area_e_a_de(k + 1)?;
        a_morta_ficou(&dono)?;
        if do_passo_r().pop().map(|(_, d)| d) != antes {
            return Err("o boot depois de uma morte inteira fez o passo R");
        }
        // A cópia de antes da morte, guardada por quem tem o disco: o S2 de
        // `k` morreu com o avanço.
        let n = area::TAM_COPIA;
        for copia in 0..2 {
            let b: &[u8; area::TAM_COPIA] = velha[copia * n..(copia + 1) * n]
                .try_into()
                .map_err(|_| "a copia nao tem 8 KiB")?;
            crate::persistencia::gravar_a_area_da_identidade(copia, b)?;
        }
        crate::persistencia::em_ordem(|| {
            crate::persistencia::fechar_de_teste();
            let r = selo::pelo_selo_de_teste(&onde(), Some(true));
            super::de_volta_a_imagem();
            crate::mensagens::como_na_imagem_de_teste();
            crate::persistencia::abrir();
            match r {
                Err(("nenhum selo da identidade confere", _)) => Ok(()),
                outro => {
                    crate::log_error!("teste", "{:?}", outro.map(|a| a.descartadas));
                    Err("a copia de antes da morte abriu a identidade")
                }
            }
        })?;
        // E o passo R a refaz pelo journal: abre de novo.
        a_area_e_a_de(k + 1)?;
        abre()
    })
}

fn armar_o_incremento_recusado() {
    crate::tpm::falhas::armar(
        super::NV_INCREMENT,
        crate::tpm::falhas::Falha::ComandoAdulterado,
        1,
    );
}

fn armar_o_incremento_sem_resposta() {
    crate::tpm::falhas::armar(
        super::NV_INCREMENT,
        crate::tpm::falhas::Falha::RespostaPerdida,
        1,
    );
}

fn armar_a_confirmacao_que_falha() {
    crate::persistencia::falhar_a_proxima_gravacao_de_teste(true);
}

/// Um corte da tabela: o nome, como armá-lo, o índice logo depois da morte
/// (`k` ou `k+1`), as gerações das duas cópias logo depois, e se a
/// persistência fica disponível.
struct Corte {
    nome: &'static str,
    escrita: u32,
    antes: Option<fn()>,
    depois: Option<fn()>,
    avancou: bool,
    copias: [&'static [u64]; 2],
    disponivel: bool,
}

/// A morte de chave com um corte em cada passo, do A1 ao A6 (o desenho da
/// R13-I4, §2.4, a tabela das quedas): logo depois, o índice e a área são
/// os da tabela, e a identidade abre — em `k` ou em `k+1`, o que casa com o
/// índice; no boot seguinte, o passo R completa o que faltou, e a área é a
/// de `k+1` só, com a morta morta e a viva aberta.
///
/// - entre o A1 e o A2: a escrita da cópia 0 falha — nenhuma cópia nova, e
///   o índice não anda;
/// - no meio do A2: a escrita da cópia 1 falha (A10) — nenhum avanço;
/// - entre o A2 e o A4: o incremento recusado — as duas cópias com `k+1`, e
///   o índice em `k`;
/// - no meio do A4: o TPM avança e a resposta se perde — a leitura decide;
/// - entre o A4 e o A5: a confirmação não grava;
/// - entre o A5 e o A6, e no meio do A6: a limpeza falha na cópia 0, ou na 1.
pub fn a_morte_com_um_corte_em_cada_passo() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    const K: &[u64] = &[0, 1];
    const K1: &[u64] = &[1];
    let cortes = [
        Corte {
            nome: "entre A1 e A2",
            escrita: 1,
            antes: None,
            depois: None,
            avancou: false,
            copias: [&[0], &[0]],
            disponivel: false,
        },
        Corte {
            nome: "no meio do A2",
            escrita: 2,
            antes: None,
            depois: None,
            avancou: false,
            copias: [K, &[0]],
            disponivel: false,
        },
        Corte {
            nome: "entre A2 e A4",
            escrita: 0,
            antes: Some(armar_o_incremento_recusado),
            depois: None,
            avancou: false,
            copias: [K, K],
            disponivel: false,
        },
        Corte {
            nome: "no meio do A4",
            escrita: 0,
            antes: Some(armar_o_incremento_sem_resposta),
            depois: None,
            avancou: true,
            copias: [K1, K1],
            disponivel: true,
        },
        Corte {
            nome: "entre A4 e A5",
            escrita: 0,
            antes: None,
            depois: Some(armar_a_confirmacao_que_falha),
            avancou: true,
            copias: [K, K],
            disponivel: false,
        },
        Corte {
            nome: "entre A5 e A6",
            escrita: 3,
            antes: None,
            depois: None,
            avancou: true,
            copias: [K, K],
            disponivel: true,
        },
        Corte {
            nome: "no meio do A6",
            escrita: 4,
            antes: None,
            depois: None,
            avancou: true,
            copias: [K1, K],
            disponivel: true,
        },
    ];
    com_o_selo_ativo(|| {
        for (i, c) in cortes.iter().enumerate() {
            let r = (|| {
                let (s, dono) = pessoa(252 + i as u16, &alloc::format!("geracao-corte-{i}"))?;
                duas_chaves(s)?;
                let k = crate::persistencia::geracao_da_selagem_de_teste()?;
                crate::persistencia::falhar_a_escrita_da_area_de_teste(c.escrita);
                crate::persistencia::no_avanco_de_teste(c.antes, c.depois);
                let morte = matar(s);
                desarmar();
                morte?;
                // Logo depois do corte.
                let esperado = if c.avancou { k + 1 } else { k };
                let tpm = crate::persistencia::geracao_no_tpm_de_teste()?;
                let [a, b] = geracoes()?;
                let rel = |gs: &[u64]| gs.iter().map(|x| k + x).collect::<Vec<u64>>();
                let disponivel =
                    crate::persistencia::estado() == crate::persistencia::Estado::Disponivel;
                if tpm != esperado
                    || a != Some(rel(c.copias[0]))
                    || b != Some(rel(c.copias[1]))
                    || disponivel != c.disponivel
                {
                    crate::log_error!(
                        "teste",
                        "k {}: tpm {}, copias {:?} {:?}, disponivel {}",
                        k,
                        tpm,
                        a,
                        b,
                        disponivel
                    );
                    return Err(
                        "depois do corte, o indice, a area ou a persistencia nao sao os da tabela",
                    );
                }
                // O boot seguinte: a identidade abre, o passo R completa, e
                // a área fica só com `k+1`.
                abre()?;
                a_geracao_e(k + 1)?;
                a_area_e_a_de(k + 1)?;
                a_morta_ficou(&dono)?;
                // E mais um: nada muda.
                abre()?;
                a_geracao_e(k + 1)?;
                a_area_e_a_de(k + 1)
            })();
            desarmar();
            if let Err(m) = r {
                crate::log_error!("teste", "o corte {}: {}", c.nome, m);
                return Err(m);
            }
        }
        Ok(())
    })
}

/// O passo R reconstrói a área antes de completar o avanço (o corte entre o
/// A1 e o A2), e a auditoria diz o que ele fez, como `system.identity`, no
/// registro do A5 — o de boot (A15): a área reconstruída nas gerações `k` e
/// `k+1`, e o avanço completado neste boot. Com a limpeza do boot falhando
/// depois do avanço, a área do passo R — com `k+1` nas duas cópias — basta
/// para abrir: o R que só limpasse depois do avanço deixaria o índice em
/// `k+1` sem nenhum S2 dele.
pub fn o_passo_r_reconstroi_e_vai_para_a_auditoria() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (s, dono) = pessoa(260, "geracao-passo-r")?;
        duas_chaves(s)?;
        let k = crate::persistencia::geracao_da_selagem_de_teste()?;
        // O corte entre o A1 e o A2: a área sem `k+1`.
        crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
        let morte = matar(s);
        desarmar();
        morte?;
        if !as_duas_com(&[k])? || crate::persistencia::geracao_no_tpm_de_teste()? != k {
            return Err("o corte entre A1 e A2 deixou a area ou o indice mexidos");
        }
        // O boot: o R grava as duas cópias (1 e 2), avança, e a limpeza (3)
        // falha.
        crate::persistencia::falhar_a_escrita_da_area_de_teste(3);
        let aberta = abre();
        desarmar();
        aberta?;
        a_geracao_e(k + 1)?;
        if !as_duas_com(&[k, k + 1])? {
            return Err("o passo R nao deixou as duas copias com k e k+1");
        }
        let do_r = do_passo_r();
        let detalhes: Vec<&str> = do_r
            .iter()
            .rev()
            .take(3)
            .rev()
            .map(|(_, d)| d.as_str())
            .collect();
        let reconstruida = alloc::format!(
            "o passo R: a area do selo reconstruida do journal nas geracoes {k} e {}",
            k + 1
        );
        let completado = alloc::format!(
            "o passo R: o avanco da geracao completado neste boot, de {k} a {}",
            k + 1
        );
        let falhou = "o passo R: a area do selo nao foi refeita — o proximo boot tenta de novo";
        if detalhes != [reconstruida.as_str(), completado.as_str(), falhou] {
            crate::log_error!("teste", "{:?}", detalhes);
            return Err("a auditoria do passo R nao diz o que ele fez");
        }
        // No registro do boot: a auditoria gravada passou deles.
        let ultimo = do_r.last().map_or(0, |(seq, _)| *seq);
        if crate::persistencia::auditoria_gravada() < ultimo {
            return Err("a auditoria do passo R nao foi no registro do boot");
        }
        // O boot seguinte limpa.
        abre()?;
        a_area_e_a_de(k + 1)?;
        a_morta_ficou(&dono)?;
        let limpa = alloc::format!(
            "o passo R: a area do selo reconstruida do journal na geracao {}",
            k + 1
        );
        if do_passo_r().last().map(|(_, d)| d.as_str()) != Some(limpa.as_str()) {
            return Err("a limpeza do passo R nao foi para a auditoria");
        }
        Ok(())
    })
}

/// A1 antes do A2: uma morte cujo registro não vai ao disco não deixa na
/// área nenhum S2 da geração seguinte — que o journal nunca fixou e que,
/// guardado, ressuscitaria um conjunto vivo que outra transição para a
/// mesma geração não tivesse.
pub fn o_registro_que_falha_nao_deixa_a_area_nova() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (s, dono) = pessoa(261, "geracao-a1")?;
        duas_chaves(s)?;
        let k = crate::persistencia::geracao_da_selagem_de_teste()?;
        let antes = area_crua()?;
        // Com a ordem das gravações na mão, para nenhum outro registro levar
        // a falha.
        crate::persistencia::em_ordem(|| {
            crate::persistencia::falhar_a_proxima_gravacao_de_teste(true);
            let _ = super::chave_so(Chamador::Pessoa(s), "key.destroy", "chave:bancada-2");
        });
        desarmar();
        if area_crua()? != antes {
            return Err("a area mudou sem o registro da morte no journal");
        }
        if crate::persistencia::geracao_no_tpm_de_teste()? != k {
            return Err("o indice andou sem o registro da morte no journal");
        }
        // O boot: nada pendente, a morte não aconteceu no journal.
        abre()?;
        a_geracao_e(k)?;
        a_area_e_a_de(k)?;
        if !viva(&dono, "bancada-2") {
            return Err("a chave cuja morte nao foi gravada sumiu no boot");
        }
        Ok(())
    })
}

// Os fios da concorrência.
static SESSOES: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static FEITAS: AtomicU64 = AtomicU64::new(0);
static FALHAS: AtomicU64 = AtomicU64::new(0);

fn sessao_do_fio(i: u64) -> crate::pessoas::IdSessao {
    crate::pessoas::IdSessao(SESSOES[i as usize].load(SeqCst).to_le_bytes())
}

extern "C" fn quem_destroi(i: u64) -> ! {
    let r = super::chave_so(
        Chamador::Pessoa(sessao_do_fio(i)),
        "key.destroy",
        "chave:bancada-2",
    );
    if super::fs_verdade(&r, "destroyed") {
        FEITAS.fetch_add(1, SeqCst);
    } else {
        crate::log_error!("teste", "fio {}: {}", i, r);
        FALHAS.fetch_add(1, SeqCst);
    }
    crate::fios::terminar()
}

extern "C" fn quem_anula(i: u64) -> ! {
    let dono = crate::pessoas::dona_da_sessao(sessao_do_fio(i)).map(|d| d.texto());
    let r = dono.ok_or("sem dona").and_then(|d| {
        let p = alloc::format!(r#"{{"owner":"{d}","key":"chave:bancada-2"}}"#);
        super::executar_admin_com(0, &super::ADMIN_DE_TESTE, "key.revoke", &p, &p)
    });
    match r {
        Ok(r) if r.contains(r#""executed":true"#) => {
            FEITAS.fetch_add(1, SeqCst);
        }
        outro => {
            crate::log_error!("teste", "fio {}: {:?}", i, outro);
            FALHAS.fetch_add(1, SeqCst);
        }
    }
    crate::fios::terminar()
}

/// A concorrência (§2.4, a ordem das travas): duas mortes ao mesmo tempo,
/// e uma morte com uma anulação pelo quórum (`key.revoke`). Cada uma é uma
/// transição inteira, A1–A6, com a ordem das gravações na mão: a geração
/// anda exatamente uma vez por morte, a área fica só com a última, e a
/// identidade abre nela.
pub fn duas_mortes_e_o_quorum_ao_mesmo_tempo() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        crate::identidade::registrar_administrador_de_teste(
            sigilo::publica_de(&super::ADMIN_DE_TESTE),
            "administrador",
        );
        let mut donos = Vec::new();
        for i in 0..3u64 {
            let (s, dono) = pessoa(262 + i as u16, &alloc::format!("geracao-fio-{i}"))?;
            duas_chaves(s)?;
            SESSOES[i as usize].store(u64::from_le_bytes(s.0), SeqCst);
            donos.push(dono);
        }
        let k = crate::persistencia::geracao_da_selagem_de_teste()?;
        FEITAS.store(0, SeqCst);
        FALHAS.store(0, SeqCst);
        crate::fios::criar("teste-geracao-morte-a", quem_destroi, 0)?;
        crate::fios::criar("teste-geracao-morte-b", quem_destroi, 1)?;
        crate::fios::criar("teste-geracao-quorum", quem_anula, 2)?;
        super::esperar_ate(|| FEITAS.load(SeqCst) + FALHAS.load(SeqCst) == 3, 60_000)
            .map_err(|_| "os tres fios nao acabaram")?;
        if FALHAS.load(SeqCst) != 0 {
            return Err("uma das mortes ao mesmo tempo falhou");
        }
        a_geracao_e(k + 3)?;
        a_area_e_a_de(k + 3)?;
        abre()?;
        a_geracao_e(k + 3)?;
        a_area_e_a_de(k + 3)?;
        for d in &donos {
            a_morta_ficou(d)?;
        }
        Ok(())
    })
}

/// O conjunto vivo e o gatilho (o desenho da R13-I4, §3.1 e §8.4), puros:
/// `L = {M_a, M_c?} × {C_a, C_c?}`; a confirmação, a volta e o cancelamento
/// encolhem `L`, e a armação de uma versão não; a área sela só
/// `(M_a, C_a)` nesta versão; o gatilho sai da transição do estado que o
/// registro grava, e não do tipo da entrada; e a previsão do PCR 8 é a
/// fórmula do nascimento.
pub fn o_conjunto_vivo_e_o_gatilho_puros() -> Resultado {
    use atualizacao::Slot;
    use atualizacao::estado::{Estado, Imagem};
    use selo::Membro;
    let img = |slot, g: u64, m: u8| {
        Imagem::nova(slot, g, [m; 32], "1.0").ok_or("a imagem de teste nao se monta")
    };
    let (ma, mc) = (img(Slot::A, 4, 0xA1)?, img(Slot::B, 5, 0xC1)?);
    let so_a = Estado::novo(ma, None).ok_or("o estado de teste")?;
    let com_c = Estado::novo(ma, Some(mc)).ok_or("o estado de teste")?;
    let confirmado = Estado::novo(mc, None).ok_or("o estado de teste")?;
    let conf = crate::slots::Configuracoes {
        ativa: [0xCA; 32],
        candidata: None,
        plataformas: crate::slots::Plataformas::DE_AGORA,
    };
    let membro = |v: u8| Membro {
        versao: [v; 32],
        configuracao: [0xCA; 32],
    };
    let l = |e: &Estado| selo::conjunto_vivo(Some(e), Some(&conf));
    if l(&com_c) != [membro(0xA1), membro(0xC1)] || l(&so_a) != [membro(0xA1)] {
        return Err("o conjunto vivo nao e {M_a, M_c} x {C_a}");
    }
    let com_cc = crate::slots::Configuracoes {
        ativa: [0xCA; 32],
        candidata: Some([0xCC; 32]),
        plataformas: crate::slots::Plataformas::DE_AGORA,
    };
    if selo::conjunto_vivo(Some(&so_a), Some(&com_cc)).len() != 2
        || selo::conjunto_vivo(Some(&com_c), Some(&com_cc)).len() != 4
    {
        return Err("o conjunto vivo nao leva o C_c");
    }
    // Encolher avança; crescer não.
    let casos = [
        (&so_a, &com_c, false, "a armacao"),
        (&com_c, &so_a, true, "o cancelamento ou a volta"),
        (&com_c, &confirmado, true, "a confirmacao"),
        (&so_a, &so_a, false, "o mesmo estado"),
    ];
    for (antes, depois, encolhe, qual) in casos {
        if selo::encolhe(&l(antes), &l(depois)) != encolhe {
            crate::log_error!("teste", "{}", qual);
            return Err("o encolhimento do conjunto vivo nao e o da transicao");
        }
    }
    // A (b1) da versão (a I5.1) e a da configuração (a I5.2): a área sela
    // o produto inteiro, a ativa e a candidata em cada configuração
    // aprovada.
    let par = |v: u8, c: u8| Membro {
        versao: [v; 32],
        configuracao: [c; 32],
    };
    if selo::selados(Some(&com_c), Some(&com_cc))
        != [
            par(0xA1, 0xCA),
            par(0xA1, 0xCC),
            par(0xC1, 0xCA),
            par(0xC1, 0xCC),
        ]
        || selo::selados(Some(&so_a), Some(&com_cc)) != [par(0xA1, 0xCA), par(0xA1, 0xCC)]
    {
        return Err("a area nao sela o produto {M_a, M_c} x {C_a, C_c}");
    }
    // O crescimento: armar uma versão ou uma configuração faz a área
    // selar a candidata; cancelar, não. A configuração que sai encolhe.
    let so_conf = selo::conjunto_vivo(Some(&so_a), Some(&conf));
    let com_conf = selo::conjunto_vivo(Some(&so_a), Some(&com_cc));
    let confirmada = crate::slots::Configuracoes {
        ativa: [0xCC; 32],
        candidata: None,
        plataformas: crate::slots::Plataformas::DE_AGORA,
    };
    if !selo::cresce(&l(&so_a), &l(&com_c))
        || selo::cresce(&l(&com_c), &l(&so_a))
        || selo::cresce(&l(&so_a), &l(&so_a))
        || !selo::cresce(&so_conf, &com_conf)
        || selo::cresce(&com_conf, &so_conf)
        || !selo::encolhe(&com_conf, &so_conf)
        || !selo::encolhe(
            &com_conf,
            &selo::conjunto_vivo(Some(&so_a), Some(&confirmada)),
        )
    {
        return Err(
            "o crescimento da area nao e o da armacao de uma versao ou de uma configuracao",
        );
    }
    // A dimensão do boot fora do conjunto vivo: a versão do boot que saiu
    // reinicia; a que ficou — a configuração saiu —, ou fora de um slot, não.
    let fora = |v: Option<u8>, e: &Estado| selo::dimensao_de(v.map(|v| [v; 32]), None, &l(e));
    if fora(Some(0xC1), &so_a) != selo::Dimensao::Versao
        || fora(Some(0xA1), &so_a) != selo::Dimensao::Outra
        || fora(None, &so_a) != selo::Dimensao::Outra
        || fora(Some(0xA1), &confirmado) != selo::Dimensao::Versao
    {
        return Err("a dimensao do boot fora do conjunto vivo nao e a da versao do boot");
    }
    // A dimensão da configuração (a I5.2): a versão do boot ficou, e a
    // configuração medida não está com ela em `L₁` — a raiz é a que saiu.
    let na = |v: u8, c: [u8; 32], e: &Estado| selo::dimensao_de(Some([v; 32]), Some(c), &l(e));
    if na(0xA1, [0xEE; 32], &so_a) != selo::Dimensao::Configuracao
        || na(0xC1, [0xEE; 32], &so_a) != selo::Dimensao::Versao
        || na(0xA1, [0xCA; 32], &so_a) != selo::Dimensao::Outra
    {
        return Err("a dimensao da configuracao nao e a da raiz que saiu");
    }
    // O que volta além da raiz, no boot seguinte a um `cancel` sob a `C_c`:
    // o PCR 4 ou o PCR 7 deste boot que não é o que o journal guarda para a
    // configuração que ficou. Sem o guardado, ou sem o medido, nada.
    let guardada = crate::slots::Plataforma {
        pcr4: Some([0x44; 32]),
        pcr7: Some([0x77; 32]),
    };
    let volta = |p: &crate::slots::Plataforma, m4: Option<u8>, m7: Option<u8>| {
        selo::a_voltar(p, m4.map(|b| [b; 32]), m7.map(|b| [b; 32]))
    };
    let nada = selo::AVoltar::default();
    let so_4 = selo::AVoltar {
        iniciador: true,
        variaveis: false,
    };
    let so_7 = selo::AVoltar {
        iniciador: false,
        variaveis: true,
    };
    if volta(&guardada, Some(0x44), Some(0x77)) != nada
        || volta(&guardada, Some(0x45), Some(0x77)) != so_4
        || volta(&guardada, Some(0x44), Some(0x78)) != so_7
        || volta(&guardada, Some(0x45), Some(0x78))
            != (selo::AVoltar {
                iniciador: true,
                variaveis: true,
            })
        || volta(&guardada, None, None) != nada
        || volta(&crate::slots::Plataforma::DE_AGORA, Some(0x45), Some(0x78)) != nada
    {
        return Err("o que volta alem da raiz nao e o PCR 4 e o PCR 7 que diferem do guardado");
    }
    if !selo::texto_a_voltar(nada).is_empty()
        || !selo::texto_a_voltar(so_4).contains("iniciador")
        || selo::texto_a_voltar(so_4).contains("Secure Boot")
        || !selo::texto_a_voltar(so_7).contains("Secure Boot")
        || selo::texto_a_voltar(so_7).contains("iniciador")
    {
        return Err("o texto do que volta nao diz o que volta");
    }
    // Pela medição: o PCR 4 e o PCR 7 dela, e não outros; sem as
    // configurações do journal, ou sem a medição, nada.
    let medicao = |v4: u8, v7: u8| {
        ancora::medida::Medicao::nova(
            ancora::medida::Selecao::nova(&[4, 7, 8]).expect("o 4, o 7 e o 8"),
            &[[v4; 32], [v7; 32], [0x88; 32]],
        )
        .expect("tres valores")
    };
    let conf = crate::slots::Configuracoes {
        ativa: CONF,
        candidata: None,
        plataformas: crate::slots::Plataformas {
            ativa: guardada,
            candidata: crate::slots::Plataforma::DE_AGORA,
        },
    };
    if selo::o_que_volta(Some(&conf), Some(&medicao(0x44, 0x78))) != so_7
        || selo::o_que_volta(Some(&conf), Some(&medicao(0x45, 0x77))) != so_4
        || selo::o_que_volta(Some(&conf), Some(&medicao(0x44, 0x77))) != nada
        || selo::o_que_volta(None, Some(&medicao(0x45, 0x78))) != nada
        || selo::o_que_volta(Some(&conf), None) != nada
        || selo::o_que_volta(
            Some(&conf),
            Some(&super::boots_simulados::prevista(&[b"x"])),
        ) != nada
    {
        return Err("o que volta nao sai do PCR 4 e do PCR 7 da medicao deste boot");
    }
    // A condição da C-CANCEL7, pura: só num boot sob a candidata, e só
    // quando ela muda o PCR 7 — não o 4, não a raiz.
    let plataformas = |p4c: u8, p7c: u8| crate::slots::Plataformas {
        ativa: guardada,
        candidata: crate::slots::Plataforma {
            pcr4: Some([p4c; 32]),
            pcr7: Some([p7c; 32]),
        },
    };
    let recusa = crate::configuracao_nova::cancelar_recusa_pelo_pcr7;
    if !recusa(true, &plataformas(0x44, 0x78))
        || recusa(false, &plataformas(0x44, 0x78))
        || recusa(true, &plataformas(0x45, 0x77))
        || recusa(true, &plataformas(0x44, 0x77))
        || recusa(true, &crate::slots::Plataformas::DE_AGORA)
    {
        return Err("a condicao da C-CANCEL7 nao e o PCR 7 da candidata num boot sob ela");
    }
    // O gatilho pelas entradas do registro: o estado que ele grava contra o
    // conjunto de antes, e não o tipo da entrada.
    let entrada = |e: &Estado| {
        let (a, c) = crate::slots::campos(e);
        crate::persistencia::entrada_de_teste(
            diario::estado::tipo::ATUALIZACAO_ESTADO,
            &[&a, &c, b"teste", &[0xCA; 32]],
        )
    };
    let gatilho = |antes: &Estado, depois: &Estado| {
        crate::persistencia::encolhe_de_teste(&[entrada(depois)], &l(antes))
    };
    if gatilho(&so_a, &com_c)? || !gatilho(&com_c, &so_a)? || !gatilho(&com_c, &confirmado)? {
        return Err("o gatilho nao sai da transicao do estado no registro");
    }
    if crate::persistencia::encolhe_de_teste(&[], &l(&com_c))? {
        return Err("um registro sem estado da atualizacao encolheu o conjunto vivo");
    }
    // A previsão: a medição do firmware, e o PCR 8 da fórmula do
    // nascimento, que a conferência dela aceita.
    let selecao = selo::selecao_dos_selos();
    let mut agora = Medicao::nova(selecao, &[[0x11; 32]; 5]).ok_or("a medicao de teste")?;
    agora.definir(8, &[0x99; 32]);
    let m = membro(0xA1);
    let prevista = selo::prever(&m, &agora, None)?;
    let ev_m = crate::registro_tcg::evento_do_manifesto(&m.versao);
    let ev_c = crate::configuracao::evento_de(&m.configuracao);
    crate::boot_medido::pcr8_pela_formula(&prevista, Some(&ev_m), Some(&ev_c))?;
    for pcr in [0, 2, 4, 7] {
        if prevista.valor(pcr) != agora.valor(pcr) {
            return Err("a previsao mudou um PCR do firmware");
        }
    }
    if selo::prever(&membro(0xC1), &agora, None)? == prevista {
        return Err("outra versao deu a mesma previsao");
    }
    Ok(())
}

/// O passo R que não grava as duas cópias não avança (A10, no boot): com a
/// morte cortada entre o A1 e o A2, o boot seguinte reconstrói a área e a
/// escrita da cópia 1 falha — o índice fica em `k`, a persistência
/// indisponível neste boot, a cópia 0 com `k` e `k+1` e a 1 com `k` só; o
/// boot depois dele completa o avanço. O R que avançasse sem as duas cópias
/// deixaria o índice em `k+1` com uma cópia só que o abre.
pub fn o_passo_r_que_nao_grava_nao_avanca() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (s, dono) = pessoa(266, "geracao-r-a10")?;
        duas_chaves(s)?;
        let k = crate::persistencia::geracao_da_selagem_de_teste()?;
        // O corte entre o A1 e o A2: nenhuma cópia nova, o índice em `k`.
        crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
        let morte = matar(s);
        desarmar();
        morte?;
        if !as_duas_com(&[k])? || crate::persistencia::geracao_no_tpm_de_teste()? != k {
            return Err("o corte entre A1 e A2 deixou a area ou o indice mexidos");
        }
        // O boot: o R grava a cópia 0, e a escrita da 1 falha.
        crate::persistencia::falhar_a_escrita_da_area_de_teste(2);
        let aberta = abre();
        desarmar();
        aberta?;
        let [a, b] = geracoes()?;
        let tpm = crate::persistencia::geracao_no_tpm_de_teste()?;
        let disponivel = crate::persistencia::estado() == crate::persistencia::Estado::Disponivel;
        if tpm != k || disponivel || a != Some(alloc::vec![k, k + 1]) || b != Some(alloc::vec![k]) {
            crate::log_error!(
                "teste",
                "k {}: tpm {}, copias {:?} {:?}, disponivel {}",
                k,
                tpm,
                a,
                b,
                disponivel
            );
            return Err(
                "o passo R sem as duas copias avancou, ou deixou a persistencia disponivel",
            );
        }
        // O boot seguinte completa.
        abre()?;
        a_geracao_e(k + 1)?;
        a_area_e_a_de(k + 1)?;
        a_morta_ficou(&dono)
    })
}

/// O boot fora do conjunto vivo (A4 (d)): a medição deste boot não é
/// nenhuma das que o journal aprova, e a área do disco abriu por ela. O
/// passo R sela a área só para o conjunto vivo — nunca para a medição do
/// boot —, e o diz na auditoria; a identidade não abre mais na medição
/// deste boot, e abre na do conjunto vivo. O R que selasse para a medição
/// do boot manteria viva uma medição que o journal não aprova.
pub fn o_boot_fora_do_conjunto_vivo() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        use ancora::estagios::{politica_s1, politica_s2};
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let g = crate::persistencia::geracao_da_selagem_de_teste()?;
        let r = (|| {
            // Este boot mediu `μ_a`, e o conjunto vivo é só `μ_b`.
            selo::ativar_de_teste(Some((onde(), mu_a.clone(), alloc::vec![mu_b.clone()])));
            reabrir();
            // A I5.1: fora do conjunto vivo, o boot não sobe — a persistência
            // fica fora, distinta do journal recusado.
            if crate::persistencia::estado()
                != crate::persistencia::Estado::Indisponivel(selo::FORA_DO_CONJUNTO_VIVO)
                || selo::fora().is_none()
            {
                return Err("o boot fora do conjunto vivo deixou a persistencia no ar");
            }
            let do_r = do_passo_r();
            let ultimos: Vec<&str> = do_r
                .iter()
                .rev()
                .take(2)
                .rev()
                .map(|(_, d)| d.as_str())
                .collect();
            let reconstruida =
                alloc::format!("o passo R: a area do selo reconstruida do journal na geracao {g}");
            if ultimos
                != [
                    "o passo R: a medicao deste boot fora do conjunto vivo",
                    reconstruida.as_str(),
                ]
            {
                crate::log_error!("teste", "{:?}", ultimos);
                return Err("o boot fora do conjunto vivo nao foi para a auditoria do passo R");
            }
            // A área: só o S1 e o S2 de `μ_b`, nas duas cópias.
            let l = crate::persistencia::ler_a_area_da_identidade()?;
            let (Leitura::Valida(a), Leitura::Valida(b)) = (&l[0], &l[1]) else {
                return Err("uma copia da area nao e valida");
            };
            let indice = crate::persistencia::INDICE_DA_GERACAO;
            let esperadas = [
                (Tipo::S1, politica_s1(&mu_b).map_err(|e| e.motivo())?),
                (
                    Tipo::S2,
                    politica_s2(&mu_b, indice, g).map_err(|e| e.motivo())?,
                ),
            ];
            let achadas: Vec<(Tipo, [u8; 32])> = a
                .entradas()
                .map(|e| (e.tipo(), *e.selado().politica()))
                .collect();
            if a != b || achadas != esperadas {
                return Err(
                    "o passo R selou a area para a medicao do boot, e nao so para o conjunto vivo",
                );
            }
            // A medição deste boot não abre mais; a do conjunto vivo abre.
            let fora = crate::persistencia::em_ordem(|| {
                crate::persistencia::fechar_de_teste();
                let r = selo::pelo_selo_de_teste(&onde(), Some(true));
                super::de_volta_a_imagem();
                crate::mensagens::como_na_imagem_de_teste();
                crate::persistencia::abrir();
                r
            });
            match fora {
                Err(("a versao ou a configuracao nao sao as aprovadas para este selo", _)) => {}
                outro => {
                    crate::log_error!("teste", "{:?}", outro.map(|a| a.descartadas));
                    return Err("a medicao fora do conjunto vivo ainda abre a identidade");
                }
            }
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_b.clone()])));
            abre()?;
            a_area_e_a_de(g)
        })();
        // De volta ao boot do caso.
        selo::ativar_de_teste(Some((onde(), mu_a.clone(), alloc::vec![mu_a])));
        let volta = simular_boot(&BOOT_A).map_err(|e| e.motivo());
        r.and(volta.map(|_| ()))
    })
}

/// O gatilho pela transição, pelo caminho do registro (§8.4): com o estado
/// da atualização em memória — o do journal — com uma candidata, o registro
/// que grava o estado sem ela começa um avanço (o A1, em
/// `persistencia::selar_para_a_proxima`), e o que grava o mesmo estado, ou
/// nenhum, não. A conta pura (`selo::encolhe`) não basta: é a ligação dela
/// ao registro que avança. E o A2 sela para o conjunto vivo **depois** do
/// registro (`L₁`, §2.4), e não para o da memória, que só vira o novo
/// depois da gravação: na confirmação, a área é a da versão nova.
pub fn o_gatilho_pelo_registro() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    use atualizacao::Slot;
    use atualizacao::estado::{Estado, Imagem};
    let img = |slot, g: u64, m: u8| {
        Imagem::nova(slot, g, [m; 32], "1.0").ok_or("a imagem de teste nao se monta")
    };
    let (ma, mc) = (img(Slot::A, 4, 0xA1)?, img(Slot::B, 5, 0xC1)?);
    let so_a = Estado::novo(ma, None).ok_or("o estado de teste")?;
    let com_c = Estado::novo(ma, Some(mc)).ok_or("o estado de teste")?;
    let conf = crate::slots::Configuracoes {
        ativa: [0xCA; 32],
        candidata: None,
        plataformas: crate::slots::Plataformas::DE_AGORA,
    };
    let entrada = |e: &Estado| {
        let (a, c) = crate::slots::campos(e);
        crate::persistencia::entrada_de_teste(
            diario::estado::tipo::ATUALIZACAO_ESTADO,
            &[&a, &c, b"teste", &[0xCA; 32]],
        )
    };
    let confirmado = Estado::novo(mc, None).ok_or("o estado de teste")?;
    let membro = |v: u8| selo::Membro {
        versao: [v; 32],
        configuracao: [0xCA; 32],
    };
    let antes = crate::slots::trocar_o_estado_de_teste(Some(com_c), Some(conf));
    let r = (|| {
        let k = crate::persistencia::geracao_da_selagem_de_teste()?;
        for (entradas, vivos, qual) in [
            (
                alloc::vec![entrada(&so_a)],
                Some(alloc::vec![membro(0xA1)]),
                "o cancelamento",
            ),
            (
                alloc::vec![entrada(&confirmado)],
                Some(alloc::vec![membro(0xC1)]),
                "a confirmacao",
            ),
            (alloc::vec![entrada(&com_c)], None, "o mesmo estado"),
            (Vec::new(), None, "sem estado"),
        ] {
            let r = crate::persistencia::comeca_um_avanco_de_teste(&entradas)?;
            if r != vivos {
                crate::log_error!("teste", "{}: {:?}", qual, r);
                return Err(
                    "o registro nao comeca o avanco pela transicao do estado, ou o A2 nao sela para o L1",
                );
            }
        }
        if crate::persistencia::geracao_da_selagem_de_teste()? != k {
            return Err("o avanco de teste mudou a geracao");
        }
        Ok(())
    })();
    crate::slots::trocar_o_estado_de_teste(antes.0, antes.1);
    r
}

// ---------------------------------------------------------------------------
// A (b1) da versão (a I5.1)
// ---------------------------------------------------------------------------
//
// A instalação de uma versão faz a área selar a candidata na geração de
// agora (G1–G3); a confirmação, a volta e o cancelamento encolhem o
// conjunto vivo e avançam a geração com o controle de boot gravado antes do
// índice (A1–A6, o A3 com a vez do slot tomada antes da ordem); e o boot
// fora do conjunto vivo completa o avanço sem abrir as sementes (A4 (b) e
// (c)). O estado da atualização é de teste — a ativa no slot A, a candidata
// no B —, e o conjunto vivo, o da suíte no lugar da previsão.

use atualizacao::Slot;
use atualizacao::controle::Controle;
use atualizacao::estado::{Estado, Imagem};

/// O `C_a` dos casos da (b1) da versão.
const CONF: [u8; 32] = [0xCA; 32];

/// Os três estados dos casos: só a ativa (`M_a`, no slot A), a ativa com a
/// candidata (`M_c`, no B), e a candidata confirmada.
fn os_estados() -> Result<(Estado, Estado, Estado), &'static str> {
    let img = |slot, g: u64, m: u8| {
        Imagem::nova(slot, g, [m; 32], "1.0").ok_or("a imagem de teste nao se monta")
    };
    let (ma, mc) = (img(Slot::A, 4, 0xA1)?, img(Slot::B, 5, 0xC1)?);
    Ok((
        Estado::novo(ma, None).ok_or("o estado de teste")?,
        Estado::novo(ma, Some(mc)).ok_or("o estado de teste")?,
        Estado::novo(mc, None).ok_or("o estado de teste")?,
    ))
}

/// A entrada do estado da atualização `e`, com o `C_a` dos casos.
fn entrada_do_estado(e: &Estado) -> Vec<u8> {
    let (a, c) = crate::slots::campos(e);
    crate::persistencia::entrada_de_teste(
        diario::estado::tipo::ATUALIZACAO_ESTADO,
        &[&a, &c, b"teste", &CONF],
    )
}

/// Roda `f` com `estado` — e o `C_a` dos casos — no lugar do estado da
/// atualização em memória, o do journal. No fim, o journal de volta ao
/// estado de antes, se ele tinha um — um registro, com a vez do slot, como
/// o cancelamento —, e a memória como era.
fn com_o_estado(estado: Estado, f: impl FnOnce() -> Resultado) -> Resultado {
    let conf = crate::slots::Configuracoes {
        ativa: CONF,
        candidata: None,
        plataformas: crate::slots::Plataformas::DE_AGORA,
    };
    let antes = crate::slots::trocar_o_estado_de_teste(Some(estado), Some(conf));
    let r = f();
    desarmar();
    selo::sair_de_fora_de_teste();
    let volta = (|| {
        let Some(original) = antes.0 else {
            return Ok(());
        };
        // A memória com o que o journal tem agora.
        reabrir();
        let agora = crate::slots::estado_do_journal();
        if agora == Some(original) {
            return Ok(());
        }
        crate::slots::trocar_o_estado_de_teste(agora, antes.1);
        let campo = crate::slots::campo_das_configuracoes();
        let (a, c) = crate::slots::campos(&original);
        let mut e = alloc::vec![crate::persistencia::entrada_de_teste(
            diario::estado::tipo::ATUALIZACAO_ESTADO,
            &[&a, &c, b"de volta", &campo],
        )];
        let _vez = crate::slots::vez_de_teste()?;
        crate::persistencia::gravar_a_operacao_de_teste("system.update", &mut e)?;
        if crate::persistencia::estado() != crate::persistencia::Estado::Disponivel {
            return Err("o estado da atualizacao nao voltou ao journal");
        }
        Ok(())
    })();
    crate::slots::trocar_o_estado_de_teste(antes.0, antes.1);
    r.and(volta)
}

/// O estado da atualização `e`, com o `C_a` dos casos, em memória.
fn o_estado_em_memoria(e: Estado) {
    let conf = crate::slots::Configuracoes {
        ativa: CONF,
        candidata: None,
        plataformas: crate::slots::Plataformas::DE_AGORA,
    };
    crate::slots::trocar_o_estado_de_teste(Some(e), Some(conf));
}

/// O controle de boot resumido: o slot bom, se há tentativa, e o manifesto
/// do bom — ou `u64::MAX`, sem controle.
fn codigo_do_controle(c: Option<Controle>) -> u64 {
    c.map_or(u64::MAX, |c| {
        let bom = c.bom.indice();
        1 + bom as u64
            + if c.tentativa.is_some() { 4 } else { 0 }
            + u64::from(c.manifestos[bom][0]) * 256
    })
}

/// O controle que diz `e`: o bom é a ativa, e nenhuma tentativa.
fn codigo_de(e: &Estado) -> u64 {
    1 + e.ativo.slot.indice() as u64 + u64::from(e.ativo.manifesto[0]) * 256
}

/// O que o gancho de antes do avanço viu do controle de boot.
static CONTROLE_VISTO: AtomicU64 = AtomicU64::new(0);

fn olhar_o_controle_antes_do_avanco() {
    CONTROLE_VISTO.store(
        codigo_do_controle(crate::slots::controle_de_teste()),
        SeqCst,
    );
    olhar_antes_do_avanco();
}

/// Arma o gancho de antes do avanço para a geração `k`.
fn armar_o_olhar(k: u64) {
    K_DO_CASO.store(k, SeqCst);
    VIU_AS_DUAS.store(false, SeqCst);
    VIU_O_PENDENTE.store(false, SeqCst);
    CONTROLE_VISTO.store(0, SeqCst);
    crate::persistencia::no_avanco_de_teste(Some(olhar_o_controle_antes_do_avanco), None);
}

/// O que o gancho viu: o A1 e o A2, e o controle que diz `e` (A3) — tudo
/// antes do avanço (A4).
fn o_olhar_viu(e: &Estado) -> Resultado {
    if !VIU_O_PENDENTE.load(SeqCst) {
        return Err("antes do avanco, o registro com a geracao pendente nao estava no journal");
    }
    if !VIU_AS_DUAS.load(SeqCst) {
        return Err("antes do avanco, as duas copias nao tinham o S2 de k e o de k+1");
    }
    if CONTROLE_VISTO.load(SeqCst) != codigo_de(e) {
        crate::log_error!(
            "teste",
            "o controle antes do avanco: {:x}, esperado {:x}",
            CONTROLE_VISTO.load(SeqCst),
            codigo_de(e)
        );
        return Err("antes do avanco, o controle de boot nao dizia o estado do registro (A3)");
    }
    Ok(())
}

/// O boot volta ao do caso: a medição de `BOOT_A`, e o conjunto vivo só com
/// ela.
fn de_volta_ao_boot_a() -> Resultado {
    let mu = simular_boot(&BOOT_A).map_err(|e| e.motivo())?;
    selo::ativar_de_teste(Some((onde(), mu.clone(), alloc::vec![mu])));
    Ok(())
}

/// A confirmação e a volta da versão (A1–A6, o desenho da R13-I4, §3.3),
/// pelo caminho de verdade — o registro do kernel com a vez do slot tomada
/// antes da ordem —: logo antes do avanço, o registro com a geração
/// pendente no journal (A1), as duas cópias com `k` e `k+1` (A2) e o
/// controle de boot dizendo o estado do registro (A3); depois, o índice e o
/// journal em `k+1`, a área só com `k+1` (A6), o controle igual, e o boot
/// seguinte abre a identidade e as sementes na geração nova. A confirmação
/// que não avançasse deixaria a versão superada abrindo a identidade; o
/// controle gravado depois do avanço deixaria uma queda entre os dois
/// apontando para uma medição sem selo.
pub fn a_confirmacao_e_a_volta_avancam_com_o_controle_antes() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, confirmado) = os_estados()?;
        let (s, _) = pessoa(267, "versao-confirmacao")?;
        duas_chaves(s)?;
        for (qual, depois) in [("a confirmacao", confirmado), ("a volta", so_a)] {
            com_o_estado(com_c, || {
                let k = crate::persistencia::geracao_da_selagem_de_teste()?;
                let _ = crate::slots::reinicio_pedido_de_teste();
                armar_o_olhar(k);
                let volta: alloc::boxed::Box<dyn FnOnce()> = if qual == "a confirmacao" {
                    alloc::boxed::Box::new(crate::slots::confirmar_de_teste(depois))
                } else {
                    alloc::boxed::Box::new(crate::slots::desfazer_de_teste(depois, "caso"))
                };
                crate::persistencia::no_avanco_de_teste(None, None);
                let exigir = crate::slots::exigir();
                volta();
                exigir?;
                if crate::slots::reinicio_pedido_de_teste() {
                    return Err("o registro do desfecho falhou e pediu o reinicio");
                }
                o_olhar_viu(&depois).inspect_err(|_| {
                    crate::log_error!("teste", "{}", qual);
                })?;
                a_geracao_e(k + 1)?;
                a_area_e_a_de(k + 1)?;
                if crate::persistencia::estado() != crate::persistencia::Estado::Disponivel
                    || crate::slots::estado_do_journal() != Some(depois)
                    || codigo_do_controle(crate::slots::controle_de_teste()) != codigo_de(&depois)
                {
                    return Err(
                        "o desfecho nao deixou o journal, o controle e a persistencia certos",
                    );
                }
                // O boot seguinte: a geração nova, sem passo R, e as
                // sementes abertas.
                abre()?;
                a_geracao_e(k + 1)?;
                a_area_e_a_de(k + 1)?;
                let (seladas, abertas) = crate::chaves::seladas_e_abertas_de_teste();
                if seladas == 0 || abertas != seladas {
                    return Err("depois do desfecho, as sementes nao abriram na geracao nova");
                }
                Ok(())
            })?;
        }
        Ok(())
    })
}

/// O cancelamento pelo registro de uma operação (§3.3), com a vez do slot
/// tomada antes da ordem das gravações (A13): o avanço inteiro, com o
/// controle antes do índice. A conferência da ordem das travas vê a vez
/// pedida com a ordem na mão. Sem a vez, o A3 recusa depois do A1: o índice
/// fica, o controle também, a persistência fica indisponível — e o boot
/// seguinte completa pelo passo R, com o A3 dele antes do avanço.
pub fn o_cancelamento_com_a_vez_antes_da_ordem() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, _) = os_estados()?;
        let (s, _) = pessoa(268, "versao-cancelamento")?;
        duas_chaves(s)?;
        let controle_de_antes = crate::slots::controle_cru_de_teste()?;
        com_o_estado(com_c, || {
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            // Com a vez: A1–A6.
            armar_o_olhar(k);
            let r = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_do_estado(&so_a)],
                )
            });
            crate::persistencia::no_avanco_de_teste(None, None);
            r?;
            o_olhar_viu(&so_a)?;
            a_geracao_e(k + 1)?;
            a_area_e_a_de(k + 1)?;
            // A vez pedida com a ordem das gravações na mão é uma inversão:
            // a conferência a vê.
            let inversoes = crate::ordem_das_travas::com_inversoes_esperadas(|| {
                crate::persistencia::em_ordem(|| drop(crate::slots::vez_de_teste()));
            });
            if inversoes == 0 {
                return Err(
                    "a vez do slot pedida dentro da ordem das gravacoes nao foi uma inversao",
                );
            }
            // Sem a vez: o controle de antes no disco, e a candidata de novo
            // em memória.
            crate::slots::repor_o_controle_de_teste(&controle_de_antes)?;
            let antes = crate::slots::controle_de_teste();
            let conf = crate::slots::Configuracoes {
                ativa: CONF,
                candidata: None,
                plataformas: crate::slots::Plataformas::DE_AGORA,
            };
            crate::slots::trocar_o_estado_de_teste(Some(com_c), Some(conf));
            crate::persistencia::gravar_a_operacao_de_teste(
                "system.update",
                &mut [entrada_do_estado(&so_a)],
            )?;
            let tpm = crate::persistencia::geracao_no_tpm_de_teste()?;
            if crate::persistencia::estado() == crate::persistencia::Estado::Disponivel
                || tpm != k + 1
                || crate::slots::controle_de_teste() != antes
            {
                crate::log_error!("teste", "tpm {} (k {})", tpm, k);
                return Err("o A3 sem a vez do slot gravou o controle, ou avancou o indice");
            }
            // O boot seguinte: o passo R faz o A3 e completa o avanço.
            abre()?;
            a_geracao_e(k + 2)?;
            a_area_e_a_de(k + 2)?;
            if codigo_do_controle(crate::slots::controle_de_teste()) != codigo_de(&so_a) {
                return Err("o passo R nao fez o controle dizer o journal antes do avanco");
            }
            Ok(())
        })
    })
}

/// A instalação de uma versão (G1–G3, o desenho da R13-I4, §3.5): o
/// registro que arma a candidata faz a área selar, na geração de agora, os
/// membros do estado que ele grava — a versão do slot conferido, que o
/// registro leva —, sem avançar o índice; a candidata abre a identidade
/// nela. Com a escrita da área cortada, a persistência fica indisponível —
/// o controle não aponta para a tentativa —, e o boot seguinte, na versão de
/// antes, refaz a área pelo passo R a partir do journal.
pub fn a_instalacao_sela_a_candidata_na_geracao_de_agora() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, _) = os_estados()?;
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let membro = |v: u8| selo::Membro {
            versao: [v; 32],
            configuracao: CONF,
        };
        let r = com_o_estado(so_a, || {
            // Os membros: os do estado que o registro grava.
            let cresce = crate::persistencia::cresce_de_teste(&[entrada_do_estado(&com_c)])?;
            if cresce.as_deref() != Some(&[membro(0xA1), membro(0xC1)][..])
                || crate::persistencia::cresce_de_teste(&[entrada_do_estado(&so_a)])?.is_some()
            {
                crate::log_error!("teste", "{:?}", cresce);
                return Err("a instalacao nao sela para a versao que o registro grava");
            }
            // A área: as medições da ativa e da candidata, na geração de
            // agora — no lugar da previsão, as da suíte.
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            let conf = crate::slots::Configuracoes {
                ativa: CONF,
                candidata: None,
                plataformas: crate::slots::Plataformas::DE_AGORA,
            };
            for corte in [false, true] {
                if corte {
                    // De novo sem a candidata: a área só com a ativa, e o
                    // estado de antes da armação em memória.
                    selo::ativar_de_teste(Some((onde(), mu_a.clone(), alloc::vec![mu_a.clone()])));
                    reabrir();
                    if !as_duas_com(&[k])? {
                        return Err("a area nao voltou a so a ativa");
                    }
                    selo::ativar_de_teste(Some((
                        onde(),
                        mu_a.clone(),
                        alloc::vec![mu_a.clone(), mu_b.clone()],
                    )));
                    crate::slots::trocar_o_estado_de_teste(Some(so_a), Some(conf));
                    crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
                }
                let gravada = crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_do_estado(&com_c)],
                );
                desarmar();
                gravada?;
                let disponivel =
                    crate::persistencia::estado() == crate::persistencia::Estado::Disponivel;
                if corte {
                    if disponivel || !as_duas_com(&[k])? {
                        return Err(
                            "a area que nao gravou deixou a persistencia disponivel, ou mudou",
                        );
                    }
                    // O boot seguinte, na versão de antes: o passo R refaz a
                    // área do journal, com a candidata.
                    abre()?;
                } else if !disponivel {
                    return Err("a instalacao deixou a persistencia indisponivel");
                }
                a_geracao_e(k)?;
                if !as_duas_com(&[k, k])? {
                    return Err("a area nao selou a ativa e a candidata na geracao de agora");
                }
            }
            // A candidata abre a identidade.
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_a, mu_b])));
            abre()
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// A versão superada (§3.3, a bancada da I5.1, em pequeno): a cópia da
/// área guardada antes da confirmação — com o S1 e o S2 de `k` da versão
/// velha e da nova — não abre depois dela. O S1 velho abre (dá só `P`), e
/// nenhum S2 confere: o índice já está em `k+1`. Nem na versão nova a
/// cópia de antes abre.
pub fn a_copia_de_antes_da_confirmacao_nao_abre() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (_, com_c, confirmado) = os_estados()?;
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let (s, _) = pessoa(269, "versao-superada")?;
        duas_chaves(s)?;
        let r = com_o_estado(com_c, || {
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            reabrir();
            // A abertura repôs o estado do journal da suíte: o do caso de
            // novo em memória.
            o_estado_em_memoria(com_c);
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            if !as_duas_com(&[k, k])? {
                return Err("a area de antes da confirmacao nao tem a velha e a nova");
            }
            let velha = area_crua()?;
            // A confirmação, na versão nova.
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_b.clone()])));
            let volta = crate::slots::confirmar_de_teste(confirmado);
            let exigir = crate::slots::exigir();
            volta();
            exigir?;
            a_geracao_e(k + 1)?;
            a_area_e_a_de(k + 1)?;
            for (boot, qual) in [(&BOOT_A, "a versao superada"), (&BOOT_B, "a versao nova")] {
                // A cópia de antes, de volta ao disco — a abertura da
                // persistência de cada volta a refaz pelo passo R.
                let n = area::TAM_COPIA;
                for copia in 0..2 {
                    let b: &[u8; area::TAM_COPIA] = velha[copia * n..(copia + 1) * n]
                        .try_into()
                        .map_err(|_| "a copia nao tem 8 KiB")?;
                    crate::persistencia::gravar_a_area_da_identidade(copia, b)?;
                }
                simular_boot(boot).map_err(|e| e.motivo())?;
                let r = crate::persistencia::em_ordem(|| {
                    crate::persistencia::fechar_de_teste();
                    let r = selo::pelo_selo_de_teste(&onde(), Some(true));
                    super::de_volta_a_imagem();
                    crate::mensagens::como_na_imagem_de_teste();
                    crate::persistencia::abrir();
                    r
                });
                match r {
                    // O S1 abriu, e nenhum S2: `P`, e nada mais.
                    Err(("nenhum selo da identidade confere", _)) => {}
                    outro => {
                        crate::log_error!("teste", "{}: {:?}", qual, outro.map(|a| a.descartadas));
                        return Err("a copia de antes da confirmacao abriu a identidade");
                    }
                }
            }
            // O passo R a refaz pelo journal, na versão nova.
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_b.clone()])));
            reabrir();
            a_area_e_a_de(k + 1)?;
            abre()
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// A revogação no corte (A4 (b), o desenho da R13-I4, §2.4): o cancelamento
/// cortado entre o A1 e o A2, e o boot seguinte na versão cancelada — o
/// controle regravado para ela por quem tem o disco. A identidade abre pelo
/// S2 de `k`, e o passo R completa o avanço neste boot — a área do
/// conjunto vivo, o controle dizendo o journal (A3), o índice em `k+1` —
/// **sem abrir as sementes**; a persistência fica fora, distinta do journal
/// recusado, e a auditoria diz. Sem laço: o boot seguinte na versão
/// cancelada não abre, nem com a cópia da área de antes; o da ativa abre.
pub fn o_boot_fora_do_conjunto_vivo_completa_sem_as_sementes() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, _) = os_estados()?;
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let (s, _) = pessoa(270, "versao-revogada")?;
        duas_chaves(s)?;
        let r = com_o_estado(com_c, || {
            // A área da instalação: a ativa e a candidata em `k`.
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            reabrir();
            // A abertura repôs o estado do journal da suíte: o do caso de
            // novo em memória.
            o_estado_em_memoria(com_c);
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            let velha = area_crua()?;
            // O cancelamento cortado entre o A1 e o A2.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let r = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_do_estado(&so_a)],
                )
            });
            desarmar();
            r?;
            if crate::persistencia::geracao_no_tpm_de_teste()? != k {
                return Err("o corte entre A1 e A2 do cancelamento avancou o indice");
            }
            if crate::persistencia::estado() == crate::persistencia::Estado::Disponivel {
                return Err("o cancelamento nao comecou o avanco, ou o corte nao o parou");
            }
            // O boot na versão cancelada: medida `μ_b`, e o journal só com a
            // ativa.
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_a.clone()])));
            let aberta = boot_de_teste();
            let estado = crate::persistencia::estado();
            let (seladas, abertas) = crate::chaves::seladas_e_abertas_de_teste();
            let fora = selo::sair_de_fora_de_teste();
            aberta?;
            if estado != crate::persistencia::Estado::Indisponivel(selo::FORA_DO_CONJUNTO_VIVO) {
                crate::log_error!("teste", "{:?}", estado);
                return Err("o boot fora do conjunto vivo nao deixou a persistencia fora");
            }
            let dimensao = if crate::slots::arranque().is_some() {
                selo::Dimensao::Versao
            } else {
                selo::Dimensao::Outra
            };
            if fora != Some(dimensao) {
                crate::log_error!("teste", "{:?}", fora);
                return Err(
                    "o boot fora do conjunto vivo nao ficou anotado, ou na dimensao errada",
                );
            }
            if seladas == 0 || abertas != 0 {
                crate::log_error!("teste", "seladas {}, abertas {}", seladas, abertas);
                return Err("o boot fora do conjunto vivo abriu as sementes");
            }
            let do_r: Vec<String> = do_passo_r()
                .into_iter()
                .rev()
                .take(3)
                .map(|(_, d)| d)
                .collect();
            let completado = alloc::format!(
                "o passo R: o avanco da geracao completado neste boot, de {k} a {}",
                k + 1
            );
            if !do_r
                .iter()
                .any(|d| d == "o passo R: a medicao deste boot fora do conjunto vivo")
                || !do_r.contains(&completado)
            {
                crate::log_error!("teste", "{:?}", do_r);
                return Err("o boot fora do conjunto vivo nao foi para a auditoria do passo R");
            }
            if codigo_do_controle(crate::slots::controle_de_teste()) != codigo_de(&so_a) {
                return Err("o passo R fora do conjunto vivo nao fez o controle dizer o journal");
            }
            // Sem laço: a versão cancelada não abre mais.
            let recusa = |qual: &str| -> Resultado {
                let r = crate::persistencia::em_ordem(|| {
                    crate::persistencia::fechar_de_teste();
                    let r = selo::pelo_selo_de_teste(&onde(), Some(true));
                    super::de_volta_a_imagem();
                    crate::mensagens::como_na_imagem_de_teste();
                    crate::persistencia::abrir();
                    r
                });
                if r.is_ok() {
                    crate::log_error!("teste", "{}", qual);
                    return Err("a versao cancelada abriu a identidade depois do avanco");
                }
                Ok(())
            };
            selo::sair_de_fora_de_teste();
            recusa("a area do disco")?;
            // Nem com a cópia da área de antes, com o S2 dela em `k`.
            let n = area::TAM_COPIA;
            for copia in 0..2 {
                let b: &[u8; area::TAM_COPIA] = velha[copia * n..(copia + 1) * n]
                    .try_into()
                    .map_err(|_| "a copia nao tem 8 KiB")?;
                crate::persistencia::gravar_a_area_da_identidade(copia, b)?;
            }
            selo::sair_de_fora_de_teste();
            recusa("a copia de antes")?;
            // A ativa: o passo R refaz a área do journal, e ela abre, com as
            // sementes, na geração nova.
            selo::sair_de_fora_de_teste();
            de_volta_ao_boot_a()?;
            reabrir();
            abre()?;
            a_geracao_e(k + 1)?;
            a_area_e_a_de(k + 1)?;
            let (seladas, abertas) = crate::chaves::seladas_e_abertas_de_teste();
            if seladas == 0 || abertas != seladas {
                return Err("na ativa, depois do boot fora, as sementes nao abriram");
            }
            Ok(())
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// O `cancel` da versão em que se está rodando (A4 (c)): o avanço inteiro,
/// e depois do A5 o boot fica fora do conjunto vivo — a persistência fora,
/// a autoridade recusada, a auditoria —, e reinicia na dimensão da versão
/// (a suíte que veio de um slot: a versão dela não é a do estado de teste).
/// Nada fica no ar com a identidade da versão cancelada.
pub fn o_cancel_na_versao_do_boot_forca_o_reinicio() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, _) = os_estados()?;
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let (s, _) = pessoa(271, "versao-cancel-na-propria")?;
        duas_chaves(s)?;
        let r = com_o_estado(com_c, || {
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            // Este boot roda na candidata, e o cancelamento a tira.
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_a.clone()])));
            let _ = crate::slots::reinicio_pedido_de_teste();
            let r = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_do_estado(&so_a)],
                )
            });
            let estado = crate::persistencia::estado();
            let exigir = crate::slots::exigir();
            let reinicio = crate::slots::reinicio_pedido_de_teste();
            let fora = selo::sair_de_fora_de_teste();
            r?;
            if estado != crate::persistencia::Estado::Indisponivel(selo::FORA_DO_CONJUNTO_VIVO)
                || exigir != Err(selo::FORA_DO_CONJUNTO_VIVO)
                || fora.is_none()
            {
                crate::log_error!("teste", "{:?} {:?} {:?}", estado, exigir, fora);
                return Err("o cancel na versao do boot deixou a identidade dela no ar");
            }
            if reinicio != (fora == Some(selo::Dimensao::Versao))
                || (crate::slots::arranque().is_some() && !reinicio)
            {
                return Err("o cancel na versao do boot nao forcou o reinicio");
            }
            if super::registros_depois(0, |e| {
                e.metodo == "system.identity" && e.detalhe.contains("revoga a medicao deste boot")
            })
            .is_empty()
            {
                return Err("o boot fora do conjunto vivo pelo cancel nao foi para a auditoria");
            }
            // O avanço se completou antes: na ativa, a geração nova.
            de_volta_ao_boot_a()?;
            reabrir();
            abre()?;
            a_geracao_e(k + 1)?;
            a_area_e_a_de(k + 1)
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// Onde o passo R falha num boot fora do conjunto vivo (o adversário da
/// I5.1).
#[derive(Clone, Copy, PartialEq)]
enum FalhaNoR {
    /// A escrita da primeira cópia da área do passo R.
    Area,
    /// O A3 do passo R: a vez do slot com outro — a suíte a segura.
    Controle,
}

/// O passo R que falha num boot fora do conjunto vivo (A4 (b); o adversário
/// da I5.1): o cancelamento cortado entre o A1 e o A2, e o boot na versão
/// cancelada com o passo R que falha — na escrita da área, ou no A3. A
/// geração não avança e as sementes não abrem; e o boot fica fora do
/// conjunto vivo — a chave sai da memória, a reconciliação recusa — em todo
/// caminho: a falha do R não deixa a identidade da versão cancelada no ar,
/// com o boot subindo. A ativa, depois, completa o avanço.
fn o_r_que_falha_fora(falha: FalhaNoR) -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, _) = os_estados()?;
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let terminal = if falha == FalhaNoR::Area { 272 } else { 273 };
        let (s, _) = pessoa(terminal, "versao-r-que-falha-fora")?;
        duas_chaves(s)?;
        let r = com_o_estado(com_c, || {
            // A área da instalação: a ativa e a candidata em `k`.
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            reabrir();
            o_estado_em_memoria(com_c);
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            // O cancelamento cortado entre o A1 e o A2.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let r = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_do_estado(&so_a)],
                )
            });
            desarmar();
            r?;
            if crate::persistencia::geracao_no_tpm_de_teste()? != k {
                return Err("o corte entre A1 e A2 do cancelamento avancou o indice");
            }
            // O boot na versão cancelada, com o passo R que falha.
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_a.clone()])));
            let aberta = match falha {
                FalhaNoR::Area => {
                    crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
                    boot_de_teste()
                }
                FalhaNoR::Controle => crate::slots::vez_de_teste().and_then(|_vez| boot_de_teste()),
            };
            desarmar();
            let estado = crate::persistencia::estado();
            let (seladas, abertas) = crate::chaves::seladas_e_abertas_de_teste();
            let fora = selo::sair_de_fora_de_teste();
            aberta?;
            // A persistência com o motivo da falha do R: o avanço não se
            // completou — completado, o registro de boot a deixaria com o
            // motivo do boot fora. Fora, a âncora sai, e o índice só se lê
            // de novo no boot seguinte.
            let motivo = match falha {
                FalhaNoR::Area => "o passo R nao reconstruiu a area do selo: a geracao nao avancou",
                FalhaNoR::Controle => {
                    "o passo R nao fez o controle de boot dizer o journal: a geracao nao avancou"
                }
            };
            if estado != crate::persistencia::Estado::Indisponivel(motivo) {
                crate::log_error!("teste", "a persistencia: {:?}", estado);
                return Err(
                    "o passo R que falhou num boot fora do conjunto vivo completou o avanco, ou deixou a persistencia de pe",
                );
            }
            if seladas == 0 || abertas != 0 {
                crate::log_error!("teste", "seladas {}, abertas {}", seladas, abertas);
                return Err(
                    "o boot fora do conjunto vivo com o passo R que falhou abriu as sementes",
                );
            }
            // A reprovação vem depois da volta à ativa: o caso termina o
            // avanço de todo jeito.
            let ficou_dentro = fora.is_none();
            if ficou_dentro {
                crate::log_error!("teste", "a persistencia: {:?}", estado);
            }
            // A ativa: o passo R completa o avanço, e ela abre, com as
            // sementes, na geração nova.
            selo::sair_de_fora_de_teste();
            de_volta_ao_boot_a()?;
            reabrir();
            abre()?;
            a_geracao_e(k + 1)?;
            a_area_e_a_de(k + 1)?;
            let (seladas, abertas) = crate::chaves::seladas_e_abertas_de_teste();
            if seladas == 0 || abertas != seladas {
                return Err("na ativa, depois do boot fora, as sementes nao abriram");
            }
            if ficou_dentro {
                return Err(
                    "o passo R que falhou num boot fora do conjunto vivo nao deixou o boot fora: a chave da versao cancelada fica na memoria, e o boot sobe",
                );
            }
            Ok(())
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// O controle antes da área (o adversário da I5.1): a confirmação cuja área
/// (o A2) não grava já fez o controle dizer a nova (o A3), e o índice não
/// avançou; o boot seguinte completa. Com a área antes do controle, uma
/// queda entre os dois deixava o controle dizendo a versão velha — o slot
/// bom do iniciador — com a área só da nova: na última tentativa, a máquina
/// ficava na velha, sem identidade, a cada boot.
pub fn a_confirmacao_grava_o_controle_antes_da_area() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (_, com_c, confirmado) = os_estados()?;
        let (s, _) = pessoa(274, "versao-controle-antes")?;
        duas_chaves(s)?;
        com_o_estado(com_c, || {
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let volta = crate::slots::confirmar_de_teste(confirmado);
            desarmar();
            volta();
            let tpm = crate::persistencia::geracao_no_tpm_de_teste()?;
            if crate::persistencia::estado() == crate::persistencia::Estado::Disponivel || tpm != k
            {
                return Err(
                    "a confirmacao com a area que nao grava avancou, ou deixou a persistencia disponivel",
                );
            }
            if codigo_do_controle(crate::slots::controle_de_teste()) != codigo_de(&confirmado) {
                crate::log_error!(
                    "teste",
                    "o controle: {:x}, esperado {:x}",
                    codigo_do_controle(crate::slots::controle_de_teste()),
                    codigo_de(&confirmado)
                );
                return Err(
                    "a confirmacao escreveu a area antes de o controle dizer a nova: o A3 nao veio antes do A2",
                );
            }
            // O boot seguinte completa o avanço.
            abre()?;
            a_geracao_e(k + 1)?;
            a_area_e_a_de(k + 1)
        })
    })
}

/// O A3 do passo R antes da área (o adversário da I5.1): com um avanço por
/// completar, o passo R faz o controle dizer o journal antes de reconstruir
/// a área — sem o A3, a área fica como estava, e a geração não avança. Com
/// a área antes, uma queda entre os dois deixava o controle numa medição que
/// a área nova já não sela: na confirmação da última tentativa, a versão
/// velha, que o iniciador boota.
pub fn o_passo_r_grava_o_controle_antes_da_area() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, _) = os_estados()?;
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let (s, _) = pessoa(275, "versao-r-controle-antes")?;
        duas_chaves(s)?;
        let r = com_o_estado(com_c, || {
            // A área da instalação: a ativa e a candidata em `k`.
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            reabrir();
            o_estado_em_memoria(com_c);
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            // O cancelamento cortado entre o A1 e o A2.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let r = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_do_estado(&so_a)],
                )
            });
            desarmar();
            r?;
            // O boot na ativa, com a vez do slot com outro: o A3 do passo R
            // falha.
            selo::ativar_de_teste(Some((onde(), mu_a.clone(), alloc::vec![mu_a.clone()])));
            let antes = area_crua()?;
            let aberta = crate::slots::vez_de_teste().and_then(|_vez| boot_de_teste());
            let estado = crate::persistencia::estado();
            let depois = area_crua()?;
            aberta?;
            if estado
                != crate::persistencia::Estado::Indisponivel(
                    "o passo R nao fez o controle de boot dizer o journal: a geracao nao avancou",
                )
            {
                crate::log_error!("teste", "a persistencia: {:?}", estado);
                return Err("o passo R sem o controle avancou, ou deixou a persistencia de pe");
            }
            // A ativa, depois: o passo R completa.
            reabrir();
            abre()?;
            a_geracao_e(k + 1)?;
            a_area_e_a_de(k + 1)?;
            if depois != antes {
                return Err(
                    "o passo R reconstruiu a area antes de o controle dizer o journal: o A3 nao veio antes da area",
                );
            }
            Ok(())
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// O passo R que não grava a área num boot fora do conjunto vivo: o boot
/// fica fora mesmo assim (o adversário da I5.1).
pub fn o_passo_r_que_nao_grava_a_area_fora_fica_fora() -> Resultado {
    o_r_que_falha_fora(FalhaNoR::Area)
}

/// O passo R sem o A3 num boot fora do conjunto vivo: o boot fica fora, e a
/// geração não avança (o adversário da I5.1; o `hardening:` da I5.1).
pub fn o_passo_r_sem_o_controle_fora_fica_fora() -> Resultado {
    o_r_que_falha_fora(FalhaNoR::Controle)
}

/// O G3 da instalação (o desenho da R13-I4, §3.3; o X5 da revisão
/// adversarial da I5.1): depois do registro da armação, o controle de boot
/// só aponta para a tentativa com a persistência disponível — a área já
/// selada para a candidata. Com a escrita da área cortada, a persistência
/// fica indisponível, e [`crate::slots::depois_da_gravacao`] não aponta o
/// controle para a candidata: o boot seguinte, na versão de antes, refaz a
/// área. Com a área gravada, o mesmo caminho aponta.
pub fn o_controle_so_aponta_a_tentativa_com_a_area() -> Resultado {
    if !crate::tpm::presente() || crate::slots::controle_de_teste().is_none() {
        return Ok(());
    }
    com_o_selo_ativo(|| {
        let (so_a, com_c, _) = os_estados()?;
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let inicial = crate::slots::controle_cru_de_teste()?;
        if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
            return Err("o controle da suite ja apontava para uma tentativa");
        }
        let conf = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: None,
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let r = com_o_estado(so_a, || {
            for corte in [true, false] {
                crate::slots::repor_o_controle_de_teste(&inicial)?;
                selo::ativar_de_teste(Some((
                    onde(),
                    mu_a.clone(),
                    alloc::vec![mu_a.clone(), mu_b.clone()],
                )));
                crate::slots::trocar_o_estado_de_teste(Some(so_a), Some(conf));
                if corte {
                    crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
                }
                crate::slots::a_gravar_de_teste(com_c);
                let gravada = crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_do_estado(&com_c)],
                );
                desarmar();
                let apontou = crate::slots::depois_da_gravacao(gravada.is_ok());
                gravada?;
                let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
                let disponivel =
                    crate::persistencia::estado() == crate::persistencia::Estado::Disponivel;
                if corte {
                    if disponivel {
                        return Err("a area que nao gravou deixou a persistencia disponivel");
                    }
                    if apontou || tentativa.is_some() {
                        crate::log_error!(
                            "teste",
                            "apontou {}, tentativa {:?}",
                            apontou,
                            tentativa
                        );
                        return Err(
                            "sem a area selada, o controle apontou para a tentativa da candidata (G3)",
                        );
                    }
                    // O boot seguinte, na versão de antes: o passo R refaz a
                    // área do journal, e a persistência volta.
                    abre()?;
                } else if !disponivel || !apontou || tentativa != Some(Slot::B) {
                    crate::log_error!("teste", "apontou {}, tentativa {:?}", apontou, tentativa);
                    return Err("com a area selada, o controle nao apontou para a tentativa");
                }
            }
            Ok(())
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// O G3 completado pela reconciliação do boot (a revisão adversarial do
/// lote da troca, B-5): a instalação gravou o registro (G1) e a área não
/// recebeu a candidata (G2 cortado); no boot seguinte, na versão de antes,
/// o passo R que não refaz a área deixa a reconciliação **sem** apontar o
/// controle para a tentativa — o critério de
/// [`crate::slots::depois_da_gravacao`] ao vivo —, sem reinício; no boot
/// depois, o passo R refaz a área, e a reconciliação completa o controle.
pub fn a_reconciliacao_so_aponta_a_tentativa_com_a_area() -> Resultado {
    if !crate::tpm::presente() || crate::slots::controle_de_teste().is_none() {
        return Ok(());
    }
    let Some(real) = o_estado_deste_boot()? else {
        return Ok(());
    };
    com_o_selo_ativo(|| {
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
            return Err("o controle da suite ja apontava para uma tentativa");
        }
        let candidata = Imagem::nova(real.inativo(), real.ativo.geracao + 1, [0xC9; 32], "2.0")
            .ok_or("a imagem do caso")?;
        let com_c = Estado::novo(real.ativo, Some(candidata)).ok_or("o estado do caso")?;
        let conf = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: None,
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let r = com_o_estado(real, || {
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            crate::slots::trocar_o_estado_de_teste(Some(real), Some(conf));
            // O G1 gravado, o G2 cortado: a persistência indisponível, e o
            // controle sem a tentativa.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            crate::slots::a_gravar_de_teste(com_c);
            let gravada = crate::persistencia::gravar_a_operacao_de_teste(
                "system.update",
                &mut [entrada_do_estado(&com_c)],
            );
            desarmar();
            let apontou = crate::slots::depois_da_gravacao(gravada.is_ok());
            gravada?;
            if apontou || crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
                return Err("sem a area selada, o controle apontou para a tentativa (G3)");
            }
            // O boot seguinte, na versão de antes, com o passo R que não grava
            // a área: a identidade abre, a persistência também, e a
            // reconciliação não aponta a tentativa nem reinicia.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let aberta = boot_de_teste();
            desarmar();
            aberta?;
            if crate::persistencia::estado() != crate::persistencia::Estado::Disponivel {
                return Err("o passo R que nao grava a area impediu o boot");
            }
            let pendente = selo::area_por_refazer();
            let _ = crate::slots::reinicio_pedido_de_teste();
            crate::slots::reconciliar();
            let reinicio = crate::slots::reinicio_pedido_de_teste();
            let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            if !pendente || tentativa.is_some() || reinicio {
                crate::log_error!(
                    "teste",
                    "pendente {}, tentativa {:?}, reinicio {}",
                    pendente,
                    tentativa,
                    reinicio
                );
                return Err(
                    "com o passo R sem refazer a area, a reconciliacao apontou o controle para a tentativa",
                );
            }
            // O boot depois: o passo R refaz a área, e a reconciliação
            // completa o controle.
            abre()?;
            crate::slots::reconciliar();
            let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            if selo::area_por_refazer() || tentativa != Some(candidata.slot) {
                crate::log_error!("teste", "tentativa {:?}", tentativa);
                return Err("com a area refeita, a reconciliacao nao completou o controle");
            }
            Ok(())
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// O A3 do passo R antes de um avanço não acrescenta uma tentativa (a
/// revisão adversarial das correções do lote da troca, o resto do B-5): a
/// instalação gravou o G1 e a área não recebeu a candidata (G2 cortado); no
/// boot seguinte, o passo R não refaz a área, e uma morte de chave grava o
/// A1 com o A2 cortado; no boot depois, o passo R antes do avanço grava o
/// A3 — o controle diz o journal antes da área (§2.4) — e a área não grava:
/// o controle não aponta para a tentativa sem a área selada para ela, o
/// critério de [`crate::slots::depois_da_gravacao`] ao vivo. No boot
/// seguinte, o passo R completa o avanço e a área, e a reconciliação
/// completa o controle.
pub fn o_passo_r_antes_do_avanco_nao_acrescenta_a_tentativa() -> Resultado {
    if !crate::tpm::presente() || crate::slots::controle_de_teste().is_none() {
        return Ok(());
    }
    let Some(real) = o_estado_deste_boot()? else {
        return Ok(());
    };
    com_o_selo_ativo(|| {
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
            return Err("o controle da suite ja apontava para uma tentativa");
        }
        let candidata = Imagem::nova(real.inativo(), real.ativo.geracao + 1, [0xCB; 32], "2.0")
            .ok_or("a imagem do caso")?;
        let com_c = Estado::novo(real.ativo, Some(candidata)).ok_or("o estado do caso")?;
        let conf = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: None,
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let r = com_o_estado(real, || {
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            crate::slots::trocar_o_estado_de_teste(Some(real), Some(conf));
            // O G1 gravado, o G2 cortado.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            crate::slots::a_gravar_de_teste(com_c);
            let gravada = crate::persistencia::gravar_a_operacao_de_teste(
                "system.update",
                &mut [entrada_do_estado(&com_c)],
            );
            desarmar();
            let _ = crate::slots::depois_da_gravacao(gravada.is_ok());
            gravada?;
            // O boot seguinte, com o passo R que não refaz a área: a
            // persistência disponível, e a tentativa fora do controle (B-5).
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let aberta = boot_de_teste();
            desarmar();
            aberta?;
            if crate::persistencia::estado() != crate::persistencia::Estado::Disponivel {
                return Err("o passo R que nao grava a area impediu o boot");
            }
            crate::slots::reconciliar();
            if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
                return Err("sem a area refeita, a reconciliacao apontou a tentativa (B-5)");
            }
            // Nele, uma morte de chave com o corte entre o A1 e o A2: o
            // avanço pendente no journal, o índice em `k`.
            let (s, dono) = pessoa(279, "versao-r-sem-tentativa-nova")?;
            duas_chaves(s)?;
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let morte = matar(s);
            desarmar();
            morte?;
            if crate::persistencia::geracao_no_tpm_de_teste()? != k {
                return Err("o corte entre A1 e A2 avancou o indice");
            }
            // O boot depois: o passo R antes do avanço grava o A3, e a área
            // não grava.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let aberta = boot_de_teste();
            desarmar();
            aberta?;
            let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            if tentativa.is_some() {
                crate::log_error!("teste", "tentativa {:?}", tentativa);
                return Err(
                    "o A3 do passo R antes do avanco apontou o controle para a tentativa sem a area selada para ela",
                );
            }
            // O boot seguinte: o passo R completa o avanço e refaz a área, e
            // a reconciliação completa o controle.
            abre()?;
            a_geracao_e(k + 1)?;
            crate::slots::reconciliar();
            let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            if selo::area_por_refazer() || tentativa != Some(candidata.slot) {
                crate::log_error!("teste", "tentativa {:?}", tentativa);
                return Err("com a area refeita, a reconciliacao nao completou o controle");
            }
            a_morta_ficou(&dono)
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// Onde o passo R do boot fora do conjunto vivo deixa a área por refazer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ForaSemArea {
    /// Sem avanço a completar: o passo R depois do avanço.
    Depois,
    /// Com uma morte de chave cortada entre o A1 e o A2: o passo R antes do
    /// avanço.
    Antes,
}

/// O boot fora do conjunto vivo com a área por refazer não acrescenta a
/// tentativa ao controle, no passo R depois do avanço (a revisão adversarial
/// das correções do lote da troca, o resto do B-5, pelo caminho de
/// `slots::fora_do_conjunto_vivo`).
pub fn o_boot_fora_sem_a_area_depois_do_avanco_nao_acrescenta_a_tentativa() -> Resultado {
    o_fora_sem_a_area(ForaSemArea::Depois)
}

/// O mesmo, no passo R antes do avanço: a falha da área marca a área por
/// refazer, como a do passo R depois dele.
pub fn o_boot_fora_sem_a_area_antes_do_avanco_nao_acrescenta_a_tentativa() -> Resultado {
    o_fora_sem_a_area(ForaSemArea::Antes)
}

/// A instalação gravou o G1 e a área não recebeu a candidata (G2 cortado).
/// Em `Antes`, um boot com o passo R que não refaz a área (a reconciliação
/// segura o G3, B-5) e, nele, uma morte de chave com o A2 cortado: o
/// avanço pendente. Depois, um boot cuja medição o conjunto vivo não tem —
/// `μ_a`, com o conjunto vivo só `μ_b` —, com a área que não grava: a
/// reconciliação recusa a autoridade e faz o controle dizer o journal
/// (`slots::fora_do_conjunto_vivo`), sem a tentativa — o critério da
/// reconciliação de dentro do conjunto vivo. Sem isso, o controle que fica
/// para o boot seguinte apontava para a candidata sem a área selada para
/// ela, que não abre, acaba, e a volta desfaz a versão. No boot seguinte,
/// na ativa com o conjunto vivo do journal, o passo R refaz a área (e
/// completa o avanço, em `Antes`), e a reconciliação acrescenta a
/// tentativa.
fn o_fora_sem_a_area(onde_falha: ForaSemArea) -> Resultado {
    if !crate::tpm::presente() || crate::slots::controle_de_teste().is_none() {
        return Ok(());
    }
    let Some(real) = o_estado_deste_boot()? else {
        return Ok(());
    };
    com_o_selo_ativo(|| {
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
            return Err("o controle da suite ja apontava para uma tentativa");
        }
        let manifesto = match onde_falha {
            ForaSemArea::Depois => [0xCD; 32],
            ForaSemArea::Antes => [0xCE; 32],
        };
        let candidata = Imagem::nova(real.inativo(), real.ativo.geracao + 1, manifesto, "2.0")
            .ok_or("a imagem do caso")?;
        let com_c = Estado::novo(real.ativo, Some(candidata)).ok_or("o estado do caso")?;
        let conf = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: None,
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let r = com_o_estado(real, || {
            let do_journal = alloc::vec![mu_a.clone(), mu_b.clone()];
            selo::ativar_de_teste(Some((onde(), mu_a.clone(), do_journal.clone())));
            crate::slots::trocar_o_estado_de_teste(Some(real), Some(conf));
            // O G1 gravado, o G2 cortado.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            crate::slots::a_gravar_de_teste(com_c);
            let gravada = crate::persistencia::gravar_a_operacao_de_teste(
                "system.update",
                &mut [entrada_do_estado(&com_c)],
            );
            desarmar();
            let _ = crate::slots::depois_da_gravacao(gravada.is_ok());
            gravada?;
            let (dono, k) = match onde_falha {
                ForaSemArea::Depois => (None, 0),
                ForaSemArea::Antes => {
                    // O boot com o passo R que não refaz a área: a
                    // persistência disponível, e a tentativa fora do controle.
                    crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
                    let aberta = boot_de_teste();
                    desarmar();
                    aberta?;
                    if crate::persistencia::estado() != crate::persistencia::Estado::Disponivel {
                        return Err("o passo R que nao grava a area impediu o boot");
                    }
                    crate::slots::reconciliar();
                    if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
                        return Err(
                            "sem a area refeita, a reconciliacao apontou a tentativa (B-5)",
                        );
                    }
                    // Nele, uma morte de chave com o corte entre o A1 e o A2.
                    let (s, dono) = pessoa(280, "versao-fora-sem-area")?;
                    duas_chaves(s)?;
                    let k = crate::persistencia::geracao_da_selagem_de_teste()?;
                    crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
                    let morte = matar(s);
                    desarmar();
                    morte?;
                    if crate::persistencia::geracao_no_tpm_de_teste()? != k {
                        return Err("o corte entre A1 e A2 avancou o indice");
                    }
                    (Some(dono), k)
                }
            };
            // O boot fora do conjunto vivo, com a área que não grava.
            selo::ativar_de_teste(Some((onde(), mu_a.clone(), alloc::vec![mu_b.clone()])));
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let aberta = boot_de_teste();
            desarmar();
            let pendente = selo::area_por_refazer();
            let _ = crate::slots::reinicio_pedido_de_teste();
            crate::slots::reconciliar();
            let _ = crate::slots::reinicio_pedido_de_teste();
            let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            let fora = selo::sair_de_fora_de_teste();
            aberta?;
            if fora.is_none() || !pendente {
                crate::log_error!("teste", "fora {:?}, pendente {}", fora, pendente);
                return Err(
                    "o boot nao ficou fora do conjunto vivo, ou a area nao ficou por refazer",
                );
            }
            if tentativa.is_some() {
                crate::log_error!("teste", "tentativa {:?}", tentativa);
                return Err(
                    "fora do conjunto vivo, o controle apontou para a tentativa sem a area selada para ela",
                );
            }
            // O boot seguinte, na ativa: o passo R refaz a área, e a
            // reconciliação completa o controle.
            selo::ativar_de_teste(Some((onde(), mu_a.clone(), do_journal)));
            abre()?;
            if onde_falha == ForaSemArea::Antes {
                a_geracao_e(k + 1)?;
            }
            crate::slots::reconciliar();
            let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            if selo::area_por_refazer() || tentativa != Some(candidata.slot) {
                crate::log_error!("teste", "tentativa {:?}", tentativa);
                return Err("com a area refeita, a reconciliacao nao completou o controle");
            }
            dono.map_or(Ok(()), |d| a_morta_ficou(&d))
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// O A3 de um avanço em tempo de execução não acrescenta uma tentativa com
/// a área por refazer (a revisão adversarial da 2ª rodada de correções do
/// lote da troca, o último resto do B-5): o pedido conjunto — a versão nova
/// e a `C_c` no mesmo registro — grava o G1, e a área não recebe os membros
/// novos (G2 cortado); no boot seguinte, o passo R não refaz a área, e a
/// reconciliação segura o G3. Nele, o `cancel` só da `C_c` — permitido num
/// boot da `C_a` com a versão armada — encolhe o conjunto vivo e guarda a
/// versão no A1; o A3 (`slots::controle_do_avanco`) vem antes do A2 (§2.4),
/// e o A2 não grava: o controle não aponta para a candidata sem a área
/// selada para ela — que não abriria, acabaria, e a volta desfaria a versão
/// que o quórum não cancelou. No boot seguinte, o passo R completa o avanço
/// e refaz a área, e a reconciliação acrescenta a tentativa.
pub fn o_a3_do_avanco_nao_acrescenta_a_tentativa_sem_a_area() -> Resultado {
    if !crate::tpm::presente() || crate::slots::controle_de_teste().is_none() {
        return Ok(());
    }
    let Some(real) = o_estado_deste_boot()? else {
        return Ok(());
    };
    com_o_selo_ativo(|| {
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
            return Err("o controle da suite ja apontava para uma tentativa");
        }
        let candidata = Imagem::nova(real.inativo(), real.ativo.geracao + 1, [0xCF; 32], "2.0")
            .ok_or("a imagem do caso")?;
        let com_c = Estado::novo(real.ativo, Some(candidata)).ok_or("o estado do caso")?;
        let com_cc = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: Some(CONF_CANDIDATA),
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let so_ca = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: None,
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let r = com_o_estado(real, || {
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            crate::slots::trocar_o_estado_de_teste(Some(real), Some(so_ca));
            // O pedido conjunto: o G1 gravado, o G2 cortado.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            crate::slots::a_gravar_de_teste(com_c);
            let gravada = crate::persistencia::gravar_a_operacao_de_teste(
                "system.update",
                &mut [entrada_com(&com_c, com_cc)],
            );
            desarmar();
            let _ = crate::slots::depois_da_gravacao(gravada.is_ok());
            gravada?;
            // O boot seguinte, com o passo R que não refaz a área: a
            // persistência disponível, e a tentativa fora do controle (B-5).
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let aberta = boot_de_teste();
            desarmar();
            aberta?;
            if crate::persistencia::estado() != crate::persistencia::Estado::Disponivel
                || !selo::area_por_refazer()
            {
                return Err(
                    "o passo R que nao grava a area impediu o boot, ou nao deixou a area por refazer",
                );
            }
            if crate::slots::configuracoes_do_journal() != Some(com_cc) {
                return Err("o pedido conjunto do caso nao ficou no journal");
            }
            crate::slots::reconciliar();
            if crate::slots::controle_de_teste().is_some_and(|c| c.tentativa.is_some()) {
                return Err("sem a area refeita, a reconciliacao apontou a tentativa (B-5)");
            }
            // Nele, o `cancel` só da `C_c`, com a versão armada, e o A2 que
            // não grava: o avanço pendente no journal, o índice em `k`.
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let cancel = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_com(&com_c, so_ca)],
                )
            });
            desarmar();
            let sem_area = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            cancel?;
            if crate::persistencia::geracao_no_tpm_de_teste()? != k {
                return Err("o A2 que nao gravou avancou o indice");
            }
            // O boot seguinte: o passo R completa o avanço e refaz a área, e
            // a reconciliação completa o controle. A reprovação do A3 vem
            // depois dele: o journal da suíte não fica com o avanço pendente.
            abre()?;
            a_geracao_e(k + 1)?;
            crate::slots::reconciliar();
            let tentativa = crate::slots::controle_de_teste().and_then(|c| c.tentativa);
            if sem_area.is_some() {
                crate::log_error!("teste", "tentativa {:?}", sem_area);
                return Err(
                    "o A3 do avanco em tempo de execucao apontou o controle para a tentativa sem a area selada para ela",
                );
            }
            if selo::area_por_refazer() || tentativa != Some(candidata.slot) {
                crate::log_error!("teste", "tentativa {:?}", tentativa);
                return Err("com a area refeita, a reconciliacao nao completou o controle");
            }
            Ok(())
        });
        de_volta_ao_boot_a()?;
        r
    })
}

// ---------------------------------------------------------------------------
// A dimensão da configuração (a I5.2)
// ---------------------------------------------------------------------------
//
// A versão é a deste boot — a do slot de onde a suíte bootou —, e a
// configuração deste boot é a candidata `C_c` (a medida de teste): o
// cancelamento dela tira a medição do boot do conjunto vivo pela dimensão
// C. A raiz é do operador: o boot fora para, com o `C` a escrever.

/// O `C_c` dos casos da dimensão da configuração.
const CONF_CANDIDATA: [u8; 32] = [0xCC; 32];

/// O estado da atualização com a versão deste boot como a ativa, ou nenhum
/// fora de um slot.
fn o_estado_deste_boot() -> Result<Option<Estado>, &'static str> {
    let Some(a) = crate::slots::arranque() else {
        return Ok(None);
    };
    let ativa = Imagem::nova(a.slot, 4, a.manifesto, "1.0").ok_or("a imagem do caso")?;
    Ok(Some(Estado::novo(ativa, None).ok_or("o estado do caso")?))
}

/// A entrada do estado da atualização `e` com as configurações `c`.
fn entrada_com(e: &Estado, c: crate::slots::Configuracoes) -> Vec<u8> {
    let (a, d) = crate::slots::campos(e);
    crate::persistencia::entrada_de_teste(
        diario::estado::tipo::ATUALIZACAO_ESTADO,
        &[&a, &d, b"teste", &c.em_bytes()],
    )
}

/// A medida deste boot com o `C` dado, no lugar da de verdade; devolve a de
/// antes.
fn medido_em(c: [u8; 32]) -> Option<crate::configuracao::Medida> {
    let m = crate::configuracao::medida()?;
    crate::configuracao::trocar_a_medida_de_teste(Some(crate::configuracao::Medida {
        c,
        evento: m.evento,
    }))
}

/// O registro de recusa do boot fora na dimensão C: o recurso é o `C` a
/// escrever, e o detalhe diz se a máquina reinicia ou para.
fn a_recusa_diz_o_c(c: &[u8; 32], trecho: &str) -> Resultado {
    let hex = crate::slots::hex(c);
    if super::registros_depois(0, |e| {
        e.metodo == "system.update.refuse" && e.recurso == hex && e.detalhe.contains(trecho)
    })
    .is_empty()
    {
        return Err("a recusa do boot fora na dimensao da configuracao nao diz o C a escrever");
    }
    Ok(())
}

/// O `cancel` da configuração candidata num boot que roda sob ela (A4 (c),
/// o desenho da R13-I4, §2.4 e §3.2): o avanço revoga a medição deste boot
/// pela dimensão da configuração — a versão ficou —; a persistência fica
/// fora, e o reinício é forçado depois do A5, com o `C_a` a escrever no
/// motivo. A ativa, depois, abre na geração nova.
pub fn o_cancel_da_configuracao_no_boot_dela_reinicia() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    let Some(real) = o_estado_deste_boot()? else {
        return Ok(());
    };
    com_o_selo_ativo(|| {
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let com_cc = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: Some(CONF_CANDIDATA),
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let so_ca = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: None,
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let r = com_o_estado(real, || {
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            crate::slots::trocar_o_estado_de_teste(Some(real), Some(com_cc));
            // Este boot roda sob a `C_c`; depois do cancelamento, a medição
            // viva é a da `C_a`.
            let antes = medido_em(CONF_CANDIDATA);
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_a.clone()])));
            let _ = crate::slots::reinicio_pedido_de_teste();
            let r = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_com(&real, so_ca)],
                )
            });
            crate::configuracao::trocar_a_medida_de_teste(antes);
            let estado = crate::persistencia::estado();
            let reinicio = crate::slots::reinicio_pedido_de_teste();
            let escrever = selo::configuracao_a_escrever();
            let fora = selo::sair_de_fora_de_teste();
            r?;
            if estado != crate::persistencia::Estado::Indisponivel(selo::FORA_DO_CONJUNTO_VIVO)
                || fora != Some(selo::Dimensao::Configuracao)
            {
                crate::log_error!("teste", "{:?} {:?}", estado, fora);
                return Err(
                    "o cancel da configuracao do boot nao deixou o boot fora pela dimensao C",
                );
            }
            if !reinicio || escrever != Some(CONF) {
                return Err(
                    "o cancel da configuracao do boot nao forcou o reinicio com o C_a a escrever",
                );
            }
            a_recusa_diz_o_c(&CONF, "reiniciando")?;
            de_volta_ao_boot_a()?;
            reabrir();
            abre()?;
            a_geracao_e(k + 1)
        });
        de_volta_ao_boot_a()?;
        r
    })
}

/// O passo R fora do conjunto vivo na dimensão da configuração (A4 (b)): o
/// cancelamento da `C_c` cortado entre o A1 e o A2, e o boot seguinte com
/// a raiz ainda nela. A identidade abre pelo S2 de `k`; o passo R completa
/// o avanço sem abrir as sementes; a reconciliação **para** — sem reiniciar
/// —, com o `C_a` a escrever no motivo e no `system.info`. Sem laço: a
/// ativa, depois, abre na geração nova.
pub fn o_passo_r_fora_na_configuracao_para_com_o_motivo() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    let Some(real) = o_estado_deste_boot()? else {
        return Ok(());
    };
    com_o_selo_ativo(|| {
        let mu_a = super::boots_simulados::prevista(&BOOT_A);
        let mu_b = super::boots_simulados::prevista(&BOOT_B);
        let com_cc = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: Some(CONF_CANDIDATA),
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let so_ca = crate::slots::Configuracoes {
            ativa: CONF,
            candidata: None,
            plataformas: crate::slots::Plataformas::DE_AGORA,
        };
        let r = com_o_estado(real, || {
            // A área do `configure`: a medição da `C_a` e a da `C_c` em `k`.
            selo::ativar_de_teste(Some((
                onde(),
                mu_a.clone(),
                alloc::vec![mu_a.clone(), mu_b.clone()],
            )));
            reabrir();
            crate::slots::trocar_o_estado_de_teste(Some(real), Some(com_cc));
            let k = crate::persistencia::geracao_da_selagem_de_teste()?;
            // O cancelamento cortado entre o A1 e o A2.
            crate::persistencia::falhar_a_escrita_da_area_de_teste(1);
            let r = crate::slots::vez_de_teste().and_then(|_vez| {
                crate::persistencia::gravar_a_operacao_de_teste(
                    "system.update",
                    &mut [entrada_com(&real, so_ca)],
                )
            });
            desarmar();
            r?;
            if crate::persistencia::geracao_no_tpm_de_teste()? != k
                || crate::persistencia::estado() == crate::persistencia::Estado::Disponivel
            {
                return Err("o corte entre A1 e A2 do cancelamento avancou, ou nao parou");
            }
            // O boot seguinte, com a raiz ainda na `C_c`.
            let antes = medido_em(CONF_CANDIDATA);
            simular_boot(&BOOT_B).map_err(|e| e.motivo())?;
            selo::ativar_de_teste(Some((onde(), mu_b.clone(), alloc::vec![mu_a.clone()])));
            let aberta = boot_de_teste();
            let estado = crate::persistencia::estado();
            let (seladas, abertas) = crate::chaves::seladas_e_abertas_de_teste();
            let _ = crate::slots::reinicio_pedido_de_teste();
            crate::slots::reconciliar();
            let reinicio = crate::slots::reinicio_pedido_de_teste();
            let escrever = selo::configuracao_a_escrever();
            let mut info = String::new();
            {
                let mut w = crate::agent::json::JsonWriter::new(&mut info);
                let _ = w.begin_object();
                if let Some(c) = escrever {
                    let _ = w.field_str("write_configuration", &crate::slots::hex(&c));
                }
                let _ = w.end_object();
            }
            crate::configuracao::trocar_a_medida_de_teste(antes);
            let fora = selo::sair_de_fora_de_teste();
            aberta?;
            if estado != crate::persistencia::Estado::Indisponivel(selo::FORA_DO_CONJUNTO_VIVO)
                || fora != Some(selo::Dimensao::Configuracao)
            {
                crate::log_error!("teste", "{:?} {:?}", estado, fora);
                return Err("o boot sob a configuracao cancelada nao ficou fora pela dimensao C");
            }
            if abertas != 0 && seladas != 0 {
                return Err("o boot fora na dimensao C abriu as sementes");
            }
            if reinicio || escrever != Some(CONF) {
                return Err("o boot fora na dimensao C reiniciou, ou nao diz o C_a a escrever");
            }
            a_recusa_diz_o_c(&CONF, "a maquina para aqui")?;
            // Sem laço: o avanço se completou, e a ativa abre em `k+1`.
            de_volta_ao_boot_a()?;
            abre()?;
            a_geracao_e(k + 1)
        });
        de_volta_ao_boot_a()?;
        r
    })
}
