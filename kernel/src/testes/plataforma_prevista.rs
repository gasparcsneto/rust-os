//! A C-3 (p) do PCR 4 (R13-I6, I6.3): a troca do iniciador prevista. O
//! campo da plataforma prevista no estado da atualização — a ida e a volta,
//! a compactação que o leva —, a previsão do selo com e sem a plataforma do
//! journal, as recusas da previsão e da confirmação pela função pura, com
//! os registros reais do QEMU, e o `configure` da plataforma pelo quórum,
//! com o resumo da plataforma injetado: os boots simulados da suíte, no PCR
//! 23, não têm PCR 4.
//!
//! O caminho que arma uma troca de verdade só roda onde a cadeia de depois
//! do fecho deste boot tem o PCR 4 (o x86, pelo OVMF): o PCR 4 de agora que
//! ele grava para a `C_a` é o deste boot, e a área selada com ele é a de
//! sempre. Nenhum caso confirma uma troca: a área da suíte ficaria selada
//! para um iniciador que nenhum boot dela tem. A troca inteira, até a
//! confirmação, é dos cenários da bancada (`cargo xtask atualizacao`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use ancora::medida::{Medicao, Selecao};
use atualizacao::cadeia_tcg::{self, EV_EFI_BOOT_SERVICES_APPLICATION};

use super::Resultado;
use super::configuracao_nova as cn;
use super::selo_medido::{REAIS, algoritmos, evento2, pcrs_do_texto, sintetico};
use crate::boot_medido::{self as bm, Pcr4Previsto};
use crate::configuracao::{self, Arquivo};
use crate::registro_tcg::{self, Declarado, Quando, ResumoDaPlataforma};
use crate::slots::{Configuracoes, Plataforma, Plataformas, TAM_DA_PLATAFORMA};

/// O registro real do OVMF de release e os PCR dele: o mesmo firmware que o
/// `REAIS[0]`, com o iniciador de release — outro Authenticode no PCR 4
/// (`DECISOES.md`, a I6.0).
const OVMF_RELEASE: (&[u8], &str) = (
    include_bytes!("../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-release.registro"),
    include_str!("../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-release.pcr"),
);

/// O resumo da plataforma de um registro e dos PCR 0–7 dele.
fn resumo_de(registro: &[u8], lidos: &[[u8; 32]; 8]) -> ResumoDaPlataforma {
    let c = registro_tcg::avaliar_o_registro(registro, None, lidos, None, Quando::DepoisDoFecho);
    ResumoDaPlataforma::da(&c)
}

/// O resumo da plataforma do registro real `i` de [`REAIS`].
fn real(i: usize) -> Result<(ResumoDaPlataforma, [[u8; 32]; 8]), &'static str> {
    let (_, registro, pcr, _) = REAIS[i];
    let lidos = pcrs_do_texto(pcr)?;
    Ok((resumo_de(registro, &lidos), lidos))
}

/// A imagem do PCR 4 de um resumo.
fn imagem(p: &ResumoDaPlataforma) -> Result<[u8; 32], &'static str> {
    p.resumo4
        .as_ref()
        .map(|r| *r.imagem())
        .ok_or("o registro nao tem o resumo do PCR 4")
}

/// O texto de `plataforma/iniciador` de um Authenticode.
fn arquivo(a: &[u8; 32]) -> String {
    format!("{}\n", crate::slots::hex(a))
}

/// Um Authenticode que nenhum boot tem.
const NOVO: [u8; 32] = [0x5A; 32];

// ---------------------------------------------------------------------------
// O campo
// ---------------------------------------------------------------------------

/// Um estrago nos bytes do campo.
type Estragar = dyn Fn(&mut Vec<u8>);

/// O campo das configurações com a plataforma prevista: a ida e a volta em
/// cada forma — sem a plataforma (32 e 64 bytes, como antes), com ela (97 e
/// 194) —; as duas plataformas de agora gravam a forma de antes; a
/// plataforma de cada `C` pela busca; e as recusas: o PCR 7 numa
/// configuração e não na outra (a forma única da I6.4; o campo com o PCR 7,
/// `variaveis_previstas`), uma marca desconhecida, bytes num PCR ausente e
/// os tamanhos que não são de forma nenhuma.
pub fn o_campo_da_plataforma_ida_e_volta() -> Resultado {
    let (ca, cc) = ([0xCA; 32], [0xCC; 32]);
    let p = |b: u8| Plataforma {
        pcr4: Some([b; 32]),
        pcr7: None,
    };
    let casos = [
        (
            Configuracoes {
                ativa: ca,
                candidata: None,
                plataformas: Plataformas::DE_AGORA,
            },
            32,
        ),
        (
            Configuracoes {
                ativa: ca,
                candidata: Some(cc),
                plataformas: Plataformas::DE_AGORA,
            },
            64,
        ),
        (
            Configuracoes {
                ativa: ca,
                candidata: None,
                plataformas: Plataformas {
                    ativa: p(0x41),
                    candidata: Plataforma::DE_AGORA,
                },
            },
            97,
        ),
        (
            Configuracoes {
                ativa: ca,
                candidata: Some(cc),
                plataformas: Plataformas {
                    ativa: p(0x41),
                    candidata: p(0x42),
                },
            },
            194,
        ),
    ];
    for (c, tamanho) in casos {
        let b = c.em_bytes();
        if b.len() != tamanho || Configuracoes::dos_bytes(&b) != Ok(Some(c)) {
            crate::log_error!("teste", "{} bytes: {:?}", b.len(), c);
            return Err("o campo das configuracoes nao fez a ida e a volta");
        }
    }
    if Configuracoes::dos_bytes(&[]) != Ok(None) {
        return Err("o campo vazio nao e nenhuma configuracao");
    }
    let c = casos[3].0;
    if c.plataforma_de(&ca) != p(0x41)
        || c.plataforma_de(&cc) != p(0x42)
        || c.plataforma_de(&[0x0D; 32]) != Plataforma::DE_AGORA
    {
        return Err("a plataforma de cada C nao e a do campo");
    }
    // As recusas, a partir da forma de 194 bytes.
    let boa = c.em_bytes();
    let estragada = |f: &Estragar| {
        let mut b = boa.clone();
        f(&mut b);
        Configuracoes::dos_bytes(&b)
    };
    // A máscara da plataforma da `C_a` está no byte 32; o PCR 7 dela, de
    // 65 a 96.
    let recusas: [(&str, &Estragar); 5] = [
        ("o PCR 7 da C_a sem o da C_c", &|b: &mut Vec<u8>| b[32] |= 2),
        ("uma marca desconhecida", &|b: &mut Vec<u8>| b[32] |= 0x80),
        ("bytes no PCR 7 ausente", &|b: &mut Vec<u8>| b[70] = 1),
        ("bytes no PCR 4 ausente", &|b: &mut Vec<u8>| b[32] = 0),
        ("a plataforma da C_c com o PCR 7", &|b: &mut Vec<u8>| {
            b[97 + 32] = 3
        }),
    ];
    for (qual, f) in recusas {
        if estragada(f).is_ok() {
            crate::log_error!("teste", "{}", qual);
            return Err("o campo estragado na plataforma foi aceito");
        }
    }
    for tamanho in [1, 31, 33, 63, 65, 96, 98, 193, 195] {
        if Configuracoes::dos_bytes(&alloc::vec![0u8; tamanho]).is_ok() {
            crate::log_error!("teste", "{} bytes", tamanho);
            return Err("um campo sem tamanho de forma nenhuma foi aceito");
        }
    }
    // As formas com a plataforma sem o PCR 4 da `C_a` previsto (o adversário
    // da I6.3): a de 97 bytes e a de 194 com as duas de agora são as de 32 e
    // 64 em outra grafia; a de 194 com o da `C_c` sem o da `C_a` selaria a
    // `C_a`, num boot sob a `C_c`, para o iniciador dela — o passo R a
    // refaria com o PCR 4 de agora, e o `cancel` da troca deixaria o
    // iniciador cancelado com a `C_a`. Nenhum caminho as grava, e nenhuma se
    // lê.
    let perigosa = Configuracoes {
        ativa: ca,
        candidata: Some(cc),
        plataformas: Plataformas {
            ativa: Plataforma::DE_AGORA,
            candidata: p(0x42),
        },
    };
    let mut so_a_de_agora = ca.to_vec();
    so_a_de_agora.extend_from_slice(&[0u8; TAM_DA_PLATAFORMA]);
    let mut as_duas_de_agora = so_a_de_agora.clone();
    as_duas_de_agora.extend_from_slice(&cc);
    as_duas_de_agora.extend_from_slice(&[0u8; TAM_DA_PLATAFORMA]);
    for (qual, b) in [
        ("97 bytes sem o PCR 4 da C_a", so_a_de_agora),
        ("194 bytes sem PCR 4 nenhum", as_duas_de_agora),
        (
            "194 bytes com o PCR 4 da C_c sem o da C_a",
            perigosa.em_bytes(),
        ),
    ] {
        if Configuracoes::dos_bytes(&b).is_ok() {
            crate::log_error!("teste", "{}", qual);
            return Err("a forma com a plataforma sem o PCR 4 da C_a foi aceita");
        }
    }
    // E sem o PCR 4 da `C_c` (o adversário da I6.6): a `C_c` com as de
    // agora é outra grafia da plataforma da `C_a`, e a com o PCR 7 previsto
    // sem o PCR 4 trancaria a confirmação na ida e volta da `C_a` de depois.
    // Nenhum caminho as grava, e nenhuma se lê.
    let com_o_pcr7 = |pcr4: Option<[u8; 32]>| Plataforma {
        pcr4,
        pcr7: Some([0x71; 32]),
    };
    for (qual, plataformas) in [
        (
            "194 bytes com o PCR 4 da C_a e a C_c de agora",
            Plataformas {
                ativa: p(0x41),
                candidata: Plataforma::DE_AGORA,
            },
        ),
        (
            "194 bytes com o PCR 7 nas duas e sem o PCR 4 da C_c",
            Plataformas {
                ativa: com_o_pcr7(Some([0x41; 32])),
                candidata: com_o_pcr7(None),
            },
        ),
    ] {
        let b = Configuracoes {
            ativa: ca,
            candidata: Some(cc),
            plataformas,
        }
        .em_bytes();
        if b.len() != 194 || Configuracoes::dos_bytes(&b).is_ok() {
            crate::log_error!("teste", "{}: {} bytes", qual, b.len());
            return Err("a forma com a plataforma sem o PCR 4 da C_c foi aceita");
        }
    }
    Ok(())
}

/// A compactação leva a plataforma prevista da `C_a`: com o journal em
/// memória com ela, a base tem o campo de 97 bytes, igual ao de agora, e
/// reaplicado ele dá as mesmas configurações. O PCR 4 da plataforma é o da
/// medição deste boot (ou, sem o PCR 4 na seleção, um que a previsão não
/// usa): a área não muda com ele. As de antes voltam, e a base de novo.
pub fn a_compactacao_leva_a_plataforma() -> Resultado {
    use diario::estado::tipo;
    let (Some(estado), Some(original)) = (
        crate::slots::estado_do_journal(),
        crate::slots::configuracoes_do_journal(),
    ) else {
        return Ok(());
    };
    let pcr4 = crate::selo::ativo()
        .and_then(|a| a.medicao.valor(4).copied())
        .unwrap_or([0x5A; 32]);
    let com = Configuracoes {
        plataformas: Plataformas {
            ativa: Plataforma {
                pcr4: Some(pcr4),
                pcr7: None,
            },
            candidata: Plataforma::DE_AGORA,
        },
        candidata: None,
        ..original
    };
    if original.candidata.is_some() {
        return Err("a suite tem uma configuracao armada fora de um caso");
    }
    crate::slots::trocar_o_estado_de_teste(Some(estado), Some(com));
    let r = (|| -> Resultado {
        crate::persistencia::compactar_de_teste()?;
        let mut campos = Vec::new();
        for r in super::todos_do_journal()?
            .iter()
            .filter(|r| r.tipo == tipo::BASE)
        {
            for e in crate::persistencia::entradas_de_teste(r)? {
                let c = diario::estado::ler_campos(e)?;
                if c.first() == Some(&&tipo::ATUALIZACAO_ESTADO.to_le_bytes()[..]) {
                    campos.push(c.get(4).map(|v| v.to_vec()));
                }
            }
        }
        let esperado = com.em_bytes();
        if esperado.len() != 97 || campos != [Some(esperado.clone())] {
            crate::log_error!("teste", "{:?}", campos);
            return Err("a base nao levou a plataforma prevista da C_a");
        }
        let (a, c) = crate::slots::campos(&estado);
        crate::slots::restaurar(&a, &c, Some(&esperado))?;
        if crate::slots::configuracoes_do_journal() != Some(com) {
            return Err("a entrada da base nao repoe a plataforma prevista");
        }
        Ok(())
    })();
    crate::slots::trocar_o_estado_de_teste(Some(estado), Some(original));
    let de_volta = crate::persistencia::compactar_de_teste();
    r.and(de_volta)
}

// ---------------------------------------------------------------------------
// A previsão
// ---------------------------------------------------------------------------

/// `selo::prever` com e sem a plataforma do journal: o PCR 4 da `C_a` e o da
/// `C_c` são os da plataforma de cada uma; sem as configurações, com as
/// plataformas de agora, ou para outra configuração, o de agora; os PCR 0,
/// 2 e 7 são sempre os de agora, e o 8 o da fórmula; numa seleção sem o
/// PCR 4 — a dos boots simulados —, nada a trocar.
pub fn prever_com_e_sem_a_plataforma() -> Resultado {
    use crate::selo::{self, Membro};
    let (ca, cc) = ([0xCA; 32], [0xCC; 32]);
    let membro = |c: [u8; 32]| Membro {
        versao: [0xA1; 32],
        configuracao: c,
    };
    let agora = Medicao::nova(selo::selecao_dos_selos(), &[[0x11; 32]; 5]).ok_or("a medicao")?;
    let conf = Configuracoes {
        ativa: ca,
        candidata: Some(cc),
        plataformas: Plataformas {
            ativa: Plataforma {
                pcr4: Some([0x44; 32]),
                pcr7: None,
            },
            candidata: Plataforma {
                pcr4: Some([0x55; 32]),
                pcr7: None,
            },
        },
    };
    let sem = Configuracoes {
        plataformas: Plataformas::DE_AGORA,
        ..conf
    };
    let pcr4 = |c: [u8; 32], confs: Option<&Configuracoes>| -> Result<[u8; 32], &'static str> {
        let mu = selo::prever(&membro(c), &agora, confs)?;
        for pcr in [0, 2, 7] {
            if mu.valor(pcr) != agora.valor(pcr) {
                return Err("a previsao mudou o PCR 0, o 2 ou o 7");
            }
        }
        let ev_m = registro_tcg::evento_do_manifesto(&[0xA1; 32]);
        let ev_c = configuracao::evento_de(&c);
        bm::pcr8_pela_formula(&mu, Some(&ev_m), Some(&ev_c))?;
        mu.valor(4).copied().ok_or("a previsao sem o PCR 4")
    };
    if pcr4(ca, Some(&conf))? != [0x44; 32] || pcr4(cc, Some(&conf))? != [0x55; 32] {
        return Err("a previsao nao usou a plataforma do journal de cada C");
    }
    for (qual, c, confs) in [
        ("sem as configuracoes", ca, None),
        ("com as plataformas de agora", cc, Some(&sem)),
        ("de outra configuracao", [0x0D; 32], Some(&conf)),
    ] {
        if pcr4(c, confs)? != [0x11; 32] {
            crate::log_error!("teste", "{}", qual);
            return Err("a previsao sem a plataforma nao usou o PCR 4 de agora");
        }
    }
    // A seleção sem o PCR 4: nada a trocar, e a previsão segue.
    let sem_o_4 = Selecao::nova(&[0, 2, 7, 8]).ok_or("a selecao")?;
    let agora = Medicao::nova(sem_o_4, &[[0x11; 32]; 4]).ok_or("a medicao")?;
    let mu = selo::prever(&membro(cc), &agora, Some(&conf))?;
    if mu.valor(4).is_some() || mu.valor(0) != agora.valor(0) {
        return Err("a previsao numa selecao sem o PCR 4 mudou outra coisa");
    }
    Ok(())
}

/// O registro real `base` com mais uma imagem no PCR 4, e os PCR 0–7 que a
/// reproduzem: o PCR 4 com duas imagens.
fn com_duas_imagens(
    base: &[u8],
    lidos: &[[u8; 32]; 8],
) -> Result<(Vec<u8>, [[u8; 32]; 8]), &'static str> {
    let algs = algoritmos(base)?;
    let mut r = base.to_vec();
    let mais = [0x3C; 32];
    r.extend(evento2(
        &algs,
        4,
        EV_EFI_BOOT_SERVICES_APPLICATION,
        &mais,
        &[0u8; 8],
    ));
    let mut l = *lidos;
    l[4] = ancora::medida::estendido(&l[4], &mais);
    Ok((r, l))
}

/// A (p) do PCR 4 pela função pura, com os registros reais do QEMU: o
/// previsto é o PCR 4 dos mesmos eventos com a imagem trocada, e o de agora
/// é o lido; a previsão cruzada confere com a medição de verdade — o
/// registro de depuração do OVMF com o Authenticode do iniciador de release
/// dá o PCR 4 do registro de release. E cada recusa, pelo que é: sem o
/// registro, a (g) inválida só na produção, nenhuma imagem, duas imagens, o
/// registro que não reproduz o PCR 4, e o declarado da `C_a` ausente,
/// ilegível ou outro.
pub fn a_previsao_do_pcr4_e_as_recusas() -> Resultado {
    let (dep, lidos) = real(0)?;
    let i = imagem(&dep)?;
    let ok = bm::prever_o_pcr4(Some(&dep), Declarado::Lido(i), &NOVO, false)?;
    let r4 = dep.resumo4.ok_or("o resumo do PCR 4")?;
    if ok.agora != lidos[4]
        || ok.previsto != cadeia_tcg::prever_pcr4(&r4, &NOVO, ancora::medida::estendido)
        || ok.previsto == ok.agora
    {
        return Err("a previsao do PCR 4 nao e a dos eventos com a imagem trocada");
    }
    // O mesmo iniciador: o previsto é o de agora.
    if bm::prever_o_pcr4(Some(&dep), Declarado::Lido(i), &i, false)?
        != (Pcr4Previsto {
            agora: lidos[4],
            previsto: lidos[4],
        })
    {
        return Err("o mesmo iniciador nao deu o mesmo PCR 4");
    }
    // A previsão cruzada contra a medição de verdade.
    let lidos_rel = pcrs_do_texto(OVMF_RELEASE.1)?;
    let rel = resumo_de(OVMF_RELEASE.0, &lidos_rel);
    let cruzada = bm::prever_o_pcr4(Some(&dep), Declarado::Lido(i), &imagem(&rel)?, false)?;
    if cruzada.previsto != lidos_rel[4] || imagem(&rel)? == i {
        return Err("a previsao com o iniciador de release nao deu o PCR 4 do registro de release");
    }
    // As recusas.
    let recusa = |p: Option<&ResumoDaPlataforma>, d: Declarado, producao: bool, motivo: &str| {
        match bm::prever_o_pcr4(p, d, &NOVO, producao) {
            Err(m) if m == motivo => Ok(()),
            outro => {
                crate::log_error!("teste", "{:?}, esperado: {}", outro, motivo);
                Err("a previsao do PCR 4 nao recusou pelo que e")
            }
        }
    };
    let nao_avaliada = ResumoDaPlataforma {
        avaliada: false,
        valida: false,
        imagens: 0,
        resumo4: None,
        resumo7: None,
    };
    recusa(None, Declarado::Lido(i), false, bm::SEM_REGISTRO_CONFERIDO)?;
    recusa(
        Some(&nao_avaliada),
        Declarado::Lido(i),
        false,
        bm::SEM_REGISTRO_CONFERIDO,
    )?;
    // O QEMU parte da localidade 0: a (g) inválida recusa só na produção.
    if dep.valida {
        return Err("o registro do QEMU deu a (g) valida");
    }
    recusa(Some(&dep), Declarado::Lido(i), true, bm::SEM_A_G)?;
    // A partida medida em hardware: a (g) válida passa também na produção.
    let ev_m = atualizacao::medicao::evento(
        atualizacao::medicao::Origem::Manifesto,
        crate::slots::ARQUITETURA,
        &[0x4D; 32],
    );
    let (r3, l3) = sintetico(3, &ev_m, 1)?;
    let c3 = registro_tcg::avaliar_o_registro(&r3, None, &l3, Some(&ev_m), Quando::DepoisDoFecho);
    let valida = ResumoDaPlataforma::da(&c3);
    if !valida.valida {
        crate::log_error!("teste", "{:?}", c3.falhas());
        return Err("o registro sintetico da localidade 3 nao deu a (g) valida");
    }
    bm::prever_o_pcr4(Some(&valida), Declarado::Lido(i), &NOVO, true)?;
    // Nenhuma imagem: o AAVMF `no-secboot`.
    let (sem_imagem, _) = real(2)?;
    recusa(
        Some(&sem_imagem),
        Declarado::Lido(i),
        false,
        bm::IMAGENS_NO_PCR4,
    )?;
    // Duas imagens.
    let (r2, l2) = com_duas_imagens(REAIS[0].1, &lidos)?;
    let duas = resumo_de(&r2, &l2);
    if duas.imagens != 2 {
        return Err("o registro com duas imagens nao as contou");
    }
    recusa(Some(&duas), Declarado::Lido(i), false, bm::IMAGENS_NO_PCR4)?;
    // O registro que não reproduz o PCR 4 lido.
    let mut outro4 = lidos;
    outro4[4][0] ^= 1;
    let nao_reproduz = resumo_de(REAIS[0].1, &outro4);
    if nao_reproduz.imagens != 1 {
        return Err("o registro que nao reproduz o PCR 4 perdeu a imagem");
    }
    recusa(
        Some(&nao_reproduz),
        Declarado::Lido(i),
        false,
        bm::PCR4_NAO_REPRODUZ,
    )?;
    // O declarado da `C_a`: ausente, ilegível, outro.
    for d in [
        Declarado::Ausente,
        Declarado::Ilegivel,
        Declarado::NaoConferido,
        Declarado::Lido(NOVO),
    ] {
        recusa(Some(&dep), d, false, bm::NAO_E_A_DECLARADA)?;
    }
    Ok(())
}

/// A conferência da plataforma nova na confirmação, pela função pura: a
/// imagem do PCR 4 tem de ser o iniciador da `C_c`, e o PCR 4 que o registro
/// reproduz, o previsto; na produção, a (g) válida; sem o registro, a
/// recusa.
pub fn a_confirmacao_da_plataforma_e_as_recusas() -> Resultado {
    let (dep, lidos) = real(0)?;
    let i = imagem(&dep)?;
    bm::conferir_a_plataforma_nova(Some(&dep), Declarado::Lido(i), &lidos[4], false)?;
    let recusa = |p: Option<&ResumoDaPlataforma>,
                  d: Declarado,
                  previsto: &[u8; 32],
                  producao: bool,
                  motivo: &str| {
        match bm::conferir_a_plataforma_nova(p, d, previsto, producao) {
            Err(m) if m == motivo => Ok(()),
            outro => {
                crate::log_error!("teste", "{:?}, esperado: {}", outro, motivo);
                Err("a conferencia da plataforma nova nao recusou pelo que e")
            }
        }
    };
    recusa(
        None,
        Declarado::Lido(i),
        &lidos[4],
        false,
        bm::SEM_REGISTRO_CONFERIDO,
    )?;
    recusa(Some(&dep), Declarado::Lido(i), &lidos[4], true, bm::SEM_A_G)?;
    recusa(
        Some(&dep),
        Declarado::Lido(NOVO),
        &lidos[4],
        false,
        bm::NAO_E_A_APROVADA,
    )?;
    recusa(
        Some(&dep),
        Declarado::Ausente,
        &lidos[4],
        false,
        bm::NAO_E_A_APROVADA,
    )?;
    recusa(
        Some(&dep),
        Declarado::Lido(i),
        &[0x77; 32],
        false,
        bm::NAO_E_O_PREVISTO,
    )?;
    let (sem_imagem, _) = real(2)?;
    recusa(
        Some(&sem_imagem),
        Declarado::Lido(i),
        &lidos[4],
        false,
        bm::IMAGENS_NO_PCR4,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// O `configure` e a confirmação pelo quórum
// ---------------------------------------------------------------------------

/// O interpretador de `plataforma/` na conferência: `plataforma/iniciador`
/// só com 64 dígitos hexadecimais minúsculos e a quebra de linha; um
/// arquivo estranho em `plataforma/` recusado, também no pedido conjunto (as
/// variáveis da I6.4: `variaveis_previstas`); e o iniciador declarado da
/// `C_a` não se remove.
pub fn o_interpretador_de_plataforma() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let (guardado, _) = configuracao::trocar_de_teste();
    configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(arquivo(&NOVO).as_bytes()))]);
    let r = cn::com_o_encenado(Some(cn::nada()), || {
        let maiusculas = format!("{}\n", "5A".repeat(32));
        let curto = format!("{}\n", "5a".repeat(31));
        let sem_quebra = "5a".repeat(32);
        let duas_quebras = format!("{}\n\n", "5a".repeat(32));
        for ruim in [
            b"XYZ\n".as_slice(),
            sem_quebra.as_bytes(),
            maiusculas.as_bytes(),
            curto.as_bytes(),
            duas_quebras.as_bytes(),
        ] {
            cn::encenar("plataforma/iniciador", Some(ruim))?;
            cn::recusa(
                "plataforma/iniciador: o iniciador declarado nao e 64",
                false,
                None,
            )?;
        }
        cn::encenar("plataforma/iniciador", None)?;
        cn::recusa("plataforma/iniciador nao se remove", false, None)?;
        crate::configuracao_nova::descartar();
        for estranho in ["plataforma/variaveis", "plataforma/outro"] {
            cn::encenar(estranho, Some(b"x\n"))?;
            cn::recusa("um arquivo estranho em plataforma/", false, None)?;
            cn::recusa("um arquivo estranho em plataforma/", true, None)?;
            crate::configuracao_nova::descartar();
        }
        // O certo passa na conferência.
        cn::encenar(
            "plataforma/iniciador",
            Some(arquivo(&[0x6B; 32]).as_bytes()),
        )?;
        crate::configuracao_nova::conferir_de_teste(false, None).map_err(|(_, m)| {
            crate::log_error!("teste", "{}", m);
            "a conferencia recusou o iniciador bem escrito"
        })?;
        Ok(())
    });
    configuracao::devolver_de_teste(guardado);
    r
}

/// O `configure` que troca o iniciador recusa o que não se prevê, com o
/// resumo da plataforma injetado, antes de gravar: sem o registro
/// conferido, sem imagem no PCR 4, e com a imagem que não é o iniciador
/// declarado da `C_a`; o journal não muda. O `configure` que não troca o
/// iniciador não precisa do registro: a `C_c` copia a plataforma da `C_a`.
pub fn o_configure_da_plataforma_recusa_o_que_nao_preve() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let (dep, _) = real(0)?;
    let i = imagem(&dep)?;
    let (sem_imagem, _) = real(2)?;
    let (guardado, _) = configuracao::trocar_de_teste();
    configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(arquivo(&i).as_bytes()))]);
    let injetada = registro_tcg::injetar_a_plataforma_de_teste(None);
    let r = cn::com_o_grupo(["administrador", "administrador", "administrador"], || {
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar("plataforma/iniciador", Some(arquivo(&NOVO).as_bytes()))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let casos = [
                (None, bm::SEM_REGISTRO_CONFERIDO),
                (Some(sem_imagem), bm::IMAGENS_NO_PCR4),
            ];
            for (p, motivo) in casos {
                registro_tcg::injetar_a_plataforma_de_teste(Some(p));
                recusado(&c_c, motivo, original)?;
            }
            // A imagem deste boot que não é a declarada da `C_a`.
            configuracao::aplicar_de_teste(&[(
                "plataforma/iniciador",
                Some(arquivo(&[0x6B; 32]).as_bytes()),
            )]);
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            registro_tcg::injetar_a_plataforma_de_teste(Some(Some(dep)));
            recusado(&c_c, bm::NAO_E_A_DECLARADA, original)?;
            Ok(())
        })?;
        // O `configure` que não troca o iniciador, sem registro nenhum: a
        // `C_c` copia a plataforma da `C_a` do journal.
        registro_tcg::injetar_a_plataforma_de_teste(Some(None));
        cn::com_o_encenado(Some(cn::nada()), || {
            let agentes = cn::medidos(Arquivo::Agentes);
            let mais = format!(
                "{}{}",
                core::str::from_utf8(&agentes).unwrap_or(""),
                cn::agente(0xF9, "caso-i63-sem-troca")
            );
            cn::encenar("agentes", Some(mais.as_bytes()))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let r = cn::acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure que nao troca o iniciador pediu o registro");
            }
            let da_ativa = original.map_or(Plataforma::DE_AGORA, |o| o.plataformas.ativa);
            let armadas = crate::slots::configuracoes_do_journal();
            let r = cn::acao("cancel", &c_c)?;
            if armadas
                != Some(Configuracoes {
                    ativa: c_a,
                    candidata: Some(c_c),
                    plataformas: Plataformas {
                        ativa: da_ativa,
                        candidata: da_ativa,
                    },
                })
            {
                crate::log_error!("teste", "{:?}", armadas);
                return Err("a C_c que nao troca o iniciador nao copiou a plataforma da C_a");
            }
            if !r.contains(r#""executed":true"#) {
                return Err("o cancel da configuracao nao executou");
            }
            Ok(())
        })
    });
    registro_tcg::injetar_a_plataforma_de_teste(injetada);
    configuracao::devolver_de_teste(guardado);
    cn::devolver_as_configuracoes(original).and(r)
}

/// O `configure` de `c_c` pelo quórum recusa com `motivo`, e o journal fica
/// em `original`.
fn recusado(c_c: &[u8; 32], motivo: &str, original: Option<Configuracoes>) -> Resultado {
    let r = cn::acao("configure", c_c)?;
    if !r.contains(r#""executed":false"#) || !r.contains(motivo) {
        crate::log_error!("teste", "{}, esperado: {}", r, motivo);
        return Err("o configure da troca do iniciador nao recusou pelo que e");
    }
    if crate::slots::configuracoes_do_journal() != original {
        return Err("o configure recusado mudou o journal");
    }
    Ok(())
}

/// A troca do iniciador armada de verdade, onde a cadeia de depois do fecho
/// deste boot tem o PCR 4 (o x86): o `configure` grava a plataforma da
/// `C_a` — o PCR 4 lido agora — e a da `C_c` — o previsto com o iniciador
/// novo —; num boot sob a `C_c` simulado (a instantânea com o iniciador
/// novo e a medida dela), a confirmação recusa — sem o registro, e com a
/// imagem deste boot, que não é o iniciador da `C_c` —, e o `C_c` continua
/// candidato; o `cancel` o tira, e a `C_a` fica com a plataforma dela.
pub fn a_troca_armada_e_a_confirmacao_que_recusa() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let Some(deste) = registro_tcg::plataforma_depois_do_fecho() else {
        return Ok(());
    };
    let Some(r4) = deste.resumo4 else {
        return Ok(());
    };
    let i = *r4.imagem();
    let agora = cadeia_tcg::prever_pcr4(&r4, &i, ancora::medida::estendido);
    let previsto = cadeia_tcg::prever_pcr4(&r4, &NOVO, ancora::medida::estendido);
    // O PCR 4 que a identidade deste boot mediu, se a seleção dela o tem: o
    // de agora é ele.
    if let Some(medido) = crate::selo::ativo().and_then(|a| a.medicao.valor(4).copied())
        && medido != agora
    {
        return Err("o PCR 4 que o registro reproduz nao e o da medicao do selo");
    }
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let medida = configuracao::medida().ok_or("sem medida")?;
    let (guardado, _) = configuracao::trocar_de_teste();
    configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(arquivo(&i).as_bytes()))]);
    let r = cn::com_o_grupo(["administrador", "administrador", "administrador"], || {
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar("plataforma/iniciador", Some(arquivo(&NOVO).as_bytes()))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let r = cn::acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure da troca do iniciador nao executou");
            }
            let armadas = crate::slots::configuracoes_do_journal();
            let esperadas = Configuracoes {
                ativa: c_a,
                candidata: Some(c_c),
                plataformas: Plataformas {
                    ativa: Plataforma {
                        pcr4: Some(agora),
                        pcr7: None,
                    },
                    candidata: Plataforma {
                        pcr4: Some(previsto),
                        pcr7: None,
                    },
                },
            };
            let confirmacao = (|| -> Resultado {
                if armadas != Some(esperadas) {
                    crate::log_error!("teste", "{:?}", armadas);
                    return Err("o configure nao gravou a plataforma de agora e a prevista");
                }
                // O boot sob a `C_c` simulado: o iniciador novo na
                // instantânea, e a medida dela.
                configuracao::aplicar_de_teste(&[(
                    "plataforma/iniciador",
                    Some(arquivo(&NOVO).as_bytes()),
                )]);
                configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
                    c: c_c,
                    evento: medida.evento,
                }));
                let r = (|| -> Resultado {
                    for (p, motivo) in [
                        (Some(None), bm::SEM_REGISTRO_CONFERIDO),
                        (None, bm::NAO_E_A_APROVADA),
                    ] {
                        let antes = registro_tcg::injetar_a_plataforma_de_teste(p);
                        let r = cn::acao("confirm-configuration", &c_c);
                        registro_tcg::injetar_a_plataforma_de_teste(antes);
                        let r = r?;
                        if !r.contains(r#""executed":false"#) || !r.contains(motivo) {
                            crate::log_error!("teste", "{}, esperado: {}", r, motivo);
                            return Err(
                                "a confirmacao da troca do iniciador nao recusou pelo que e",
                            );
                        }
                        if crate::slots::configuracoes_do_journal() != Some(esperadas) {
                            return Err("a confirmacao recusada mudou o journal");
                        }
                    }
                    Ok(())
                })();
                configuracao::trocar_a_medida_de_teste(Some(medida));
                configuracao::aplicar_de_teste(&[(
                    "plataforma/iniciador",
                    Some(arquivo(&i).as_bytes()),
                )]);
                r
            })();
            // O `cancel` tira a `C_c`, e a `C_a` fica com a plataforma dela.
            let r = cn::acao("cancel", &c_c)?;
            confirmacao?;
            let canceladas = crate::slots::configuracoes_do_journal();
            if !r.contains(r#""executed":true"#)
                || canceladas
                    != Some(Configuracoes {
                        ativa: c_a,
                        candidata: None,
                        plataformas: Plataformas {
                            ativa: Plataforma {
                                pcr4: Some(agora),
                                pcr7: None,
                            },
                            candidata: Plataforma::DE_AGORA,
                        },
                    })
            {
                crate::log_error!("teste", "{} {:?}", r, canceladas);
                return Err("o cancel nao deixou a C_a com a plataforma dela");
            }
            Ok(())
        })
    });
    configuracao::devolver_de_teste(guardado);
    cn::devolver_as_configuracoes(original).and(r)
}

// ---------------------------------------------------------------------------
// O adversário da I6.3: a declaração que não é a imagem deste boot
// ---------------------------------------------------------------------------

/// A declaração do iniciador da `C_a` que não é a imagem deste boot — a
/// ilegível, a ausente, a de outro iniciador: a de uma versão de antes da
/// (p), que aprovava `plataforma/iniciador` sem o ler, ou a do nascimento de
/// uma máquina de bancada — se conserta pelo quórum (o adversário da I6.3).
/// O `configure` que declara o iniciador deste boot não prevê troca
/// nenhuma: a `C_a` e a `C_c` ficam com o PCR 4 de agora, e nenhum selo
/// passa a aceitar outro iniciador. Antes do conserto, a declaração
/// ilegível herdada recusa a confirmação de qualquer configuração; depois
/// dele, a confirmação passa. A troca para outro iniciador, com a
/// declaração errada, continua recusada. Só onde a cadeia de depois do
/// fecho deste boot tem o PCR 4 (o x86), para o `configure` de verdade.
pub fn a_declaracao_que_nao_e_a_imagem_se_conserta() -> Resultado {
    o_conserto_pelo_quorum()?;
    o_conserto_puro()
}

/// A função pura: a troca para a imagem do registro não prevê nada, com
/// qualquer declaração; a troca para outro iniciador pede a declarada.
fn o_conserto_puro() -> Resultado {
    let (dep, lidos) = real(0)?;
    let i0 = imagem(&dep)?;
    for d in [
        Declarado::Ausente,
        Declarado::Ilegivel,
        Declarado::Lido(NOVO),
    ] {
        let conserto = bm::prever_o_pcr4(Some(&dep), d, &i0, false);
        if conserto
            != Ok(Pcr4Previsto {
                agora: lidos[4],
                previsto: lidos[4],
            })
        {
            crate::log_error!("teste", "{:?} -> {:?}", d, conserto);
            return Err("a declaracao da imagem deste boot nao se conserta: a previsao recusou");
        }
        if bm::prever_o_pcr4(Some(&dep), d, &NOVO, false) != Err(bm::NAO_E_A_DECLARADA) {
            return Err("a troca para outro iniciador passou com a declaracao errada");
        }
    }
    Ok(())
}

/// O conserto pelo quórum, onde a cadeia de depois do fecho deste boot tem
/// o PCR 4 (o x86): ver [`a_declaracao_que_nao_e_a_imagem_se_conserta`].
fn o_conserto_pelo_quorum() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let Some(deste) = registro_tcg::plataforma_depois_do_fecho() else {
        return Ok(());
    };
    let Some(r4) = deste.resumo4 else {
        return Ok(());
    };
    let i = *r4.imagem();
    let agora = Plataforma {
        pcr4: Some(cadeia_tcg::prever_pcr4(&r4, &i, ancora::medida::estendido)),
        pcr7: None,
    };
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let medida = configuracao::medida().ok_or("sem medida")?;
    let agentes_antes = configuracao::bytes(Arquivo::Agentes).ok();
    let certo = arquivo(&i);
    let ilegivel: &[u8] = b"XYZ\n";
    let outra = arquivo(&NOVO);
    let (guardado, _) = configuracao::trocar_de_teste();
    let r = cn::com_o_grupo(["administrador", "administrador", "administrador"], || {
        // 1. A declaração ilegível herdada: a confirmação de outra
        // configuração recusa por ela.
        configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(ilegivel))]);
        cn::com_o_encenado(None, || {
            let mais = format!(
                "{}{}",
                core::str::from_utf8(agentes_antes.as_deref().unwrap_or(&[])).unwrap_or(""),
                cn::agente(0xE7, "caso-adv-i63")
            );
            cn::encenar("agentes", Some(mais.as_bytes()))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            if !cn::acao("configure", &c_c)?.contains(r#""executed":true"#) {
                return Err("o configure de outra configuracao nao executou");
            }
            configuracao::aplicar_de_teste(&[("agentes", Some(mais.as_bytes()))]);
            configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
                c: c_c,
                evento: medida.evento,
            }));
            let r = cn::acao("confirm-configuration", &c_c);
            configuracao::trocar_a_medida_de_teste(Some(medida));
            configuracao::aplicar_de_teste(&[("agentes", agentes_antes.as_deref())]);
            let cancelada = cn::acao("cancel", &c_c)?;
            let r = r?;
            if !r.contains(r#""executed":false"#)
                || !r.contains(registro_tcg::INICIADOR_DECLARADO_ILEGIVEL)
            {
                crate::log_error!("teste", "{}", r);
                return Err("a confirmacao com o iniciador declarado ilegivel nao recusou por ele");
            }
            if !cancelada.contains(r#""executed":true"#) {
                return Err("o cancel da outra configuracao nao executou");
            }
            Ok(())
        })?;
        // 2. O conserto de cada declaração errada: o `configure` que declara
        // o iniciador deste boot executa, com o PCR 4 de agora nas duas
        // plataformas; o `cancel` o tira.
        for errada in [Some(ilegivel), None, Some(outra.as_bytes())] {
            configuracao::aplicar_de_teste(&[("plataforma/iniciador", errada)]);
            cn::com_o_encenado(None, || {
                cn::encenar("plataforma/iniciador", Some(certo.as_bytes()))?;
                let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
                let r = cn::acao("configure", &c_c)?;
                if !r.contains(r#""executed":true"#) {
                    crate::log_error!("teste", "declarado {:?}: {}", errada, r);
                    return Err("a declaracao do iniciador deste boot nao se conserta pelo quorum");
                }
                let armadas = crate::slots::configuracoes_do_journal();
                let cancelada = cn::acao("cancel", &c_c)?;
                if armadas
                    != Some(Configuracoes {
                        ativa: c_a,
                        candidata: Some(c_c),
                        plataformas: Plataformas {
                            ativa: agora,
                            candidata: agora,
                        },
                    })
                {
                    crate::log_error!("teste", "{:?}", armadas);
                    return Err("o conserto da declaracao previu uma troca");
                }
                if !cancelada.contains(r#""executed":true"#) {
                    return Err("o cancel do conserto nao executou");
                }
                Ok(())
            })?;
        }
        // 3. O conserto da ilegível confirma, num boot sob ele.
        configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(ilegivel))]);
        cn::com_o_encenado(None, || {
            cn::encenar("plataforma/iniciador", Some(certo.as_bytes()))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            if !cn::acao("configure", &c_c)?.contains(r#""executed":true"#) {
                return Err("a declaracao do iniciador deste boot nao se conserta pelo quorum");
            }
            configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(certo.as_bytes()))]);
            configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
                c: c_c,
                evento: medida.evento,
            }));
            let r = cn::acao("confirm-configuration", &c_c);
            configuracao::trocar_a_medida_de_teste(Some(medida));
            let r = r?;
            let confirmadas = crate::slots::configuracoes_do_journal();
            if !r.contains(r#""executed":true"#)
                || confirmadas
                    != Some(Configuracoes {
                        ativa: c_c,
                        candidata: None,
                        plataformas: Plataformas {
                            ativa: agora,
                            candidata: Plataforma::DE_AGORA,
                        },
                    })
            {
                crate::log_error!("teste", "{} {:?}", r, confirmadas);
                if confirmadas.is_some_and(|c| c.candidata == Some(c_c)) {
                    let _ = cn::acao("cancel", &c_c);
                }
                return Err("a confirmacao do conserto da declaracao nao passou");
            }
            Ok(())
        })
    });
    configuracao::devolver_de_teste(guardado);
    cn::devolver_as_configuracoes(original).and(r)
}
