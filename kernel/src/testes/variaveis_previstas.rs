//! A C-3 (p) do PCR 7 (R13-I6, I6.4): as variáveis do Secure Boot
//! previstas. O campo da plataforma com o PCR 7 — a ida e a volta, a forma
//! única —, a previsão do selo com ele, a previsão e a conferência pela
//! função pura com os registros reais do `dbx` (os do programa EFI de
//! bancada: o mesmo firmware com o `dbx` vazio e com a lista da medição), e
//! o `configure` e a confirmação pelo quórum, com o resumo da plataforma
//! injetado — os boots simulados da suíte, no PCR 23, não têm o PCR 7 — ou o
//! deste boot, onde a cadeia de depois do fecho o tem (o x86, pelo OVMF).
//!
//! Nenhum caso confirma uma troca: a área da suíte ficaria selada para um
//! `dbx` que nenhum boot dela tem. A troca inteira, até a confirmação, é dos
//! cenários da bancada (`cargo xtask atualizacao`).

use alloc::format;
use alloc::vec::Vec;

use ancora::medida::{Medicao, Selecao};
use atualizacao::cadeia_tcg::{
    self, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, ErroDaPrevisao,
    GUID_BASE_DE_SEGURANCA, Variavel,
};

use super::Resultado;
use super::configuracao_nova as cn;
use super::selo_medido::{algoritmos, evento2, pcrs_do_texto, sintetico};
use crate::boot_medido::{self as bm, Pcr7Previsto, RecusaDoPcr7};
use crate::configuracao::{self, Arquivo};
use crate::registro_tcg::{self, Quando, ResumoDaPlataforma};
use crate::slots::{Configuracoes, Plataforma, Plataformas, TAM_DA_PLATAFORMA};

/// Um registro real e os PCR 0–7 dele.
type Real = (&'static [u8], &'static str);

/// Os registros do `dbx` (`atualizacao/tests/registros`, a I6.4): o OVMF e
/// o AAVMF `secboot` de uma rodada só da medição, com o `dbx` vazio das
/// variáveis da bancada (`a`) e com a lista da medição (`b`).
const DBX: [(Real, Real); 2] = [
    (
        (
            include_bytes!(
                "../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-dbx-a.registro"
            ),
            include_str!("../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-dbx-a.pcr"),
        ),
        (
            include_bytes!(
                "../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-dbx-b.registro"
            ),
            include_str!("../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-dbx-b.pcr"),
        ),
    ),
    (
        (
            include_bytes!(
                "../../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-dbx-a.registro"
            ),
            include_str!(
                "../../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-dbx-a.pcr"
            ),
        ),
        (
            include_bytes!(
                "../../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-dbx-b.registro"
            ),
            include_str!(
                "../../../atualizacao/tests/registros/aavmf-2024.02-secboot-aarch64-dbx-b.pcr"
            ),
        ),
    ),
];

/// A lista do `dbx` dos registros `b`: uma `EFI_SIGNATURE_LIST` de resumos
/// SHA-256, o dono `duke-bancada-dbx` e o SHA-256 de cada semente do
/// cenário `dbx` da medição (`xtask/src/medicao.rs`).
fn dbx_da_medicao() -> Vec<u8> {
    let sementes: [&[u8]; 2] = [b"duke: o dbx da medicao, 1", b"duke: o dbx da medicao, 2"];
    let mut v = Vec::new();
    v.extend_from_slice(&[
        0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43,
        0x28,
    ]);
    v.extend_from_slice(&(28u32 + 48 * 2).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&48u32.to_le_bytes());
    for s in sementes {
        v.extend_from_slice(b"duke-bancada-dbx");
        v.extend_from_slice(&ancora::medida::resumo_das_partes(&[s]));
    }
    v
}

/// O resumo da plataforma de um registro e dos PCR 0–7 dele.
fn resumo_de(registro: &[u8], lidos: &[[u8; 32]; 8]) -> ResumoDaPlataforma {
    let c = registro_tcg::avaliar_o_registro(registro, None, lidos, None, Quando::DepoisDoFecho);
    ResumoDaPlataforma::da(&c)
}

/// O resumo e os PCR de um registro real.
fn real(r: Real) -> Result<(ResumoDaPlataforma, [[u8; 32]; 8]), &'static str> {
    let lidos = pcrs_do_texto(r.1)?;
    Ok((resumo_de(r.0, &lidos), lidos))
}

/// A `UEFI_VARIABLE_DATA` de uma variável da base de segurança.
fn estrutura(nome: &str, dado: &[u8]) -> Vec<u8> {
    let nome: Vec<u8> = nome.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut v = Vec::new();
    v.extend_from_slice(&GUID_BASE_DE_SEGURANCA);
    v.extend_from_slice(&((nome.len() / 2) as u64).to_le_bytes());
    v.extend_from_slice(&(dado.len() as u64).to_le_bytes());
    v.extend_from_slice(&nome);
    v.extend_from_slice(dado);
    v
}

/// O registro `base` com mais um evento no PCR 7 — o tipo, o resumo e o dado
/// —, e os PCR 0–7 que o reproduzem.
fn com_mais_um_no_pcr7(
    base: &[u8],
    lidos: &[[u8; 32]; 8],
    tipo: u32,
    resumo: &[u8; 32],
    dado: &[u8],
) -> Result<(Vec<u8>, [[u8; 32]; 8]), &'static str> {
    let algs = algoritmos(base)?;
    let mut r = base.to_vec();
    r.extend(evento2(&algs, 7, tipo, resumo, dado));
    let mut l = *lidos;
    l[7] = ancora::medida::estendido(&l[7], resumo);
    Ok((r, l))
}

/// O registro `base` com o evento `DRIVER_CONFIG` do `dbx` virado
/// `AUTHORITY`: o mesmo resumo — os PCR não mudam —, e o `dbx` sem o evento
/// dele no PCR 7.
fn sem_o_evento_do_dbx(base: &[u8]) -> Result<Vec<u8>, &'static str> {
    let nome: Vec<u8> = "dbx".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let e = atualizacao::registro_tcg::ler(base)
        .map_err(|_| "o registro real nao se le")?
        .filter_map(Result::ok)
        .find(|e| {
            e.pcr == 7
                && e.tipo == EV_EFI_VARIABLE_DRIVER_CONFIG
                && cadeia_tcg::ler_variavel(e.dado).is_some_and(|v| v.nome_utf16 == nome)
        })
        .ok_or("o registro real nao tem o evento do dbx")?;
    let mut r = base.to_vec();
    r[e.deslocamento + 4..e.deslocamento + 8]
        .copy_from_slice(&EV_EFI_VARIABLE_AUTHORITY.to_le_bytes());
    Ok(r)
}

/// Uma plataforma com o PCR 4 e, se há, o PCR 7.
fn plat(pcr4: u8, pcr7: Option<u8>) -> Plataforma {
    Plataforma {
        pcr4: Some([pcr4; 32]),
        pcr7: pcr7.map(|b| [b; 32]),
    }
}

// ---------------------------------------------------------------------------
// O campo
// ---------------------------------------------------------------------------

/// O campo das configurações com o PCR 7 previsto: a ida e a volta (97 bytes
/// com o PCR 4 e o 7 da `C_a`; 194 com os dois nas duas; 194 com só o PCR 4
/// nas duas, como a I6.3); a plataforma de cada `C`; e a forma única: a
/// `C_c` com o PCR 7 sem o da `C_a` — a forma que, num boot sob as
/// variáveis novas, selaria a `C_a` para elas pelo passo R —, a `C_a` com
/// ele sem o da `C_c`, o PCR 7 sem o PCR 4 da `C_a`, bytes num PCR 7
/// ausente e uma marca desconhecida, recusados.
pub fn o_campo_com_o_pcr7_ida_e_volta() -> Resultado {
    let (ca, cc) = ([0xCA; 32], [0xCC; 32]);
    let casos = [
        (
            Configuracoes {
                ativa: ca,
                candidata: None,
                plataformas: Plataformas {
                    ativa: plat(0x41, Some(0x71)),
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
                    ativa: plat(0x41, Some(0x71)),
                    candidata: plat(0x41, Some(0x72)),
                },
            },
            194,
        ),
        (
            Configuracoes {
                ativa: ca,
                candidata: Some(cc),
                plataformas: Plataformas {
                    ativa: plat(0x41, None),
                    candidata: plat(0x42, None),
                },
            },
            194,
        ),
    ];
    for (c, tamanho) in casos {
        let b = c.em_bytes();
        if b.len() != tamanho || Configuracoes::dos_bytes(&b) != Ok(Some(c)) {
            crate::log_error!("teste", "{} bytes: {:?}", b.len(), c);
            return Err("o campo com o PCR 7 nao fez a ida e a volta");
        }
    }
    let c = casos[1].0;
    if c.plataforma_de(&ca).pcr7 != Some([0x71; 32])
        || c.plataforma_de(&cc).pcr7 != Some([0x72; 32])
    {
        return Err("o PCR 7 de cada C nao e o do campo");
    }
    // A forma única.
    let perigosas = [
        (
            "a C_c com o PCR 7 sem o da C_a",
            Plataformas {
                ativa: plat(0x41, None),
                candidata: plat(0x41, Some(0x72)),
            },
        ),
        (
            "a C_a com o PCR 7 sem o da C_c",
            Plataformas {
                ativa: plat(0x41, Some(0x71)),
                candidata: plat(0x42, None),
            },
        ),
        (
            "o PCR 7 da C_a sem o PCR 4 dela",
            Plataformas {
                ativa: Plataforma {
                    pcr4: None,
                    pcr7: Some([0x71; 32]),
                },
                candidata: Plataforma {
                    pcr4: None,
                    pcr7: Some([0x72; 32]),
                },
            },
        ),
    ];
    for (qual, plataformas) in perigosas {
        let b = Configuracoes {
            ativa: ca,
            candidata: Some(cc),
            plataformas,
        }
        .em_bytes();
        if Configuracoes::dos_bytes(&b).is_ok() {
            crate::log_error!("teste", "{}", qual);
            return Err("o campo com o PCR 7 fora da forma unica foi aceito");
        }
    }
    // A forma de 97 bytes com o PCR 7 e sem o PCR 4.
    let mut so_o_7 = ca.to_vec();
    so_o_7.push(2);
    so_o_7.extend_from_slice(&[0; 32]);
    so_o_7.extend_from_slice(&[0x71; 32]);
    if so_o_7.len() != 32 + TAM_DA_PLATAFORMA || Configuracoes::dos_bytes(&so_o_7).is_ok() {
        return Err("o PCR 7 sem o PCR 4 da C_a foi aceito");
    }
    // Os estragos da forma de 194 bytes: a máscara da `C_a` está no byte
    // 32, o PCR 7 dela de 65 a 96; a da `C_c`, no 129.
    let boa = casos[2].0.em_bytes();
    let estragos: [(&str, usize, u8); 4] = [
        ("bytes no PCR 7 ausente da C_a", 70, 1),
        ("bytes no PCR 7 ausente da C_c", 97 + 70, 1),
        ("uma marca desconhecida na C_a", 32, 1 | 4),
        ("uma marca desconhecida na C_c", 129, 1 | 0x80),
    ];
    for (qual, i, v) in estragos {
        let mut b = boa.clone();
        b[i] = v;
        if Configuracoes::dos_bytes(&b).is_ok() {
            crate::log_error!("teste", "{}", qual);
            return Err("o campo estragado no PCR 7 foi aceito");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A previsão
// ---------------------------------------------------------------------------

/// `selo::prever` com o PCR 7 da plataforma: o da `C_a` e o da `C_c` são os
/// de cada uma, o PCR 4 o de cada uma também, e o 0 e o 2 os de agora; sem
/// o PCR 7 previsto, o de agora; numa seleção sem o PCR 7, nada a trocar.
pub fn prever_com_o_pcr7() -> Resultado {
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
            ativa: plat(0x44, Some(0x77)),
            candidata: plat(0x55, Some(0x78)),
        },
    };
    let pcrs = |c: [u8; 32], confs: &Configuracoes| -> Result<([u8; 32], [u8; 32]), &'static str> {
        let mu = selo::prever(&membro(c), &agora, Some(confs))?;
        for pcr in [0, 2] {
            if mu.valor(pcr) != agora.valor(pcr) {
                return Err("a previsao mudou o PCR 0 ou o 2");
            }
        }
        Ok((
            mu.valor(4).copied().ok_or("a previsao sem o PCR 4")?,
            mu.valor(7).copied().ok_or("a previsao sem o PCR 7")?,
        ))
    };
    if pcrs(ca, &conf)? != ([0x44; 32], [0x77; 32]) || pcrs(cc, &conf)? != ([0x55; 32], [0x78; 32])
    {
        return Err("a previsao nao usou o PCR 7 da plataforma de cada C");
    }
    let sem_o_7 = Configuracoes {
        plataformas: Plataformas {
            ativa: plat(0x44, None),
            candidata: plat(0x55, None),
        },
        ..conf
    };
    if pcrs(cc, &sem_o_7)? != ([0x55; 32], [0x11; 32]) {
        return Err("a previsao sem o PCR 7 previsto nao usou o de agora");
    }
    // A seleção sem o PCR 7: nada a trocar.
    let sem_o_7 = Selecao::nova(&[0, 2, 4, 8]).ok_or("a selecao")?;
    let agora = Medicao::nova(sem_o_7, &[[0x11; 32]; 4]).ok_or("a medicao")?;
    let mu = selo::prever(&membro(cc), &agora, Some(&conf))?;
    if mu.valor(7).is_some() || mu.valor(4) != Some(&[0x55; 32]) {
        return Err("a previsao numa selecao sem o PCR 7 mudou outra coisa");
    }
    Ok(())
}

/// A (p) do PCR 7 pela função pura, com os registros reais do `dbx`: o de
/// agora é o lido; o previsto com a lista nova declarada é o PCR 7 medido no
/// boot com ela — a previsão cruzada, nos dois firmwares e nos dois
/// sentidos —; uma autoridade fica como está. E cada recusa, pelo que é: sem
/// o registro, a (g) inválida só na produção, o PCR 7 que não se reproduz,
/// o `dbx` sem o evento dele, um evento de variável sem a forma conferida,
/// mudar o `SecureBoot`, a variável repetida.
pub fn a_previsao_do_pcr7_e_as_recusas() -> Resultado {
    let dbx = dbx_da_medicao();
    for (a, b) in DBX {
        let (pa, la) = real(a)?;
        let (pb, lb) = real(b)?;
        let ida = bm::prever_o_pcr7(Some(&pa), &[(Variavel::Dbx, &dbx)], false).map_err(|e| {
            crate::log_error!("teste", "{}", e);
            "a previsao do dbx recusou"
        })?;
        let volta = bm::prever_o_pcr7(Some(&pb), &[(Variavel::Dbx, &[])], false)
            .map_err(|_| "a previsao do dbx vazio recusou")?;
        if ida
            != (Pcr7Previsto {
                agora: la[7],
                previsto: lb[7],
            })
            || volta
                != (Pcr7Previsto {
                    agora: lb[7],
                    previsto: la[7],
                })
            || la[7] == lb[7]
        {
            crate::log_error!("teste", "{:?} {:?}", ida, volta);
            return Err("a previsao cruzada do dbx nao deu o PCR 7 medido");
        }
        // Sem nada declarado, e com o mesmo dbx: o de agora.
        for novas in [&[][..], &[(Variavel::Dbx, &dbx[..])][..]] {
            if bm::prever_o_pcr7(Some(&pb), novas, false).map(|p| p.previsto) != Ok(lb[7]) {
                return Err("a previsao sem troca nao deu o PCR 7 de agora");
            }
        }
        // A confirmação: o lido é o previsto.
        bm::conferir_o_pcr7_novo(Some(&pb), &lb[7], false)?;
        if bm::conferir_o_pcr7_novo(Some(&pa), &lb[7], false) != Err(bm::NAO_E_O_PREVISTO7) {
            return Err("a confirmacao aceitou um PCR 7 que nao e o previsto");
        }
        // Uma autoridade conferida no PCR 7 fica como está: com ela nos dois
        // registros, o previsto é o PCR 7 do registro b com ela.
        let autoridade = estrutura("db", b"um certificado");
        let r_aut = ancora::medida::resumo_das_partes(&[&autoridade]);
        let (ra, la2) =
            com_mais_um_no_pcr7(a.0, &la, EV_EFI_VARIABLE_AUTHORITY, &r_aut, &autoridade)?;
        let com_autoridade = resumo_de(&ra, &la2);
        let p = bm::prever_o_pcr7(Some(&com_autoridade), &[(Variavel::Dbx, &dbx)], false)
            .map_err(|_| "a previsao com a autoridade recusou")?;
        if p.agora != la2[7] || p.previsto != ancora::medida::estendido(&lb[7], &r_aut) {
            return Err("a previsao recalculou a autoridade");
        }
    }
    // As recusas, no OVMF.
    let (a, _) = DBX[0];
    let (pa, la) = real(a)?;
    let recusa = |p: Option<&ResumoDaPlataforma>,
                  novas: &[(Variavel, &[u8])],
                  producao: bool,
                  esperada: RecusaDoPcr7| {
        match bm::prever_o_pcr7(p, novas, producao) {
            Err(e) if e == esperada => Ok(()),
            outro => {
                crate::log_error!("teste", "{:?}, esperada: {:?}", outro, esperada);
                Err("a previsao do PCR 7 nao recusou pelo que e")
            }
        }
    };
    let dbx_novo: [(Variavel, &[u8]); 1] = [(Variavel::Dbx, &dbx)];
    let nao_avaliada = ResumoDaPlataforma {
        avaliada: false,
        valida: false,
        imagens: 0,
        resumo4: None,
        resumo7: None,
    };
    let registro = RecusaDoPcr7::Registro;
    recusa(None, &dbx_novo, false, registro(bm::SEM_REGISTRO_CONFERIDO))?;
    recusa(
        Some(&nao_avaliada),
        &dbx_novo,
        false,
        registro(bm::SEM_REGISTRO_CONFERIDO),
    )?;
    if pa.valida {
        return Err("o registro do QEMU deu a (g) valida");
    }
    recusa(Some(&pa), &dbx_novo, true, registro(bm::SEM_A_G))?;
    // A partida medida em hardware: a (g) válida passa na produção.
    let ev_m = atualizacao::medicao::evento(
        atualizacao::medicao::Origem::Manifesto,
        crate::slots::ARQUITETURA,
        &[0x4D; 32],
    );
    let (r3, l3) = sintetico(3, &ev_m, 1)?;
    let c3 = registro_tcg::avaliar_o_registro(&r3, None, &l3, Some(&ev_m), Quando::DepoisDoFecho);
    let valida = ResumoDaPlataforma::da(&c3);
    if !valida.valida {
        return Err("o registro sintetico da localidade 3 nao deu a (g) valida");
    }
    bm::prever_o_pcr7(Some(&valida), &dbx_novo, true).map_err(|_| "a (g) valida recusou")?;
    // O PCR 7 que o registro não reproduz.
    let mut outro7 = la;
    outro7[7][0] ^= 1;
    recusa(
        Some(&resumo_de(a.0, &outro7)),
        &dbx_novo,
        false,
        registro(bm::PCR7_NAO_REPRODUZ),
    )?;
    // O dbx sem o evento dele: a regra pura não dá o resumo do PCR 7.
    let sem_dbx = resumo_de(&sem_o_evento_do_dbx(a.0)?, &la);
    if !sem_dbx.avaliada || sem_dbx.resumo4.is_none() {
        return Err("o registro sem o evento do dbx perdeu outra coisa");
    }
    recusa(
        Some(&sem_dbx),
        &dbx_novo,
        false,
        registro(bm::PCR7_NAO_REPRODUZ),
    )?;
    // Um evento de variável no PCR 7 sem a forma conferida: o resumo não é
    // nem o da estrutura nem o do dado.
    let opaco = estrutura("dbx", b"x");
    let (ro, lo) =
        com_mais_um_no_pcr7(a.0, &la, EV_EFI_VARIABLE_DRIVER_CONFIG, &[0x3C; 32], &opaco)?;
    recusa(
        Some(&resumo_de(&ro, &lo)),
        &dbx_novo,
        false,
        registro(bm::PCR7_NAO_REPRODUZ),
    )?;
    // A previsão: o SecureBoot, a repetida.
    recusa(
        Some(&pa),
        &[(Variavel::SecureBoot, &[1])],
        false,
        RecusaDoPcr7::Previsao(ErroDaPrevisao::SecureBoot),
    )?;
    recusa(
        Some(&pa),
        &[(Variavel::Dbx, &dbx), (Variavel::Dbx, &[])],
        false,
        RecusaDoPcr7::Previsao(ErroDaPrevisao::Repetida(Variavel::Dbx)),
    )?;
    let texto = format!(
        "{}",
        RecusaDoPcr7::Previsao(ErroDaPrevisao::SemEvento(Variavel::Dbx))
    );
    if !texto.starts_with("dbx: ") || !texto.is_ascii() {
        return Err("a recusa da variavel sem evento nao diz qual");
    }
    // A conferência da confirmação recusa pelo registro como a previsão.
    if bm::conferir_o_pcr7_novo(None, &la[7], false) != Err(bm::SEM_REGISTRO_CONFERIDO)
        || bm::conferir_o_pcr7_novo(Some(&pa), &la[7], true) != Err(bm::SEM_A_G)
        || bm::conferir_o_pcr7_novo(Some(&sem_dbx), &la[7], false) != Err(bm::PCR7_NAO_REPRODUZ)
    {
        return Err("a conferencia do PCR 7 nao recusou pelo registro");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// O `configure` e a confirmação pelo quórum
// ---------------------------------------------------------------------------

/// O interpretador de `plataforma/variaveis/`: as quatro se aprovam, com
/// quaisquer bytes, e cada arquivo é o da variável do mesmo nome; o
/// `SecureBoot` é a recusa da C-c; outra variável é desconhecida; o
/// `plataforma/variaveis` como arquivo, e outro arquivo em `plataforma/`,
/// estranhos — também no pedido conjunto.
pub fn o_interpretador_das_variaveis() -> Resultado {
    for a in Arquivo::TODOS {
        if let Some(v) = a.variavel()
            && a.relativo() != format!("plataforma/variaveis/{}", v.nome())
        {
            return Err("o arquivo de uma variavel nao tem o nome dela");
        }
    }
    if !cn::de_um_slot() {
        return Ok(());
    }
    let (guardado, _) = configuracao::trocar_de_teste();
    let r = cn::com_o_encenado(Some(cn::nada()), || {
        for (caminho, trecho) in [
            (
                "plataforma/variaveis/SecureBoot",
                "mudar o SecureBoot fica fora da previsao",
            ),
            ("plataforma/variaveis/dbt", "uma variavel desconhecida"),
            ("plataforma/variaveis/DBX", "uma variavel desconhecida"),
            ("plataforma/variaveis", "um arquivo estranho em plataforma/"),
            ("plataforma/outro", "um arquivo estranho em plataforma/"),
        ] {
            cn::encenar(caminho, Some(b"\x01"))?;
            cn::recusa(trecho, false, None)?;
            cn::recusa(trecho, true, None)?;
            crate::configuracao_nova::descartar();
        }
        for nome in ["PK", "KEK", "db", "dbx"] {
            cn::encenar(
                &format!("plataforma/variaveis/{nome}"),
                Some(&dbx_da_medicao()),
            )?;
        }
        crate::configuracao_nova::conferir_de_teste(false, None).map_err(|(_, m)| {
            crate::log_error!("teste", "{}", m);
            "a conferencia recusou as quatro variaveis"
        })?;
        Ok(())
    });
    configuracao::devolver_de_teste(guardado);
    r
}

/// O `configure` de `c_c` pelo quórum recusa com `motivo`, e o journal fica
/// em `original`.
fn recusado(c_c: &[u8; 32], motivo: &str, original: Option<Configuracoes>) -> Resultado {
    let r = cn::acao("configure", c_c)?;
    if !r.contains(r#""executed":false"#) || !r.contains(motivo) {
        crate::log_error!("teste", "{}, esperado: {}", r, motivo);
        return Err("o configure das variaveis nao recusou pelo que e");
    }
    if crate::slots::configuracoes_do_journal() != original {
        return Err("o configure recusado mudou o journal");
    }
    Ok(())
}

/// O `configure` que declara uma variável recusa o que não se prevê, com o
/// resumo da plataforma injetado, antes de gravar: sem o registro
/// conferido, com o PCR 7 que não se reproduz, com o `dbx` sem o evento
/// dele, e com a imagem do PCR 4 que não é o iniciador declarado da `C_a` —
/// a linha de base vale também para as variáveis —; o journal não muda. A
/// remoção de uma variável declarada só tira a declaração: o `configure`
/// executa sem o registro, e a `C_c` copia a plataforma da `C_a`.
pub fn o_configure_das_variaveis_recusa_o_que_nao_preve() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let (a, _) = DBX[0];
    let (pa, la) = real(a)?;
    let i = *pa.resumo4.as_ref().ok_or("o resumo do PCR 4")?.imagem();
    let mut outro7 = la;
    outro7[7][0] ^= 1;
    let nao_reproduz = resumo_de(a.0, &outro7);
    let sem_dbx = resumo_de(&sem_o_evento_do_dbx(a.0)?, &la);
    let declarado = format!("{}\n", crate::slots::hex(&i));
    let (guardado, _) = configuracao::trocar_de_teste();
    configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(declarado.as_bytes()))]);
    let injetada = registro_tcg::injetar_a_plataforma_de_teste(None);
    let r = cn::com_o_grupo(["administrador", "administrador", "administrador"], || {
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar("plataforma/variaveis/dbx", Some(&dbx_da_medicao()))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            for (p, motivo) in [
                (None, bm::SEM_REGISTRO_CONFERIDO),
                (Some(nao_reproduz), bm::PCR7_NAO_REPRODUZ),
                (Some(sem_dbx), bm::PCR7_NAO_REPRODUZ),
            ] {
                registro_tcg::injetar_a_plataforma_de_teste(Some(p));
                recusado(&c_c, motivo, original)?;
            }
            // A imagem deste boot que não é a declarada da `C_a`.
            configuracao::aplicar_de_teste(&[(
                "plataforma/iniciador",
                Some(format!("{}\n", crate::slots::hex(&[0x6B; 32])).as_bytes()),
            )]);
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            registro_tcg::injetar_a_plataforma_de_teste(Some(Some(pa)));
            recusado(&c_c, bm::NAO_E_A_DECLARADA, original)?;
            configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(declarado.as_bytes()))]);
            Ok(())
        })?;
        // A remoção da declaração: sem o registro, a `C_c` copia a da `C_a`.
        configuracao::aplicar_de_teste(&[("plataforma/variaveis/dbx", Some(&dbx_da_medicao()))]);
        registro_tcg::injetar_a_plataforma_de_teste(Some(None));
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar("plataforma/variaveis/dbx", None)?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let r = cn::acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure que tira a declaracao do dbx pediu o registro");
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
                return Err("a C_c que tira a declaracao do dbx previu uma troca");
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

/// As variáveis armadas de verdade, onde a cadeia de depois do fecho deste
/// boot tem o PCR 4 e o PCR 7 (o x86): o `configure` do `dbx` grava a
/// plataforma da `C_a` — o PCR 4 e o PCR 7 lidos agora — e a da `C_c` — o
/// PCR 4 de agora e o PCR 7 previsto com a lista nova —; num boot sob a
/// `C_c` simulado (a instantânea com o `dbx` declarado e a medida dela), a
/// confirmação recusa — sem o registro, e com o PCR 7 deste boot, que não é
/// o previsto —, e o `C_c` continua candidato; o `cancel` o tira, e a `C_a`
/// fica com a plataforma dela. E o iniciador e o `dbx` juntos, num
/// `configure` só: o PCR 4 e o PCR 7 previstos.
pub fn as_variaveis_armadas_e_a_confirmacao_que_recusa() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let Some(deste) = registro_tcg::plataforma_depois_do_fecho() else {
        return Ok(());
    };
    let (Some(r4), Some(r7)) = (deste.resumo4, deste.resumo7) else {
        return Ok(());
    };
    let i = *r4.imagem();
    let dbx = dbx_da_medicao();
    let estender = ancora::medida::estendido;
    let resumir = ancora::medida::resumo_das_partes;
    let agora4 = cadeia_tcg::prever_pcr4(&r4, &i, estender);
    let novo4 = cadeia_tcg::prever_pcr4(&r4, &[0x5A; 32], estender);
    let agora7 = cadeia_tcg::prever_pcr7(&r7, &[], resumir, estender).map_err(|_| "o PCR 7")?;
    let previsto7 = cadeia_tcg::prever_pcr7(&r7, &[(Variavel::Dbx, &dbx)], resumir, estender)
        .map_err(|_| "o PCR 7 previsto")?;
    if previsto7 == agora7 {
        return Err("a lista nova nao muda o PCR 7 deste boot");
    }
    if let Some(medido) = crate::selo::ativo().and_then(|a| a.medicao.valor(7).copied())
        && medido != agora7
    {
        return Err("o PCR 7 que o registro reproduz nao e o da medicao do selo");
    }
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let medida = configuracao::medida().ok_or("sem medida")?;
    let declarado = format!("{}\n", crate::slots::hex(&i));
    let (guardado, _) = configuracao::trocar_de_teste();
    configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(declarado.as_bytes()))]);
    let da_ativa = Plataforma {
        pcr4: Some(agora4),
        pcr7: Some(agora7),
    };
    let r = cn::com_o_grupo(["administrador", "administrador", "administrador"], || {
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar("plataforma/variaveis/dbx", Some(&dbx))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let r = cn::acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure do dbx nao executou");
            }
            let armadas = crate::slots::configuracoes_do_journal();
            let esperadas = Configuracoes {
                ativa: c_a,
                candidata: Some(c_c),
                plataformas: Plataformas {
                    ativa: da_ativa,
                    candidata: Plataforma {
                        pcr4: Some(agora4),
                        pcr7: Some(previsto7),
                    },
                },
            };
            let confirmacao = (|| -> Resultado {
                if armadas != Some(esperadas) {
                    crate::log_error!("teste", "{:?}", armadas);
                    return Err("o configure nao gravou o PCR 7 de agora e o previsto");
                }
                // O boot sob a `C_c` simulado: o dbx declarado na
                // instantânea, e a medida dela.
                configuracao::aplicar_de_teste(&[("plataforma/variaveis/dbx", Some(&dbx))]);
                configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
                    c: c_c,
                    evento: medida.evento,
                }));
                let r = (|| -> Resultado {
                    for (p, motivo) in [
                        (Some(None), bm::SEM_REGISTRO_CONFERIDO),
                        (None, bm::NAO_E_O_PREVISTO7),
                    ] {
                        let antes = registro_tcg::injetar_a_plataforma_de_teste(p);
                        let r = cn::acao("confirm-configuration", &c_c);
                        registro_tcg::injetar_a_plataforma_de_teste(antes);
                        let r = r?;
                        if !r.contains(r#""executed":false"#) || !r.contains(motivo) {
                            crate::log_error!("teste", "{}, esperado: {}", r, motivo);
                            return Err("a confirmacao do dbx nao recusou pelo que e");
                        }
                        if crate::slots::configuracoes_do_journal() != Some(esperadas) {
                            return Err("a confirmacao recusada mudou o journal");
                        }
                    }
                    Ok(())
                })();
                configuracao::trocar_a_medida_de_teste(Some(medida));
                configuracao::aplicar_de_teste(&[("plataforma/variaveis/dbx", None)]);
                r
            })();
            let r = cn::acao("cancel", &c_c)?;
            confirmacao?;
            let canceladas = crate::slots::configuracoes_do_journal();
            if !r.contains(r#""executed":true"#)
                || canceladas
                    != Some(Configuracoes {
                        ativa: c_a,
                        candidata: None,
                        plataformas: Plataformas {
                            ativa: da_ativa,
                            candidata: Plataforma::DE_AGORA,
                        },
                    })
            {
                crate::log_error!("teste", "{} {:?}", r, canceladas);
                return Err("o cancel nao deixou a C_a com a plataforma dela");
            }
            Ok(())
        })?;
        // O iniciador e o dbx juntos, num configure só.
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar(
                "plataforma/iniciador",
                Some(format!("{}\n", crate::slots::hex(&[0x5A; 32])).as_bytes()),
            )?;
            cn::encenar("plataforma/variaveis/dbx", Some(&dbx))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let r = cn::acao("configure", &c_c)?;
            let armadas = crate::slots::configuracoes_do_journal();
            let cancelada = cn::acao("cancel", &c_c)?;
            if !r.contains(r#""executed":true"#)
                || armadas
                    != Some(Configuracoes {
                        ativa: c_a,
                        candidata: Some(c_c),
                        plataformas: Plataformas {
                            ativa: da_ativa,
                            candidata: Plataforma {
                                pcr4: Some(novo4),
                                pcr7: Some(previsto7),
                            },
                        },
                    })
            {
                crate::log_error!("teste", "{} {:?}", r, armadas);
                return Err("o configure do iniciador e do dbx juntos nao previu os dois");
            }
            if !cancelada.contains(r#""executed":true"#) {
                return Err("o cancel do iniciador e do dbx nao executou");
            }
            Ok(())
        })
    });
    configuracao::devolver_de_teste(guardado);
    cn::devolver_as_configuracoes(original).and(r)
}

// ---------------------------------------------------------------------------
// O adversário da I6.4
// ---------------------------------------------------------------------------

/// O OVMF com o iniciador de release (`atualizacao/tests/registros`, a
/// I6.0): o mesmo firmware dos registros do `dbx`, outro Authenticode no
/// PCR 4, e o `dbx` vazio no PCR 7.
const OVMF_RELEASE: Real = (
    include_bytes!("../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-release.registro"),
    include_str!("../../../atualizacao/tests/registros/ovmf-2024.02-x86_64-release.pcr"),
);

/// A imagem do PCR 4 de um resumo.
fn imagem_de(p: &ResumoDaPlataforma) -> Result<[u8; 32], &'static str> {
    p.resumo4
        .as_ref()
        .map(|r| *r.imagem())
        .ok_or("o registro nao tem o resumo do PCR 4")
}

/// O texto de `plataforma/iniciador` de um Authenticode.
fn declaracao(a: &[u8; 32]) -> alloc::string::String {
    format!("{}\n", crate::slots::hex(a))
}

/// O PCR 7 herdado na troca só do iniciador (o adversário da I6.4): depois
/// de um `dbx` confirmado — o boot do registro `dbx-b`, e a `C_a` do journal
/// com a plataforma dele —, o `configure` que troca só o iniciador (para o
/// de release) grava o PCR 7 da `C_a` nas duas plataformas, sem relê-lo, e o
/// PCR 4 pelo registro: o de agora e o do release. A confirmação dessa
/// troca, num boot sob a `C_c` com o iniciador novo e o PCR 4 previsto mas o
/// `dbx` de antes (o registro de release, com o `dbx` vazio), confere também
/// o PCR 7 herdado — que não é o deste boot — e recusa; o journal não muda.
pub fn o_pcr7_herdado_na_troca_do_iniciador() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let (_, b) = DBX[0];
    let (pb, lb) = real(b)?;
    let (prel, lrel) = real(OVMF_RELEASE)?;
    let (ib, irel) = (imagem_de(&pb)?, imagem_de(&prel)?);
    let r4 = pb.resumo4.as_ref().ok_or("o resumo do PCR 4")?;
    if cadeia_tcg::prever_pcr4(r4, &irel, ancora::medida::estendido) != lrel[4] {
        return Err("o registro do dbx com o Authenticode do release nao preve o PCR 4 do release");
    }
    if lrel[7] == lb[7] {
        return Err("o registro do release tem o PCR 7 do dbx novo");
    }
    let herdada = Plataforma {
        pcr4: Some(lb[4]),
        pcr7: Some(lb[7]),
    };
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let medida = configuracao::medida().ok_or("sem medida")?;
    // O journal depois do `dbx` confirmado: a `C_a` com a plataforma dele.
    cn::devolver_as_configuracoes(Some(Configuracoes {
        ativa: c_a,
        candidata: None,
        plataformas: Plataformas {
            ativa: herdada,
            candidata: Plataforma::DE_AGORA,
        },
    }))?;
    let (guardado, _) = configuracao::trocar_de_teste();
    configuracao::aplicar_de_teste(&[("plataforma/iniciador", Some(declaracao(&ib).as_bytes()))]);
    let injetada = registro_tcg::injetar_a_plataforma_de_teste(Some(Some(pb.clone())));
    let r = cn::com_o_grupo(["administrador", "administrador", "administrador"], || {
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar("plataforma/iniciador", Some(declaracao(&irel).as_bytes()))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let r = cn::acao("configure", &c_c)?;
            if !r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure da troca do iniciador depois do dbx nao executou");
            }
            let esperadas = Configuracoes {
                ativa: c_a,
                candidata: Some(c_c),
                plataformas: Plataformas {
                    ativa: herdada,
                    candidata: Plataforma {
                        pcr4: Some(lrel[4]),
                        pcr7: Some(lb[7]),
                    },
                },
            };
            let armadas = crate::slots::configuracoes_do_journal();
            let confirmacao = (|| -> Resultado {
                if armadas != Some(esperadas) {
                    crate::log_error!("teste", "{:?}", armadas);
                    return Err(
                        "a troca do iniciador nao levou o PCR 7 herdado as duas plataformas",
                    );
                }
                // O boot sob a `C_c` simulado: o iniciador novo declarado e
                // medido, com o `dbx` de antes.
                configuracao::aplicar_de_teste(&[(
                    "plataforma/iniciador",
                    Some(declaracao(&irel).as_bytes()),
                )]);
                configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
                    c: c_c,
                    evento: medida.evento,
                }));
                let antes = registro_tcg::injetar_a_plataforma_de_teste(Some(Some(prel.clone())));
                let r = cn::acao("confirm-configuration", &c_c);
                registro_tcg::injetar_a_plataforma_de_teste(antes);
                configuracao::trocar_a_medida_de_teste(Some(medida));
                configuracao::aplicar_de_teste(&[(
                    "plataforma/iniciador",
                    Some(declaracao(&ib).as_bytes()),
                )]);
                let r = r?;
                if !r.contains(r#""executed":false"#) || !r.contains(bm::NAO_E_O_PREVISTO7) {
                    crate::log_error!("teste", "{}", r);
                    return Err("a confirmacao da troca do iniciador nao conferiu o PCR 7 herdado");
                }
                if crate::slots::configuracoes_do_journal() != Some(esperadas) {
                    return Err("a confirmacao recusada mudou o journal");
                }
                Ok(())
            })();
            let cancelada = cn::acao("cancel", &c_c)?;
            confirmacao?;
            if !cancelada.contains(r#""executed":true"#) {
                return Err("o cancel da troca do iniciador nao executou");
            }
            Ok(())
        })
    });
    registro_tcg::injetar_a_plataforma_de_teste(injetada);
    configuracao::devolver_de_teste(guardado);
    cn::devolver_as_configuracoes(original).and(r)
}

/// A variável que a `C_a` declara e este boot não tem (o adversário da
/// I6.4): o nascimento, ou uma versão de antes da (p) — que aprovava
/// `plataforma/` sem o ler —, deixa na `C_a` um `plataforma/variaveis/dbx`
/// que não é o deste boot (o registro `dbx-a`, com o `dbx` vazio). O
/// `configure` que troca outra variável (o `db`) previa o PCR 7 com o `dbx`
/// de agora, e a `C_c` declararia um `dbx` que o selo dela não exige — que
/// o quórum leria como em vigor. A recusa, como a do iniciador declarado; o
/// journal não muda. A declaração se conserta no mesmo `configure`,
/// declarando a de agora (vazia) ou tirando-a: só o `db` se prevê.
pub fn a_variavel_declarada_que_nao_e_a_deste_boot() -> Resultado {
    if !cn::de_um_slot() {
        return Ok(());
    }
    let (a, _) = DBX[0];
    let (pa, la) = real(a)?;
    let ia = imagem_de(&pa)?;
    let r7 = pa.resumo7.as_deref().ok_or("o resumo do PCR 7")?;
    let db = dbx_da_medicao();
    let com_o_db = cadeia_tcg::prever_pcr7(
        r7,
        &[(Variavel::Db, &db)],
        ancora::medida::resumo_das_partes,
        ancora::medida::estendido,
    )
    .map_err(|_| "o PCR 7 com o db novo")?;
    let original = crate::slots::configuracoes_do_journal();
    let c_a = crate::slots::configuracao_ativa().ok_or("sem a configuracao ativa")?;
    let (guardado, _) = configuracao::trocar_de_teste();
    // A `C_a` declara o iniciador deste boot e um `dbx` que ele não tem.
    configuracao::aplicar_de_teste(&[
        ("plataforma/iniciador", Some(declaracao(&ia).as_bytes())),
        ("plataforma/variaveis/dbx", Some(&dbx_da_medicao())),
    ]);
    let injetada = registro_tcg::injetar_a_plataforma_de_teste(Some(Some(pa.clone())));
    let r = cn::com_o_grupo(["administrador", "administrador", "administrador"], || {
        cn::com_o_encenado(Some(cn::nada()), || {
            cn::encenar("plataforma/variaveis/db", Some(&db))?;
            let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
            let r = cn::acao("configure", &c_c)?;
            if r.contains(r#""executed":true"#) {
                crate::log_error!("teste", "{:?}", crate::slots::configuracoes_do_journal());
                let _ = cn::acao("cancel", &c_c);
                return Err(
                    "a C_c herdou um dbx declarado que nao e o deste boot, e o configure executou",
                );
            }
            if !r.contains(bm::VARIAVEL_NAO_E_A_DECLARADA) {
                crate::log_error!("teste", "{}", r);
                return Err("o configure com o dbx declarado falso nao recusou pelo que e");
            }
            if crate::slots::configuracoes_do_journal() != original {
                return Err("o configure recusado mudou o journal");
            }
            Ok(())
        })?;
        for conserto in [Some(&[][..]), None] {
            cn::com_o_encenado(Some(cn::nada()), || {
                cn::encenar("plataforma/variaveis/db", Some(&db))?;
                cn::encenar("plataforma/variaveis/dbx", conserto)?;
                let c_c = crate::configuracao_nova::c_do_encenado_de_teste()?;
                let r = cn::acao("configure", &c_c)?;
                let armadas = crate::slots::configuracoes_do_journal();
                let cancelada = cn::acao("cancel", &c_c)?;
                if !r.contains(r#""executed":true"#) {
                    crate::log_error!("teste", "{:?}: {}", conserto, r);
                    return Err("o conserto da declaracao do dbx nao executou");
                }
                let esperadas = Configuracoes {
                    ativa: c_a,
                    candidata: Some(c_c),
                    plataformas: Plataformas {
                        ativa: Plataforma {
                            pcr4: Some(la[4]),
                            pcr7: Some(la[7]),
                        },
                        candidata: Plataforma {
                            pcr4: Some(la[4]),
                            pcr7: Some(com_o_db),
                        },
                    },
                };
                if armadas != Some(esperadas) {
                    crate::log_error!("teste", "{:?}", armadas);
                    return Err("o conserto da declaracao do dbx nao previu so o db");
                }
                if !cancelada.contains(r#""executed":true"#) {
                    return Err("o cancel do conserto nao executou");
                }
                Ok(())
            })?;
        }
        Ok(())
    });
    registro_tcg::injetar_a_plataforma_de_teste(injetada);
    configuracao::devolver_de_teste(guardado);
    cn::devolver_as_configuracoes(original).and(r)
}
