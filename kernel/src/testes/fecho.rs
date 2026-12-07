//! Os casos do fecho do PCR 8 e do registro de eventos conferido (R13-BOOT,
//! I3).
//!
//! A suíte roda nas duas formas de boot: no x86, pelo firmware e pelo
//! iniciador, com o registro de eventos na entrega; no ARM, pelo `-kernel`,
//! sem firmware nem entrega — e as duas com o `swtpm`. O PCR 8 que os casos
//! leem é sempre o **8**, escrito aqui, e não a constante do módulo: um
//! fecho no PCR errado não passa por eles.
//!
//! A ordem importa: o par do selo descartável faz um segundo fecho, o de um
//! boot de teste, e vem depois dos que leem o PCR 8 do boot.

use ancora::medida::{Medicao, Selecao};

use super::Resultado;
use crate::fecho;
use crate::registro_tcg::{self, Pcr8, Registro};

/// O código do `TPM2_PCR_Event`, o comando do fecho — escrito aqui, e não
/// tirado da âncora: um fecho que voltasse a outro comando não passa pelos
/// casos que armam falhas nele.
const PCR_EVENT: u32 = 0x13C;

/// O PCR 8, pela leitura autenticada da âncora.
fn ler_o_pcr_8() -> Result<[u8; 32], &'static str> {
    let s = Selecao::nova(&[8]).ok_or("o PCR 8 nao e selecionavel")?;
    crate::persistencia::com_uma_ancora(|a, t| {
        a.ler_pcrs(t, s, &mut crate::persistencia::Sorteio)
            .map(|m| *m.valor(8).expect("lido na selecao"))
    })
    .map_err(|e| e.motivo())
}

/// O fecho do boot foi feito, uma vez, pelo boot, depois da abertura da
/// persistência; o PCR 8 do relato é o de antes estendido pelo fecho; e é o
/// que o TPM tem agora e o que a conferência leu. Sem TPM, o fecho diz que
/// não se fez.
pub fn o_fecho_do_boot() -> Resultado {
    if !crate::tpm::presente() {
        if fecho::estado() != fecho::Estado::SemTpm {
            return Err("sem TPM, o fecho nao disse que nao se fez");
        }
        if registro_tcg::resultado().registro != Registro::SemTpm {
            return Err("sem TPM, o registro nao disse por que nao conferiu");
        }
        return Ok(());
    }
    if fecho::estado() != fecho::Estado::Feito {
        crate::log_error!(
            "teste",
            "o fecho do boot: {} ({})",
            fecho::estado().em_ingles(),
            fecho::relato().motivo
        );
        return Err("o boot nao fez o fecho do PCR 8");
    }
    if fecho::via() != fecho::Via::Boot {
        return Err("o fecho nao veio do boot");
    }
    if !fecho::depois_da_abertura() {
        return Err("o fecho veio antes de a abertura da persistencia terminar");
    }
    let relato = fecho::relato();
    let (Some(antes), Some(depois)) = (relato.antes, relato.depois) else {
        return Err("o fecho nao guardou o PCR 8 de antes e o de depois");
    };
    let resumo = ancora::medida::resumo_do_evento(b"Duke fecho v1");
    if depois != ancora::medida::estendido(&antes, &resumo) {
        return Err("o PCR depois do fecho nao e o de antes estendido pelo fecho");
    }
    let agora = ler_o_pcr_8()?;
    if agora != depois {
        crate::log_error!(
            "teste",
            "o PCR 8 agora: {}; o do fecho: {}",
            crate::slots::hex(&agora),
            crate::slots::hex(&depois)
        );
        return Err("o PCR 8 que o TPM tem nao e o que o fecho deixou");
    }
    if registro_tcg::resultado().pcr8_lido != Some(agora) {
        return Err("a conferencia nao leu o PCR 8 que o fecho deixou");
    }
    Ok(())
}

/// O registro da entrega reproduz os PCR lidos, ou a informação diz por que
/// não — e nada mais. Com o iniciador dizendo que mediu, tem de conferir;
/// com o M de um slot, o PCR 8 tem de ser o esperado, e o registro, um
/// evento só no PCR 8, o do M.
pub fn registro_confere_com_os_pcrs() -> Resultado {
    let r = registro_tcg::resultado();
    crate::log_info!(
        "teste",
        "registro: {:?} ({}), pcr8 {:?} ({}), {} eventos, {} finais somados, {} do PCR 8",
        r.registro,
        r.motivo,
        r.pcr8,
        r.motivo_do_pcr8,
        r.eventos,
        r.finais_somados,
        r.eventos_do_pcr8
    );
    if !crate::tpm::presente() {
        return if r.registro == Registro::SemTpm && r.pcr8 == Pcr8::Desconhecido {
            Ok(())
        } else {
            Err("sem TPM, o registro nao disse que nao ha contra que conferir")
        };
    }
    let do_slot = crate::slots::arranque().is_some();
    // Pelo `-kernel`, sem entrega, o PCR 8 também tem o que esperar desde a
    // R13-I4: o `ev(C)` e o fecho sobre zero.
    let pelo_kernel = !do_slot && !registro_tcg::veio_de_uma_entrega();
    match (do_slot, pelo_kernel, r.pcr8) {
        (true, _, Pcr8::Esperado) | (false, true, Pcr8::Esperado) => {}
        (false, false, Pcr8::SemExpectativa) => {}
        _ => return Err("o PCR 8 lido nao e o esperado do M deste boot, ou nao se diz por que"),
    }
    match r.registro {
        Registro::Conferido => {
            if r.eventos == 0 {
                return Err("o registro conferido sem evento nenhum");
            }
            if do_slot && (r.eventos_do_pcr8 != 1 || !r.o_do_pcr8_e_o_de_m) {
                return Err("o registro conferido nao tem um evento so no PCR 8, o do M");
            }
            Ok(())
        }
        Registro::SemEntrega if !registro_tcg::veio_de_uma_entrega() => {
            if r.motivo.is_empty() {
                return Err("sem entrega, o registro nao diz por que");
            }
            Ok(())
        }
        Registro::Ausente
            if registro_tcg::palavra_do_iniciador() != Some(protocolo::estado_tcg::MEDIDO) =>
        {
            if r.motivo.is_empty() {
                return Err("sem registro, a informacao nao diz por que");
            }
            Ok(())
        }
        _ => Err("o registro de eventos da entrega nao conferiu com os PCR lidos"),
    }
}

/// O par: um segredo descartável, selado para o PCR 8 de agora, abre; depois
/// do fecho de um boot de teste — pela mesma função do fecho do boot —, não
/// abre (o TPM recusa no `PolicyPCR`); e um selado para o PCR 8 fechado
/// abre. A recusa vem do fecho, e não de um defeito da conta.
pub fn o_fecho_fecha_um_selo_descartavel() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    let so_o_8 = Selecao::nova(&[8]).ok_or("o PCR 8 nao e selecionavel")?;
    let mut segredo = [0u8; 32];
    crate::aleatorio::preencher(&mut segredo).map_err(|_| "sem entropia")?;
    let antes = ler_o_pcr_8()?;
    let medicao_antes = Medicao::nova(so_o_8, &[antes]).ok_or("a medicao de antes")?;
    let selado = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|a, c, t| {
        let s = a.selar_medido(
            t,
            c,
            &medicao_antes,
            &segredo,
            &mut crate::persistencia::Sorteio,
        )?;
        let aberto = a.abrir_medido(t, c, &medicao_antes, &s, &mut crate::persistencia::Sorteio)?;
        Ok((s, *aberto.como_bytes() == segredo))
    })
    .map_err(|e| e.motivo())?;
    if !selado.1 {
        return Err("o selo do PCR 8 de agora abriu outro segredo");
    }
    let selado = selado.0;

    // O fecho de um boot de teste, pela mesma função do boot, no PCR dele.
    let (_, depois) = fecho::estender_e_conferir(fecho::PCR, false).map_err(|e| e.motivo())?;

    let recusa = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|a, c, t| {
        Ok(a.abrir_medido(
            t,
            c,
            &medicao_antes,
            &selado,
            &mut crate::persistencia::Sorteio,
        )
        .map(|_| ()))
    })
    .map_err(|e| e.motivo())?;
    match recusa {
        Err(ancora::Erro::Codigo(ancora::codigo::MEDICAO_DIFERENTE)) => {}
        Ok(()) => return Err("o selo do PCR 8 de antes do fecho abriu depois dele"),
        Err(e) => {
            crate::log_error!("teste", "o selo de antes, depois do fecho: {}", e.motivo());
            return Err("o selo de antes do fecho nao foi recusado pela medicao");
        }
    }

    let agora = ler_o_pcr_8()?;
    let esperado = ancora::medida::estendido(&antes, &fecho::resumo());
    if agora != esperado || depois != esperado {
        return Err("o PCR 8 depois do fecho de teste nao e o de antes estendido pelo fecho");
    }
    let medicao_depois = Medicao::nova(so_o_8, &[esperado]).ok_or("a medicao de depois")?;
    let mut outro = [0u8; 32];
    crate::aleatorio::preencher(&mut outro).map_err(|_| "sem entropia")?;
    let abriu = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|a, c, t| {
        let s = a.selar_medido(
            t,
            c,
            &medicao_depois,
            &outro,
            &mut crate::persistencia::Sorteio,
        )?;
        let aberto =
            a.abrir_medido(t, c, &medicao_depois, &s, &mut crate::persistencia::Sorteio)?;
        Ok(*aberto.como_bytes() == outro)
    })
    .map_err(|e| e.motivo())?;
    if !abriu {
        return Err("o selo do PCR 8 fechado abriu outro segredo");
    }
    Ok(())
}

/// O segundo pedido de fecho, pelo boot e pelo caminho do fim, não estende
/// de novo: o estado, o caminho e o PCR 8 ficam como estavam.
pub fn o_fecho_e_idempotente() -> Resultado {
    let estado = fecho::estado();
    let via = fecho::via();
    let antes = if crate::tpm::presente() {
        Some(ler_o_pcr_8()?)
    } else {
        None
    };
    fecho::fechar();
    if estado == fecho::Estado::Feito && fecho::no_fim(fecho::Via::Panico).is_some() {
        return Err("o caminho do fim tentou um fecho ja feito");
    }
    if fecho::estado() != estado || fecho::via() != via {
        return Err("o segundo pedido mudou o estado do fecho");
    }
    let depois = if crate::tpm::presente() {
        Some(ler_o_pcr_8()?)
    } else {
        None
    };
    if antes != depois {
        return Err("o segundo pedido de fecho estendeu o PCR 8 de novo");
    }
    Ok(())
}

/// O recuo do fecho: a primeira âncora falha no `TPM2_PCR_Event` — o TPM
/// recusa o HMAC adulterado no caminho —, e o fecho se faz por uma âncora
/// nova, com a EK conferida contra a da persistência aberta. Num PCR de
/// teste (o 16, o de depuração), para não mexer no PCR 8 do boot. A âncora
/// da persistência segue de pé depois.
pub fn o_fecho_tenta_de_novo_por_outra_ancora() -> Resultado {
    use crate::tpm::falhas::{Falha, armar, desarmar, pendente};
    const PCR_DE_TESTE: u32 = 16;
    if !crate::tpm::presente() {
        return Ok(());
    }
    armar(PCR_EVENT, Falha::ComandoAdulterado, 1);
    let r = fecho::estender_com_recuo(PCR_DE_TESTE);
    let sobrou = pendente();
    desarmar();
    if sobrou {
        return Err("a falha armada no PCR_Event nao aconteceu");
    }
    let (antes, depois) = match r {
        Ok(v) => v,
        Err(e) => {
            crate::log_error!("teste", "o fecho com o recuo: {}", e.motivo());
            return Err("o fecho desistiu na primeira ancora, sem tentar outra");
        }
    };
    if depois != ancora::medida::estendido(&antes, &fecho::resumo()) {
        return Err("o PCR de teste depois do recuo nao e o de antes estendido pelo fecho");
    }
    // A EK do recuo é a da persistência aberta: com outra no lugar dela — o
    // barramento que responde com outra chave —, o recuo é recusado antes
    // de qualquer sessão, e o PCR não anda.
    if crate::persistencia::ek_fixada().is_some() {
        let s = Selecao::nova(&[PCR_DE_TESTE]).ok_or("o PCR de teste nao e selecionavel")?;
        let ler = || {
            crate::persistencia::com_uma_ancora(|a, t| {
                a.ler_pcrs(t, s, &mut crate::persistencia::Sorteio)
                    .map(|m| *m.valor(PCR_DE_TESTE).expect("lido na selecao"))
            })
            .map_err(|e| e.motivo())
        };
        let antes = ler()?;
        crate::persistencia::trocar_a_ek_do_recuo_de_teste(true);
        armar(PCR_EVENT, Falha::ComandoAdulterado, 1);
        let r = fecho::estender_com_recuo(PCR_DE_TESTE);
        desarmar();
        crate::persistencia::trocar_a_ek_do_recuo_de_teste(false);
        match r {
            Err(ancora::Erro::ChaveDoTpmTrocada) => {}
            Ok(_) => return Err("o recuo fechou por uma ancora sem a EK da persistencia"),
            Err(e) => {
                crate::log_error!("teste", "o recuo com outra EK: {}", e.motivo());
                return Err("o recuo com outra EK nao foi recusado pela EK");
            }
        }
        if ler()? != antes {
            return Err("o recuo recusado estendeu o PCR de teste");
        }
    } else {
        crate::log_warn!(
            "teste",
            "a persistencia esta fechada: a EK do recuo nao se confere neste boot"
        );
    }
    // E a âncora da persistência, que recebeu o comando recusado, segue boa.
    ler_o_pcr_8().map(|_| ())
}

/// Os bancos que o `swtpm` da suíte aloca além do SHA-256 — os quatro do
/// `GetActivePcrBanks` medidos na bancada (`docs/DECISOES.md`, R13-BOOT
/// I0) —, com o tamanho do resumo de cada um.
const OUTROS_BANCOS: [(u16, usize, &str); 3] = [
    (0x0004, 20, "SHA-1"),
    (0x000C, 48, "SHA-384"),
    (0x000D, 64, "SHA-512"),
];

/// `TPM2_PCR_Read` cru, sem sessão, de um PCR num banco que não é o SHA-256
/// — a âncora só lê esse —, com o resumo de `tam` bytes. Um observador da
/// suíte, não um caminho do kernel: o resultado não é autenticado, e não
/// sai daqui. `None` se o banco não está alocado.
fn ler_cru(
    t: &mut crate::tpm::Interface,
    banco: u16,
    tam: usize,
    pcr: u32,
) -> Result<Option<[u8; 64]>, ancora::Erro> {
    use ancora::Tpm;
    let malformado = ancora::Erro::RespostaMalformada("o PCR_Read cru malformado");
    let mut c = [0u8; 20];
    c[0..2].copy_from_slice(&0x8001u16.to_be_bytes());
    c[2..6].copy_from_slice(&20u32.to_be_bytes());
    c[6..10].copy_from_slice(&0x17Eu32.to_be_bytes());
    c[10..14].copy_from_slice(&1u32.to_be_bytes());
    c[14..16].copy_from_slice(&banco.to_be_bytes());
    c[16] = 3;
    c[17 + (pcr / 8) as usize] = 1 << (pcr % 8);
    let mut r = [0u8; ancora::MAIOR_QUADRO];
    let n = t.trocar(&c, &mut r)?;
    let r = &r[..n];
    // cabeçalho (10) | updateCounter (4) | TPML_PCR_SELECTION (10) |
    // TPML_DIGEST (4, e 2 + tam por resumo)
    if n < 28 || r[6..10] != [0, 0, 0, 0] {
        return Err(malformado);
    }
    match u32::from_be_bytes([r[24], r[25], r[26], r[27]]) {
        0 if n == 28 => Ok(None),
        1 if tam <= 64 && n == 30 + tam && u16::from_be_bytes([r[28], r[29]]) as usize == tam => {
            let mut v = [0u8; 64];
            v[..tam].copy_from_slice(&r[30..]);
            Ok(Some(v))
        }
        _ => Err(malformado),
    }
}

/// O fecho estende **todo** banco alocado do PCR, e não só o SHA-256: o
/// fecho de teste, pela mesma função do boot, no PCR 16 (o de depuração, o
/// do caso do recuo), move o SHA-1, o SHA-384 e o SHA-512 dele — que o
/// `TPM2_PCR_Extend` com o resumo SHA-256 só deixava como estavam. O
/// SHA-256 a própria função confere. Os outros bancos são lidos crus, sem
/// sessão: a suíte só observa; o valor exato deles fica com os casos da
/// âncora no hospedeiro, que têm o SHA-384 e o SHA-512.
pub fn o_fecho_estende_todos_os_bancos() -> Resultado {
    const PCR_DE_TESTE: u32 = 16;
    if !crate::tpm::presente() {
        return Ok(());
    }
    let ler = || {
        crate::persistencia::com_uma_ancora(|_, t| {
            let mut v = [None; OUTROS_BANCOS.len()];
            for (i, (banco, tam, _)) in OUTROS_BANCOS.iter().enumerate() {
                v[i] = ler_cru(t, *banco, *tam, PCR_DE_TESTE)?;
            }
            Ok(v)
        })
        .map_err(|e| e.motivo())
    };
    let antes = ler()?;
    let (antes256, depois256) =
        fecho::estender_e_conferir(PCR_DE_TESTE, false).map_err(|e| e.motivo())?;
    if depois256 == antes256 {
        return Err("o fecho de teste nao moveu o banco SHA-256");
    }
    let depois = ler()?;
    for (i, (_, _, nome)) in OUTROS_BANCOS.iter().enumerate() {
        let (Some(a), Some(d)) = (antes[i], depois[i]) else {
            crate::log_error!("teste", "o banco {} do PCR de teste nao esta alocado", nome);
            return Err("um banco que o swtpm aloca nao esta alocado");
        };
        if a == d {
            crate::log_error!(
                "teste",
                "o banco {} do PCR de teste nao andou com o fecho",
                nome
            );
            return Err("o fecho nao estendeu todos os bancos do PCR");
        }
    }
    Ok(())
}
