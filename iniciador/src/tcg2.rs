//! O que o firmware e o TPM entregam — só o relatório (R13-BOOT, I0).
//!
//! # O que este módulo faz, e o que não faz
//!
//! **Relata.** Pergunta ao firmware se há o `EFI_TCG2_PROTOCOL`, quais
//! bancos de PCR estão ativos, e lê o registro de eventos do boot; lê os
//! PCR 0 a 15 de cada banco ativo pelo `TPM2_PCR_Read`; e escreve tudo na
//! serial, em hexadecimal, para a bancada (`cargo xtask medicao`) conferir
//! do lado de fora que o registro reproduz os PCR.
//!
//! **Não mede.** Nenhum `HashLogExtendEvent`, nenhum `PCR_Extend`, nenhuma
//! mudança de banco: o único comando que vai ao TPM é a leitura. O iniciador
//! não decide nada com o que lê, e o kernel não recebe nada daqui — a
//! entrega do registro ao kernel é outro incremento.
//!
//! # Por que o relatório não interpreta
//!
//! Porque este programa é a base de confiança de quem vem depois. Cada
//! linha interpretada aqui é código que pode errar sem ninguém notar; o que
//! sai em bytes crus é conferido do lado de fora, pelo leitor do `xtask`,
//! que tem os testes e as mutações. A única conta que o iniciador faz é
//! achar o fim do registro — e se a conta não fechar, ele diz e despeja só
//! o que sabe ser válido.
//!
//! # O formato
//!
//! Todas as linhas começam por `iniciador: tcg2:`. O registro sai em
//! pedaços de 32 bytes (`registro <deslocamento> <hex>`), e fecha com a
//! contagem e o CRC-32 dos bytes despejados, para a bancada perceber uma
//! linha perdida ou trocada na serial.

use core::fmt::Write;

use crate::{alvo, crc32, efi, relatar};

/// O maior registro que se despeja: 64 KiB, o que o OVMF reserva. Acima
/// disso o relatório diz que cortou.
const MAIOR_REGISTRO: usize = 64 * 1024;

/// Quantos bytes cada linha do registro carrega.
const POR_LINHA: usize = 32;

/// O tamanho que se oferece ao `GetCapability`: acima dos 36 bytes que a
/// estrutura tem no EDK II, e o primeiro byte diz isso ao firmware.
const TAMANHO_DA_CAPACIDADE: usize = 64;

/// Quantos bytes da resposta de um `TPM2_PCR_Read` se despejam.
const MAIOR_RESPOSTA: usize = 1024;

/// Os bancos que o `GetActivePcrBanks` nomeia, em bits, com o algoritmo do
/// TPM de cada um: SHA-1, SHA-256, SHA-384, SHA-512 e SM3-256.
const BANCOS: [(u32, u16); 5] = [
    (0x1, 0x0004),
    (0x2, 0x000B),
    (0x4, 0x000C),
    (0x8, 0x000D),
    (0x10, 0x0012),
];

/// Escreve `dados` em hexadecimal, sem separador, na serial.
fn hex(dados: &[u8]) {
    for byte in dados {
        let _ = write!(alvo::Serial, "{byte:02x}");
    }
}

/// O tamanho em bytes de um resumo do algoritmo `alg` do TPM, para os que
/// este programa sabe medir; `None` para qualquer outro.
fn tamanho_do_resumo(alg: u16) -> Option<usize> {
    match alg {
        0x0004 => Some(20),
        0x000B | 0x0012 => Some(32),
        0x000C => Some(48),
        0x000D => Some(64),
        _ => None,
    }
}

/// Quantos bytes tem o evento que começa em `inicio`, dentro de `area`.
///
/// Os dois formatos do registro: o primeiro evento é o `TCG_PCR_EVENT`
/// antigo (o PCR, o tipo, um resumo SHA-1, o tamanho e o dado); os outros
/// são o `TCG_PCR_EVENT2` (o PCR, o tipo, a lista de resumos — a conta, e
/// cada algoritmo com o resumo dele —, o tamanho e o dado). `None` se o
/// evento não cabe em `area` ou usa um algoritmo que este programa não
/// conhece: o relatório então não adivinha.
fn tamanho_do_evento(area: &[u8], inicio: usize, primeiro: bool) -> Option<usize> {
    let ler_u32 = |em: usize| -> Option<usize> {
        let b = area.get(em..em.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let ler_u16 = |em: usize| -> Option<u16> {
        let b = area.get(em..em.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    };
    let fim = if primeiro {
        // PCR(4) + tipo(4) + SHA-1(20), e o tamanho do dado.
        let n = ler_u32(inicio.checked_add(28)?)?;
        inicio.checked_add(32)?.checked_add(n)?
    } else {
        let quantos = ler_u32(inicio.checked_add(8)?)?;
        if quantos == 0 || quantos > 8 {
            return None;
        }
        let mut em = inicio.checked_add(12)?;
        for _ in 0..quantos {
            let tam = tamanho_do_resumo(ler_u16(em)?)?;
            em = em.checked_add(2)?.checked_add(tam)?;
        }
        let n = ler_u32(em)?;
        em.checked_add(4)?.checked_add(n)?
    };
    if fim <= area.len() {
        Some(fim - inicio)
    } else {
        None
    }
}

/// O relatório inteiro.
pub fn relatar(sistema: &efi::Sistema, boot: &efi::ServicosDeBoot) {
    corpo(boot);
    eventos_finais(sistema);
    relatar!("tcg2: fim do relatorio");
}

fn corpo(boot: &efi::ServicosDeBoot) {
    let mut protocolo: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: o GUID é uma constante nossa, o registro nulo é a forma
    // documentada de pedir a primeira instância, e o destino é uma local.
    let status = unsafe {
        (boot.localizar_protocolo)(&efi::GUID_DO_TCG2, core::ptr::null_mut(), &mut protocolo)
    };
    if efi::deu_errado(status) || protocolo.is_null() {
        relatar!("tcg2: ausente (o firmware devolveu {:#x})", status);
        return;
    }
    let tcg2 = protocolo as *mut efi::Tcg2;
    relatar!("tcg2: presente");

    // A capacidade: a estrutura crua, que a bancada interpreta.
    let mut cap = [0u8; TAMANHO_DA_CAPACIDADE];
    cap[0] = TAMANHO_DA_CAPACIDADE as u8;
    // SAFETY: `tcg2` é o que o firmware devolveu para o GUID do protocolo,
    // e o buffer tem o tamanho que o primeiro byte declara.
    let status = unsafe { ((*tcg2).capacidade)(tcg2, cap.as_mut_ptr()) };
    let _ = write!(
        alvo::Serial,
        "iniciador: tcg2: capacidade status={status:#x} bytes="
    );
    // O que o firmware diz que escreveu: o primeiro byte volta com o
    // tamanho da estrutura dele (36 no EDK II, com o alinhamento natural).
    hex(&cap[..(cap[0] as usize).min(TAMANHO_DA_CAPACIDADE)]);
    let _ = writeln!(alvo::Serial);

    let mut ativos = 0u32;
    // SAFETY: idem; o destino é uma local.
    let status = unsafe { ((*tcg2).bancos_ativos)(tcg2, &mut ativos) };
    relatar!(
        "tcg2: bancos ativos status={:#x} mascara={:#x}",
        status,
        ativos
    );

    registro(tcg2);

    for (bit, alg) in BANCOS {
        if status == efi::SUCESSO && ativos & bit != 0 {
            for grupo in 0..2u8 {
                pcr(tcg2, alg, grupo);
            }
        }
    }
}

/// Pede o registro no formato crypto-agile (o 2) e o despeja.
fn registro(tcg2: *mut efi::Tcg2) {
    let (mut local, mut ultimo, mut truncado) = (0u64, 0u64, 0u8);
    // SAFETY: `tcg2` é o protocolo do firmware; os destinos são locais.
    let status = unsafe { ((*tcg2).registro)(tcg2, 2, &mut local, &mut ultimo, &mut truncado) };
    relatar!(
        "tcg2: registro formato=2 status={:#x} local={:#x} ultimo={:#x} truncado={}",
        status,
        local,
        ultimo,
        truncado
    );
    if efi::deu_errado(status) || local == 0 || ultimo < local {
        return;
    }
    let ate_o_ultimo = (ultimo - local) as usize;
    if ate_o_ultimo >= MAIOR_REGISTRO {
        relatar!(
            "tcg2: registro maior que o teto de {} bytes: nada despejado",
            MAIOR_REGISTRO
        );
        return;
    }
    // O tamanho do último evento, lido com a janela que o teto permite: a
    // memória depois do último evento é o resto da área do registro, que o
    // firmware aloca inteira.
    // SAFETY: o firmware declarou o registro neste endereço, e o último
    // evento dentro dele; o teto acima limita a janela, que só cobre o
    // último evento e o que o firmware reservou para os próximos.
    let janela = unsafe {
        core::slice::from_raw_parts(
            local as *const u8,
            (ate_o_ultimo + 2048).min(MAIOR_REGISTRO),
        )
    };
    let total = match tamanho_do_evento(janela, ate_o_ultimo, ate_o_ultimo == 0) {
        Some(n) => ate_o_ultimo + n,
        None => {
            relatar!("tcg2: o ultimo evento tem forma desconhecida: despejo ate o inicio dele");
            ate_o_ultimo
        }
    };
    relatar!("tcg2: registro bytes={}", total);
    let mut crc = crc32::Parcial::nova();
    for (i, pedaco) in janela[..total].chunks(POR_LINHA).enumerate() {
        crc.somar(pedaco);
        let _ = write!(
            alvo::Serial,
            "iniciador: tcg2: registro {:04x} ",
            i * POR_LINHA
        );
        hex(pedaco);
        let _ = writeln!(alvo::Serial);
    }
    relatar!(
        "tcg2: registro fim bytes={} crc32={:#010x}",
        total,
        crc.terminar()
    );
}

/// Lê oito PCR (`grupo` 0: do 0 ao 7; 1: do 8 ao 15) do banco `alg` pelo
/// `TPM2_PCR_Read` e despeja a resposta crua.
fn pcr(tcg2: *mut efi::Tcg2, alg: u16, grupo: u8) {
    // TPM2_PCR_Read: sem sessão, 20 bytes, a seleção de um banco só e os
    // oito PCR do grupo; tudo em big-endian.
    let mut comando = [
        0x80,
        0x01, // TPM_ST_NO_SESSIONS
        0,
        0,
        0,
        20, // o tamanho
        0,
        0,
        0x01,
        0x7E, // TPM_CC_PCR_Read
        0,
        0,
        0,
        1, // uma seleção
        (alg >> 8) as u8,
        alg as u8,
        3, // três bytes de máscara, nos índices 17 a 19
        0,
        0,
        0,
    ];
    comando[17 + grupo as usize] = 0xFF;
    let mut resposta = [0u8; MAIOR_RESPOSTA];
    // SAFETY: `tcg2` é o protocolo do firmware; o comando e a resposta são
    // locais com os tamanhos que se declaram.
    let status = unsafe {
        ((*tcg2).submeter)(
            tcg2,
            comando.len() as u32,
            comando.as_ptr(),
            resposta.len() as u32,
            resposta.as_mut_ptr(),
        )
    };
    let declarado =
        u32::from_be_bytes([resposta[2], resposta[3], resposta[4], resposta[5]]) as usize;
    let quanto = declarado.min(resposta.len());
    let _ = write!(
        alvo::Serial,
        "iniciador: tcg2: pcr banco={alg:#06x} grupo={grupo} status={status:#x} resposta="
    );
    if status == efi::SUCESSO {
        hex(&resposta[..quanto]);
    }
    let _ = writeln!(alvo::Serial);
}

/// A tabela dos eventos finais, se o firmware a publicou: onde está e o
/// cabeçalho dela (a versão e a contagem).
fn eventos_finais(sistema: &efi::Sistema) {
    if sistema.configuracoes.is_null() {
        return;
    }
    for i in 0..sistema.quantas_configuracoes {
        // SAFETY: o firmware declarou o vetor e quantas entradas ele tem, e
        // a tabela do sistema já passou pelo CRC.
        let entrada = unsafe { &*sistema.configuracoes.add(i) };
        if entrada.guid != efi::GUID_DOS_EVENTOS_FINAIS || entrada.em.is_null() {
            continue;
        }
        // SAFETY: a entrada existe e não é nula; o cabeçalho da tabela tem
        // dezesseis bytes.
        let cab = unsafe { core::ptr::read_unaligned(entrada.em as *const [u8; 16]) };
        let _ = write!(
            alvo::Serial,
            "iniciador: tcg2: eventos finais em {:#x} cabecalho=",
            entrada.em as u64
        );
        hex(&cab);
        let _ = writeln!(alvo::Serial);
        return;
    }
    relatar!("tcg2: eventos finais: nenhum na tabela de configuracao");
}
