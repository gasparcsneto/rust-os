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
//! não decide nada com o que lê. Quem mede o kernel é o módulo
//! [`crate::medida`] (I2), que usa daqui só os leitores — o do protocolo, o
//! do registro e o da tabela dos eventos finais — e repete o relatório
//! (`depois`) com o rótulo `medicao`, para a bancada conferir o PCR 8.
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
//! Todas as linhas começam por `iniciador: tcg2:` — e as do relatório de
//! depois da medição, por `iniciador: medicao:`, com o mesmo formato. O
//! registro sai em
//! pedaços de 32 bytes (`registro <deslocamento> <hex>`), e fecha com a
//! contagem e o CRC-32 dos bytes despejados, para a bancada perceber uma
//! linha perdida ou trocada na serial.

use core::fmt::Write;

use atualizacao::medicao::{MAIOR_REGISTRO, tamanho_do_evento, tamanho_dos_finais_por};

use crate::{alvo, crc32, efi, relatar};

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

/// O rótulo das linhas do relatório de antes da medição.
const ANTES: &str = "tcg2";

/// O rótulo das linhas do relatório de depois dela.
pub const DEPOIS: &str = "medicao";

/// O relatório inteiro.
pub fn relatar(sistema: &efi::Sistema, boot: &efi::ServicosDeBoot) {
    corpo(boot);
    eventos_finais(sistema, ANTES);
    relatar!("tcg2: fim do tcg2");
}

/// O relatório de depois de o iniciador medir o kernel: o mesmo registro e
/// os mesmos PCR, com o rótulo `medicao`, para a bancada conferir o PCR 8 —
/// o evento no registro, e o valor que o TPM devolve.
pub fn depois(sistema: &efi::Sistema, boot: &efi::ServicosDeBoot) {
    let Some(tcg2) = achar(boot) else {
        relatar!("{}: ausente", DEPOIS);
        return;
    };
    let (status, ativos) = bancos(tcg2, DEPOIS);
    registro(tcg2, DEPOIS);
    pcrs(tcg2, DEPOIS, status, ativos);
    eventos_finais(sistema, DEPOIS);
    relatar!("{}: fim do tcg2", DEPOIS);
}

/// O protocolo do TPM, se o firmware o tem.
pub fn achar(boot: &efi::ServicosDeBoot) -> Option<*mut efi::Tcg2> {
    let mut protocolo: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: o GUID é uma constante nossa, o registro nulo é a forma
    // documentada de pedir a primeira instância, e o destino é uma local.
    let status = unsafe {
        (boot.localizar_protocolo)(&efi::GUID_DO_TCG2, core::ptr::null_mut(), &mut protocolo)
    };
    if efi::deu_errado(status) || protocolo.is_null() {
        return None;
    }
    Some(protocolo as *mut efi::Tcg2)
}

fn corpo(boot: &efi::ServicosDeBoot) {
    let Some(tcg2) = achar(boot) else {
        relatar!("tcg2: ausente");
        return;
    };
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

    let (status, ativos) = bancos(tcg2, ANTES);
    registro(tcg2, ANTES);
    pcrs(tcg2, ANTES, status, ativos);
}

/// Os bancos ativos: o status e a máscara.
fn bancos(tcg2: *mut efi::Tcg2, rotulo: &str) -> (efi::Status, u32) {
    let mut ativos = 0u32;
    // SAFETY: `tcg2` é o protocolo do firmware; o destino é uma local.
    let status = unsafe { ((*tcg2).bancos_ativos)(tcg2, &mut ativos) };
    relatar!(
        "{}: bancos ativos status={:#x} mascara={:#x}",
        rotulo,
        status,
        ativos
    );
    (status, ativos)
}

/// Os PCR 0 a 15 de cada banco ativo, em dois grupos de oito.
fn pcrs(tcg2: *mut efi::Tcg2, rotulo: &str, status: efi::Status, ativos: u32) {
    for (bit, alg) in BANCOS {
        if status == efi::SUCESSO && ativos & bit != 0 {
            for grupo in 0..2u8 {
                pcr(tcg2, rotulo, alg, grupo);
            }
        }
    }
}

/// O que o `GetEventLog` diz: o status, onde o registro está, onde está o
/// último evento, e se foi truncado.
fn consultar(tcg2: *mut efi::Tcg2) -> (efi::Status, u64, u64, u8) {
    let (mut local, mut ultimo, mut truncado) = (0u64, 0u64, 0u8);
    // SAFETY: `tcg2` é o protocolo do firmware; os destinos são locais.
    let status = unsafe { ((*tcg2).registro)(tcg2, 2, &mut local, &mut ultimo, &mut truncado) };
    (status, local, ultimo, truncado)
}

/// O registro como o firmware o tem agora.
enum Extensao {
    /// Sem registro: o firmware recusou, ou não o tem.
    Nenhum,
    /// Acima do teto: nada se lê.
    Grande,
    /// Os eventos, do começo ao fim do último: `total` bytes de `janela`,
    /// e `exato` é falso quando o último evento tem forma desconhecida — o
    /// total então só vai até o começo dele.
    Lido {
        janela: &'static [u8],
        total: usize,
        exato: bool,
    },
}

fn extensao(status: efi::Status, local: u64, ultimo: u64) -> Extensao {
    if efi::deu_errado(status) || local == 0 || ultimo < local {
        return Extensao::Nenhum;
    }
    let ate_o_ultimo = (ultimo - local) as usize;
    if ate_o_ultimo >= MAIOR_REGISTRO {
        return Extensao::Grande;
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
    match tamanho_do_evento(janela, ate_o_ultimo, ate_o_ultimo == 0) {
        Some(n) => Extensao::Lido {
            janela,
            total: ate_o_ultimo + n,
            exato: true,
        },
        None => Extensao::Lido {
            janela,
            total: ate_o_ultimo,
            exato: false,
        },
    }
}

/// Os bytes do registro de eventos, inteiros, como o firmware os tem agora:
/// `None` se não há registro, se passa do teto ou se o último evento tem
/// forma desconhecida — o iniciador não entrega o que não sabe delimitar.
pub fn os_eventos(tcg2: *mut efi::Tcg2) -> Option<&'static [u8]> {
    let (status, local, ultimo, _) = consultar(tcg2);
    match extensao(status, local, ultimo) {
        Extensao::Lido {
            janela,
            total,
            exato: true,
        } => Some(&janela[..total]),
        _ => None,
    }
}

/// Pede o registro no formato crypto-agile (o 2) e o despeja.
fn registro(tcg2: *mut efi::Tcg2, rotulo: &str) {
    let (status, local, ultimo, truncado) = consultar(tcg2);
    relatar!(
        "{}: registro formato=2 status={:#x} local={:#x} ultimo={:#x} truncado={}",
        rotulo,
        status,
        local,
        ultimo,
        truncado
    );
    let (janela, total) = match extensao(status, local, ultimo) {
        Extensao::Nenhum => return,
        Extensao::Grande => {
            relatar!(
                "{}: registro maior que o teto de {} bytes: nada despejado",
                rotulo,
                MAIOR_REGISTRO
            );
            return;
        }
        Extensao::Lido {
            janela,
            total,
            exato,
        } => {
            if !exato {
                relatar!(
                    "{}: o ultimo evento tem forma desconhecida: despejo ate o inicio dele",
                    rotulo
                );
            }
            (janela, total)
        }
    };
    relatar!("{}: registro bytes={}", rotulo, total);
    let mut crc = crc32::Parcial::nova();
    for (i, pedaco) in janela[..total].chunks(POR_LINHA).enumerate() {
        crc.somar(pedaco);
        let _ = write!(
            alvo::Serial,
            "iniciador: {rotulo}: registro {:04x} ",
            i * POR_LINHA
        );
        hex(pedaco);
        let _ = writeln!(alvo::Serial);
    }
    relatar!(
        "{}: registro fim bytes={} crc32={:#010x}",
        rotulo,
        total,
        crc.terminar()
    );
}

/// Lê oito PCR (`grupo` 0: do 0 ao 7; 1: do 8 ao 15) do banco `alg` pelo
/// `TPM2_PCR_Read` e despeja a resposta crua.
fn pcr(tcg2: *mut efi::Tcg2, rotulo: &str, alg: u16, grupo: u8) {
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
        "iniciador: {rotulo}: pcr banco={alg:#06x} grupo={grupo} status={status:#x} resposta="
    );
    if status == efi::SUCESSO {
        hex(&resposta[..quanto]);
    }
    let _ = writeln!(alvo::Serial);
}

/// A tabela dos eventos finais viva, se o firmware a publicou: o endereço
/// dela na tabela de configuração.
pub fn os_finais_vivos(sistema: &efi::Sistema) -> Option<*const u8> {
    if sistema.configuracoes.is_null() {
        return None;
    }
    for i in 0..sistema.quantas_configuracoes {
        // SAFETY: o firmware declarou o vetor e quantas entradas ele tem, e
        // a tabela do sistema já passou pelo CRC.
        let entrada = unsafe { &*sistema.configuracoes.add(i) };
        if entrada.guid == efi::GUID_DOS_EVENTOS_FINAIS && !entrada.em.is_null() {
            return Some(entrada.em as *const u8);
        }
    }
    None
}

/// O maior que a tabela dos eventos finais pode ser, para este programa: o
/// mesmo teto do registro. Acima disso, ou com um evento de forma
/// desconhecida, a tabela não é copiada.
const MAIOR_FINAIS: usize = MAIOR_REGISTRO;

/// Quantos bytes tem a tabela dos eventos finais que começa em `em`: o
/// cabeçalho de dezesseis bytes e os eventos — a conta é de
/// [`tamanho_dos_finais_por`], testada no hospedeiro com a entrada hostil.
/// `None` se a conta não fecha no teto.
///
/// Só lê o que a conta pede, e nunca passa do teto a partir de `em`.
///
/// # Safety
///
/// `em` aponta para uma tabela que o firmware publicou, com ao menos o
/// cabeçalho; ele a mantém até o `ExitBootServices`.
pub unsafe fn tamanho_dos_finais(em: *const u8) -> Option<usize> {
    let ler_u32 = |desl: usize| -> Option<usize> {
        if desl.checked_add(4)? > MAIOR_FINAIS {
            return None;
        }
        // SAFETY: a leitura fica dentro do teto, a partir da tabela.
        let b = unsafe { core::ptr::read_unaligned(em.add(desl) as *const [u8; 4]) };
        Some(u32::from_le_bytes(b) as usize)
    };
    let ler_u16 = |desl: usize| -> Option<u16> {
        if desl.checked_add(2)? > MAIOR_FINAIS {
            return None;
        }
        // SAFETY: idem.
        let b = unsafe { core::ptr::read_unaligned(em.add(desl) as *const [u8; 2]) };
        Some(u16::from_le_bytes(b))
    };
    // SAFETY: o cabeçalho tem dezesseis bytes; a contagem é o segundo u64.
    let contagem = unsafe { core::ptr::read_unaligned(em.add(8) as *const [u8; 8]) };
    tamanho_dos_finais_por(u64::from_le_bytes(contagem), MAIOR_FINAIS, ler_u32, ler_u16)
}

/// A tabela dos eventos finais, se o firmware a publicou: onde está e o
/// cabeçalho dela (a versão e a contagem).
fn eventos_finais(sistema: &efi::Sistema, rotulo: &str) {
    let Some(em) = os_finais_vivos(sistema) else {
        if !sistema.configuracoes.is_null() {
            relatar!(
                "{}: eventos finais: nenhum na tabela de configuracao",
                rotulo
            );
        }
        return;
    };
    // SAFETY: a entrada existe e não é nula; o cabeçalho da tabela tem
    // dezesseis bytes.
    let cab = unsafe { core::ptr::read_unaligned(em as *const [u8; 16]) };
    let _ = write!(
        alvo::Serial,
        "iniciador: {rotulo}: eventos finais em {:#x} cabecalho=",
        em as u64
    );
    hex(&cab);
    let _ = writeln!(alvo::Serial);
}
