//! A medição do kernel no PCR 8, e a entrega do registro (R13-BOOT, I2).
//!
//! # O que faz
//!
//! Depois de conferir o kernel que vai rodar — o resumo dele contra o do
//! manifesto, a forma do ELF, o mapa montado —, e antes de sair dos serviços
//! de boot, o iniciador estende o PCR 8 do TPM com **um** evento: o que
//! `atualizacao::medicao` codifica, com o M do manifesto do slot (ou, num
//! disco sem os slots, o resumo do ELF da ESP). Em seguida copia o registro
//! de eventos do firmware e a tabela dos eventos finais para a memória da
//! entrega, e repete o relatório do TCG2 com o rótulo `medicao`, para a
//! bancada conferir que o PCR 8 tem o evento — e só ele.
//!
//! # A ordem é a segurança
//!
//! A medição é o **último** passo antes de sair dos serviços de boot, depois
//! de tudo o que pode recusar o kernel: nenhum caminho que volta para outro
//! slot passa por aqui — a tentativa recusada volta para o slot bom dentro
//! de `slots::carregar`, antes. Um PCR 8 com dois eventos, um de uma
//! tentativa que não bootou e outro do slot que bootou, trancaria os selos
//! de ambos (adversário, 5(c)).
//!
//! # Sem TPM, boota e relata
//!
//! Sem o `EFI_TCG2_PROTOCOL`, ou com o `HashLogExtendEvent` falhando, o
//! iniciador **não recusa**: diz na serial e no `estado` da entrega
//! ([`protocolo::estado_tcg`]) o que houve, e boota. Recusar seria decidir
//! o que vale uma máquina sem boot medido — e isso é do dono (C-4(f)), e
//! não de um iniciador.
//!
//! # O que não faz
//!
//! Não sela, não lê política, não decide. O que mede é um dado; quem o
//! confere e o que faz com ele são do kernel, e dos selos, adiante.

use crate::{efi, relatar, slots, tcg2};
use atualizacao::TAM_RESUMO;
use atualizacao::medicao::{self, Origem};

/// O que se mede.
pub struct Pedido<'a> {
    pub sistema: &'a efi::Sistema,
    pub origem: Origem,
    /// O M do manifesto (de `Origem::Manifesto`), ou o resumo do ELF da ESP.
    pub resumo: [u8; TAM_RESUMO],
}

/// O `EFI_TCG2_EVENT` com o evento do Duke: o tamanho total, o cabeçalho
/// (o tamanho dele, a versão, o PCR e o tipo; `packed`) e o dado do evento.
const TAMANHO_DO_CABECALHO: usize = 14;
const TAMANHO_DO_BUFFER: usize = 4 + TAMANHO_DO_CABECALHO + medicao::TAM_MAXIMO;

fn montar_o_evento(dado: &[u8]) -> ([u8; TAMANHO_DO_BUFFER], usize) {
    let mut b = [0u8; TAMANHO_DO_BUFFER];
    let total = 4 + TAMANHO_DO_CABECALHO + dado.len();
    b[0..4].copy_from_slice(&(total as u32).to_le_bytes());
    b[4..8].copy_from_slice(&(TAMANHO_DO_CABECALHO as u32).to_le_bytes());
    b[8..10].copy_from_slice(&1u16.to_le_bytes());
    b[10..14].copy_from_slice(&medicao::PCR.to_le_bytes());
    b[14..18].copy_from_slice(&medicao::TIPO_DO_EVENTO.to_le_bytes());
    b[18..18 + dado.len()].copy_from_slice(dado);
    (b, total)
}

fn nome_da_origem(o: Origem) -> &'static str {
    match o {
        Origem::Manifesto => "manifesto",
        Origem::Esp => "esp",
    }
}

fn hex(dados: &[u8]) {
    use core::fmt::Write;
    for byte in dados {
        let _ = write!(crate::alvo::Serial, "{byte:02x}");
    }
}

/// Mede o kernel e entrega o registro. Não falha: o que der errado vai para
/// a serial e para o `estado` do que se devolve.
pub fn medir(boot: &efi::ServicosDeBoot, pedido: &Pedido) -> protocolo::RegistroTcg {
    use core::fmt::Write;
    let evento = medicao::evento(pedido.origem, slots::ARQUITETURA, &pedido.resumo);
    let dado = evento.bytes();

    let Some(tcg2) = tcg2::achar(boot) else {
        relatar!(
            "{}: sem tcg2: o kernel de {} boota sem a medicao",
            tcg2::DEPOIS,
            nome_da_origem(pedido.origem)
        );
        return protocolo::RegistroTcg::default();
    };

    let (buffer, total) = montar_o_evento(dado);
    // SAFETY: `tcg2` é o protocolo do firmware; o dado e o `EFI_TCG2_EVENT`
    // são locais, com os tamanhos que se declaram. Os serviços de boot ainda
    // estão de pé.
    let status = unsafe {
        ((*tcg2).medir)(
            tcg2,
            0,
            dado.as_ptr() as u64,
            dado.len() as u64,
            buffer[..total].as_ptr(),
        )
    };
    let _ = write!(
        crate::alvo::Serial,
        "iniciador: {}: evento origem={} pcr={} status={:#x} bytes=",
        tcg2::DEPOIS,
        nome_da_origem(pedido.origem),
        medicao::PCR,
        status
    );
    hex(dado);
    let _ = writeln!(crate::alvo::Serial);

    let estado = if efi::deu_errado(status) {
        relatar!(
            "{}: o HashLogExtendEvent falhou ({:#x}): o kernel boota sem a medicao",
            tcg2::DEPOIS,
            status
        );
        protocolo::estado_tcg::FALHOU
    } else {
        protocolo::estado_tcg::MEDIDO
    };

    let mut r = copiar(boot, pedido.sistema, tcg2);
    r.estado = estado;
    tcg2::depois(pedido.sistema, boot);
    r
}

/// Copia o registro de eventos e a tabela dos eventos finais para páginas do
/// iniciador, e anota onde a tabela viva está.
///
/// Sem uma das duas partes, entrega a outra: o que o kernel ler, ele
/// confere contra os PCR, e o que faltar ele trata como ausente.
fn copiar(
    boot: &efi::ServicosDeBoot,
    sistema: &efi::Sistema,
    tcg2: *mut efi::Tcg2,
) -> protocolo::RegistroTcg {
    let mut r = protocolo::RegistroTcg::default();
    let vivos = tcg2::os_finais_vivos(sistema);
    r.finais_vivos = vivos.map_or(0, |p| p as u64);

    let eventos = tcg2::os_eventos(tcg2);
    // SAFETY: a tabela é a que o firmware publicou, e ele a mantém até o
    // `ExitBootServices`.
    let finais = vivos.and_then(|p| unsafe { tcg2::tamanho_dos_finais(p) });
    let n_eventos = eventos.map_or(0, <[u8]>::len);
    let n_finais = finais.unwrap_or(0);
    if n_eventos == 0 && n_finais == 0 {
        relatar!(
            "{}: nada a copiar (registro {}, finais {})",
            tcg2::DEPOIS,
            if eventos.is_some() {
                "vazio"
            } else {
                "ausente"
            },
            if finais.is_some() {
                "vazios"
            } else {
                "ausentes"
            }
        );
        return r;
    }
    let desl_finais = n_eventos.next_multiple_of(8);
    let bytes = desl_finais + n_finais;
    let destino = match slots::paginas(boot, bytes as u64) {
        Ok(d) => d,
        Err(motivo) => {
            relatar!("{}: {}: o registro nao vai ao kernel", tcg2::DEPOIS, motivo);
            return r;
        }
    };
    destino.fill(0);
    if let Some(e) = eventos {
        destino[..n_eventos].copy_from_slice(e);
    }
    if let (Some(p), Some(n)) = (vivos, finais) {
        // SAFETY: a conta `tamanho_dos_finais` conferiu que os `n` bytes
        // cabem na tabela do firmware.
        let tabela = unsafe { core::slice::from_raw_parts(p, n) };
        destino[desl_finais..desl_finais + n].copy_from_slice(tabela);
    }
    r.em = destino.as_ptr() as u64;
    r.eventos = n_eventos as u64;
    r.finais = n_finais as u64;
    relatar!(
        "{}: copia em={:#x} eventos={} finais={} vivos={:#x}",
        tcg2::DEPOIS,
        r.em,
        r.eventos,
        r.finais,
        r.finais_vivos
    );
    r
}
