//! O registro de eventos do TCG, conferido contra os PCR **depois do fecho**
//! (R13-BOOT, I3).
//!
//! # O que é
//!
//! O iniciador entrega, em `protocolo::Entrega::registro_tcg`, onde está a
//! cópia do registro de eventos do firmware e da tabela dos eventos finais,
//! e onde está a tabela **viva**. Este módulo:
//!
//! 1. na adoção da entrega, confere só os **números** contra o mapa de
//!    memória da mesma entrega ([`registrar`], com
//!    `protocolo::RegistroTcg::faixas`) — sem ler byte nenhum;
//! 2. depois do fecho ([`crate::fecho`]), copia os bytes para o heap antes
//!    de ler, lê com `atualizacao::registro_tcg`, junta os eventos finais sem
//!    dobrar, reproduz os PCR 0–15 do banco SHA-256 e os compara com os que
//!    o TPM devolve pela leitura autenticada da âncora ([`conferir`]);
//! 3. calcula, **do M deste boot e não do registro**, o PCR 8 esperado —
//!    `E(E(E(0, H(ev(M))), H(ev(C))), H(fecho))`, com o `ev(C)` da
//!    configuração medida pelo kernel (R13-I4, [`crate::configuracao`]) — e
//!    o compara com o lido. Pelo `-kernel`, sem entrega nem `ev(M)`:
//!    `E(E(0, H(ev(C))), H(fecho))`.
//!
//! # Por que só depois do fecho
//!
//! Os bytes do registro são do firmware e do disco: o `Boot####` no PCR 1, os
//! nomes das partições da GPT no PCR 5. Um defeito explorável no leitor, com
//! os PCR ainda bons, abriria um selo medido. Depois do fecho, nenhum abre.
//! A abertura não precisa do registro: o TPM impõe a política, e o evento de
//! M se calcula da forma fixa. Por isso [`conferir`] não lê nada sem o fecho
//! feito (ou sem TPM, quando não há o que fechar).
//!
//! # O que não é
//!
//! **Informação, e nunca decisão.** Nada recusa, nem rebaixa, pelo que sai
//! daqui: decidir o que fazer numa máquina sem boot medido válido é a
//! C-4(f), do dono. O resultado vai ao log e ao `system.info`
//! (`measured_boot`), como um aviso. E o byte `estado` da entrega — a
//! palavra do iniciador — não prova nada: "TPM presente e o PCR 8 sem o
//! evento esperado" se diz como tal, e não como "sem boot medido".

use alloc::vec;
use alloc::vec::Vec;

use atualizacao::medicao;
use atualizacao::registro_tcg as leitor;
use protocolo::{FaixasDoRegistro, RegistroTcg};

use crate::fecho;
use crate::trava::Mutex;

// O teto da entrega e o do leitor são o mesmo número.
const _: () = assert!(protocolo::MAIOR_PARTE_DO_REGISTRO == medicao::MAIOR_REGISTRO as u64);

/// Quantos PCR se conferem: os 16 que o registro do firmware e o Duke
/// medem. Os de 16 a 23 são de depuração, da partida dinâmica e da
/// aplicação, e nenhum evento do registro os toca.
const CONFERIDOS: usize = 16;

/// O que a entrega trouxe, conferido contra o mapa na adoção.
#[derive(Clone, Copy, Debug)]
struct Entregue {
    /// A palavra do iniciador: `protocolo::estado_tcg`.
    estado: u8,
    faixas: Result<FaixasDoRegistro, &'static str>,
}

static ENTREGUE: Mutex<Option<Entregue>> = Mutex::new(None);

/// O registro, como a conferência o deixou.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registro {
    /// A conferência ainda não rodou.
    Pendente,
    /// O fecho não foi feito: o registro não se lê antes dele.
    NaoLido,
    /// Sem TPM: não há PCR contra que conferir.
    SemTpm,
    /// O kernel não veio de uma entrega — subiu pelo `-kernel`, sem
    /// iniciador.
    SemEntrega,
    /// A entrega não trouxe cópia do registro.
    Ausente,
    /// A entrega, o mapa ou os bytes foram recusados: o motivo.
    Recusado,
    /// O registro foi lido, e o PCR `pcr` reproduzido não é o lido.
    NaoConfere { pcr: u32 },
    /// Os 16 PCR reproduzidos são os lidos.
    Conferido,
}

impl Registro {
    fn em_ingles(self) -> &'static str {
        match self {
            Registro::Pendente => "pending",
            Registro::NaoLido => "not_read",
            Registro::SemTpm => "no_tpm",
            Registro::SemEntrega => "no_handoff",
            Registro::Ausente => "absent",
            Registro::Recusado => "refused",
            Registro::NaoConfere { .. } => "mismatch",
            Registro::Conferido => "verified",
        }
    }
}

/// O PCR 8 lido, contra o esperado do M deste boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pcr8 {
    /// Não se leu: sem TPM, ou o fecho não foi feito.
    Desconhecido,
    /// O kernel não veio de um slot: não há M a esperar.
    SemExpectativa,
    /// `E(E(E(0, H(ev(M))), H(ev(C))), H(fecho))`, ou, pelo `-kernel`,
    /// `E(E(0, H(ev(C))), H(fecho))`.
    Esperado,
    /// O TPM está aí, e o PCR 8 não tem o evento esperado.
    Diferente,
}

impl Pcr8 {
    fn em_ingles(self) -> &'static str {
        match self {
            Pcr8::Desconhecido => "unknown",
            Pcr8::SemExpectativa => "no_expectation",
            Pcr8::Esperado => "expected",
            Pcr8::Diferente => "unexpected",
        }
    }
}

/// O resultado da conferência, para o log, o `system.info` e a suíte.
#[derive(Clone, Copy, Debug)]
pub struct Resultado {
    pub registro: Registro,
    /// Por que o registro ficou como ficou: vazio quando conferiu.
    pub motivo: &'static str,
    pub pcr8: Pcr8,
    pub motivo_do_pcr8: &'static str,
    /// O PCR 8 que o TPM devolveu na conferência, se leu.
    pub pcr8_lido: Option<[u8; 32]>,
    /// Quantos eventos o registro copiado tinha, e quantos a tabela viva
    /// acrescentou depois da cópia.
    pub eventos: u32,
    pub finais_somados: u32,
    /// Quantos eventos medidos do PCR 8 o registro junto tem, e se o único
    /// é o evento esperado do M deste boot.
    pub eventos_do_pcr8: u32,
    pub o_do_pcr8_e_o_de_m: bool,
}

const PENDENTE: Resultado = Resultado {
    registro: Registro::Pendente,
    motivo: "",
    pcr8: Pcr8::Desconhecido,
    motivo_do_pcr8: "",
    pcr8_lido: None,
    eventos: 0,
    finais_somados: 0,
    eventos_do_pcr8: 0,
    o_do_pcr8_e_o_de_m: false,
};

static RESULTADO: Mutex<Resultado> = Mutex::new(PENDENTE);

/// Só com o kernel em falha irrecuperável e os outros núcleos parados.
///
/// # Safety
///
/// Ver [`crate::traps::fatal`].
pub unsafe fn destravar() {
    unsafe {
        ENTREGUE.force_unlock();
        RESULTADO.force_unlock();
    }
}

/// Na adoção da entrega, antes do heap: guarda a palavra do iniciador e os
/// números conferidos contra o mapa `regioes` da mesma entrega. Não lê byte
/// nenhum do que eles apontam.
pub fn registrar(r: &RegistroTcg, regioes: &[protocolo::Regiao]) {
    let e = Entregue {
        estado: r.estado,
        faixas: r.faixas(regioes),
    };
    crate::arch::sem_interrupcoes(|| *ENTREGUE.lock() = Some(e));
}

/// O byte `estado` da entrega — a palavra do iniciador, que não prova
/// nada —, ou `None` sem entrega.
pub fn palavra_do_iniciador() -> Option<u8> {
    crate::arch::sem_interrupcoes(|| *ENTREGUE.lock()).map(|e| e.estado)
}

/// Se o kernel subiu por uma entrega do iniciador. Sem ela — o
/// `-kernel` —, ninguém mediu antes do kernel, e o PCR 8 esperado é só o
/// `ev(C)` e o fecho sobre zero.
pub fn veio_de_uma_entrega() -> bool {
    palavra_do_iniciador().is_some()
}

/// O resultado da conferência.
pub fn resultado() -> Resultado {
    crate::arch::sem_interrupcoes(|| *RESULTADO.lock())
}

/// Copia `bytes` a partir do endereço físico `fisico`, conferindo que cada
/// página está mapeada no lugar certo. Uma faixa que não está é recusada, e
/// não uma falha de página.
fn copiar_fisico(fisico: u64, bytes: usize) -> Result<Vec<u8>, &'static str> {
    const FORA: &str = "a memoria apontada pela entrega nao esta mapeada";
    let fim = fisico.checked_add(bytes as u64).ok_or(FORA)?;
    let mut pagina = fisico & !(crate::arch::TAMANHO_PAGINA - 1);
    while pagina < fim {
        let v = crate::arch::acesso_fisico(pagina);
        if v.is_null() || crate::arch::traduzir(v as u64) != Some(pagina) {
            return Err(FORA);
        }
        pagina += crate::arch::TAMANHO_PAGINA;
    }
    let mut copia = vec![0u8; bytes];
    // SAFETY: cada página de `[fisico, fim)` traduz, no espaço do kernel,
    // para ela mesma; a memória é do iniciador ou reservada do firmware —
    // conferido contra o mapa na adoção — e ninguém a escreve depois do
    // `ExitBootServices`. Os bytes são copiados como estão, sem
    // interpretação, antes de qualquer leitura.
    unsafe {
        core::ptr::copy_nonoverlapping(
            crate::arch::acesso_fisico(fisico),
            copia.as_mut_ptr(),
            bytes,
        );
    }
    Ok(copia)
}

/// Copia a tabela viva: os 16 bytes do cabeçalho e os eventos que a
/// contagem dele cobre, sem passar do `teto` — o fim da região reservada.
/// A cópia do teto inteiro vem antes de qualquer leitura.
fn copiar_a_viva(em: u64, teto: u64) -> Result<Vec<u8>, &'static str> {
    let mut area = copiar_fisico(em, teto as usize)?;
    let n = medicao::tamanho_dos_finais(&area)
        .ok_or("a tabela viva dos eventos finais nao fecha dentro da regiao dela")?;
    area.truncate(n);
    Ok(area)
}

/// O evento esperado no PCR 8 deste boot, do M que o kernel conferiu — e
/// não do registro. O nascimento da identidade confere a fórmula do PCR 8
/// com ele ([`crate::boot_medido::pcr8_do_nascimento`]).
pub(crate) fn evento_esperado() -> Option<medicao::Evento> {
    let a = crate::slots::arranque()?;
    Some(evento_do_manifesto(&a.manifesto))
}

/// O `ev(M)` que o iniciador estende no PCR 8 para o kernel do manifesto
/// `manifesto`, nesta arquitetura. Só se calcula, para conferir ou prever
/// (a previsão do conjunto vivo, R13-I4, §3.1): o kernel não o estende (A16).
pub(crate) fn evento_do_manifesto(manifesto: &[u8; 32]) -> medicao::Evento {
    medicao::evento(
        medicao::Origem::Manifesto,
        crate::slots::ARQUITETURA,
        manifesto,
    )
}

/// A conferência, depois do fecho. Não decide nada: escreve o resultado no
/// log e deixa-o para o `system.info`.
pub fn conferir() {
    let r = conferir_de_fato();
    crate::arch::sem_interrupcoes(|| *RESULTADO.lock() = r);
    let lido = r.pcr8_lido.map(|p| crate::slots::hex(&p));
    let lido = lido.as_deref().unwrap_or("-");
    let linha = |nivel: crate::log::Level| {
        let _ = crate::log::registrar(
            nivel,
            "medicao",
            format_args!(
                "boot medido: fecho={} registro={} pcr8={} pcr8_lido={} eventos={} finais_somados={} \
                 eventos_do_pcr8={} — {}{}{}",
                fecho::estado().em_ingles(),
                r.registro.em_ingles(),
                r.pcr8.em_ingles(),
                lido,
                r.eventos,
                r.finais_somados,
                r.eventos_do_pcr8,
                if r.motivo.is_empty() {
                    "registro: conferido"
                } else {
                    r.motivo
                },
                if r.motivo_do_pcr8.is_empty() {
                    ""
                } else {
                    "; pcr8: "
                },
                r.motivo_do_pcr8,
            ),
        );
    };
    // Um aviso quando o TPM está aí e o que ele diz não fecha — a
    // informação de que algo abaixo do kernel não é o que se esperava —, e
    // nunca uma recusa.
    let fora = matches!(r.registro, Registro::NaoConfere { .. } | Registro::Recusado)
        || r.pcr8 == Pcr8::Diferente;
    linha(if fora {
        crate::log::Level::Warn
    } else {
        crate::log::Level::Info
    });
}

/// O `ev(C)` que a conta do PCR 8 põe entre o `ev(M)` e o fecho: o do `C`
/// medido neste boot, **estendido ou não** (§1.3, "um evento por boot,
/// sempre"). Um `ev(C)` que o TPM não estendeu deixa o PCR 8 diferente da
/// conta, e não "esperado" por uma conta sem ele (o B2 do adversário do lote
/// 1 da R13-I4). `None` só antes da medição.
fn evento_da_configuracao() -> Option<medicao::Evento> {
    crate::configuracao::evento_medido()
}

/// O PCR 8 `lido` contra a fórmula do boot — `E(E(antes, H(ev(C))),
/// H(fecho))`, com o `antes` do `ev(M)` do slot ou do zero do `-kernel` —,
/// com o `ev(C)` de [`evento_da_configuracao`]. Devolve a classificação e,
/// fora do esperado, o motivo. Sem medição, nada é esperado.
fn classificar_o_pcr8(
    lido: &[u8; 32],
    da_configuracao: Option<&medicao::Evento>,
) -> (Pcr8, Option<&'static str>) {
    let Some(ev_c) = da_configuracao else {
        return (
            Pcr8::Diferente,
            Some("a configuracao nao foi medida neste boot: sem ev(C), nada e esperado"),
        );
    };
    let do_kernel = |antes: [u8; 32]| {
        let depois_de_c =
            ancora::medida::estendido(&antes, &ancora::medida::resumo_do_evento(ev_c.bytes()));
        ancora::medida::estendido(&depois_de_c, &fecho::resumo())
    };
    match evento_esperado() {
        Some(ev) => {
            let medido =
                ancora::medida::estendido(&[0; 32], &ancora::medida::resumo_do_evento(ev.bytes()));
            if *lido == do_kernel(medido) {
                (Pcr8::Esperado, None)
            } else {
                (
                    Pcr8::Diferente,
                    Some("o TPM esta presente e o PCR 8 nao tem o evento do M e o do C deste boot"),
                )
            }
        }
        // Pelo `-kernel`: ninguém antes do kernel mediu, e o PCR 8 tem só o
        // `ev(C)` e o fecho. Um kernel que estendesse ali um `ev(M)` — que
        // "consertasse" o PCR 8 de um iniciador que não mediu — cai aqui.
        None if !veio_de_uma_entrega() => {
            if *lido == do_kernel([0; 32]) {
                (Pcr8::Esperado, None)
            } else {
                (
                    Pcr8::Diferente,
                    Some("sem entrega, o PCR 8 nao e so o evento do C e o fecho"),
                )
            }
        }
        None => (
            Pcr8::SemExpectativa,
            Some("o kernel nao veio de um slot: nenhum M a esperar"),
        ),
    }
}

/// Só para a suíte: a classificação de um PCR 8 `lido` qualquer, pela mesma
/// conta da conferência do boot ([`classificar_o_pcr8`] com o `ev(C)` de
/// [`evento_da_configuracao`]) — sem ler o TPM nem gravar o resultado.
#[cfg(feature = "modo-teste")]
pub fn classificar_o_pcr8_de_teste(lido: &[u8; 32]) -> Pcr8 {
    classificar_o_pcr8(lido, evento_da_configuracao().as_ref()).0
}

fn conferir_de_fato() -> Resultado {
    let mut r = PENDENTE;
    match fecho::estado() {
        fecho::Estado::Feito => {}
        fecho::Estado::SemTpm => {
            r.registro = Registro::SemTpm;
            r.motivo = "sem TPM: nao ha PCR contra que conferir";
            r.motivo_do_pcr8 = "sem TPM";
            return r;
        }
        _ => {
            r.registro = Registro::NaoLido;
            r.motivo = "o fecho nao foi feito: o registro nao se le antes dele";
            r.motivo_do_pcr8 = "o fecho nao foi feito";
            return r;
        }
    }

    // Os PCR 0 a 15, pela leitura autenticada, em dois pedidos de oito: o
    // TPM devolve no máximo oito resumos por leitura. Depois do fecho,
    // ninguém mais estende nada entre os dois.
    let lidos = crate::persistencia::com_uma_ancora(|a, t| {
        let mut v = [[0u8; 32]; CONFERIDOS];
        for grupo in [0u32, 8] {
            let pcrs: [u32; 8] = core::array::from_fn(|i| grupo + i as u32);
            let s = ancora::medida::Selecao::nova(&pcrs).expect("os PCR 0 a 15 sao dos 24");
            let m = a.ler_pcrs(t, s, &mut crate::persistencia::Sorteio)?;
            for p in pcrs {
                v[p as usize] = *m.valor(p).expect("lido na selecao");
            }
        }
        Ok(v)
    });
    let lidos = match lidos {
        Ok(v) => v,
        Err(e) => {
            r.registro = Registro::NaoLido;
            r.motivo = e.motivo();
            r.motivo_do_pcr8 = "a leitura autenticada dos PCR falhou";
            return r;
        }
    };
    r.pcr8_lido = Some(lidos[fecho::PCR as usize]);

    // O PCR 8 esperado, do M deste boot e do `C` medido — sem o registro, e
    // sem o byte do iniciador. Só dois eventos do kernel no PCR 8, nesta
    // ordem: o da configuração e o fecho (R13-I4, A16).
    let esperado = evento_esperado();
    let da_configuracao = evento_da_configuracao();
    let (pcr8, motivo) = classificar_o_pcr8(&lidos[fecho::PCR as usize], da_configuracao.as_ref());
    r.pcr8 = pcr8;
    if let Some(m) = motivo {
        r.motivo_do_pcr8 = m;
    }

    // O registro.
    let Some(entregue) = crate::arch::sem_interrupcoes(|| *ENTREGUE.lock()) else {
        r.registro = Registro::SemEntrega;
        r.motivo = "o kernel nao veio de uma entrega do iniciador: sem registro";
        return r;
    };
    let faixas = match entregue.faixas {
        Ok(f) => f,
        Err(m) => {
            r.registro = Registro::Recusado;
            r.motivo = m;
            return r;
        }
    };
    let Some((em, eventos, finais)) = faixas.bloco else {
        r.registro = Registro::Ausente;
        r.motivo = match entregue.estado {
            protocolo::estado_tcg::SEM_TCG2 => {
                "o iniciador diz que nao mediu, e nao copiou o registro"
            }
            _ => "o iniciador nao copiou o registro",
        };
        return r;
    };
    match conferir_o_registro(
        em,
        eventos,
        finais,
        faixas.vivos,
        &lidos,
        esperado.as_ref(),
        da_configuracao.as_ref(),
    ) {
        Ok(c) => {
            r.eventos = c.eventos;
            r.finais_somados = c.finais_somados;
            r.eventos_do_pcr8 = c.eventos_do_pcr8;
            r.o_do_pcr8_e_o_de_m = c.o_do_pcr8_e_o_de_m;
            match c.diferente {
                None => r.registro = Registro::Conferido,
                Some(pcr) => {
                    r.registro = Registro::NaoConfere { pcr };
                    r.motivo = "o registro nao reproduz um PCR lido";
                }
            }
        }
        Err(m) => {
            r.registro = Registro::Recusado;
            r.motivo = m;
        }
    }
    r
}

/// O que o registro deu.
struct Conferencia {
    eventos: u32,
    finais_somados: u32,
    eventos_do_pcr8: u32,
    o_do_pcr8_e_o_de_m: bool,
    /// O primeiro PCR que não fecha, se algum.
    diferente: Option<u32>,
}

/// Copia, lê, junta e reproduz; compara os 16 PCR com os `lidos` — o 8 com
/// o evento da configuração, se o kernel o estendeu, e o fecho por cima.
fn conferir_o_registro(
    em: u64,
    eventos: u64,
    finais: u64,
    vivos: Option<(u64, u64)>,
    lidos: &[[u8; 32]; CONFERIDOS],
    esperado: Option<&medicao::Evento>,
    da_configuracao: Option<&medicao::Evento>,
) -> Result<Conferencia, &'static str> {
    let desvio =
        FaixasDoRegistro::desvio_dos_finais(eventos).ok_or("o desvio dos finais estoura")?;
    let bloco = copiar_fisico(em, (desvio + finais) as usize)?;
    let registro = &bloco[..eventos as usize];
    let copia_dos_finais = &bloco[desvio as usize..];
    let viva = match vivos {
        Some((v, teto)) => Some(copiar_a_viva(v, teto)?),
        None => None,
    };

    let mut pcrs = [[0u8; 32]; leitor::PCRS];
    let mut do_8 = 0u32;
    let mut do_8_bate = true;
    let mut ver = |e: &leitor::Evento| {
        if e.pcr == fecho::PCR {
            do_8 += 1;
            do_8_bate &= esperado.is_some_and(|ev| {
                e.tipo == medicao::TIPO_DO_EVENTO
                    && e.dado == ev.bytes()
                    && e.sha256 == Some(&ancora::medida::resumo_do_evento(ev.bytes()))
            });
        }
    };
    let leitura = leitor::ler(registro).map_err(|e| e.motivo())?;
    let spec = *leitura.spec();
    let mut contados = 0u32;
    leitor::reproduzir(
        leitura.inspect(|_| contados += 1),
        &mut pcrs,
        ancora::medida::estendido,
        &mut ver,
    )
    .map_err(|e| e.motivo())?;
    // Os eventos finais depois da cópia — os do `ExitBootServices`. Sem a
    // viva, ou sem a cópia, o registro fica como foi copiado: o que faltar
    // aparece na comparação, e não é somado às cegas.
    let mut somados = 0u32;
    if let Some(viva) = &viva
        && finais > 0
    {
        let novos = leitor::juntar(copia_dos_finais, viva, &spec).map_err(|e| e.motivo())?;
        leitor::reproduzir(
            novos.inspect(|_| somados += 1),
            &mut pcrs,
            ancora::medida::estendido,
            &mut ver,
        )
        .map_err(|e| e.motivo())?;
    }
    let mut c = Conferencia {
        eventos: contados,
        finais_somados: somados,
        eventos_do_pcr8: do_8,
        o_do_pcr8_e_o_de_m: do_8 == 1 && do_8_bate,
        diferente: None,
    };

    // O PCR 8 do TPM leva o evento da configuração e o fecho por cima do
    // que o registro diz — o kernel os estende sem registro —; os outros,
    // nada.
    let fecho = fecho::resumo();
    for (pcr, lido) in lidos.iter().enumerate() {
        let reproduzido = if pcr == fecho::PCR as usize {
            let com_c = match da_configuracao {
                Some(ev) => ancora::medida::estendido(
                    &pcrs[pcr],
                    &ancora::medida::resumo_do_evento(ev.bytes()),
                ),
                None => pcrs[pcr],
            };
            ancora::medida::estendido(&com_c, &fecho)
        } else {
            pcrs[pcr]
        };
        if reproduzido != *lido {
            c.diferente = Some(pcr as u32);
            break;
        }
    }
    Ok(c)
}

/// O objeto `measured_boot` do `system.info`.
pub fn relatar(w: &mut crate::agent::json::JsonWriter) -> core::fmt::Result {
    let r = resultado();
    let relato = fecho::relato();
    w.key("measured_boot")?;
    w.begin_object()?;
    // A palavra do iniciador — que não prova nada.
    let palavra = match palavra_do_iniciador() {
        None => "no_handoff",
        Some(protocolo::estado_tcg::SEM_TCG2) => "no_tcg2",
        Some(protocolo::estado_tcg::MEDIDO) => "measured",
        Some(protocolo::estado_tcg::FALHOU) => "failed",
        Some(_) => "unknown",
    };
    w.field_str("loader_said", palavra)?;
    w.field_str("closure", fecho::estado().em_ingles())?;
    w.field_str("closure_via", fecho::via().em_ingles())?;
    w.field_bool("closure_after_opening", fecho::depois_da_abertura())?;
    if !relato.motivo.is_empty() {
        w.field_str("closure_error", relato.motivo)?;
    }
    w.field_str("event_log", r.registro.em_ingles())?;
    if !r.motivo.is_empty() {
        w.field_str("event_log_reason", r.motivo)?;
    }
    if let Registro::NaoConfere { pcr } = r.registro {
        w.field_u64("event_log_mismatch_pcr", u64::from(pcr))?;
    }
    w.field_u64("event_log_events", u64::from(r.eventos))?;
    w.field_u64("final_events_added", u64::from(r.finais_somados))?;
    w.field_u64("pcr8_events", u64::from(r.eventos_do_pcr8))?;
    w.field_bool("pcr8_event_is_m", r.o_do_pcr8_e_o_de_m)?;
    w.field_str("pcr8", r.pcr8.em_ingles())?;
    if !r.motivo_do_pcr8.is_empty() {
        w.field_str("pcr8_reason", r.motivo_do_pcr8)?;
    }
    let hex = |p: Option<[u8; 32]>| p.map(|p| crate::slots::hex(&p));
    w.key("pcr8_value")?;
    match hex(r.pcr8_lido) {
        Some(h) => w.str_value(&h)?,
        None => w.null_value()?,
    }
    for (chave, valor) in [
        ("pcr8_before_closure", relato.antes),
        ("pcr8_after_closure", relato.depois),
    ] {
        w.key(chave)?;
        match hex(valor) {
            Some(h) => w.str_value(&h)?,
            None => w.null_value()?,
        }
    }
    // A configuração medida (R13-I4): o `C`, o evento e as entradas.
    crate::configuracao::relatar(w)?;
    w.end_object()
}
