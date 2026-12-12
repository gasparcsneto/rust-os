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
//! # Por que só depois do fecho — e a exceção do nascimento
//!
//! Os bytes do registro são do firmware e do disco: o `Boot####` no PCR 1, os
//! nomes das partições da GPT no PCR 5. Um defeito explorável no leitor, com
//! os PCR ainda bons, abriria um selo medido. Depois do fecho, nenhum abre.
//! A abertura não precisa do registro: o TPM impõe a política, e o evento de
//! M se calcula da forma fixa. Por isso [`conferir`] não lê nada sem o fecho
//! feito (ou sem TPM, quando não há o que fechar).
//!
//! **A exceção é o nascimento** (R13-I6, I6.1; o desenho, §1.9). A (g) da
//! C-4 precisa do registro antes do fecho, porque o nascimento sela e abre
//! de volta a `μ₀` antes dele. [`avaliar_para_nascer`] faz essa leitura, e
//! só o gancho do nascimento ([`crate::boot_medido`]) a chama — conferido
//! pelo `cargo xtask invariantes` —, depois da decisão `Nascer`, que só sai
//! sem nenhum índice do Duke no TPM: sem o índice de geração nenhum S2
//! abre, sem ele nenhuma semente abre, e o S1 sozinho não serve. Um defeito
//! do leitor nesse boot só controla o próprio nascimento. "Nenhum índice"
//! só se lê com a hierarquia do dono ligada: desligada (`shEnable`, o que
//! qualquer código da localidade 0 faz, com a senha vazia do dono), o TPM
//! diz "não existe" para todo índice dele, e
//! [`crate::persistencia::indices_do_duke_no_tpm`] recusa antes da decisão.
//! O resíduo — um interpositor que mente "ausente" no `NV_ReadPublic` sem
//! sessão — já abre tudo num boot legítimo, e não ganha nada novo.
//!
//! # A cadeia de medições (a (g))
//!
//! Da mesma cópia, a regra pura `atualizacao::cadeia_tcg` avalia o
//! registro contra os PCR 0–7 da leitura autenticada ([`Cadeia`]): a
//! partida medida em hardware, os separadores, a imagem única do PCR 4, o
//! PCR 7 sem opacos, a reprodução; o kernel acrescenta o PCR 8 do registro
//! só com o `ev(M)`, e, no nascimento, o iniciador declarado. Depois do
//! fecho, em todo boot, ela é só relatório (`measured_boot.chain`); no
//! nascimento, a produção decide por ela (`measured_boot.chain_at_birth`).
//!
//! # O que não é
//!
//! **Informação, e nunca decisão**, fora do nascimento da produção. Nada
//! recusa, nem rebaixa, pelo que a conferência depois do fecho dá. O
//! resultado vai ao log e ao `system.info` (`measured_boot`), como um
//! aviso. E o byte `estado` da entrega — a palavra do iniciador — não prova
//! nada: "TPM presente e o PCR 8 sem o evento esperado" se diz como tal, e
//! não como "sem boot medido".

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use atualizacao::cadeia_tcg::{self, Avaliacao};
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
        DO_NASCIMENTO.force_unlock();
        DEPOIS_DO_FECHO.force_unlock();
        #[cfg(feature = "modo-teste")]
        PLATAFORMA_INJETADA.force_unlock();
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

/// O bloco copiado: o registro, a cópia dos eventos finais logo depois
/// dele, e a tabela viva, se a entrega a deu — tudo no heap, antes de
/// qualquer leitura.
struct Copiado {
    bloco: Vec<u8>,
    /// Onde o registro acaba no bloco.
    eventos: usize,
    /// Onde a cópia dos finais começa no bloco.
    desvio: usize,
    /// O tamanho da cópia dos finais.
    finais: u64,
    viva: Option<Vec<u8>>,
}

impl Copiado {
    fn registro(&self) -> &[u8] {
        &self.bloco[..self.eventos]
    }

    fn copia_dos_finais(&self) -> &[u8] {
        &self.bloco[self.desvio..]
    }
}

/// Copia o registro, a cópia dos finais e a tabela viva para o heap.
fn copiar(
    em: u64,
    eventos: u64,
    finais: u64,
    vivos: Option<(u64, u64)>,
) -> Result<Copiado, &'static str> {
    let desvio =
        FaixasDoRegistro::desvio_dos_finais(eventos).ok_or("o desvio dos finais estoura")?;
    let bloco = copiar_fisico(em, (desvio + finais) as usize)?;
    let viva = match vivos {
        Some((v, teto)) => Some(copiar_a_viva(v, teto)?),
        None => None,
    };
    Ok(Copiado {
        bloco,
        eventos: eventos as usize,
        desvio: desvio as usize,
        finais,
        viva,
    })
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
    let mut cadeia = Cadeia::nao_avaliada(Quando::DepoisDoFecho, "");
    let r = conferir_de_fato(&mut cadeia);
    if matches!(cadeia.avaliacao, Err("")) {
        cadeia.avaliacao = Err(if r.motivo.is_empty() {
            "o registro nao foi avaliado"
        } else {
            r.motivo
        });
    }
    relatar_a_cadeia_no_log(&cadeia);
    crate::arch::sem_interrupcoes(|| *DEPOIS_DO_FECHO.lock() = Some(cadeia));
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

fn conferir_de_fato(cadeia: &mut Box<Cadeia>) -> Resultado {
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
    let copiado = match copiar(em, eventos, finais, faixas.vivos) {
        Ok(c) => c,
        Err(m) => {
            r.registro = Registro::Recusado;
            r.motivo = m;
            *cadeia = Cadeia::nao_avaliada(Quando::DepoisDoFecho, m);
            return r;
        }
    };
    // A cadeia (a (g)), da mesma cópia e dos PCR 0–7 da mesma leitura: só
    // relatório depois do fecho, e o resumo da plataforma deste boot.
    let oito: &[[u8; 32]; cadeia_tcg::PCRS_AVALIADOS] = lidos[..cadeia_tcg::PCRS_AVALIADOS]
        .try_into()
        .expect("os 16 lidos tem os 8 primeiros");
    *cadeia = avaliar_a_copia(&copiado, oito, esperado.as_ref(), Quando::DepoisDoFecho);
    match conferir_o_registro(
        &copiado,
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

/// Lê, junta e reproduz a cópia; compara os 16 PCR com os `lidos` — o 8
/// com o evento da configuração, se o kernel o estendeu, e o fecho por cima.
fn conferir_o_registro(
    copiado: &Copiado,
    lidos: &[[u8; 32]; CONFERIDOS],
    esperado: Option<&medicao::Evento>,
    da_configuracao: Option<&medicao::Evento>,
) -> Result<Conferencia, &'static str> {
    let registro = copiado.registro();
    let copia_dos_finais = copiado.copia_dos_finais();
    let finais = copiado.finais;
    let viva = &copiado.viva;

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

// ---------------------------------------------------------------------------
// A cadeia de medições: a (g) da C-4 (R13-I6, I6.1)
// ---------------------------------------------------------------------------

/// Quando a cadeia foi avaliada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quando {
    /// No nascimento, antes do fecho ([`avaliar_para_nascer`]).
    AntesDoFecho,
    /// Na conferência de todo boot, depois do fecho ([`conferir`]).
    DepoisDoFecho,
}

impl Quando {
    fn em_ingles(self) -> &'static str {
        match self {
            Quando::AntesDoFecho => "before_closure",
            Quando::DepoisDoFecho => "after_closure",
        }
    }
}

/// O iniciador que a configuração medida declara
/// (`/etc/duke/plataforma/iniciador`), como o nascimento o leu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Declarado {
    /// Não se conferiu: a avaliação de depois do fecho não o exige — a
    /// confirmação de uma plataforma nova é da C-3 (p).
    NaoConferido,
    /// A configuração medida não tem o arquivo.
    Ausente,
    /// O arquivo não é 64 dígitos hexadecimais minúsculos e uma quebra de
    /// linha, ou não se leu.
    Ilegivel,
    /// O Authenticode declarado.
    Lido([u8; 32]),
}

/// A falha do arquivo ausente, para o detalhe.
pub const SEM_INICIADOR_DECLARADO: &str =
    "a configuracao medida nao declara o iniciador (plataforma/iniciador)";
/// A falha do arquivo ilegível, para o detalhe.
pub const INICIADOR_DECLARADO_ILEGIVEL: &str =
    "o iniciador declarado nao e 64 digitos hexadecimais minusculos e uma quebra de linha";
/// A falha do PCR 8 no registro do nascimento: a conta da I3 — um evento só,
/// o `ev(M)` deste boot.
pub const PCR8_SEM_SO_O_EV_M: &str = "o registro nao tem so o evento do M no PCR 8";
/// O firmware não entregou o registro: o iniciador não o copiou.
pub const SEM_REGISTRO: &str = "o firmware nao entregou o registro de eventos";
/// O kernel não veio de uma entrega: o `-kernel`.
pub const SEM_ENTREGA: &str = "o kernel nao veio de uma entrega do iniciador: sem registro";

/// A cadeia de medições avaliada: a avaliação pura do registro contra os
/// PCR 0–7 da leitura autenticada (`atualizacao::cadeia_tcg`), e o que o
/// kernel acrescenta — o PCR 8 do registro e o iniciador declarado. Mora
/// numa caixa: a `Avaliacao` tem uns 3 KiB.
#[derive(Clone, Copy, Debug)]
pub struct Cadeia {
    pub quando: Quando,
    /// A avaliação, ou por que não houve.
    pub avaliacao: Result<Avaliacao, &'static str>,
    /// O PCR 8 do registro fora da conta da I3.
    pub pcr8: Option<&'static str>,
    /// Uma falha da leitura do kernel — os PCR 0–7 que não são os da
    /// medição do nascimento.
    pub leitura: Option<&'static str>,
    pub declarado: Declarado,
}

impl Cadeia {
    /// A cadeia não avaliada, pelo `motivo`.
    pub fn nao_avaliada(quando: Quando, motivo: &'static str) -> Box<Cadeia> {
        Box::new(Cadeia {
            quando,
            avaliacao: Err(motivo),
            pcr8: None,
            leitura: None,
            declarado: Declarado::NaoConferido,
        })
    }

    /// Exige que a imagem do PCR 4 seja o iniciador `declarado` — o que
    /// a configuração medida diz —; sem ele, ou ilegível, a falha.
    pub fn exigir_o_declarado(&mut self, declarado: Declarado) {
        self.declarado = declarado;
        if let (Declarado::Lido(d), Ok(a)) = (declarado, self.avaliacao.as_mut()) {
            a.exigir_iniciador(&d);
        }
    }

    /// Se a cadeia é o boot medido válido: avaliada, aprovada pela regra
    /// pura, o PCR 8 do registro na conta, a leitura coerente e, quando se
    /// exige, o iniciador declarado lido.
    pub fn valida(&self) -> bool {
        matches!(&self.avaliacao, Ok(a) if a.aprovada())
            && self.pcr8.is_none()
            && self.leitura.is_none()
            && !matches!(self.declarado, Declarado::Ausente | Declarado::Ilegivel)
    }

    /// Cada critério que falhou, em ordem fixa: o motivo de não ter
    /// avaliado, ou as falhas da regra pura e depois as do kernel. Todos,
    /// e não só o primeiro: o detalhe da recusa os leva.
    pub fn falhas(&self) -> Vec<String> {
        let mut v = Vec::new();
        match &self.avaliacao {
            Err(m) => v.push(String::from(*m)),
            Ok(a) => {
                v.extend(a.falhas().iter().map(|f| alloc::format!("{f}")));
                if a.transbordou() {
                    v.push(String::from("e mais criterios: a lista transbordou"));
                }
            }
        }
        v.extend(self.pcr8.map(String::from));
        v.extend(self.leitura.map(String::from));
        match self.declarado {
            Declarado::Ausente => v.push(String::from(SEM_INICIADOR_DECLARADO)),
            Declarado::Ilegivel => v.push(String::from(INICIADOR_DECLARADO_ILEGIVEL)),
            Declarado::NaoConferido | Declarado::Lido(_) => {}
        }
        v
    }

    /// As mesmas [`Cadeia::falhas`], na forma curta — `loc=0`,
    /// `pcr4=sem imagem` (`atualizacao::cadeia_tcg::Codigo`) —, uma por
    /// falha, na mesma ordem: a do detalhe da auditoria, que tem teto.
    pub fn codigos(&self) -> Vec<String> {
        let mut v = Vec::new();
        match &self.avaliacao {
            Err(m) if *m == SEM_REGISTRO => v.push(String::from("registro=ausente")),
            Err(m) if *m == SEM_ENTREGA => v.push(String::from("registro=sem entrega")),
            Err(_) => v.push(String::from("registro=recusado")),
            Ok(a) => {
                v.extend(a.falhas().iter().map(|f| alloc::format!("{}", f.codigo())));
                if a.transbordou() {
                    v.push(String::from("mais=transbordou"));
                }
            }
        }
        if self.pcr8.is_some() {
            v.push(String::from("pcr8=nao so o ev(M)"));
        }
        if self.leitura.is_some() {
            v.push(String::from("leitura=incoerente"));
        }
        match self.declarado {
            Declarado::Ausente => v.push(String::from("declarado=ausente")),
            Declarado::Ilegivel => v.push(String::from("declarado=ilegivel")),
            Declarado::NaoConferido | Declarado::Lido(_) => {}
        }
        v
    }
}

/// A cadeia do nascimento deste boot, se ele avaliou, e a de depois do fecho.
static DO_NASCIMENTO: Mutex<Option<Box<Cadeia>>> = Mutex::new(None);
static DEPOIS_DO_FECHO: Mutex<Option<Box<Cadeia>>> = Mutex::new(None);

/// Quantas vezes o registro foi lido antes do fecho, neste boot: a suíte
/// confere que fora do caminho do nascimento ninguém o lê (o desenho da
/// I6, §1.9).
#[cfg(feature = "modo-teste")]
static LEITURAS_ANTES_DO_FECHO: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Só para a suíte: quantas leituras do registro antes do fecho.
#[cfg(feature = "modo-teste")]
pub fn leituras_antes_do_fecho_de_teste() -> u32 {
    LEITURAS_ANTES_DO_FECHO.load(core::sync::atomic::Ordering::SeqCst)
}

/// A avaliação de um registro já no heap — o `registro` e, com os finais, a
/// cópia deles e a tabela viva — contra os PCR 0–7 `lidos`, com o `ev(M)`
/// esperado no PCR 8. Pura: não lê memória do firmware nem o TPM. A leitura
/// que o kernel faz, a junção dos finais sem dobrar, é a mesma da I3.
pub(crate) fn avaliar_o_registro(
    registro: &[u8],
    finais: Option<(&[u8], &[u8])>,
    lidos: &[[u8; 32]; cadeia_tcg::PCRS_AVALIADOS],
    ev_m: Option<&medicao::Evento>,
    quando: Quando,
) -> Box<Cadeia> {
    let mut c = Cadeia::nao_avaliada(quando, "");
    let mut do_8 = 0u32;
    let mut do_8_bate = true;
    let mut ver = |e: &leitor::Evento| {
        if e.pcr == fecho::PCR {
            do_8 += 1;
            do_8_bate &= ev_m.is_some_and(|ev| {
                e.tipo == medicao::TIPO_DO_EVENTO
                    && e.dado == ev.bytes()
                    && e.sha256 == Some(&ancora::medida::resumo_do_evento(ev.bytes()))
            });
        }
    };
    let leitura = leitor::ler(registro);
    let avaliacao = match leitura {
        // O cabeçalho que o leitor recusa: a mesma `Ilegivel` que a
        // avaliação dá a um evento recusado.
        Err(e) => cadeia_tcg::avaliar(
            core::iter::once(Err(e)),
            lidos,
            ancora::medida::resumo_das_partes,
            ancora::medida::estendido,
        ),
        Ok(eventos) => {
            let spec = *eventos.spec();
            let (juntos, erro_da_juncao) = match finais {
                Some((copia, viva)) => match leitor::juntar(copia, viva, &spec) {
                    Ok(j) => (Some(j), None),
                    Err(e) => (None, Some(e)),
                },
                None => (None, None),
            };
            let todos = eventos
                .chain(juntos.into_iter().flatten())
                .chain(erro_da_juncao.map(Err))
                .inspect(|e| {
                    // O `EV_NO_ACTION` não estende PCR nenhum: a conta do
                    // PCR 8 é a dos medidos, como a da I3 (o adversário da
                    // I6.1, achado 5).
                    if let Ok(e) = e
                        && e.tipo != leitor::EV_NO_ACTION
                    {
                        ver(e);
                    }
                });
            cadeia_tcg::avaliar(
                todos,
                lidos,
                ancora::medida::resumo_das_partes,
                ancora::medida::estendido,
            )
        }
    };
    // O PCR 8 só se conta num registro que se leu até o fim: um ilegível
    // já recusa pela `Ilegivel`, e a conta dele seria a de um pedaço.
    let ilegivel = avaliacao
        .falhas()
        .iter()
        .any(|f| matches!(f, cadeia_tcg::Falha::Ilegivel(_)));
    if !ilegivel && !(do_8 == 1 && do_8_bate) {
        c.pcr8 = Some(PCR8_SEM_SO_O_EV_M);
    }
    c.avaliacao = Ok(avaliacao);
    c
}

/// A avaliação da cópia, com os finais se a entrega os deu.
fn avaliar_a_copia(
    copiado: &Copiado,
    lidos: &[[u8; 32]; cadeia_tcg::PCRS_AVALIADOS],
    ev_m: Option<&medicao::Evento>,
    quando: Quando,
) -> Box<Cadeia> {
    let finais = match &copiado.viva {
        Some(viva) if copiado.finais > 0 => Some((copiado.copia_dos_finais(), viva.as_slice())),
        _ => None,
    };
    avaliar_o_registro(copiado.registro(), finais, lidos, ev_m, quando)
}

/// **A leitura do registro antes do fecho**, só para o nascimento (o
/// desenho da I6, §1.9): copia o registro da entrega para o heap e o avalia
/// contra os PCR 0–7 `lidos` pela leitura autenticada do nascimento.
///
/// Fora do fecho, um defeito explorável do leitor com os PCR ainda bons
/// abriria um selo medido. O nascimento só existe quando a decisão deu
/// `Nascer` — nenhum índice do Duke no TPM, com a hierarquia do dono
/// ligada —, e então nenhum S2 nem semente
/// abre: o leitor fica fora da TCB das identidades que já existem. Só
/// [`crate::boot_medido`] chama esta função, e só depois da decisão — o
/// `cargo xtask invariantes` confere quem a chama.
pub(crate) fn avaliar_para_nascer(lidos: &[[u8; 32]; cadeia_tcg::PCRS_AVALIADOS]) -> Box<Cadeia> {
    // A conta da suíte é das chamadas, e não só das cópias: pelo
    // `-kernel`, sem entrega, a chamada fora do nascimento também conta.
    #[cfg(feature = "modo-teste")]
    LEITURAS_ANTES_DO_FECHO.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    let q = Quando::AntesDoFecho;
    let Some(entregue) = crate::arch::sem_interrupcoes(|| *ENTREGUE.lock()) else {
        return Cadeia::nao_avaliada(q, SEM_ENTREGA);
    };
    let faixas = match entregue.faixas {
        Ok(f) => f,
        Err(m) => return Cadeia::nao_avaliada(q, m),
    };
    let Some((em, eventos, finais)) = faixas.bloco else {
        return Cadeia::nao_avaliada(q, SEM_REGISTRO);
    };
    match copiar(em, eventos, finais, faixas.vivos) {
        Ok(copiado) => avaliar_a_copia(&copiado, lidos, evento_esperado().as_ref(), q),
        Err(m) => Cadeia::nao_avaliada(q, m),
    }
}

/// Guarda a cadeia do nascimento, para o `system.info`.
pub(crate) fn guardar_a_do_nascimento(c: Box<Cadeia>) {
    crate::arch::sem_interrupcoes(|| *DO_NASCIMENTO.lock() = Some(c));
}

/// O que a cadeia do nascimento deste boot falhou, se ele avaliou: os
/// textos inteiros e as formas curtas.
pub(crate) fn falhas_do_nascimento() -> Option<(Vec<String>, Vec<String>)> {
    crate::arch::sem_interrupcoes(|| {
        DO_NASCIMENTO
            .lock()
            .as_ref()
            .map(|c| (c.falhas(), c.codigos()))
    })
}

/// O que a (p) (a C-3: o PCR 4, a I6.3, e o PCR 7, a I6.4) lê da cadeia de
/// depois do fecho deste boot: pequeno, e extraído dentro da trava — a
/// cadeia tem uns 3 KiB, e o `configure` roda no fio do gate. O resumo do
/// PCR 7 (quase 1 KiB) vai numa caixa: na depuração cada cópia do resumo
/// ocupa a pilha do fio, e a do quórum passa pela conferência inteira.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumoDaPlataforma {
    /// Se houve registro conferido: a cadeia foi avaliada. Sem ele — o
    /// `-kernel`, o firmware sem TCG2, o registro recusado —, nada se prevê.
    pub avaliada: bool,
    /// A (g): a cadeia é o boot medido válido ([`Cadeia::valida`]).
    pub valida: bool,
    /// Quantas imagens o PCR 4 tem.
    pub imagens: u32,
    /// O resumo do PCR 4, se ele reproduziu o lido e passou nas regras.
    pub resumo4: Option<cadeia_tcg::Resumo4>,
    /// O resumo do PCR 7, se ele reproduziu o lido e passou nas regras —
    /// nada opaco, cada variável na forma que o evento conferido diz.
    pub resumo7: Option<Box<cadeia_tcg::Resumo7>>,
}

impl ResumoDaPlataforma {
    /// O resumo de uma cadeia.
    pub fn da(c: &Cadeia) -> ResumoDaPlataforma {
        match &c.avaliacao {
            Ok(a) => ResumoDaPlataforma {
                avaliada: true,
                valida: c.valida(),
                imagens: a.imagens_no_pcr4(),
                resumo4: a.resumo4().copied(),
                resumo7: a.resumo7().map(|r| Box::new(*r)),
            },
            Err(_) => ResumoDaPlataforma {
                avaliada: false,
                valida: false,
                imagens: 0,
                resumo4: None,
                resumo7: None,
            },
        }
    }
}

/// O resumo da plataforma da cadeia **de depois do fecho** deste boot — a
/// que [`conferir`] avaliou da cópia do registro contra os PCR 0–7 da
/// leitura autenticada —, ou `None` antes da conferência. Nenhuma leitura
/// nova: é a cadeia guardada (a (p) não lê o registro antes do fecho).
pub(crate) fn plataforma_depois_do_fecho() -> Option<ResumoDaPlataforma> {
    #[cfg(feature = "modo-teste")]
    if let Some(injetada) = crate::arch::sem_interrupcoes(|| PLATAFORMA_INJETADA.lock().clone()) {
        return injetada;
    }
    crate::arch::sem_interrupcoes(|| {
        DEPOIS_DO_FECHO
            .lock()
            .as_deref()
            .map(ResumoDaPlataforma::da)
    })
}

/// O resumo da plataforma que a suíte põe no lugar do deste boot: os boots
/// simulados no PCR 23 não têm PCR 4.
#[cfg(feature = "modo-teste")]
#[allow(clippy::type_complexity)]
static PLATAFORMA_INJETADA: Mutex<Option<Option<ResumoDaPlataforma>>> = Mutex::new(None);

/// Só para a suíte: o resumo da plataforma de depois do fecho no lugar do
/// deste boot — `Some(None)`, nenhum registro conferido; `None` volta ao de
/// verdade. Devolve o de antes.
#[cfg(feature = "modo-teste")]
pub fn injetar_a_plataforma_de_teste(
    p: Option<Option<ResumoDaPlataforma>>,
) -> Option<Option<ResumoDaPlataforma>> {
    crate::arch::sem_interrupcoes(|| core::mem::replace(&mut *PLATAFORMA_INJETADA.lock(), p))
}

/// Só para a suíte: a cadeia de depois do fecho deste boot, numa caixa.
#[cfg(feature = "modo-teste")]
pub fn cadeia_depois_do_fecho_de_teste() -> Option<Box<Cadeia>> {
    crate::arch::sem_interrupcoes(|| DEPOIS_DO_FECHO.lock().clone())
}

/// A linha da cadeia no log: o veredito e cada critério que falhou.
pub(crate) fn relatar_a_cadeia_no_log(c: &Cadeia) {
    let falhas = c.falhas();
    let veredito = match (&c.avaliacao, c.valida()) {
        (Err(_), _) => "not_evaluated",
        (Ok(_), true) => "valid",
        (Ok(_), false) => "invalid",
    };
    let _ = crate::log::registrar(
        crate::log::Level::Info,
        "medicao",
        format_args!(
            "a cadeia de medicoes ({}): {} — {}",
            c.quando.em_ingles(),
            veredito,
            if falhas.is_empty() {
                String::from("nenhum criterio falhou")
            } else {
                falhas.join("; ")
            }
        ),
    );
}

/// O que o `system.info` diz de uma cadeia, tirado dela sem a copiar.
struct RelatoDaCadeia {
    quando: Quando,
    veredito: &'static str,
    falhas: Vec<String>,
    localidade: Option<u8>,
    secure_boot: &'static str,
    imagens: u32,
    imagem: Option<[u8; 32]>,
    declarado: Declarado,
    variaveis: Vec<&'static str>,
}

fn relato_da(c: &Cadeia) -> RelatoDaCadeia {
    use cadeia_tcg::EstadoDoSecureBoot as Sb;
    let a = c.avaliacao.as_ref().ok();
    RelatoDaCadeia {
        quando: c.quando,
        veredito: match (a, c.valida()) {
            (None, _) => "not_evaluated",
            (Some(_), true) => "valid",
            (Some(_), false) => "invalid",
        },
        falhas: c.falhas(),
        localidade: a.and_then(|a| a.localidade()),
        secure_boot: match a.map(|a| a.secure_boot()) {
            None => "unknown",
            Some(Sb::Ausente) => "absent",
            Some(Sb::Vazio) => "empty",
            Some(Sb::Desligado) => "off",
            Some(Sb::Ligado) => "on",
            Some(Sb::Outro) => "other",
        },
        imagens: a.map_or(0, |a| a.imagens_no_pcr4()),
        imagem: a.and_then(|a| a.resumo4()).map(|r| *r.imagem()),
        declarado: c.declarado,
        variaveis: a
            .and_then(|a| a.resumo7())
            .map(|r| {
                r.eventos()
                    .iter()
                    .filter_map(|e| e.variavel.map(|(v, _)| v.nome()))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn relatar_a_cadeia(
    w: &mut crate::agent::json::JsonWriter,
    chave: &str,
    c: &Mutex<Option<Box<Cadeia>>>,
) -> core::fmt::Result {
    let Some(r) = crate::arch::sem_interrupcoes(|| c.lock().as_ref().map(|c| relato_da(c))) else {
        return Ok(());
    };
    w.key(chave)?;
    w.begin_object()?;
    w.field_str("verdict", r.veredito)?;
    w.field_str("when", r.quando.em_ingles())?;
    w.key("failures")?;
    w.begin_array()?;
    for f in &r.falhas {
        w.str_value(f)?;
    }
    w.end_array()?;
    w.key("startup_locality")?;
    match r.localidade {
        Some(l) => w.u64_value(u64::from(l))?,
        None => w.null_value()?,
    }
    w.field_str("secure_boot", r.secure_boot)?;
    w.field_u64("pcr4_images", u64::from(r.imagens))?;
    w.key("pcr4_image")?;
    match r.imagem {
        Some(i) => w.str_value(&crate::slots::hex(&i))?,
        None => w.null_value()?,
    }
    w.key("declared_loader")?;
    match r.declarado {
        Declarado::NaoConferido => w.null_value()?,
        Declarado::Ausente => w.str_value("absent")?,
        Declarado::Ilegivel => w.str_value("unreadable")?,
        Declarado::Lido(d) => w.str_value(&crate::slots::hex(&d))?,
    }
    w.key("pcr7_variables")?;
    w.begin_array()?;
    for v in &r.variaveis {
        w.str_value(v)?;
    }
    w.end_array()?;
    w.end_object()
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
    // A cadeia de medições (R13-I6): a de todo boot, depois do fecho, e a
    // do nascimento, antes dele, quando este boot nasceu ou recusou nascer.
    relatar_a_cadeia(w, "chain", &DEPOIS_DO_FECHO)?;
    relatar_a_cadeia(w, "chain_at_birth", &DO_NASCIMENTO)?;
    // A configuração medida (R13-I4): o `C`, o evento e as entradas.
    crate::configuracao::relatar(w)?;
    w.end_object()
}
