//! Os casos `morte:` — a morte de um processo por uma falha selecionada, na
//! auditoria (a AUD-FALHA, decidida em 30/11/2026, a alternativa (c)): a
//! leitura de um contador e a instrução privilegiada, e só elas, com o
//! limite de frequência por principal e de todos, e o resumo das
//! suprimidas (ver `autorizacao::auditar_morte_por_falha` e
//! `traps::Categoria`).
//!
//! - a regra de seleção, pura, nas duas arquiteturas — os bytes do x86 e a
//!   classe do ARM —, com o que fica de fora;
//! - o registro: o `contador` e o `privilegiado` de `usuario::exemplo` em
//!   cada núcleo, de dois principais — o sistema e um agente —, cada morte
//!   um registro com quem lançou o processo, o fio e o programa, a
//!   categoria e o pc, e o `invasor` — a falha de página, que não é
//!   selecionada — sem registro nenhum; o registro no journal, a cadeia que
//!   se verifica, e o NSF que o lê pelo `audit.tail` com o processo e o
//!   principal;
//! - o limite, puro: a rajada e a ficha por segundo de cada principal, o
//!   teto de todos, o resumo antes da morte seguinte, e a conta exata;
//! - a enxurrada de mortes em todos os núcleos, de vários principais: os
//!   registros do caminho das mortes ficam no teto de todos, toda morte é
//!   um registro ou uma unidade de um resumo — a conta exata, pela
//!   auditoria —, o registro de antes da enxurrada continua no anel, e o
//!   gate segue decidindo.
//!
//! Os processos rodam em fios do kernel que entram no anel 3 pelo
//! `usuario::programa::executar`, como os do `contador:`: não passam pelo
//! gate, e o que se confere é a morte.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

use super::{
    Resultado, a_cadeia_do_journal_confere, chamar, chave_de_teste, esperar_ate, nome_de_teste,
    nucleos_secundarios,
};
use crate::autorizacao::{Autoridade, MORTES_NO_TODO, MORTES_POR_PRINCIPAL};
use crate::traps::Categoria;
use politica::Codigo;
use politica::auditoria::{MORTE_POR_FALHA, Titular};

/// Os núcleos ligados: o primeiro e os secundários.
fn nucleos() -> Vec<usize> {
    let mut nucleos = alloc::vec![0];
    nucleos.extend(nucleos_secundarios());
    nucleos
}

// ---------------------------------------------------------------------------
// A regra de seleção
// ---------------------------------------------------------------------------

/// A regra de seleção, pura: cada instrução do x86 e cada classe do ARM com
/// a categoria que a auditoria registra, ou nenhuma.
pub(super) fn a_regra_de_selecao() -> Resultado {
    use Categoria::{Contador as C, InstrucaoPrivilegiada as P};
    let x86: &[(&[u8], Option<Categoria>)] = &[
        (&[0x0F, 0x31], Some(C)),             // rdtsc
        (&[0x0F, 0x33], Some(C)),             // rdpmc
        (&[0x0F, 0x01, 0xF9], Some(C)),       // rdtscp
        (&[0x48, 0x0F, 0x31], Some(C)),       // rdtsc com REX
        (&[0x66, 0x2E, 0x0F, 0x31], Some(C)), // com prefixos legados
        (&[0xF4], Some(P)),                   // hlt
        (&[0xFA], Some(P)),                   // cli
        (&[0xFB], Some(P)),                   // sti
        (&[0xEC], Some(P)),                   // in al, dx
        (&[0xE6, 0x80], Some(P)),             // out 0x80, al
        (&[0x6C], Some(P)),                   // insb
        (&[0x0F, 0x00, 0xC8], Some(P)),       // str eax
        (&[0x0F, 0x00, 0xC0], Some(P)),       // sldt eax
        (&[0x0F, 0x00, 0xD8], Some(P)),       // ltr ax
        (&[0x0F, 0x01, 0x00], Some(P)),       // sgdt [rax]
        (&[0x0F, 0x01, 0x08], Some(P)),       // sidt [rax]
        (&[0x0F, 0x01, 0xE0], Some(P)),       // smsw eax
        (&[0x0F, 0x01, 0x38], Some(P)),       // invlpg [rax]
        (&[0x0F, 0x01, 0xF8], Some(P)),       // swapgs
        (&[0x0F, 0x20, 0xC0], Some(P)),       // mov rax, cr0
        (&[0x0F, 0x22, 0xD8], Some(P)),       // mov cr3, rax
        (&[0x0F, 0x23, 0xF8], Some(P)),       // mov dr7, rax
        (&[0x0F, 0x30], Some(P)),             // wrmsr
        (&[0x0F, 0x32], Some(P)),             // rdmsr
        (&[0x0F, 0x09], Some(P)),             // wbinvd
        (&[0x0F, 0x07], Some(P)),             // sysret
        (&[0x0F, 0x35], Some(P)),             // sysexit
        // As do anel 0 que o processador de verdade tem e o `qemu64` não:
        // no anel 3, o #GP do CPL — ou do `CR4.TSD`, no `rdpru`.
        (&[0x0F, 0x01, 0xD1], Some(P)),             // xsetbv
        (&[0x0F, 0x01, 0xC6], Some(P)),             // wrmsrns
        (&[0xF2, 0x0F, 0x01, 0xC6], Some(P)),       // rdmsrlist
        (&[0xF3, 0x0F, 0x01, 0xC6], Some(P)),       // wrmsrlist
        (&[0x0F, 0x01, 0xC5], Some(P)),             // pconfig
        (&[0x0F, 0x01, 0xFE], Some(P)),             // invlpgb
        (&[0x0F, 0x01, 0xFF], Some(P)),             // tlbsync
        (&[0x0F, 0x01, 0xFD], Some(C)),             // rdpru
        (&[0x66, 0x0F, 0x38, 0x82, 0x08], Some(P)), // invpcid rcx, [rax]
        (&[0x0F, 0xC7, 0x28], Some(P)),             // xsaves [rax]
        (&[0x48, 0x0F, 0xC7, 0x18], Some(P)),       // xrstors64 [rax]
        (&[0xF2, 0x0F, 0x00, 0xF0], Some(P)),       // lkgs ax
        // De fora: o que dá #GP sem ser contador nem privilegiada.
        (&[0x0F, 0xC7, 0x20], None), // xsavec [rax]: do anel 3, o #GP é do alinhamento
        (&[0x0F, 0xC7, 0x08], None), // cmpxchg8b [rax]
        (&[0x0F, 0xC7, 0xF0], None), // rdrand eax
        (&[0x0F, 0x34], None),       // sysenter
        (&[0xCC], None),             // int3, pelo portão de DPL 0
        (&[0xCD, 0x80], None),       // int 0x80
        (&[0x8E, 0xDF], None),       // mov ds, di — o seletor
        (&[0x48, 0x8B, 0x00], None), // mov rax, [rax] — o não canônico
        (&[0x0F, 0x00, 0xE0], None), // verr ax, do anel 3
        (&[0x0F, 0x01, 0xD0], None), // xgetbv, do anel 3
        (&[0x0F, 0x0B], None),       // ud2
        (&[0x0F], None),             // cortada
        (&[], None),
        (&[0x66; 15], None), // só prefixos
    ];
    for (bytes, esperada) in x86 {
        if crate::traps::categoria_x86(bytes) != *esperada {
            crate::log_error!("teste", "x86 {:02x?}: esperada {:?}", bytes, esperada);
            return Err("a regra de selecao do x86 errou uma instrucao");
        }
    }
    // O ARM: a classe, o ISS e a palavra.
    let iss = |op0: u64, op1: u64, crn: u64, crm: u64, op2: u64| {
        (op0 << 20) | (op2 << 17) | (op1 << 14) | (crn << 10) | (1 << 5) | (crm << 1) | 1
    };
    let arm: &[(u64, u64, Option<u32>, Option<Categoria>)] = &[
        (0x18, iss(3, 3, 14, 0, 2), None, Some(C)), // mrs cntvct_el0
        (0x18, iss(3, 3, 14, 0, 1), None, Some(C)), // mrs cntpct_el0
        (0x18, iss(3, 3, 9, 13, 0), None, Some(C)), // mrs pmccntr_el0
        (0x18, iss(3, 3, 14, 8, 0), None, Some(C)), // mrs pmevcntr0_el0
        (0x18, iss(3, 3, 13, 4, 0), None, Some(C)), // mrs amevcntr00_el0
        (0x18, iss(3, 3, 4, 2, 1), None, Some(P)),  // msr daif
        (0x18, iss(2, 3, 0, 1, 0), None, Some(P)),  // mrs mdccsr_el0
        (0x18, iss(3, 3, 13, 0, 2), None, Some(P)), // tpidr_el0, preso
        (0x01, 0, None, Some(P)),                   // wfi
        (0x00, 0, Some(0xD538_1001), Some(P)),      // mrs x1, sctlr_el1
        (0x00, 0, Some(0xD518_1001), Some(P)),      // msr sctlr_el1, x1
        (0x00, 0, Some(0xD69F_03E0), Some(P)),      // eret
        (0x00, 0, Some(0xD400_0002), Some(P)),      // hvc #0
        (0x00, 0, Some(0xD400_0003), Some(P)),      // smc #0
        (0x00, 0, Some(0xD69F_0BFF), Some(P)),      // eretaa
        (0x00, 0, Some(0xD69F_0FFF), Some(P)),      // eretab
        (0x00, 0, Some(0xD6BF_03E0), Some(P)),      // drps
        (0x00, 0, Some(0xD65F_0BFF), None),         // retaa: do EL0
        (0x00, 0, Some(0x0000_0000), None),         // udf #0
        (0x00, 0, Some(0xD400_0001), None),         // svc #0
        (0x00, 0, None, None),                      // sem a palavra
        (0x3C, 0, None, None),                      // brk
        (0x07, 0, None, None),                      // fp/simd
        (0x24, 0, None, None),                      // aborto de dado
        (0x15, 0, None, None),                      // svc
    ];
    for &(ec, iss, palavra, esperada) in arm {
        if crate::traps::categoria_arm(ec, iss, palavra) != esperada {
            crate::log_error!("teste", "ARM ec {:#x} iss {:#x} {:?}", ec, iss, palavra);
            return Err("a regra de selecao do ARM errou uma classe");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// O registro, com quem lançou o processo
// ---------------------------------------------------------------------------

/// Os programas que o hospedeiro roda, pelo número que recebe.
fn imagem(qual: u64) -> &'static [u8] {
    match qual {
        0 => crate::usuario::exemplo::bytes_do_contador(),
        1 => crate::usuario::exemplo::bytes_do_privilegiado(),
        3 => crate::usuario::exemplo::bytes_do_bifurcado(),
        _ => crate::usuario::exemplo::bytes_invasores(),
    }
}

/// A entrada da imagem ELF: onde a primeira instrução — a que falha — está.
fn entrada(imagem: &[u8]) -> Result<u64, &'static str> {
    imagem
        .get(24..32)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_le_bytes)
        .ok_or("a imagem nao tem a entrada")
}

/// O hospedeiro: entra no anel 3 com a imagem `qual`. Não volta: o processo
/// morre da falha, ou sai.
extern "C" fn hospedar(qual: u64) -> ! {
    match crate::usuario::programa::executar(imagem(qual)) {
        Ok(_) => unreachable!("executar nao retorna em caso de sucesso"),
        Err(falha) => {
            crate::log_error!(
                "teste",
                "nao foi possivel entrar em userspace: {}",
                falha.motivo()
            );
            crate::fios::terminar()
        }
    }
}

/// Um registro da morte por falha, como a cadeia o tem.
#[derive(Clone, Debug)]
pub(super) struct Registro {
    pub(super) seq: u64,
    pub(super) evento: politica::auditoria::Evento,
}

/// Os registros de [`MORTE_POR_FALHA`] depois de `desde`: o método **e**
/// o `ERROR`. Só pelo método, o pedido de quem chama o método da morte —
/// o `INVALID_ARGUMENT` de quem pediu, com o mesmo nome — contaria como
/// uma morte (ver [`um_pedido_com_o_metodo_da_morte_nao_e_uma_morte`]).
fn mortes_desde(desde: u64) -> Vec<Registro> {
    crate::autorizacao::com_auditoria(|c| {
        c.ultimos(usize::MAX)
            .filter(|r| {
                r.seq > desde
                    && r.evento.metodo == MORTE_POR_FALHA
                    && r.evento.codigo == Codigo::Error
            })
            .map(|r| Registro {
                seq: r.seq,
                evento: r.evento.clone(),
            })
            .collect()
    })
    .unwrap_or_default()
}

/// O registro da morte do processo `fio`, depois de `desde`, se já está lá.
pub(super) fn morte_do(fio: u64, desde: u64) -> Option<Registro> {
    let pelo = alloc::format!("pelo processo {fio} (");
    mortes_desde(desde)
        .into_iter()
        .find(|r| r.evento.detalhe.starts_with(&pelo))
}

/// Um processo `qual` no núcleo `cpu`, com `autoridade`: espera ele morrer
/// e ser recolhido — fora da tabela, e nenhum recolhimento no meio: o
/// registro da morte é gravado antes de a vaga voltar, e o fio sai da
/// tabela antes disso, trocado pelo marcador —. O fio dele. Um que saísse,
/// em vez de morrer, não teria registro.
fn rodar_e_recolher(qual: u64, cpu: usize, autoridade: Autoridade) -> Result<u64, &'static str> {
    use crate::usuario::exemplo::{CODIGO_DO_CONTADOR, CODIGO_DO_INVASOR, CODIGO_DO_PRIVILEGIADO};
    crate::usuario::limpar_ultima_saida();
    let id =
        crate::fios::criar_no_nucleo_como_de_teste("teste-morte", hospedar, qual, cpu, autoridade)?
            .numero();
    esperar_ate(
        || !crate::fios::na_tabela_de_teste(id) && !crate::fios::recolhendo_de_teste(),
        400,
    )
    .map_err(|_| "o processo nao morreu, ou nao foi recolhido")?;
    if let Some(c) = crate::usuario::ultima_saida()
        && [
            CODIGO_DO_CONTADOR,
            CODIGO_DO_PRIVILEGIADO,
            CODIGO_DO_INVASOR,
        ]
        .contains(&c)
    {
        return Err("o processo saiu: a instrucao passou");
    }
    Ok(id)
}

/// O registro confere: o método, a categoria no recurso, o `ERROR`, o fio e
/// `morto em pc=P` no detalhe, e quem lançou o processo.
pub(super) fn confere(
    r: &Registro,
    categoria: Categoria,
    fio: u64,
    pc: u64,
    titular: Titular,
    agente: &str,
    chave: Option<[u8; 32]>,
) -> Resultado {
    let e = &r.evento;
    let pelo = alloc::format!("pelo processo {fio} (");
    let texto = alloc::format!("morto em pc={pc:#x}");
    if e.metodo != MORTE_POR_FALHA
        || e.recurso != categoria.recurso()
        || e.codigo != Codigo::Error
        || !e.detalhe.starts_with(&pelo)
        || !e.detalhe.ends_with(&texto)
    {
        crate::log_error!("teste", "registro {}: {:?}", r.seq, e);
        return Err("o registro da morte nao diz o metodo, a categoria, o fio ou o pc");
    }
    if e.titular != titular || e.agente != agente || e.chave != chave || e.papel.is_empty() {
        crate::log_error!("teste", "registro {}: {:?}", r.seq, e);
        return Err("o registro da morte nao e de quem lancou o processo");
    }
    Ok(())
}

/// O contador e o privilegiado, em cada núcleo, de dois principais — o
/// sistema e um agente —: cada morte é um registro com quem lançou o
/// processo, o fio, o programa, a categoria e o pc; o invasor, a falha de
/// página, não é. O registro vai ao journal, a cadeia se verifica, e o NSF
/// o lê pelo `audit.tail` com o processo e o principal.
pub(super) fn o_registro_com_quem_lancou() -> Resultado {
    let chave = sigilo::publica_de(&chave_de_teste(1));
    let nome = nome_de_teste(1);
    crate::identidade::registrar_agente_de_teste(chave, &nome, super::PAPEL_DE_TESTE);
    let r = o_registro_com_quem_lancou_por_dentro(chave, &nome);
    crate::identidade::esquecer_registrados();
    r
}

fn o_registro_com_quem_lancou_por_dentro(chave: [u8; 32], nome: &str) -> Resultado {
    crate::autorizacao::esquecer_mortes_de_teste();
    let agente = Autoridade::Sessao {
        sessao: 1,
        chave: Some(chave),
    };
    let principais: [(Autoridade, Titular, &str, Option<[u8; 32]>); 2] = [
        (Autoridade::Sistema, Titular::Sistema, "sistema", None),
        (agente, Titular::Agente, nome, Some(chave)),
    ];
    let desde = super::seq_da_auditoria();
    let mut vistos = Vec::new();
    for cpu in nucleos() {
        for (autoridade, titular, quem, chave) in principais {
            for (qual, categoria) in [
                (0, Categoria::Contador),
                (1, Categoria::InstrucaoPrivilegiada),
            ] {
                let id = rodar_e_recolher(qual, cpu, autoridade)?;
                let r = morte_do(id, desde).ok_or("a morte selecionada nao foi registrada")?;
                confere(
                    &r,
                    categoria,
                    id,
                    entrada(imagem(qual))?,
                    titular,
                    quem,
                    chave,
                )?;
                vistos.push((r.seq, id));
            }
        }
        // O invasor lê a memória do kernel: a falha de página não é
        // selecionada.
        let id = rodar_e_recolher(2, cpu, Autoridade::Sistema)?;
        if morte_do(id, desde).is_some() {
            return Err("a morte por falha de pagina foi registrada, e nao e selecionada");
        }
    }
    // Uma morte, um registro: nenhum a mais, nenhum suprimido — a rajada de
    // cada principal cobre os núcleos da suíte.
    let todos = mortes_desde(desde);
    if todos.len() != vistos.len() {
        crate::log_error!(
            "teste",
            "{} registros, {} mortes",
            todos.len(),
            vistos.len()
        );
        return Err("as mortes nao deram um registro cada");
    }
    // No journal, e a cadeia se verifica.
    for _ in 0..64 {
        let ultima = crate::autorizacao::com_auditoria(|c| c.ultima_seq()).unwrap_or(0);
        if crate::persistencia::auditoria_gravada() >= ultima {
            break;
        }
        crate::persistencia::gravar_auditoria()?;
    }
    let mut no_journal = 0;
    crate::persistencia::percorrer_a_auditoria_de_teste(|a| {
        if let crate::persistencia::AuditoriaNoJournal::Registro(seq, e) = a
            && e.metodo == MORTE_POR_FALHA
            && vistos.iter().any(|&(s, _)| s == seq)
        {
            no_journal += 1;
        }
    })?;
    if no_journal != vistos.len() {
        return Err("os registros das mortes nao chegaram ao journal");
    }
    a_cadeia_do_journal_confere()?;
    // O NSF lê o registro como lê os outros: pelo `audit.tail`, com o
    // processo e o principal de quem o lançou.
    let cauda = chamar("audit.tail", r#"{"count":64}"#)?;
    let (lidos, _) = seguranca::evento::lote(cauda.as_bytes())?;
    let &(seq, id) = vistos.last().ok_or("nenhuma morte")?;
    let r = lidos
        .iter()
        .find(|r| r.seq == seq)
        .ok_or("o audit.tail nao trouxe o registro da morte")?;
    let e = seguranca::evento::Evento::de(r, 0);
    if e.metodo != MORTE_POR_FALHA
        || e.codigo != Codigo::Error
        || e.processo.as_ref().map(|(fio, _)| *fio) != Some(id)
        || e.chave != Some(chave)
        || e.negado()
    {
        crate::log_error!("teste", "{:?}", e);
        return Err("o NSF nao le a morte com o processo e o agente que o lancou");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// O limite, puro
// ---------------------------------------------------------------------------

/// O limite das mortes, pela regra pura: a rajada e a ficha por segundo de
/// cada principal; o resumo das suprimidas antes da morte registrada
/// seguinte, com a conta exata; o teto de todos, que vale mesmo com a ficha
/// do principal; e a soma — registradas mais resumidas mais pendentes — que
/// é sempre o número de mortes.
pub(super) fn o_limite_e_a_conta_dos_suprimidos() -> Resultado {
    use Categoria::{Contador as C, InstrucaoPrivilegiada as P};
    let rajada = u64::from(MORTES_POR_PRINCIPAL.rajada);
    let teto = u64::from(MORTES_NO_TODO.rajada);
    if MORTES_POR_PRINCIPAL.por_segundo != 1 || teto < 2 * rajada {
        return Err("o caso supoe uma ficha por segundo e o teto de todos acima de duas rajadas");
    }
    // Um principal: a rajada, e duas a mais suprimidas — uma de cada.
    let mut mortes = Vec::new();
    for _ in 0..rajada {
        mortes.push((1u8, C, 0u64));
    }
    mortes.push((1, C, 0));
    mortes.push((1, P, 0));
    // Um segundo depois, uma ficha: o resumo vai, e a morte é suprimida.
    mortes.push((1, P, 1_000));
    // Três segundos depois, duas: o resumo da de antes, e a morte.
    mortes.push((1, C, 3_000));
    let d = crate::autorizacao::regra_das_mortes_de_teste(&mortes);
    let n = rajada as usize;
    let esperado: Vec<(bool, Option<[u64; 2]>)> = (0..n)
        .map(|_| (true, None))
        .chain([
            (false, None),
            (false, None),
            (false, Some([1, 1])),
            (true, Some([0, 1])),
        ])
        .collect();
    if d != esperado {
        crate::log_error!("teste", "por principal: {:?}", d);
        return Err("o limite por principal, ou o resumo antes da morte seguinte, errou");
    }
    // O teto de todos: principais bastantes para passar dele, cada um
    // dentro da rajada dele. As que passam do teto são suprimidas, com a
    // ficha do principal.
    let principais = teto / rajada + 2;
    let mut mortes: Vec<(u8, Categoria, u64)> = (0..principais)
        .flat_map(|p| (0..rajada).map(move |_| (p as u8 + 10, P, 0)))
        .collect();
    let n = mortes.len();
    // E o último, dois segundos depois, três vezes: o todo tem fichas de
    // novo, e as do principal ficaram — a supressão pelo todo não gastou
    // nenhuma dele. O resumo da rajada inteira vai antes da primeira.
    let ultimo = principais as u8 - 1 + 10;
    for _ in 0..3 {
        mortes.push((ultimo, C, 2_000));
    }
    let d = crate::autorizacao::regra_das_mortes_de_teste(&mortes);
    let registradas = d[..n].iter().filter(|(r, _)| *r).count() as u64;
    if registradas != teto || d.iter().take(teto as usize).any(|(r, _)| !r) {
        crate::log_error!("teste", "{} registradas de {}", registradas, n);
        return Err("o teto de todos nao segurou as mortes de varios principais");
    }
    let depois = [(true, Some([0, rajada])), (true, None), (true, None)];
    if d[n..] != depois {
        crate::log_error!("teste", "depois do teto: {:?}", &d[n..]);
        return Err("a supressao pelo teto de todos gastou as fichas do principal");
    }
    // A soma, numa sequência longa e misturada: cada morte é registrada,
    // ou é uma unidade de um resumo, ou ainda está pendente — e o pendente
    // sai no resumo da morte seguinte que tem a vez.
    let mut mortes = Vec::new();
    for i in 0..200u64 {
        let cat = if i % 3 == 0 { P } else { C };
        mortes.push(((i % 5) as u8 + 20, cat, i * 37));
    }
    // E uma de cada principal, bem depois: a vez de todos, e os resumos.
    for p in 0..5u8 {
        mortes.push((p + 20, C, 200 * 37 + 60_000));
    }
    let d = crate::autorizacao::regra_das_mortes_de_teste(&mortes);
    let registradas = d.iter().filter(|(r, _)| *r).count() as u64;
    let resumidas: u64 = d.iter().filter_map(|(_, s)| *s).map(|s| s[0] + s[1]).sum();
    if registradas + resumidas != mortes.len() as u64 {
        crate::log_error!(
            "teste",
            "{} registradas, {} resumidas, {} mortes",
            registradas,
            resumidas,
            mortes.len()
        );
        return Err("a conta das suprimidas nao fecha com as mortes");
    }
    // Mais principais que vagas: o todo sem ficha — os primeiros gastam a
    // rajada de todos, cada um dentro da dele —, e dezessete novos com uma
    // morte cada, todas suprimidas pelo todo. Cada novo prende a vaga dele
    // com a pendente — os primeiros, sem pendente, cedem as deles —, e o
    // décimo sétimo não acha vaga entre as dezesseis: a dele vai para a
    // conta de quem não achou. Nenhuma pendente se perde.
    if !teto.is_multiple_of(rajada) {
        return Err("o caso supoe o teto de todos um multiplo da rajada");
    }
    let mut mortes: Vec<(u8, Categoria, u64)> = (0..(teto / rajada) as u8)
        .flat_map(|p| (0..rajada).map(move |_| (p + 40, C, 0)))
        .collect();
    let antes = mortes.len();
    mortes.extend((0..17u8).map(|p| (p + 100, P, 0)));
    let (d, pendentes) = crate::autorizacao::regra_das_mortes_com_pendentes_de_teste(&mortes);
    let registradas = d.iter().filter(|(r, _)| *r).count();
    if registradas != antes || d[antes..].iter().any(|&(r, s)| r || s.is_some()) || pendentes != 17
    {
        crate::log_error!(
            "teste",
            "{} registradas, {} pendentes: {:?}",
            registradas,
            pendentes,
            &d[antes..]
        );
        return Err("com mais principais que vagas, uma suprimida pendente se perdeu");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A enxurrada
// ---------------------------------------------------------------------------

/// Quantos processos cada núcleo lança na enxurrada.
const POR_NUCLEO: u64 = 24;

/// As mortes da enxurrada que já chegaram ao coletor.
static RECOLHIDAS: AtomicU64 = AtomicU64::new(0);

/// O texto de um resumo: quantas suprimidas ele conta.
fn quantas_no_resumo(e: &politica::auditoria::Evento) -> Option<u64> {
    if e.recurso != crate::autorizacao::RECURSO_DAS_SUPRIMIDAS {
        return None;
    }
    e.detalhe.split(' ').next()?.parse().ok()
}

/// Uma enxurrada de mortes em todos os núcleos, de cinco principais — o
/// sistema e quatro agentes —, com os processos nascendo em rajada: os
/// registros do caminho das mortes ficam no teto de todos — a rajada e
/// quatro por segundo —, toda morte é um registro ou uma unidade de um
/// resumo, pela auditoria, o registro de antes da enxurrada continua no
/// anel, e o gate decide no meio dela e depois.
pub(super) fn a_enxurrada_nao_enche_o_anel() -> Resultado {
    let chaves: Vec<[u8; 32]> = (1..=4)
        .map(|p| sigilo::publica_de(&chave_de_teste(p)))
        .collect();
    for (p, chave) in (1..=4).zip(&chaves) {
        crate::identidade::registrar_agente_de_teste(
            *chave,
            &nome_de_teste(p),
            super::PAPEL_DE_TESTE,
        );
    }
    let r = a_enxurrada_por_dentro(&chaves);
    crate::identidade::esquecer_registrados();
    r
}

fn a_enxurrada_por_dentro(chaves: &[[u8; 32]]) -> Resultado {
    crate::autorizacao::esquecer_mortes_de_teste();
    let mut autoridades = alloc::vec![Autoridade::Sistema];
    for (i, chave) in chaves.iter().enumerate() {
        autoridades.push(Autoridade::Sessao {
            sessao: i as u8 + 1,
            chave: Some(*chave),
        });
    }
    // O registro de antes: uma decisão do gate.
    chamar("system.uptime", "{}")?;
    let antes = super::seq_da_auditoria();
    let contas_antes = crate::autorizacao::contas_das_mortes_de_teste();
    let inicio = crate::tempo::uptime_ms();
    RECOLHIDAS.store(0, SeqCst);
    let mut lancadas = 0u64;
    let mut ids = Vec::new();
    for i in 0..POR_NUCLEO {
        for cpu in nucleos() {
            let autoridade = autoridades[(i as usize + cpu) % autoridades.len()];
            // A cota da tabela: espera vaga, sem esperar a morte de ninguém.
            let mut tentativas = 0;
            loop {
                match crate::fios::criar_no_nucleo_como_de_teste(
                    "teste-enxurrada",
                    hospedar,
                    0,
                    cpu,
                    autoridade,
                ) {
                    Ok(id) => {
                        ids.push(id.numero());
                        lancadas += 1;
                        break;
                    }
                    Err(_) if tentativas < 200 => {
                        tentativas += 1;
                        crate::fios::ceder();
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        // O gate, no meio da enxurrada.
        if i == POR_NUCLEO / 2 {
            chamar("system.uptime", "{}")?;
        }
    }
    esperar_ate(
        || {
            ids.iter().all(|&id| !crate::fios::na_tabela_de_teste(id))
                && !crate::fios::recolhendo_de_teste()
        },
        3_000,
    )
    .map_err(|_| "os processos da enxurrada nao foram todos recolhidos")?;
    let duracao_ms = crate::tempo::uptime_ms() - inicio;
    let contas = crate::autorizacao::contas_das_mortes_de_teste();
    if contas.vistas - contas_antes.vistas != lancadas {
        return Err("o coletor nao levou ao limite todas as mortes da enxurrada");
    }
    // O resumo das que ficaram: a passada do coletor, quando cada principal
    // tem a vez de novo — até as contas fecharem: cada morte registrada ou
    // resumida, com o registro já no anel.
    let fechadas = || {
        let c = crate::autorizacao::contas_das_mortes_de_teste();
        (c.registradas - contas_antes.registradas) + (c.resumidas - contas_antes.resumidas)
    };
    esperar_ate(
        || fechadas() == lancadas && crate::autorizacao::mortes_pendentes_de_teste() == 0,
        3_000,
    )
    .map_err(|_| {
        crate::log_error!(
            "teste",
            "morte: {} de {} registradas ou resumidas, {} pendentes",
            fechadas(),
            lancadas,
            crate::autorizacao::mortes_pendentes_de_teste()
        );
        "as suprimidas da enxurrada nao foram resumidas"
    })?;
    let contas = crate::autorizacao::contas_das_mortes_de_teste();
    // A conta, pela auditoria.
    let mortes = mortes_desde(antes);
    let registradas = mortes
        .iter()
        .filter(|r| quantas_no_resumo(&r.evento).is_none())
        .count() as u64;
    let resumidas: u64 = mortes
        .iter()
        .filter_map(|r| quantas_no_resumo(&r.evento))
        .sum();
    let duracao_s = duracao_ms.div_ceil(1_000) + 1;
    let teto = u64::from(MORTES_NO_TODO.rajada) + u64::from(MORTES_NO_TODO.por_segundo) * duracao_s;
    crate::log_info!(
        "teste",
        "morte: enxurrada de {} mortes em {} ms: {} registros ({} mortes, {} resumos de {}), teto {}",
        lancadas,
        duracao_ms,
        mortes.len(),
        registradas,
        mortes.len() as u64 - registradas,
        resumidas,
        teto
    );
    if registradas + resumidas != lancadas
        || registradas != contas.registradas - contas_antes.registradas
        || resumidas != contas.resumidas - contas_antes.resumidas
    {
        return Err("a conta da enxurrada nao fecha: registradas mais resumidas nao sao as mortes");
    }
    if mortes.len() as u64 > teto {
        return Err("a enxurrada passou do teto de todos");
    }
    if resumidas == 0 {
        return Err("a enxurrada nao passou do limite: o caso nao confere o resumo");
    }
    // O registro de antes continua no anel, e o gate segue decidindo.
    if crate::autorizacao::com_auditoria(|c| c.registro(antes).is_some()) != Some(true) {
        return Err("a enxurrada empurrou para fora do anel o registro de antes dela");
    }
    chamar("system.uptime", "{}")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// O método da morte num pedido
// ---------------------------------------------------------------------------

/// O nome `process.fault` num pedido: quem o pede — um processo, um agente,
/// outro dispositivo — ouve `metodo nao encontrado`, e o registro que fica é
/// o `INVALID_ARGUMENT` dele, com quem pediu e sem recurso; nunca o `ERROR`
/// com a categoria, que só o coletor grava. Quem conta as mortes pela
/// auditoria — a suíte, o NSF — as reconhece pelo método **e** pelo
/// `ERROR`: só pelo método, este pedido contaria como uma morte.
///
/// O processo é de uma sessão de pessoa que não existe: sem papel, o pedido
/// não passa pela taxa, e o registro sai sempre.
pub(super) fn um_pedido_com_o_metodo_da_morte_nao_e_uma_morte() -> Resultado {
    use crate::autorizacao::{Chamador, Programa};
    const FIO: u64 = 7_100_001;
    let sessao = crate::pessoas::IdSessao([0x5A; 8]);
    let desde = super::seq_da_auditoria();
    let chamador = Chamador::Processo {
        fio: FIO,
        autoridade: Autoridade::Pessoa { sessao },
        programa: Programa::Kernel,
    };
    let resposta = crate::nativo::responder_de_teste(
        chamador,
        &super::pedido_rpc(MORTE_POR_FALHA, r#"{"category":"contador"}"#),
    );
    if !resposta.contains("\"error\"") {
        crate::log_error!("teste", "{}", resposta);
        return Err("o pedido do metodo da morte nao foi recusado");
    }
    // O registro do pedido: o método, o INVALID_ARGUMENT, quem pediu.
    let pedidos: Vec<politica::auditoria::Evento> = crate::autorizacao::com_auditoria(|c| {
        c.ultimos(usize::MAX)
            .filter(|r| r.seq > desde && r.evento.metodo == MORTE_POR_FALHA)
            .map(|r| r.evento.clone())
            .collect()
    })
    .unwrap_or_default();
    let [e] = pedidos.as_slice() else {
        crate::log_error!("teste", "{:?}", pedidos);
        return Err("o pedido do metodo da morte nao deu um registro so");
    };
    let pelo = alloc::format!("pelo processo {FIO} (");
    if e.codigo != Codigo::InvalidArgument
        || !e.recurso.is_empty()
        || e.sessao_de_pessoa != Some(sessao.0)
        || !e.detalhe.starts_with(&pelo)
    {
        crate::log_error!("teste", "{:?}", e);
        return Err("o pedido do metodo da morte nao ficou como o INVALID_ARGUMENT de quem pediu");
    }
    // E não conta como uma morte: nem pela conta da suíte, nem pelo fio.
    if !mortes_desde(desde).is_empty() || morte_do(FIO, desde).is_some() {
        return Err("o pedido com o metodo da morte contou como uma morte por falha");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A morte gravada depois de a sessão acabar
// ---------------------------------------------------------------------------

/// O coletor grava a morte depois dela — o fio sai de circulação primeiro —,
/// e a sessão da pessoa que lançou o processo pode acabar no meio: ela sai,
/// é revogada, o console fecha. O registro diz a pessoa que lançou o
/// processo, com a sessão, e não um anônimo sem nome. Segurar o coletor
/// põe a saída ali, de propósito.
pub(super) fn a_morte_gravada_depois_da_saida_diz_a_pessoa() -> Resultado {
    use crate::pessoas::Console;
    crate::autorizacao::esquecer_mortes_de_teste();
    crate::pessoas::esquecer_registradas();
    let sessao = crate::pessoas::sessao_de_teste(Console::Fisico, "bia", "operador");
    let r = a_morte_depois_da_saida_por_dentro(sessao);
    crate::fios::soltar_o_coletor_de_teste();
    crate::pessoas::esquecer_registradas();
    r
}

fn a_morte_depois_da_saida_por_dentro(sessao: crate::pessoas::IdSessao) -> Resultado {
    let pessoa = crate::pessoas::dona_da_sessao(sessao).ok_or("a sessao de teste nao tem dona")?;
    let desde = super::seq_da_auditoria();
    crate::fios::segurar_o_coletor_de_teste();
    let id = crate::fios::criar_no_nucleo_como_de_teste(
        "teste-morte",
        hospedar,
        1,
        0,
        Autoridade::Pessoa { sessao },
    )?
    .numero();
    // Morto, e ainda na tabela: o coletor está seguro.
    esperar_ate(|| !crate::fios::vivo(id), 400).map_err(|_| "o processo nao morreu")?;
    if !crate::fios::na_tabela_de_teste(id) {
        return Err("o morto saiu da tabela com o coletor seguro");
    }
    // A pessoa sai antes de o coletor gravar a morte.
    if !crate::pessoas::sair(sessao) {
        return Err("a sessao de teste nao estava aberta");
    }
    crate::fios::soltar_o_coletor_de_teste();
    esperar_ate(
        || !crate::fios::na_tabela_de_teste(id) && !crate::fios::recolhendo_de_teste(),
        400,
    )
    .map_err(|_| "o morto nao foi recolhido")?;
    let r = morte_do(id, desde).ok_or("a morte selecionada nao foi registrada")?;
    let e = &r.evento;
    if e.recurso != Categoria::InstrucaoPrivilegiada.recurso()
        || e.sessao_de_pessoa != Some(sessao.0)
        || e.agente != pessoa.texto()
    {
        crate::log_error!("teste", "registro {}: {:?}", r.seq, e);
        return Err("a morte gravada depois da saida nao diz a pessoa que lancou o processo");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// O filho zumbi
// ---------------------------------------------------------------------------

/// O filho de uma bifurcação que morre de uma instrução privilegiada e fica
/// zumbi — o pai gira, sem colher —: a passada dos zumbis grava a morte com
/// o filho ainda na tabela, e o recolhimento, depois do término do pai, não
/// a grava de novo. Um registro só, pelo caminho que os outros casos não
/// percorrem: os processos deles nascem de fios do kernel, sem pai, e saem
/// pelo recolhimento.
pub(super) fn o_filho_zumbi_tem_um_registro_so() -> Resultado {
    crate::autorizacao::esquecer_mortes_de_teste();
    let cpu = nucleos().last().copied().unwrap_or(0);
    let desde = super::seq_da_auditoria();
    // Com o nome dos processos: o término pedido só alcança um deles.
    let pai = crate::fios::criar_no_nucleo_como_de_teste(
        crate::fios::NOME_DO_PROCESSO,
        hospedar,
        3,
        cpu,
        Autoridade::Sistema,
    )?
    .numero();
    let r = o_filho_zumbi_por_dentro(pai, desde);
    // O pai gira no anel 3: o término pedido o tira no tique seguinte.
    crate::fios::pedir_termino(pai).map_err(|_| "o termino do pai do zumbi foi recusado")?;
    esperar_ate(
        || !crate::fios::na_tabela_de_teste(pai) && !crate::fios::recolhendo_de_teste(),
        400,
    )
    .map_err(|_| "o pai do zumbi nao saiu")?;
    let filho = r?;
    // O filho sai da tabela com o pai, e o recolhimento não grava de novo.
    esperar_ate(
        || !crate::fios::na_tabela_de_teste(filho) && !crate::fios::recolhendo_de_teste(),
        400,
    )
    .map_err(|_| "o zumbi nao foi recolhido depois do pai")?;
    let pelo = alloc::format!("pelo processo {filho} (");
    let dele = mortes_desde(desde)
        .into_iter()
        .filter(|r| r.evento.detalhe.starts_with(&pelo))
        .count();
    if dele != 1 {
        crate::log_error!("teste", "{} registros da morte do zumbi {}", dele, filho);
        return Err("a morte do filho zumbi nao deu um registro so");
    }
    Ok(())
}

/// Onde está a instrução do filho, da entrada do `bifurcado`: o `bifurcar`,
/// o teste e o salto, e o laço do pai — `mov`, `syscall`, `test`, `jz`,
/// `pause` e `jmp`, 16 bytes, no x86; cinco instruções no ARM.
#[cfg(target_arch = "x86_64")]
const DO_FILHO: u64 = 16;
#[cfg(target_arch = "aarch64")]
const DO_FILHO: u64 = 20;

/// O filho morto e ainda zumbi, e a morte dele já na auditoria: o id dele.
fn o_filho_zumbi_por_dentro(pai: u64, desde: u64) -> Result<u64, &'static str> {
    let mut filho = None;
    esperar_ate(
        || {
            filho = crate::fios::filho_parado_de_teste(pai);
            filho.is_some()
        },
        400,
    )
    .map_err(|_| "o filho bifurcado nao morreu")?;
    let filho = filho.ok_or("o filho bifurcado nao morreu")?;
    esperar_ate(|| morte_do(filho, desde).is_some(), 400)
        .map_err(|_| "a morte do filho zumbi nao foi registrada")?;
    // Gravada pela passada dos zumbis: o filho ainda está na tabela, com o
    // pai vivo, que não o colheu.
    if !crate::fios::na_tabela_de_teste(filho) || !crate::fios::vivo(pai) {
        return Err("a morte do filho nao foi gravada com ele zumbi");
    }
    let r = morte_do(filho, desde).ok_or("a morte do filho zumbi nao foi registrada")?;
    confere(
        &r,
        Categoria::InstrucaoPrivilegiada,
        filho,
        entrada(imagem(3))? + DO_FILHO,
        Titular::Sistema,
        "sistema",
        None,
    )?;
    Ok(filho)
}
