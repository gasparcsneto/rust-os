//! O selo medido da identidade no kernel (R13-I4, I4.3): o nascimento e a
//! abertura em dois estágios, sobre o disco e o TPM da suíte, com os boots
//! simulados no PCR 23 (`boots_simulados`) e um índice de geração da suíte,
//! que cada caso apaga no fim — o do ICP-5 é o da persistência da suíte.
//!
//! O gancho da C-4 e a fórmula do PCR 8 pedem o PCR 8 de um boot de
//! verdade: aqui os vereditos são injetados
//! (`boot_medido::injetar_de_teste`), e as funções puras se conferem com
//! medições sintéticas da seleção {0, 2, 4, 7, 8}. O de verdade — a
//! compilação de produção que recusa nascer, a de bancada que nasce pelo
//! firmware — é da bancada (`cargo xtask identidade`).

use alloc::boxed::Box;
use alloc::vec::Vec;

use ancora::area::{self, Area, Entrada, Leitura, Tipo};
use ancora::medida::{Medicao, Selecao};

use super::Resultado;
use super::boots_simulados::{selecao_simulada, simular_boot};
use crate::identidade::OrigemDaChave;
use crate::selo::{self, Onde};

/// O índice de geração dos nascimentos da suíte: nem o da âncora, nem o do
/// nascimento, nem o da geração do ICP-5, nem o dos casos do contador.
const INDICE_DA_SUITE: u32 = 0x0180_D0EE;

/// Os eventos do boot simulado da medição `a`, e os de outra configuração.
const BOOT_A: [&[u8]; 2] = [b"Duke selo M_a", b"Duke selo C_a"];
const BOOT_B: [&[u8]; 2] = [b"Duke selo M_a", b"Duke selo C_b"];

fn onde() -> Onde {
    selo::onde_de_teste(selecao_simulada(), INDICE_DA_SUITE)
}

/// O setor do começo da área do selo, e quantos ela tem.
fn base_da_area() -> Result<u64, &'static str> {
    Ok(crate::persistencia::setores_do_estado_de_teste()? - diario::RESERVA_NO_FIM)
}

/// As duas cópias da área v2, cruas.
fn area_crua() -> Result<Vec<u8>, &'static str> {
    crate::persistencia::setores_crus_de_teste(base_da_area()?, 2 * area::SETORES_DA_COPIA as u64)
}

/// Grava a cópia `copia` com `bytes`.
fn gravar_copia(copia: usize, bytes: &[u8]) -> Resultado {
    let b: &[u8; area::TAM_COPIA] = bytes.try_into().map_err(|_| "a copia nao tem 8 KiB")?;
    crate::persistencia::gravar_a_area_da_identidade(copia, b)
}

/// Grava a `area` nas duas cópias.
fn gravar_as_duas(a: &Area) -> Resultado {
    // No heap: a cópia tem 8 KiB, e a pilha de um caso da suíte é curta.
    let mut b = alloc::vec![0u8; area::TAM_COPIA];
    a.escrever(
        b.as_mut_slice()
            .try_into()
            .map_err(|_| "o tamanho da copia")?,
    );
    gravar_copia(0, &b)?;
    gravar_copia(1, &b)
}

/// As duas cópias lidas.
fn lidas() -> Result<alloc::boxed::Box<[Leitura; 2]>, &'static str> {
    crate::persistencia::ler_a_area_da_identidade()
}

/// A cópia inteira, se as duas são inteiras e iguais.
fn a_area_inteira() -> Result<Box<Area>, &'static str> {
    let l = lidas()?;
    match (&l[0], &l[1]) {
        (Leitura::Valida(a), Leitura::Valida(b)) if a == b => Ok(Box::new(a.clone())),
        _ => Err("as duas copias da area nao sao inteiras e iguais"),
    }
}

/// Se o índice existe no TPM, sem autorização.
fn indice_existe(indice: u32) -> Result<bool, &'static str> {
    crate::tpm::com_o_tpm(|t| ancora::ler_publico(t, indice).map(|p| p.is_some()))
        .ok_or("sem TPM")?
        .map_err(|e| e.motivo())
}

/// Roda `f` com a persistência fechada, a área do selo, o índice da suíte e
/// os vereditos do gancho postos de volta como estavam — também quando
/// `f` reprova. O nascimento da suíte tem os vereditos aprovados.
fn no_selo_da_suite(f: impl FnOnce() -> Resultado) -> Resultado {
    super::com_o_registro_devolvido(|| {
        super::com_a_persistencia_fechada(|| {
            let antes = area_crua()?;
            let vereditos = crate::boot_medido::injetar_de_teste(Some((Ok(()), Ok(()))));
            let r = f();
            crate::boot_medido::injetar_de_teste(vereditos);
            crate::tpm::falhas::desarmar();
            if indice_existe(INDICE_DA_SUITE)? {
                crate::persistencia::apagar_o_indice_de_teste(INDICE_DA_SUITE)
                    .map_err(|e| e.motivo())?;
            }
            for copia in 0..2 {
                let n = area::TAM_COPIA;
                gravar_copia(copia, &antes[copia * n..(copia + 1) * n])?;
            }
            if area_crua()? != antes {
                return Err("a area do selo nao voltou ao que era");
            }
            r
        })
    })
}

/// O caminho do selo inteiro: a abertura, ou o motivo da recusa.
fn abrir(journal: Option<bool>) -> Result<selo::DeTeste, &'static str> {
    selo::pelo_selo_de_teste(&onde(), journal).map_err(|(m, detalhe)| {
        crate::log_info!("teste", "recusa do selo: {} ({:?})", m, detalhe);
        m
    })
}

/// A recusa esperada, com o motivo.
fn recusa(esperada: &str, qual: &'static str) -> Resultado {
    match selo::pelo_selo_de_teste(&onde(), None) {
        Err((m, _)) if m == esperada => Ok(()),
        outro => {
            crate::log_error!("teste", "{}: {:?}", qual, outro);
            Err(qual)
        }
    }
}

/// A recusa das candidatas esperada, com as contas no detalhe.
fn recusa_com(esperada: &str, contas: &str, qual: &'static str) -> Resultado {
    match selo::pelo_selo_de_teste(&onde(), None) {
        Err((m, Some(d))) if m == esperada && d.ends_with(contas) => Ok(()),
        outro => {
            crate::log_error!("teste", "{}: {:?}", qual, outro);
            Err(qual)
        }
    }
}

/// O boot simulado de `eventos`, e a medição.
fn boot(eventos: &[&[u8]]) -> Result<Medicao, &'static str> {
    simular_boot(eventos).map_err(|e| e.motivo())
}

/// A `area` com outra EK ou outra pública, e as mesmas entradas — o que
/// quem escreve no disco faz.
fn outra_area(area: &Area, ek: [u8; 64], publica: [u8; 32]) -> Result<Box<Area>, &'static str> {
    let mut x = Box::new(Area::nova(area.sequencia, ek, publica));
    for e in area.entradas() {
        x.incluir(e.clone()).map_err(|_| "a area cheia")?;
    }
    Ok(x)
}

/// A geração do S2 da área.
fn geracao_do_s2(a: &Area) -> Result<u64, &'static str> {
    a.entradas()
        .find(|e| e.tipo() == Tipo::S2)
        .map(|e| e.geracao())
        .ok_or("a area nao tem S2")
}

/// O nascimento e a abertura em dois estágios: a área nova tem as duas
/// cópias iguais, com um S1 e um S2 da geração definida no nascimento e a
/// EK deste boot; o caminho do selo abre a identidade nascida, sem
/// descartes; sem journal, a abertura diz "sem estado anterior"; outra
/// configuração não abre — nenhum S1 —, e a de volta abre; uma cópia
/// zerada ou estragada, e a outra abre pela união, pedindo o reparo, que
/// não se faz aqui.
pub fn o_selo_medido_nasce_e_abre() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        boot(&BOOT_A)?;
        if indice_existe(INDICE_DA_SUITE)? {
            return Err("o indice da suite ja existia");
        }
        let publica = selo::nascer_de_teste(&onde())?;
        let area = a_area_inteira()?;
        let tipos: Vec<Tipo> = area.entradas().map(|e| e.tipo()).collect();
        if tipos != [Tipo::S1, Tipo::S2] || area.publica != publica {
            return Err("o nascimento nao gravou um S1 e um S2 da identidade nascida");
        }
        if Some(area.ek) != selo::ek_do_boot() {
            return Err("a area nova nao tem a EK deste boot");
        }
        if !indice_existe(INDICE_DA_SUITE)? || geracao_do_s2(&area)? == 0 {
            return Err("o nascimento nao definiu e avancou o indice de geracao");
        }
        // O journal do disco é o da suíte, de outra identidade: para a
        // nascida aqui, a abertura é sem estado anterior (A2 (b)).
        let aberta = abrir(None)?;
        let esperada = selo::DeTeste {
            publica,
            origem: OrigemDaChave::Selada,
            sem_estado_anterior: true,
            descartadas: (0, 0),
            reparar: false,
        };
        if aberta != esperada {
            crate::log_error!("teste", "{:?}", aberta);
            return Err("o selo inteiro nao abriu a identidade nascida");
        }
        // Sem journal: a abertura sem estado anterior (A2 (b)).
        if !abrir(Some(false))?.sem_estado_anterior {
            return Err("a abertura sem journal nao disse que nao havia estado anterior");
        }
        // Outra configuração: nenhum S1 tem o d2 dela.
        boot(&BOOT_B)?;
        recusa_com(
            "a versao ou a configuracao nao sao as aprovadas para este selo",
            "s1 0, s2 0",
            "outra configuracao abriu o selo",
        )?;
        boot(&BOOT_A)?;
        if abrir(None)?.publica != publica {
            return Err("a medicao de volta nao abriu o selo");
        }
        // Uma cópia zerada, ou estragada: a outra abre pela união.
        let mut inteira = alloc::vec![0u8; area::TAM_COPIA];
        area.escrever(
            inteira
                .as_mut_slice()
                .try_into()
                .map_err(|_| "o tamanho da copia")?,
        );
        for (copia, estrago) in [(0, None), (1, None), (0, Some(200usize)), (1, Some(4000))] {
            let mut ruim = alloc::vec![0u8; area::TAM_COPIA];
            if let Some(i) = estrago {
                ruim.copy_from_slice(&inteira);
                ruim[i] ^= 0x10;
            }
            gravar_copia(copia, &ruim)?;
            let a = abrir(None)?;
            if a.publica != publica || !a.reparar {
                return Err("com uma copia ruim, a outra nao abriu pedindo o reparo");
            }
            gravar_copia(copia, &inteira)?;
        }
        Ok(())
    })
}

/// As recusas da abertura, cada uma pelo que é: a EK de outro TPM, na
/// conexão; a pública trocada, na primeira conferência; o S2 forjado com a
/// pública dele, na segunda (`HKDF(I') ≠ P`); o S1 forjado na frente não
/// esconde o verdadeiro, e conta um descarte; a área `DUKEIDT1`, "reinstale";
/// sem área e com journal, sem selo; o `ev(C)` que não se estendeu; e o
/// índice apagado, que interrompe a ordem com o erro dele, e não vira "a
/// versão ou a configuração não são as aprovadas" (o B2).
pub fn o_selo_medido_recusa_cada_coisa_pelo_que_e() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        let mu = boot(&BOOT_A)?;
        let publica = selo::nascer_de_teste(&onde())?;
        let area = a_area_inteira()?;
        let k = geracao_do_s2(&area)?;
        // A EK de outro TPM.
        let mut ek = area.ek;
        ek[9] ^= 0x01;
        gravar_as_duas(&*outra_area(&area, ek, area.publica)?)?;
        recusa(
            "o TPM nao e o do nascimento da identidade: outra chave de endosso",
            "a EK de outro TPM nao recusou na conexao",
        )?;
        // A pública trocada: a verdadeira não confere com ela.
        let outra = sigilo::publica_de(&[0x3D; 32]);
        gravar_as_duas(&*outra_area(&area, area.ek, outra)?)?;
        recusa_com(
            "nenhum selo da identidade confere",
            "s1 0, s2 1",
            "a publica trocada nao recusou",
        )?;
        // O S2 forjado com outra identidade e a pública dela: o S1
        // verdadeiro dá a `P` que autoriza o `PolicyNV` dele, ele abre, a
        // pública confere — e a segunda conferência o pega.
        let forjada = [0x5E; 32];
        let s2_forjado = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|an, c, t| {
            an.selar_s2(
                t,
                c,
                &mu,
                INDICE_DA_SUITE,
                k,
                &forjada,
                &mut crate::persistencia::Sorteio,
            )
        })
        .map_err(|e| e.motivo())?;
        let mut com_o_forjado = Box::new(Area::nova(2, area.ek, sigilo::publica_de(&forjada)));
        com_o_forjado
            .incluir(Entrada::s2(k, s2_forjado))
            .map_err(|_| "a area cheia")?;
        for e in area.entradas() {
            com_o_forjado
                .incluir(e.clone())
                .map_err(|_| "a area cheia")?;
        }
        gravar_as_duas(&com_o_forjado)?;
        recusa_com(
            "nenhum selo da identidade confere",
            "s1 0, s2 2",
            "o S2 forjado com a publica dele passou pela segunda conferencia",
        )?;
        // O S1 forjado na frente, com outra senha: abre, a senha não lê o
        // índice, e o verdadeiro abre depois dele.
        let s1_forjado = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|an, c, t| {
            let g = ancora::cofre::Geracao::nova(INDICE_DA_SUITE, [0x77; 32]);
            an.selar_s1(t, c, &mu, &g, &mut crate::persistencia::Sorteio)
        })
        .map_err(|e| e.motivo())?;
        let mut com_o_s1_forjado = Box::new(Area::nova(3, area.ek, area.publica));
        com_o_s1_forjado
            .incluir(Entrada::s1(s1_forjado))
            .map_err(|_| "a area cheia")?;
        for e in area.entradas() {
            com_o_s1_forjado
                .incluir(e.clone())
                .map_err(|_| "a area cheia")?;
        }
        gravar_as_duas(&com_o_s1_forjado)?;
        let a = abrir(None)?;
        if a.publica != publica || a.descartadas != (1, 0) {
            crate::log_error!("teste", "{:?}", a);
            return Err("o S1 forjado na frente escondeu o verdadeiro, ou nao contou");
        }
        // O `ev(C)` que não se estendeu (o I1).
        gravar_as_duas(&area)?;
        let medida = crate::configuracao::medida().ok_or("sem medida")?;
        crate::configuracao::trocar_a_medida_de_teste(Some(crate::configuracao::Medida {
            c: medida.c,
            evento: crate::configuracao::Evento::Falhou("teste"),
        }));
        let r = recusa(
            "o evento da configuracao nao foi estendido no PCR 8 neste boot: o selo nao abre",
            "o selo abriu sem o ev(C) estendido",
        );
        crate::configuracao::trocar_a_medida_de_teste(Some(medida));
        r?;
        if abrir(None)?.publica != publica {
            return Err("a medida de volta nao abriu o selo");
        }
        // O índice apagado: interrompe, com o erro dele e as contas de antes
        // dele (o B4 da revisão da I4.3).
        crate::persistencia::apagar_o_indice_de_teste(INDICE_DA_SUITE).map_err(|e| e.motivo())?;
        match selo::pelo_selo_de_teste(&onde(), None) {
            Err((m, Some(d)))
                if m == ancora::Erro::Codigo(ancora::codigo::INDICE_INEXISTENTE).motivo()
                    && d.ends_with("descartadas antes do erro: s1 0, s2 0") => {}
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                return Err("o indice apagado nao interrompeu a ordem com o erro dele");
            }
        }
        // A área `DUKEIDT1`: reinstale.
        let mut v1 = alloc::vec![0u8; area::TAM_COPIA];
        v1[..8].copy_from_slice(b"DUKEIDT1");
        v1[8] = 0x5A;
        gravar_copia(0, &v1)?;
        recusa(
            area::Recusa::SemMedicao.motivo(),
            "a area do formato sem medicao nao recusou com reinstale",
        )?;
        // Sem área, com o journal da suíte.
        let zeros = alloc::vec![0u8; area::TAM_COPIA];
        gravar_copia(0, &zeros)?;
        gravar_copia(1, &zeros)?;
        recusa(
            area::Recusa::SemSelo.motivo(),
            "sem area e com journal, o selo nao recusou",
        )
    })
}

/// A identidade injetada por quem tem o dono do TPM (o resíduo da §8.6 do
/// desenho, a C-ORIGEM, pendente com o dono): num outro sistema, ele apaga
/// o índice de geração, o define de novo com a senha `P' = HKDF(I')` de uma
/// identidade `I'` dele — o nome do índice não leva a senha —, sela
/// `S1(μ; P')` e `S2(μ, g'; I')` para a medição legítima, que é pública, e
/// escreve a área com a pública de `I'`. As duas conferências passam: a
/// abertura adota `I'`. O que sobra é o aviso — sem o journal, "aberta sem
/// estado anterior" — e a pública, que os agentes fixaram: a de `I'` é
/// outra. Este caso documenta o resíduo; ele não o fecha.
pub fn a_identidade_injetada_abre_sem_estado_anterior() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        let mu = boot(&BOOT_A)?;
        let legitima = selo::nascer_de_teste(&onde())?;
        let ek = a_area_inteira()?.ek;
        // O outro sistema, com o dono de senha vazia.
        let injetada = [0x1D; 32];
        let senha = sigilo::resumo::hkdf_rfc5869(
            b"Duke persistencia v1",
            &injetada,
            &[b"cofre: senha da geracao"],
        );
        crate::persistencia::apagar_o_indice_de_teste(INDICE_DA_SUITE).map_err(|e| e.motivo())?;
        let (s1, s2, g) = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|an, c, t| {
            let mut g = ancora::cofre::Geracao::nova(INDICE_DA_SUITE, senha);
            an.definir_geracao(t, &mut g, &[], &mut crate::persistencia::Sorteio)?;
            let k = an.valor_da_geracao(t, &mut g, &mut crate::persistencia::Sorteio)?;
            let s1 = an.selar_s1(t, c, &mu, &g, &mut crate::persistencia::Sorteio)?;
            let s2 = an.selar_s2(
                t,
                c,
                &mu,
                INDICE_DA_SUITE,
                k,
                &injetada,
                &mut crate::persistencia::Sorteio,
            )?;
            Ok((s1, s2, k))
        })
        .map_err(|e| e.motivo())?;
        let mut area = Box::new(Area::nova(1, ek, sigilo::publica_de(&injetada)));
        area.incluir(Entrada::s1(s1)).map_err(|_| "a area cheia")?;
        area.incluir(Entrada::s2(g, s2))
            .map_err(|_| "a area cheia")?;
        gravar_as_duas(&area)?;
        let aberta = abrir(Some(false))?;
        if aberta.publica != sigilo::publica_de(&injetada) || aberta.publica == legitima {
            return Err("a identidade injetada nao foi a aberta");
        }
        if !aberta.sem_estado_anterior || aberta.origem != OrigemDaChave::Selada {
            return Err("a identidade injetada abriu sem o aviso de estado anterior");
        }
        // No disco legítimo (a sonda da §8.6): quem injeta não apaga o
        // journal de antes — aqui, o da suíte, de outra identidade. Ele não
        // abre com `I'`, e a persistência começaria um journal novo por cima
        // dele: a abertura tem de dar o mesmo aviso.
        let no_disco = abrir(None)?;
        if no_disco.publica != aberta.publica || !no_disco.sem_estado_anterior {
            crate::log_error!("teste", "no disco legitimo: {:?}", no_disco);
            return Err(
                "a identidade injetada no disco com o journal de antes abriu sem o aviso de estado anterior",
            );
        }
        // E o journal do disco abre com a identidade de que ele é: com ela,
        // há estado anterior.
        if crate::identidade::com_chave_do_duke(crate::persistencia::ha_journal_desta_identidade)
            != Some(true)
        {
            return Err("o journal da suite nao abriu com a identidade dela");
        }
        Ok(())
    })
}

/// O nascimento recusa antes de qualquer escrita no TPM e no disco: com o
/// gancho da C-4 recusando, com a fórmula do PCR 8 recusando, e com uma
/// configuração no estado 2 (A11) — nenhum índice definido, nenhuma cópia
/// gravada. E o nascimento cujo `TPM2_Unseal` de volta se perde não grava a
/// área (o índice, esse, ficou: o boot seguinte recusaria, "reinstale").
pub fn o_nascimento_medido_recusa_antes_de_escrever() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        boot(&BOOT_A)?;
        let antes = area_crua()?;
        let nada_escrito = |qual: &'static str| -> Resultado {
            if indice_existe(INDICE_DA_SUITE)? || area_crua()? != antes {
                return Err(qual);
            }
            Ok(())
        };
        for (vereditos, esperado) in [
            (
                (Err("teste: o gancho recusa"), Ok(())),
                "teste: o gancho recusa",
            ),
            (
                (Ok(()), Err("teste: a formula recusa")),
                "teste: a formula recusa",
            ),
        ] {
            crate::boot_medido::injetar_de_teste(Some(vereditos));
            match selo::nascer_de_teste(&onde()) {
                Err(m) if m == esperado => {}
                outro => {
                    crate::log_error!("teste", "{:?}", outro);
                    return Err("o nascimento nao recusou com o veredito do gancho");
                }
            }
            nada_escrito("o nascimento recusado escreveu no TPM ou no disco")?;
        }
        crate::boot_medido::injetar_de_teste(Some((Ok(()), Ok(()))));
        // A11: a configuração com estado 2.
        let r =
            super::configuracao::com_a_configuracao_ilegivel(|| selo::nascer_de_teste(&onde()))?;
        if r != Err(selo::NASCER_COM_ESTADO_2) {
            crate::log_error!("teste", "{:?}", r);
            return Err("o nascimento com estado 2 nao recusou");
        }
        nada_escrito("o nascimento com estado 2 escreveu no TPM ou no disco")?;
        // O unseal de volta que se perde.
        const UNSEAL: u32 = 0x15E;
        crate::tpm::falhas::armar(UNSEAL, crate::tpm::falhas::Falha::RespostaPerdida, 1);
        let r = selo::nascer_de_teste(&onde());
        crate::tpm::falhas::desarmar();
        if r.is_ok() {
            return Err("o nascimento cuja abertura de volta falhou foi aceito");
        }
        if area_crua()? != antes {
            return Err("o nascimento que nao abriu de volta gravou a area");
        }
        Ok(())
    })
}

/// O barramento que mente no `TPM2_Unseal` da abertura — a resposta
/// adulterada, repetida, perdida, ou o comando adulterado — não vira
/// identidade; a resposta que não autentica e a perdida não viram "a versão
/// não é a aprovada": a ordem para com o erro do barramento (o B2). E nada
/// fica ocupado no TPM: a abertura seguinte abre.
pub fn o_unseal_que_mente_no_selo_medido() -> Resultado {
    use crate::tpm::falhas::{Falha, armar, desarmar};
    const UNSEAL: u32 = 0x15E;
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        boot(&BOOT_A)?;
        let publica = selo::nascer_de_teste(&onde())?;
        let das_candidatas = [
            area::RecusaDasCandidatas::NenhumS1 { s1_descartados: 0 }.motivo(),
            area::RecusaDasCandidatas::NenhumS2 {
                s1_abertos: 0,
                s1_descartados: 0,
                s2_descartados: 0,
            }
            .motivo(),
        ];
        for falha in [
            Falha::RespostaAdulterada,
            Falha::RespostaRepetida,
            Falha::RespostaPerdida,
            Falha::ComandoAdulterado,
        ] {
            if abrir(None)?.publica != publica {
                return Err("a abertura sem falha nao abriu");
            }
            armar(UNSEAL, falha, 1);
            let r = selo::pelo_selo_de_teste(&onde(), None);
            desarmar();
            // O comando adulterado volta do TPM como a senha errada da
            // sessão (`TPM_RC_BAD_AUTH`, o objeto é `noDA`): o código de
            // erro não é autenticado, e um interposto o forja de todo jeito
            // — é a recusa da candidata, e o que importa é que nada abra.
            match r {
                Err(_) if falha == Falha::ComandoAdulterado => {}
                Err((m, _)) if !das_candidatas.contains(&m) => {}
                outro => {
                    crate::log_error!("teste", "{:?}: {:?}", falha, outro);
                    return Err(
                        "o unseal com o barramento mentindo abriu, ou virou a recusa das candidatas",
                    );
                }
            }
        }
        if abrir(None)?.publica != publica {
            return Err("depois das falhas, a abertura nao abriu");
        }
        Ok(())
    })
}

/// A transcrição no caminho do kernel (o que o caso v1 do selo no TPM
/// provava com a escuta, e saiu na I4.3): no nascimento medido e na
/// abertura pela área, nem a identidade nem a `P` passam em claro pelo
/// barramento — a escuta da suíte procura cada uma em todo comando e em toda
/// resposta.
pub fn o_selo_medido_nao_passa_pelo_barramento() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        boot(&BOOT_A)?;
        let mut chave = [0u8; 32];
        crate::aleatorio::preencher(&mut chave).map_err(|_| "sem entropia")?;
        let mut p = sigilo::resumo::hkdf_rfc5869(
            b"Duke persistencia v1",
            &chave,
            &[b"cofre: senha da geracao"],
        );
        let mut r = Ok(());
        for segredo in [chave, p] {
            if indice_existe(INDICE_DA_SUITE)? {
                crate::persistencia::apagar_o_indice_de_teste(INDICE_DA_SUITE)
                    .map_err(|e| e.motivo())?;
            }
            crate::tpm::falhas::escutar(Some(segredo));
            let passo = (|| -> Resultado {
                selo::nascer_de_teste_com(&onde(), &chave)?;
                if abrir(None)?.publica != sigilo::publica_de(&chave) {
                    return Err("o selo medido nao abriu a identidade nascida");
                }
                Ok(())
            })();
            let visto = crate::tpm::falhas::visto();
            crate::tpm::falhas::escutar(None);
            r = passo;
            if r.is_ok() && visto {
                r = Err("a identidade ou a P passou em claro pelo barramento");
            }
            if r.is_err() {
                break;
            }
        }
        sigilo::zeroize::Zeroize::zeroize(&mut chave);
        sigilo::zeroize::Zeroize::zeroize(&mut p);
        r
    })
}

/// Concorrência: quatro fios leem a chave em uso — a pública, a privada
/// emprestada, a situação — e tentam adotar outra por cima, enquanto este
/// fio nasce e abre o selo medido duas vezes, pela conexão própria com o
/// TPM. A chave em uso não muda, nenhuma adoção passa, e o selo abre igual
/// com os fios rodando.
pub fn o_selo_medido_com_a_chave_em_uso() -> Resultado {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    static PARAR: AtomicU32 = AtomicU32::new(0);
    static PRONTOS: AtomicU32 = AtomicU32::new(0);
    static LEITURAS: AtomicU64 = AtomicU64::new(0);
    static ERROS: AtomicU32 = AtomicU32::new(0);
    static EM_USO: crate::trava::Mutex<[u8; 32]> = crate::trava::Mutex::new([0; 32]);
    extern "C" fn leitor(i: u64) -> ! {
        let esperada = crate::arch::sem_interrupcoes(|| *EM_USO.lock());
        while PARAR.load(Ordering::Acquire) == 0 {
            let publica = crate::identidade::publica_do_duke();
            let emprestada = crate::identidade::com_chave_do_duke(sigilo::publica_de);
            if publica != Some(esperada) || emprestada != Some(esperada) {
                ERROS.fetch_add(1, Ordering::AcqRel);
            }
            if crate::identidade::adotar_a_chave([i as u8 + 1; 32], OrigemDaChave::Nascida).is_ok()
            {
                ERROS.fetch_add(1, Ordering::AcqRel);
            }
            LEITURAS.fetch_add(1, Ordering::AcqRel);
            crate::fios::ceder();
        }
        PRONTOS.fetch_add(1, Ordering::AcqRel);
        crate::fios::terminar()
    }
    if !crate::tpm::presente() {
        return Ok(());
    }
    let em_uso = crate::identidade::publica_do_duke().ok_or("a suite nao tem chave do Duke")?;
    crate::arch::sem_interrupcoes(|| *EM_USO.lock() = em_uso);
    PARAR.store(0, Ordering::Release);
    PRONTOS.store(0, Ordering::Release);
    LEITURAS.store(0, Ordering::Release);
    ERROS.store(0, Ordering::Release);
    for i in 0..4 {
        crate::fios::criar("teste-selo-medido", leitor, i)?;
    }
    let r = no_selo_da_suite(|| {
        boot(&BOOT_A)?;
        for _ in 0..2 {
            if indice_existe(INDICE_DA_SUITE)? {
                crate::persistencia::apagar_o_indice_de_teste(INDICE_DA_SUITE)
                    .map_err(|e| e.motivo())?;
            }
            let publica = selo::nascer_de_teste(&onde())?;
            if abrir(None)?.publica != publica {
                return Err("com os fios rodando, o selo abriu outra chave");
            }
        }
        Ok(())
    });
    PARAR.store(1, Ordering::Release);
    super::esperar_ate(|| PRONTOS.load(Ordering::Acquire) == 4, 400)
        .map_err(|_| "os fios leitores nao terminaram")?;
    r?;
    if ERROS.load(Ordering::Acquire) != 0 {
        return Err("um fio viu outra chave em uso, ou adotou uma por cima");
    }
    if LEITURAS.load(Ordering::Acquire) < 4 {
        return Err("os fios leitores nao chegaram a ler");
    }
    if crate::identidade::publica_do_duke() != Some(em_uso) {
        return Err("a chave em uso mudou");
    }
    Ok(())
}

/// A EK deste boot (o I1): a que a medição viu é a do TPM — a do journal
/// da suíte —; e o evento da configuração com outra EK fixada não se
/// estende — as duas tentativas recusam antes de qualquer sessão —, e com
/// a deste TPM se estende e diz a EK. No PCR dos boots simulados, que se
/// reinicia.
pub fn a_ek_do_boot_na_medicao() -> Resultado {
    use super::boots_simulados::PCR_SIMULADO;
    if !crate::tpm::presente() {
        return Ok(());
    }
    let ek = selo::ek_do_boot().ok_or("a medicao nao fixou a EK deste boot")?;
    if Some(ek) != crate::persistencia::ponto_da_ek() {
        return Err("a EK deste boot nao e a do TPM do journal");
    }
    let mut outra = ek;
    outra[5] ^= 0x01;
    match crate::fecho::estender_evento_com_recuo(PCR_SIMULADO, b"Duke teste ek", Some(&outra)) {
        Err(ancora::Erro::ChaveDoTpmTrocada) => {}
        outro => {
            crate::log_error!("teste", "{:?}", outro.map(|(a, d, _)| (a, d)));
            return Err("o evento se estendeu numa sessao para outra EK");
        }
    }
    let (antes, depois, vista) =
        crate::fecho::estender_evento_com_recuo(PCR_SIMULADO, b"Duke teste ek", Some(&ek))
            .map_err(|e| e.motivo())?;
    if vista != ek || antes == depois {
        return Err("com a EK deste TPM, o evento nao se estendeu, ou disse outra EK");
    }
    boot(&BOOT_A)?;
    Ok(())
}

/// A EK da área vale para o boot (o I1, de ponta a ponta): com uma área de
/// outra EK no disco, [`selo::fixar_a_ek_do_boot`] a fixa; o evento da
/// configuração não se estende numa sessão para ela; e o nascimento, com ela
/// fixada, não conecta — nada se escreve no TPM nem no disco.
pub fn a_ek_da_area_vale_para_a_medicao_e_o_nascimento() -> Resultado {
    use super::boots_simulados::PCR_SIMULADO;
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        boot(&BOOT_A)?;
        let deste_tpm = selo::ek_do_boot().ok_or("sem a EK deste boot")?;
        let mut outra = deste_tpm;
        outra[11] ^= 0x01;
        let mut de_outra = Box::new(Area::nova(1, outra, sigilo::publica_de(&[0x42; 32])));
        let s1 = ancora::medida::SeladoMedido::de_partes(&[1; 32], &[2; 32], &[3; 64])
            .map_err(|e| e.motivo())?;
        de_outra
            .incluir(Entrada::s1(s1))
            .map_err(|_| "a area cheia")?;
        gravar_as_duas(&de_outra)?;
        let antes = area_crua()?;
        let r = (|| -> Resultado {
            selo::fixar_a_ek_do_boot();
            if selo::ek_do_boot() != Some(outra) {
                return Err("a EK da area nao foi fixada para o boot");
            }
            match crate::fecho::estender_evento_com_recuo(
                PCR_SIMULADO,
                b"Duke teste ek da area",
                selo::ek_do_boot().as_ref(),
            ) {
                Err(ancora::Erro::ChaveDoTpmTrocada) => {}
                outro => {
                    crate::log_error!("teste", "{:?}", outro.map(|(a, d, _)| (a, d)));
                    return Err("o evento se estendeu com a EK fixada de outro TPM");
                }
            }
            match selo::nascer_de_teste(&onde()) {
                Err("o TPM nao e o do nascimento da identidade: outra chave de endosso") => {}
                outro => {
                    crate::log_error!("teste", "{:?}", outro);
                    return Err("o nascimento conectou com outra EK que a fixada");
                }
            }
            if indice_existe(INDICE_DA_SUITE)? || area_crua()? != antes {
                return Err("o nascimento com outra EK escreveu no TPM ou no disco");
            }
            Ok(())
        })();
        selo::trocar_a_ek_do_boot_de_teste(Some(deste_tpm));
        boot(&BOOT_A)?;
        r
    })
}

/// O mínimo da I4 e a fórmula do PCR 8, puros, com medições sintéticas da
/// seleção dos selos: o mínimo pede o `ev(C)` estendido e os PCR 0, 2, 4 e
/// 7 diferentes de zero, cada um; a fórmula pede o `M` de um slot, o `C`
/// medido e o PCR 8 exato. E a compilação da suíte é de bancada.
pub fn o_gancho_e_a_formula_puros() -> Resultado {
    use ancora::medida;
    use atualizacao::medicao::{self as m, OrigemDoKernel};
    if !crate::boot_medido::DE_BANCADA {
        return Err("a compilacao da suite nao e de bancada");
    }
    let sel = Selecao::nova(&selo::PCRS_DOS_SELOS).ok_or("a selecao")?;
    let ev_m = m::evento(m::Origem::Manifesto, crate::slots::ARQUITETURA, &[0x4D; 32]);
    let ev_c = m::evento_do_kernel(
        OrigemDoKernel::Configuracao,
        crate::slots::ARQUITETURA,
        &[0x43; 32],
    );
    let pcr8 = medida::estendido(
        &medida::estendido(&[0; 32], &medida::resumo_do_evento(ev_m.bytes())),
        &medida::resumo_do_evento(ev_c.bytes()),
    );
    let com = |zerado: Option<usize>, oito: [u8; 32]| {
        let mut v: [[u8; 32]; 5] = core::array::from_fn(|i| [i as u8 + 1; 32]);
        if let Some(i) = zerado {
            v[i] = [0; 32];
        }
        v[4] = oito;
        Medicao::nova(sel, &v).ok_or("a medicao sintetica")
    };
    let boa = com(None, pcr8)?;
    crate::boot_medido::minimo(&boa, true).map_err(|_| "o minimo recusou a medicao boa")?;
    if crate::boot_medido::minimo(&boa, false).is_ok() {
        return Err("o minimo passou sem o ev(C) estendido");
    }
    for i in 0..4 {
        if crate::boot_medido::minimo(&com(Some(i), pcr8)?, true).is_ok() {
            return Err("o minimo passou com um PCR do firmware zerado");
        }
    }
    crate::boot_medido::pcr8_pela_formula(&boa, Some(&ev_m), Some(&ev_c))
        .map_err(|_| "a formula recusou o PCR 8 certo")?;
    let mut outro = pcr8;
    outro[0] ^= 1;
    for (mu, em, ec, qual) in [
        (com(None, outro)?, Some(&ev_m), Some(&ev_c), "outro PCR 8"),
        (boa.clone(), None, Some(&ev_c), "sem o M do slot"),
        (boa.clone(), Some(&ev_m), None, "sem a medicao do C"),
        (boa.clone(), Some(&ev_c), Some(&ev_m), "os eventos trocados"),
    ] {
        if crate::boot_medido::pcr8_pela_formula(&mu, em, ec).is_ok() {
            crate::log_error!("teste", "{}", qual);
            return Err("a formula do PCR 8 passou fora dela");
        }
    }
    // Só o PCR 8 de um `-kernel`, sem o `ev(M)`: fora da fórmula.
    let sem_m = medida::estendido(&[0; 32], &medida::resumo_do_evento(ev_c.bytes()));
    if crate::boot_medido::pcr8_pela_formula(&com(None, sem_m)?, Some(&ev_m), Some(&ev_c)).is_ok() {
        return Err("a formula passou com o PCR 8 sem o ev(M)");
    }
    // A seleção simulada não tem o PCR 8 nem os do firmware.
    let simulada = Medicao::nova(selecao_simulada(), &[pcr8]).ok_or("a simulada")?;
    if crate::boot_medido::minimo(&simulada, true).is_ok()
        || crate::boot_medido::pcr8_pela_formula(&simulada, Some(&ev_m), Some(&ev_c)).is_ok()
    {
        return Err("a medicao sem os PCR passou");
    }
    Ok(())
}

/// O B4 da revisão da I4.3: as contas das candidatas inteiras, na
/// auditoria e na recusa. Um S1 de outra medição com a política desta na
/// frente — o `TPM2_Load` não o carrega: recusa da candidata — conta um
/// descarte. A abertura o anuncia na auditoria ("candidatas descartadas: s1
/// 1, s2 0"), que este caso lê; a recusa "nenhum S2" diz o S1 descartado, e
/// não zero; e a ordem que o índice apagado interrompe leva as contas de
/// antes do erro.
pub fn as_contas_das_candidatas_na_auditoria_e_na_recusa() -> Resultado {
    use ancora::estagios::politica_s1;
    use ancora::medida::SeladoMedido;
    if !crate::tpm::presente() {
        return Ok(());
    }
    no_selo_da_suite(|| {
        let mu_b = boot(&BOOT_B)?;
        let mu = boot(&BOOT_A)?;
        let publica = selo::nascer_de_teste(&onde())?;
        let area = a_area_inteira()?;
        let s1_b = crate::persistencia::com_a_ancora_e_o_cofre_de_teste(|an, c, t| {
            let g = ancora::cofre::Geracao::nova(INDICE_DA_SUITE, [0x77; 32]);
            an.selar_s1(t, c, &mu_b, &g, &mut crate::persistencia::Sorteio)
        })
        .map_err(|e| e.motivo())?;
        let d2 = politica_s1(&mu).map_err(|e| e.motivo())?;
        let trocado =
            SeladoMedido::de_partes(&d2, s1_b.unico(), s1_b.privado()).map_err(|e| e.motivo())?;
        let com_o_trocado = |publica: [u8; 32]| -> Result<Box<Area>, &'static str> {
            let mut x = Box::new(Area::nova(5, area.ek, publica));
            x.incluir(Entrada::s1(trocado.clone()))
                .map_err(|_| "a area cheia")?;
            for e in area.entradas() {
                x.incluir(e.clone()).map_err(|_| "a area cheia")?;
            }
            Ok(x)
        };
        gravar_as_duas(&*com_o_trocado(area.publica)?)?;
        // A abertura anuncia o descarte, e a auditoria o tem.
        let antes = crate::autorizacao::ultimo_registro();
        let a = selo::anunciar_de_teste(&onde(), None)?;
        if a.publica != publica || a.descartadas != (1, 0) {
            crate::log_error!("teste", "{:?}", a);
            return Err("o S1 trocado na frente nao contou um descarte");
        }
        let anunciado = super::registros_depois(antes, |e| {
            e.metodo == "system.identity"
                && e.detalhe == "aberta do selo; candidatas descartadas: s1 1, s2 0"
        });
        if anunciado.len() != 1 {
            return Err("as contas das candidatas descartadas nao foram para a auditoria");
        }
        // Nenhum S2: com outra pública, o S2 verdadeiro não confere; o S1
        // trocado conta.
        gravar_as_duas(&*com_o_trocado(sigilo::publica_de(&[0x3D; 32]))?)?;
        recusa_com(
            "nenhum selo da identidade confere",
            "descartadas: s1 1, s2 1",
            "a recusa nenhum S2 nao contou o S1 descartado",
        )?;
        // Interrompida: o índice apagado, depois do S1 trocado.
        gravar_as_duas(&*com_o_trocado(area.publica)?)?;
        crate::persistencia::apagar_o_indice_de_teste(INDICE_DA_SUITE).map_err(|e| e.motivo())?;
        match selo::pelo_selo_de_teste(&onde(), None) {
            Err((m, Some(d)))
                if m == ancora::Erro::Codigo(ancora::codigo::INDICE_INEXISTENTE).motivo()
                    && d.ends_with("descartadas antes do erro: s1 1, s2 0") =>
            {
                Ok(())
            }
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                Err("a ordem interrompida nao levou as contas de antes do erro")
            }
        }
    })
}
