//! Os casos da configuração medida (R13-I4, I4.1): a instantânea de
//! `/etc/duke`, o `ev(C)` no PCR 8 antes do fecho, e nenhum leitor relendo o
//! disco.
//!
//! A ordem importa: o contador do VFS se confere antes de qualquer caso que
//! leia `/etc/duke` por um processo ou pelo `fs.*`.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use atualizacao::configuracao::codigo;

use super::Resultado;
use crate::configuracao::{self, Arquivo, Evento};

/// Nenhum leitor do kernel resolveu um caminho sob `/etc/duke` — fora das
/// exceções — desde a instantânea do boot: o contador de `modo-teste` do
/// VFS está em zero.
pub fn o_contador_do_vfs_em_zero() -> Resultado {
    let n = crate::vfs::leituras_da_configuracao();
    if n != 0 {
        crate::log_error!(
            "teste",
            "{} leituras sob a configuracao depois da instantanea",
            n
        );
        return Err("um leitor releu /etc/duke depois da instantanea do boot");
    }
    Ok(())
}

/// O `ev(C)` estendido no PCR 8 no boot, uma vez, antes do fecho: o PCR 8
/// de depois do evento é o de antes estendido por ele, e é o de antes do
/// fecho — nada estendeu o PCR 8 entre os dois, o selo inclusive. Pelo
/// `-kernel`, o de antes é zero (ninguém mediu antes do kernel); de um slot,
/// é o `ev(M)` sobre zero. Sem TPM, o evento diz que não se fez.
pub fn um_evento_c_por_boot_antes_do_fecho() -> Resultado {
    let m = configuracao::medida().ok_or("a configuracao nao foi medida no boot")?;
    if !crate::tpm::presente() {
        return if m.evento == Evento::SemTpm {
            Ok(())
        } else {
            Err("sem TPM, o evento da configuracao nao disse que nao se fez")
        };
    }
    let Evento::Estendido { antes, depois } = m.evento else {
        crate::log_error!("teste", "o evento da configuracao: {:?}", m.evento);
        return Err("o boot nao estendeu o evento da configuracao no PCR 8");
    };
    let ev = configuracao::evento_estendido().ok_or("o evento estendido nao se refaz")?;
    if ev.bytes().len() != 53 || !ev.bytes().starts_with(b"Duke configuracao v1") {
        return Err("o evento estendido nao e o da configuracao");
    }
    if ev.bytes()[21..] != m.c {
        return Err("o evento estendido nao leva o C medido");
    }
    if depois != ancora::medida::estendido(&antes, &ancora::medida::resumo_do_evento(ev.bytes())) {
        return Err("o PCR 8 depois do evento nao e o de antes estendido por ele");
    }
    if crate::fecho::relato().antes != Some(depois) {
        return Err("o PCR 8 antes do fecho nao e o que o evento da configuracao deixou");
    }
    let esperado_antes = match crate::slots::arranque() {
        Some(a) => {
            let ev_m = atualizacao::medicao::evento(
                atualizacao::medicao::Origem::Manifesto,
                crate::slots::ARQUITETURA,
                &a.manifesto,
            );
            Some(ancora::medida::estendido(
                &[0; 32],
                &ancora::medida::resumo_do_evento(ev_m.bytes()),
            ))
        }
        None if !crate::registro_tcg::veio_de_uma_entrega() => Some([0; 32]),
        None => None,
    };
    if esperado_antes.is_some_and(|e| e != antes) {
        crate::log_error!(
            "teste",
            "o PCR 8 antes do evento: {}",
            crate::slots::hex(&antes)
        );
        return Err("o PCR 8 antes do evento da configuracao nao e o do iniciador (ou zero)");
    }
    Ok(())
}

/// O PCR 8 lido agora é a fórmula: `E(E(antes, H(ev(C))), H(fecho))`, com o
/// `antes` do slot (`E(0, H(ev(M)))`) ou do `-kernel` (zero); e a
/// conferência do registro o chama de esperado.
pub fn o_pcr_8_e_a_formula() -> Resultado {
    if !crate::tpm::presente() {
        return Ok(());
    }
    let s = ancora::medida::Selecao::nova(&[8]).ok_or("o PCR 8 nao e selecionavel")?;
    let lido = crate::persistencia::com_uma_ancora(|a, t| {
        a.ler_pcrs(t, s, &mut crate::persistencia::Sorteio)
            .map(|m| *m.valor(8).expect("lido na selecao"))
    })
    .map_err(|e| e.motivo())?;
    let m = configuracao::medida().ok_or("a configuracao nao foi medida")?;
    let ev_c = configuracao::evento_estendido().ok_or("o evento da configuracao nao se fez")?;
    let base = match crate::slots::arranque() {
        Some(a) => ancora::medida::estendido(
            &[0; 32],
            &ancora::medida::resumo_do_evento(
                atualizacao::medicao::evento(
                    atualizacao::medicao::Origem::Manifesto,
                    crate::slots::ARQUITETURA,
                    &a.manifesto,
                )
                .bytes(),
            ),
        ),
        None if !crate::registro_tcg::veio_de_uma_entrega() => [0; 32],
        // Do iniciador, sem slot (a ESP): o que veio antes é o dele.
        None => match m.evento {
            Evento::Estendido { antes, .. } => antes,
            _ => return Err("o evento da configuracao nao guardou o PCR 8 de antes"),
        },
    };
    let formula = ancora::medida::estendido(
        &ancora::medida::estendido(&base, &ancora::medida::resumo_do_evento(ev_c.bytes())),
        &crate::fecho::resumo(),
    );
    if lido != formula {
        crate::log_error!(
            "teste",
            "o PCR 8 lido {} e a formula {}",
            crate::slots::hex(&lido),
            crate::slots::hex(&formula)
        );
        return Err("o PCR 8 lido nao e E(E(antes, H(ev(C))), H(fecho))");
    }
    let r = crate::registro_tcg::resultado();
    let sem_expectativa =
        crate::slots::arranque().is_none() && crate::registro_tcg::veio_de_uma_entrega();
    if !sem_expectativa && r.pcr8 != crate::registro_tcg::Pcr8::Esperado {
        return Err("a conferencia do registro nao chama de esperado o PCR 8 da formula");
    }
    Ok(())
}

/// Depois de `tomar_segredo`, o `C` recalculado da instantânea — dos
/// resumos que ela guarda, sem os bytes dos segredos — é o medido (A7); e o
/// segredo já tomado não se toma de novo, nem sai como bytes.
pub fn o_c_recalculado_depois_dos_segredos_e_o_medido() -> Resultado {
    let m = configuracao::medida().ok_or("a configuracao nao foi medida")?;
    if configuracao::recalcular() != Some(m.c) {
        return Err("o C recalculado da instantanea nao e o medido");
    }
    for segredo in [Arquivo::Pessoas, Arquivo::Chave] {
        match configuracao::tomar_segredo(segredo) {
            Ok(mut b) => {
                sigilo::zeroize::Zeroize::zeroize(&mut b);
                return Err("um segredo tomado no boot saiu de novo da instantanea");
            }
            Err(crate::vfs::Erro::Reservado | crate::vfs::Erro::NaoEncontrado) => {}
            Err(_) => return Err("o segredo tomado deu um erro inesperado"),
        }
    }
    if configuracao::tomar_segredo(Arquivo::Politica).is_ok() {
        return Err("um arquivo que nao e segredo saiu como segredo");
    }
    if configuracao::recalcular() != Some(m.c) {
        return Err("o C recalculado mudou depois dos pedidos");
    }
    Ok(())
}

/// Um sistema de arquivos pequeno, em memória, para montar por cima de
/// `/etc/duke`: cada entrada pelo caminho relativo — `None` um diretório,
/// `Some` um arquivo com os bytes —, e uma falha passageira (`SemMemoria`)
/// nas primeiras `falhas` leituras do arquivo `falho`; e, com `listagem`,
/// a listagem do diretório dele que falha naquele índice com aquele erro —
/// o que o btrfs faz com um link ou um nó de dispositivo. O nó `0` é a
/// raiz; o nó `i + 1`, a entrada `i`.
struct Plano {
    arquivos: Arvore,
    falho: &'static str,
    falhas: AtomicUsize,
    listagem: Option<(&'static str, usize, crate::vfs::Erro)>,
}

impl Plano {
    fn de(arquivos: &[(&'static str, Option<&[u8]>)]) -> Plano {
        Plano::de_nomes(
            arquivos
                .iter()
                .map(|(c, b)| (String::from(*c), b.map(|b| b.to_vec())))
                .collect(),
        )
    }

    fn de_nomes(arquivos: Arvore) -> Plano {
        Plano {
            arquivos,
            falho: "",
            falhas: AtomicUsize::new(0),
            listagem: None,
        }
    }

    /// O caminho do nó `id`: vazio, a raiz.
    fn caminho(&self, id: u64) -> &str {
        if id == 0 {
            ""
        } else {
            &self.arquivos[id as usize - 1].0
        }
    }

    /// Os filhos do diretório `id`, na ordem da lista: o índice de cada um.
    fn filhos(&self, id: u64) -> impl Iterator<Item = usize> + '_ {
        let pai = alloc::string::String::from(self.caminho(id));
        self.arquivos
            .iter()
            .enumerate()
            .filter_map(move |(i, (c, _))| {
                let (dir, _) = c.rsplit_once('/').unwrap_or(("", c.as_str()));
                (dir == pai).then_some(i)
            })
    }

    fn no(&self, i: usize) -> crate::vfs::No {
        let (_, b) = &self.arquivos[i];
        crate::vfs::No {
            tipo: if b.is_some() {
                crate::vfs::Tipo::Arquivo
            } else {
                crate::vfs::Tipo::Diretorio
            },
            id: i as u64 + 1,
            tamanho: b.as_ref().map_or(0, |b| b.len() as u64),
        }
    }
}

impl crate::vfs::SistemaDeArquivos for Plano {
    fn raiz(&self) -> crate::vfs::No {
        crate::vfs::No {
            tipo: crate::vfs::Tipo::Diretorio,
            id: 0,
            tamanho: 0,
        }
    }

    fn procurar(
        &self,
        dir: &crate::vfs::No,
        nome: &str,
    ) -> Result<crate::vfs::No, crate::vfs::Erro> {
        let i = self
            .filhos(dir.id)
            .find(|i| self.arquivos[*i].0.rsplit('/').next() == Some(nome))
            .ok_or(crate::vfs::Erro::NaoEncontrado)?;
        Ok(self.no(i))
    }

    fn ler(
        &self,
        no: &crate::vfs::No,
        deslocamento: u64,
        destino: &mut [u8],
    ) -> Result<usize, crate::vfs::Erro> {
        let (nome, conteudo) = &self.arquivos[no.id as usize - 1];
        let conteudo = conteudo.as_deref().ok_or(crate::vfs::Erro::NaoEhArquivo)?;
        if nome.as_str() == self.falho
            && self
                .falhas
                .try_update(Ordering::AcqRel, Ordering::Acquire, |f| f.checked_sub(1))
                .is_ok()
        {
            return Err(crate::vfs::Erro::SemMemoria);
        }
        let resto = usize::try_from(deslocamento)
            .ok()
            .and_then(|d| conteudo.get(d..))
            .unwrap_or(&[]);
        let n = resto.len().min(destino.len());
        destino[..n].copy_from_slice(&resto[..n]);
        Ok(n)
    }

    fn listar(
        &self,
        dir: &crate::vfs::No,
        indice: usize,
    ) -> Result<Option<crate::vfs::Entrada>, crate::vfs::Erro> {
        if let Some((de, onde, erro)) = self.listagem
            && self.caminho(dir.id) == de
            && indice == onde
        {
            return Err(erro);
        }
        Ok(self
            .filhos(dir.id)
            .nth(indice)
            .map(|i| crate::vfs::Entrada {
                nome: self.arquivos[i].0.rsplit('/').next().unwrap_or("").into(),
                tipo: self.no(i).tipo,
            }))
    }
}

/// Monta um [`Plano`] em `/etc/duke`, roda `f`, e desmonta.
fn com_o_plano<R>(plano: Plano, f: impl FnOnce() -> R) -> Result<R, &'static str> {
    crate::vfs::montar(
        "teste-configuracao",
        configuracao::DIRETORIO,
        crate::vfs::Origem::Imagem,
        alloc::boxed::Box::new(plano),
    )
    .map_err(|e| e.motivo())?;
    let r = f();
    crate::vfs::desmontar(configuracao::DIRETORIO).map_err(|e| e.motivo())?;
    Ok(r)
}

const POLITICA_HOSTIL: &[u8] = b"papel hostil\n  permite *\n";

/// A política em vigor, pelo que a identifica: os nomes dos papéis, o
/// papel da serial, e se veio do disco.
fn politica_de_agora() -> (Vec<alloc::string::String>, alloc::string::String, bool) {
    crate::autorizacao::com_politica(|p| {
        (
            p.papeis().iter().map(|r| r.nome.clone()).collect(),
            alloc::string::String::from(p.serial()),
            crate::autorizacao::politica_do_disco(),
        )
    })
}

/// Depois da instantânea, o disco trocado por baixo — um sistema de
/// arquivos montado por cima de `/etc/duke`, com outra política, outro
/// registro de chaves de atualização e outros agentes — não muda nada: os
/// bytes que os leitores recebem são os medidos, a política recarregada é a
/// mesma, e nenhum leitor resolveu um caminho sob `/etc/duke` (o contador
/// do VFS não andou). O VFS, ele sim, vê os bytes novos: a troca valeu.
pub fn a_troca_no_vfs_depois_da_instantanea_nao_muda_nada() -> Resultado {
    let antes: Vec<_> = [
        Arquivo::Atualizacao,
        Arquivo::Politica,
        Arquivo::Agentes,
        Arquivo::Administradores,
        Arquivo::Editores,
        Arquivo::Dominios,
        Arquivo::Tempo,
    ]
    .into_iter()
    .map(|a| (a, configuracao::bytes(a)))
    .collect();
    crate::autorizacao::carregar();
    let politica_antes = politica_de_agora();
    let plano = Plano::de(&[
        ("politica", Some(POLITICA_HOSTIL)),
        ("atualizacao", Some(b"ed25519:00 hostil\n")),
        ("agentes", Some(b"x\n")),
    ]);
    let r = com_o_plano(plano, || {
        let contador = crate::vfs::leituras_da_configuracao();
        crate::autorizacao::carregar();
        let depois: Vec<_> = antes
            .iter()
            .map(|(a, _)| (*a, configuracao::bytes(*a)))
            .collect();
        let politica_depois = politica_de_agora();
        let lidas = crate::vfs::leituras_da_configuracao() - contador;
        // E o VFS de agora tem a hostil: a troca valeu.
        let pelo_vfs = crate::vfs::ler_tudo(Arquivo::Politica.caminho());
        (depois, politica_depois, lidas, pelo_vfs)
    })?;
    let (depois, politica_depois, lidas, pelo_vfs) = r;
    if pelo_vfs.as_deref() != Ok(POLITICA_HOSTIL) {
        return Err("o sistema de arquivos montado por cima de /etc/duke nao valeu");
    }
    if lidas != 0 {
        return Err("um leitor releu /etc/duke depois da instantanea");
    }
    if depois != antes {
        return Err("os bytes da instantanea mudaram com o disco");
    }
    if politica_depois != politica_antes {
        return Err("a politica recarregada nao e a medida");
    }
    crate::autorizacao::carregar();
    Ok(())
}

/// O erro passageiro (`SemMemoria`) se repete até três vezes antes de virar
/// o estado 2 (A11): com três falhas, o arquivo se lê, com o resumo dos
/// bytes; com quatro, fica ilegível, com o código, e o leitor vê o erro.
/// Pela medição de teste, sem estender o PCR 8, e a instantânea do boot de
/// volta no fim.
pub fn o_erro_passageiro_se_repete() -> Resultado {
    let conteudo = b"papel x\n".to_vec();
    let medir_com = |falhas: usize| {
        let mut plano = Plano::de(&[("politica", Some(&conteudo[..]))]);
        plano.falho = "politica";
        plano.falhas = AtomicUsize::new(falhas);
        com_o_plano(plano, || {
            let (guardado, c) = configuracao::trocar_de_teste();
            let lido = configuracao::bytes(Arquivo::Politica);
            configuracao::devolver_de_teste(guardado);
            (c, lido)
        })
    };
    let (c0, l0) = medir_com(0)?;
    // Os números do desenho (A11), escritos aqui, e não a constante do
    // módulo: uma constante mudada não muda o que o caso espera.
    let (c3, l3) = medir_com(3)?;
    let (c4, l4) = medir_com(4)?;
    if configuracao::REPETICOES != 3 {
        return Err("as repeticoes de um erro passageiro nao sao tres");
    }
    if l0.as_deref() != Ok(&conteudo[..]) || l3.as_deref() != Ok(&conteudo[..]) {
        return Err("com ate tres falhas passageiras, o arquivo nao se leu");
    }
    if c3 != c0 {
        return Err("as falhas repetidas mudaram o C");
    }
    if l4 != Err(crate::vfs::Erro::SemMemoria) {
        return Err("com quatro falhas, o leitor nao viu o erro");
    }
    let esperado =
        atualizacao::configuracao::canonica(&atualizacao::configuracao::Raiz::Listada(&[
            atualizacao::configuracao::Entrada {
                caminho: b"politica",
                tipo: atualizacao::configuracao::Tipo::Arquivo,
                estado: atualizacao::configuracao::Estado::Ilegivel(codigo::SEM_MEMORIA),
            },
        ]))
        .map_err(|_| "a forma do ilegivel")?;
    if c4 != esperado || c4 == c0 {
        return Err("com quatro falhas, o C nao e o do arquivo ilegivel");
    }
    // A instantânea do boot voltou.
    let m = configuracao::medida().ok_or("a configuracao nao foi medida")?;
    if configuracao::recalcular() != Some(m.c) {
        return Err("a instantanea do boot nao voltou");
    }
    Ok(())
}

/// A forma da instantânea é a do hospedeiro: uma árvore com os dois
/// segredos sob `privado/`, um diretório comum, um arquivo vazio, um
/// arquivo novo que nenhum leitor lê, e as duas exceções — medida pela
/// instantânea de teste, dá o `C` que a forma canônica dá à lista escrita
/// aqui, à mão. O segredo 9 (`privado/chave`), o diretório `privado`, os
/// diretórios e o vazio entram; `rede` e `imagem`, não. E a medida de cada
/// um desses muda o `C`.
pub fn a_forma_da_instantanea_e_a_do_hospedeiro() -> Resultado {
    use atualizacao::configuracao::{self as forma, Entrada, Estado, Raiz, Tipo};
    let arvore: [(&'static str, Option<&[u8]>); 10] = [
        ("administradores", Some(b"adm\n")),
        ("imagem", Some(b"bancada")),
        ("privado", None),
        ("privado/chave", Some(b"k")),
        ("privado/pessoas", Some(b"p\n")),
        ("rede", None),
        ("rede/x", Some(b"dhcp")),
        ("sub", None),
        ("sub/x", Some(b"")),
        ("vazio", Some(b"")),
    ];
    let esperadas: Vec<Entrada> = arvore
        .iter()
        .filter(|(c, _)| !forma::e_excecao(c.as_bytes()))
        .map(|(c, b)| Entrada {
            caminho: c.as_bytes(),
            tipo: if b.is_some() {
                Tipo::Arquivo
            } else {
                Tipo::Diretorio
            },
            estado: Estado::Legivel {
                tamanho: b.map_or(0, |b| b.len() as u32),
                resumo: b.map_or([0; 32], forma::resumo_do_arquivo),
            },
        })
        .collect();
    let esperado =
        forma::canonica(&Raiz::Listada(&esperadas)).map_err(|_| "a forma da lista a mao")?;
    let medir = |arvore: &[(&'static str, Option<&[u8]>)]| {
        com_o_plano(Plano::de(arvore), || {
            let (guardado, c) = configuracao::trocar_de_teste();
            let adm = configuracao::bytes(Arquivo::Administradores);
            configuracao::devolver_de_teste(guardado);
            (c, adm)
        })
    };
    let (c, adm) = medir(&arvore)?;
    if c != esperado {
        crate::log_error!(
            "teste",
            "a instantanea deu {}, e a forma {}",
            crate::slots::hex(&c),
            crate::slots::hex(&esperado)
        );
        return Err("a instantanea de teste nao deu o C da forma canonica");
    }
    if adm.as_deref() != Ok(&b"adm\n"[..]) {
        return Err("o leitor nao viu os bytes medidos da arvore de teste");
    }
    // Cada um destes, tirado, muda o C: o segredo 9, o diretório privado
    // inteiro, um diretório comum, o vazio. As exceções tiradas, não.
    for (tirar, muda) in [
        (&["privado/chave"][..], true),
        (&["privado", "privado/chave", "privado/pessoas"][..], true),
        (&["sub", "sub/x"][..], true),
        (&["vazio"][..], true),
        (&["imagem", "rede", "rede/x"][..], false),
    ] {
        let menor: Vec<(&'static str, Option<&[u8]>)> = arvore
            .iter()
            .filter(|(c, _)| !tirar.contains(c))
            .copied()
            .collect();
        let (outro, _) = medir(&menor)?;
        if (outro != c) != muda {
            crate::log_error!(
                "teste",
                "tirados {:?}: o C {}",
                tirar,
                if muda { "nao mudou" } else { "mudou" }
            );
            return Err("uma entrada da arvore nao entrou na conta como devia");
        }
    }
    Ok(())
}

/// O PCR 8 lido agora, pela leitura autenticada.
fn ler_o_pcr_8() -> Result<[u8; 32], &'static str> {
    let s = ancora::medida::Selecao::nova(&[8]).ok_or("o PCR 8 nao e selecionavel")?;
    crate::persistencia::com_uma_ancora(|a, t| {
        a.ler_pcrs(t, s, &mut crate::persistencia::Sorteio)
            .map(|m| *m.valor(8).expect("lido na selecao"))
    })
    .map_err(|e| e.motivo())
}

/// A fórmula do PCR 8 é uma só (§1.3; o B2 do adversário do lote 1): a
/// conferência do registro põe o `ev(C)` do `C` medido entre o `ev(M)` e o
/// fecho, **estendido ou não**. Com a medida trocada por uma cujo evento
/// falhou — o mesmo `C` —, o PCR 8 de um TPM que não estendeu o `ev(C)`
/// (`E(antes, H(fecho))`) é diferente, e não "esperado" por uma conta sem
/// ele; e o PCR 8 com o `ev(C)` continua esperado. Sem medida, nada é
/// esperado. A conta é a da conferência do boot, refeita sobre os dois PCR 8
/// sem ler o TPM; a medida do boot volta no fim.
pub fn a_formula_do_pcr_8_e_uma_so() -> Resultado {
    use crate::registro_tcg::{Pcr8, classificar_o_pcr8_de_teste as classificar};
    if !crate::tpm::presente() {
        return Ok(());
    }
    let m = configuracao::medida().ok_or("a configuracao nao foi medida")?;
    let base = match crate::slots::arranque() {
        Some(a) => ancora::medida::estendido(
            &[0; 32],
            &ancora::medida::resumo_do_evento(
                atualizacao::medicao::evento(
                    atualizacao::medicao::Origem::Manifesto,
                    crate::slots::ARQUITETURA,
                    &a.manifesto,
                )
                .bytes(),
            ),
        ),
        None if !crate::registro_tcg::veio_de_uma_entrega() => [0; 32],
        // Do iniciador, sem slot: a conferência não espera nada.
        None => return Ok(()),
    };
    let ev_c = atualizacao::medicao::evento_do_kernel(
        atualizacao::medicao::OrigemDoKernel::Configuracao,
        crate::slots::ARQUITETURA,
        &m.c,
    );
    if configuracao::evento_medido().map(|e| e.bytes().to_vec()) != Some(ev_c.bytes().to_vec()) {
        return Err("o evento medido nao e o ev(C) do C medido");
    }
    let fecho = crate::fecho::resumo();
    let com_c = ancora::medida::estendido(
        &ancora::medida::estendido(&base, &ancora::medida::resumo_do_evento(ev_c.bytes())),
        &fecho,
    );
    let sem_c = ancora::medida::estendido(&base, &fecho);
    if ler_o_pcr_8()? != com_c {
        return Err("o PCR 8 lido nao e a formula com o ev(C)");
    }
    let contra = || (classificar(&com_c), classificar(&sem_c));
    let estendido = contra();
    let antiga = configuracao::trocar_a_medida_de_teste(Some(configuracao::Medida {
        c: m.c,
        evento: Evento::Falhou("teste: o ev(C) nao se estendeu"),
    }));
    let falhou = contra();
    configuracao::trocar_a_medida_de_teste(None);
    let sem_medida = contra();
    configuracao::trocar_a_medida_de_teste(antiga);
    crate::log_info!(
        "teste",
        "o PCR 8 com e sem o ev(C): estendido {:?}, falhou {:?}, sem medida {:?}",
        estendido,
        falhou,
        sem_medida
    );
    if estendido != (Pcr8::Esperado, Pcr8::Diferente) {
        return Err("com o ev(C) estendido, a conta do PCR 8 nao e a do boot");
    }
    if falhou != (Pcr8::Esperado, Pcr8::Diferente) {
        return Err(
            "com o ev(C) que falhou, o PCR 8 sem ele passou por esperado, ou a conta mudou",
        );
    }
    if sem_medida != (Pcr8::Diferente, Pcr8::Diferente) {
        return Err("sem a medida da configuracao, um PCR 8 passou por esperado");
    }
    let de_volta = configuracao::medida().ok_or("a medida do boot nao voltou")?;
    if de_volta.c != m.c || de_volta.evento != m.evento {
        return Err("a medida do boot nao voltou");
    }
    Ok(())
}

/// A medição é idempotente (o B5 (d) do adversário do lote 1): a segunda
/// chamada de `medir` não estende o PCR 8, não troca a medida nem a
/// instantânea, não relê o disco e não entrega os segredos de novo.
pub fn a_segunda_medicao_nao_faz_nada() -> Resultado {
    let m = configuracao::medida().ok_or("a configuracao nao foi medida")?;
    let pcr_antes = if crate::tpm::presente() {
        Some(ler_o_pcr_8()?)
    } else {
        None
    };
    let lidas = crate::vfs::leituras_da_configuracao();
    configuracao::medir();
    let lidas_depois = crate::vfs::leituras_da_configuracao();
    let pcr_depois = if crate::tpm::presente() {
        Some(ler_o_pcr_8()?)
    } else {
        None
    };
    if pcr_antes != pcr_depois {
        return Err("a segunda medicao estendeu o PCR 8 de novo");
    }
    if lidas_depois != lidas {
        return Err("a segunda medicao releu /etc/duke");
    }
    let depois = configuracao::medida().ok_or("a medida sumiu")?;
    if depois.c != m.c || depois.evento != m.evento {
        return Err("a segunda medicao trocou a medida do boot");
    }
    if configuracao::recalcular() != Some(m.c) {
        return Err("a segunda medicao trocou a instantanea do boot");
    }
    for segredo in [Arquivo::Pessoas, Arquivo::Chave] {
        if let Ok(mut b) = configuracao::tomar_segredo(segredo) {
            sigilo::zeroize::Zeroize::zeroize(&mut b);
            return Err("a segunda medicao entregou um segredo de novo");
        }
    }
    Ok(())
}

/// A raiz que existe e não se lista é ilegível, e não ausente (o B3 do
/// adversário do lote 1): o btrfs diz `NaoEncontrado` de uma entrada que
/// ele não descreve — um link, um nó de dispositivo, um item sem inode —, e
/// a listagem para ali. Com um [`Plano`] cuja listagem da raiz falha assim
/// no índice 1, o `C` é o da raiz ilegível com o código `OUTRO`, e não o da
/// ausente, e o leitor não vê arquivo nenhum. A mesma falha num
/// subdiretório deixa só ele ilegível. A instantânea do boot volta no fim.
pub fn a_raiz_que_nao_se_lista_e_ilegivel() -> Resultado {
    use atualizacao::configuracao::{self as forma, Entrada, Estado, Raiz, Tipo};
    let arvore: [(&'static str, Option<&[u8]>); 4] = [
        ("administradores", Some(b"adm\n")),
        ("x", Some(b"um link")),
        ("politica", Some(b"papel x\n")),
        ("sub", None),
    ];
    let medir = |listagem: Option<(&'static str, usize, crate::vfs::Erro)>| {
        let mut plano = Plano::de(&arvore);
        plano.listagem = listagem;
        com_o_plano(plano, || {
            let (guardado, c) = configuracao::trocar_de_teste();
            let adm = configuracao::bytes(Arquivo::Administradores);
            configuracao::devolver_de_teste(guardado);
            (c, adm)
        })
    };
    let ausente = forma::canonica(&Raiz::Ausente).map_err(|_| "a forma da ausente")?;
    let ilegivel =
        forma::canonica(&Raiz::Ilegivel(codigo::OUTRO)).map_err(|_| "a forma da ilegivel")?;
    let (inteira, adm) = medir(None)?;
    if inteira == ausente || inteira == ilegivel || adm.as_deref() != Ok(&b"adm\n"[..]) {
        return Err("a arvore sem a falha da listagem nao se mediu inteira");
    }
    let (c, adm) = medir(Some(("", 1, crate::vfs::Erro::NaoEncontrado)))?;
    if c == ausente {
        return Err("a raiz que existe e nao se lista foi medida como ausente");
    }
    if c != ilegivel {
        return Err("a raiz que nao se lista nao e a ilegivel com o codigo OUTRO");
    }
    if adm.is_ok() {
        return Err("o leitor viu um arquivo da raiz ilegivel");
    }
    // Num subdiretório, só ele fica ilegível.
    let (c, adm) = medir(Some(("sub", 0, crate::vfs::Erro::NaoEncontrado)))?;
    let resumo = |b: &[u8]| Estado::Legivel {
        tamanho: b.len() as u32,
        resumo: forma::resumo_do_arquivo(b),
    };
    let esperado = forma::canonica(&Raiz::Listada(&[
        Entrada {
            caminho: b"administradores",
            tipo: Tipo::Arquivo,
            estado: resumo(b"adm\n"),
        },
        Entrada {
            caminho: b"politica",
            tipo: Tipo::Arquivo,
            estado: resumo(b"papel x\n"),
        },
        Entrada {
            caminho: b"sub",
            tipo: Tipo::Diretorio,
            estado: Estado::Ilegivel(codigo::OUTRO),
        },
        Entrada {
            caminho: b"x",
            tipo: Tipo::Arquivo,
            estado: resumo(b"um link"),
        },
    ]))
    .map_err(|_| "a forma da lista a mao")?;
    if c != esperado || adm.as_deref() != Ok(&b"adm\n"[..]) {
        return Err("o subdiretorio que nao se lista nao ficou ilegivel sozinho");
    }
    let m = configuracao::medida().ok_or("a configuracao nao foi medida")?;
    if configuracao::recalcular() != Some(m.c) {
        return Err("a instantanea do boot nao voltou");
    }
    Ok(())
}

/// Uma árvore de um [`Plano`]: cada entrada pelo caminho relativo, `None` um
/// diretório, `Some` um arquivo com os bytes.
type Arvore = Vec<(String, Option<Vec<u8>>)>;

/// O `C` que a forma canônica do hospedeiro dá a uma árvore, com cada
/// entrada legível, na ordem dos bytes do caminho.
fn c_da_forma(arvore: &[(String, Option<Vec<u8>>)]) -> Result<[u8; 32], &'static str> {
    use atualizacao::configuracao::{self as forma, Entrada, Estado, Raiz, Tipo};
    let mut ordenada: Vec<&(String, Option<Vec<u8>>)> = arvore.iter().collect();
    ordenada.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let entradas: Vec<Entrada> = ordenada
        .iter()
        .map(|(c, b)| Entrada {
            caminho: c.as_bytes(),
            tipo: if b.is_some() {
                Tipo::Arquivo
            } else {
                Tipo::Diretorio
            },
            estado: Estado::Legivel {
                tamanho: b.as_ref().map_or(0, |b| b.len() as u32),
                resumo: b.as_deref().map_or([0; 32], forma::resumo_do_arquivo),
            },
        })
        .collect();
    forma::canonica(&Raiz::Listada(&entradas)).map_err(|_| "a forma recusou a arvore")
}

/// Os limites da instantânea são os da forma do hospedeiro (o B6 do
/// adversário do lote 1), nas bordas: 64 entradas se listam, 65 não; o
/// nível 4 se lista, o 5 não; um caminho de 255 bytes se lista, um de 256
/// não. Em cada árvore, o `C` da instantânea é o que a forma canônica dá à
/// mesma árvore; nas que passam do limite, ele é o da raiz ilegível com
/// `DEMAIS`, e o leitor não vê os arquivos — só o erro. A instantânea do
/// boot volta no fim.
pub fn os_limites_da_instantanea_sao_os_do_hospedeiro() -> Resultado {
    use atualizacao::configuracao::{self as forma, Raiz};
    const ADM: &[u8] = b"adm\n";
    let demais =
        forma::canonica(&Raiz::Ilegivel(codigo::DEMAIS)).map_err(|_| "a forma do DEMAIS")?;
    let com_adm = |resto: Arvore| {
        let mut a = alloc::vec![(String::from("administradores"), Some(ADM.to_vec()))];
        a.extend(resto);
        a
    };
    let arquivos = |n: usize| -> Arvore {
        (0..n)
            .map(|i| (alloc::format!("f{i:02}"), Some(alloc::vec![i as u8])))
            .collect()
    };
    let nivel = |n: usize| -> Arvore {
        let nomes = ["a", "b", "c", "d", "e", "f"];
        (1..=n)
            .map(|k| {
                let caminho = nomes[..k].join("/");
                (caminho, (k == n).then(|| b"fundo".to_vec()))
            })
            .collect()
    };
    let longo = |tamanho: usize| -> Arvore {
        let nome = "x".repeat(tamanho - 2);
        alloc::vec![
            (String::from("d"), None),
            (alloc::format!("d/{nome}"), Some(b"longo".to_vec())),
        ]
    };
    let casos: [(&str, Arvore, bool); 6] = [
        ("64 entradas", com_adm(arquivos(63)), false),
        ("65 entradas", com_adm(arquivos(64)), true),
        ("o nivel 4", com_adm(nivel(4)), false),
        ("o nivel 5", com_adm(nivel(5)), true),
        ("um caminho de 255 bytes", com_adm(longo(255)), false),
        ("um caminho de 256 bytes", com_adm(longo(256)), true),
    ];
    for (rotulo, arvore, passa_do_limite) in casos {
        let esperado = c_da_forma(&arvore)?;
        let (c, adm) = com_o_plano(Plano::de_nomes(arvore), || {
            let (guardado, c) = configuracao::trocar_de_teste();
            let adm = configuracao::bytes(Arquivo::Administradores);
            configuracao::devolver_de_teste(guardado);
            (c, adm)
        })?;
        if c != esperado {
            crate::log_error!(
                "teste",
                "{}: a instantanea deu {}, e a forma {}",
                rotulo,
                crate::slots::hex(&c),
                crate::slots::hex(&esperado)
            );
            return Err("a instantanea nao deu o C da forma canonica numa borda dos limites");
        }
        if (esperado == demais) != passa_do_limite {
            crate::log_error!("teste", "{}: o DEMAIS da forma nao e o esperado", rotulo);
            return Err("a forma do hospedeiro nao poe o limite onde o caso diz");
        }
        let leu = adm.as_deref() == Ok(ADM);
        if passa_do_limite && adm != Err(crate::vfs::Erro::GrandeDemais) {
            crate::log_error!(
                "teste",
                "{}: o leitor viu {:?}",
                rotulo,
                adm.map(|b| b.len())
            );
            return Err("alem do limite, o leitor nao viu o erro do DEMAIS");
        }
        if !passa_do_limite && !leu {
            crate::log_error!("teste", "{}: o leitor nao viu os bytes", rotulo);
            return Err("dentro do limite, o leitor nao viu os bytes medidos");
        }
    }
    let m = configuracao::medida().ok_or("a configuracao nao foi medida")?;
    if configuracao::recalcular() != Some(m.c) {
        return Err("a instantanea do boot nao voltou");
    }
    Ok(())
}

/// Roda `f` com a instantânea de uma configuração com o estado 2 — o
/// diretório `privado` que não se lista, com uma chave dentro —, e põe a do
/// boot de volta.
pub fn com_a_configuracao_ilegivel<R>(f: impl FnOnce() -> R) -> Result<R, &'static str> {
    let mut plano = Plano::de(&[
        ("politica", Some(&b"papel x\n"[..])),
        ("privado", None),
        ("privado/chave", Some(&b"00"[..])),
    ]);
    plano.listagem = Some(("privado", 0, crate::vfs::Erro::NaoEncontrado));
    com_o_plano(plano, || {
        let (guardado, _) = configuracao::trocar_de_teste();
        let r = f();
        configuracao::devolver_de_teste(guardado);
        r
    })
}

/// A chave em arquivo pela lista da instantânea, e não pelo erro do leitor
/// (o B4 do lote 1 da R13-I4, e a A2 (a)): listada, ausente, ilegível por
/// ela mesma, por um diretório acima ou pela raiz. Na compilação de
/// produção, todo arquivo que não é ausente é recusa; nas de bancada, a
/// listada se lê, e a ilegível recusa. E o estado 2 em qualquer lugar é o
/// que o nascimento recusa (A11).
pub fn a_chave_em_arquivo_pela_lista() -> Resultado {
    use crate::configuracao::Presenca;
    use crate::identidade::{CHAVE_EM_ARQUIVO_NA_PRODUCAO, DaChaveEmArquivo, decidir_a_chave};
    // A decisão, a tabela inteira.
    for (de_bancada, presenca, esperada) in [
        (false, Presenca::Ausente, DaChaveEmArquivo::DoSelo),
        (
            false,
            Presenca::Listada,
            DaChaveEmArquivo::Recusar(CHAVE_EM_ARQUIVO_NA_PRODUCAO),
        ),
        (
            false,
            Presenca::Ilegivel,
            DaChaveEmArquivo::Recusar(CHAVE_EM_ARQUIVO_NA_PRODUCAO),
        ),
        (true, Presenca::Ausente, DaChaveEmArquivo::DoSelo),
        (true, Presenca::Listada, DaChaveEmArquivo::Ler),
        (
            true,
            Presenca::Ilegivel,
            DaChaveEmArquivo::Recusar("a chave da imagem nao foi lida"),
        ),
    ] {
        if decidir_a_chave(de_bancada, presenca) != esperada {
            crate::log_error!("teste", "{} {:?}", de_bancada, presenca);
            return Err("a decisao da chave em arquivo nao e a da tabela");
        }
    }
    // A presença, de quatro árvores.
    let ver = |plano: Plano| {
        com_o_plano(plano, || {
            let (guardado, _) = configuracao::trocar_de_teste();
            let r = (
                configuracao::presenca(Arquivo::Chave),
                configuracao::tem_estado_2(),
            );
            configuracao::devolver_de_teste(guardado);
            r
        })
    };
    let listada = Plano::de(&[("privado", None), ("privado/chave", Some(&b"00"[..]))]);
    if ver(listada)? != (Presenca::Listada, false) {
        return Err("a chave listada nao e listada");
    }
    let sem = Plano::de(&[("privado", None), ("privado/pessoas", Some(&b"x"[..]))]);
    if ver(sem)? != (Presenca::Ausente, false) {
        return Err("a chave que nao existe nao e ausente");
    }
    // O diretório acima no estado 2: a chave dentro dele não se listou, e
    // não é ausente — o leitor veria `NaoEncontrado`.
    let mut acima = Plano::de(&[("privado", None), ("privado/chave", Some(&b"00"[..]))]);
    acima.listagem = Some(("privado", 0, crate::vfs::Erro::NaoEncontrado));
    if ver(acima)? != (Presenca::Ilegivel, true) {
        return Err("a chave sob um diretorio ilegivel nao e ilegivel");
    }
    let mut raiz = Plano::de(&[("politica", Some(&b"papel x\n"[..]))]);
    raiz.listagem = Some(("", 0, crate::vfs::Erro::NaoEncontrado));
    if ver(raiz)? != (Presenca::Ilegivel, true) {
        return Err("a chave sob a raiz ilegivel nao e ilegivel");
    }
    // A do boot da suíte: a chave da imagem, listada, sem estado 2.
    if configuracao::presenca(Arquivo::Chave) != Presenca::Listada || configuracao::tem_estado_2() {
        return Err("a instantanea do boot nao tem a chave listada sem estado 2");
    }
    Ok(())
}
