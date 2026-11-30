//! Os casos `cota:` — a decisão COTA-SOMA (30 de novembro de 2026): a cota
//! de processos contada pela identidade, e não pela sessão; as vagas
//! reservadas aos fios do kernel; e a reserva delimitada dos serviços
//! essenciais do sistema — o servidor de janelas e o Terminal.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};

use super::{Resultado, esperar_ate, linhas_do_programa};

/// O retrato da tabela de fios para a medida: quantas vagas cada classe
/// ocupa, e os nomes dos fios do kernel.
struct Medida {
    vazias: usize,
    ociosos: usize,
    do_kernel: Vec<(&'static str, usize)>,
    processos: usize,
}

impl Medida {
    fn tirar() -> Self {
        let mut m = Medida {
            vazias: crate::fios::MAX_FIOS,
            ociosos: 0,
            do_kernel: Vec::new(),
            processos: 0,
        };
        crate::fios::com_inscricoes(|i| {
            m.vazias -= 1;
            if i.nome == "ocioso" {
                m.ociosos += 1;
            } else if i.nome == crate::fios::NOME_DO_PROCESSO {
                m.processos += 1;
            } else if let Some(par) = m.do_kernel.iter_mut().find(|(n, _)| *n == i.nome) {
                par.1 += 1;
            } else {
                m.do_kernel.push((i.nome, 1));
            }
        });
        m
    }

    fn kernel(&self) -> usize {
        self.do_kernel.iter().map(|(_, n)| n).sum()
    }

    fn registrar(&self, rotulo: &str) {
        let mut nomes = String::new();
        for (nome, n) in &self.do_kernel {
            if !nomes.is_empty() {
                nomes.push_str(", ");
            }
            nomes.push_str(&alloc::format!("{nome} x{n}"));
        }
        crate::log_info!(
            "teste",
            "cota: medida {}: nucleos {}, MAX_FIOS {}, vazias {}, ociosos {}, kernel {} [{}], \
             processos {}",
            rotulo,
            crate::nucleos::ligados(),
            crate::fios::MAX_FIOS,
            self.vazias,
            self.ociosos,
            self.kernel(),
            nomes,
            self.processos
        );
    }
}

/// A medida que dimensiona as reservas: o que a tabela de fios tem ocupado
/// no começo do caso — o boot da suíte e o que os casos anteriores deixaram
/// —, com o servidor de janelas no ar, e o pico da abertura de um Terminal
/// pela barra — a bifurcação dupla do servidor —, e depois dela. Só
/// registra e confere a coerência das contas: os números saem no log.
pub(super) fn cota_a_medida_das_vagas() -> Resultado {
    use protocolo::usuario::evento::{CANAL_DAS_JANELAS, CANAL_DO_TERMINAL, Evento, tipo};
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let inicio = Medida::tirar();
    inicio.registrar("inicio");
    let (do_fio, do_escalonador) = crate::fios::tamanhos_de_teste();
    crate::log_info!(
        "teste",
        "cota: medida da memoria: uma vaga da tabela tem {} bytes; o escalonador, {}; a pilha \
         de um fio, {} bytes",
        do_fio,
        do_escalonador,
        crate::fios::pilha::TAMANHO_DA_PILHA
    );
    let desde = crate::log::total_emitidos();
    let resultado = (|| -> Resultado {
        super::lancar_o_servidor_de_janelas_da_suite()?;
        esperar_ate(|| linhas_do_programa(desde, "janelas: pronto") >= 1, 600)
            .map_err(|_| "o servidor de janelas nao ficou pronto")?;
        let com_servidor = Medida::tirar();
        com_servidor.registrar("com o servidor de janelas");
        crate::barra::pressionar_terminal()?;
        let mut menor = com_servidor.vazias;
        let mut mais_processos = com_servidor.processos;
        esperar_ate(
            || {
                let m = Medida::tirar();
                menor = menor.min(m.vazias);
                mais_processos = mais_processos.max(m.processos);
                linhas_do_programa(desde, "terminal: pronto") >= 1
            },
            600,
        )
        .map_err(|_| "o terminal nao ficou pronto")?;
        let com_terminal = Medida::tirar();
        com_terminal.registrar("com o terminal");
        crate::log_info!(
            "teste",
            "cota: medida do pico da abertura do terminal: {} vazias no minimo ({} antes), \
             {} processos no maximo ({} antes)",
            menor,
            com_servidor.vazias,
            mais_processos,
            com_servidor.processos
        );
        if com_terminal.processos < com_servidor.processos + 1 {
            return Err("o terminal nao apareceu na tabela");
        }
        Ok(())
    })();
    let encerrar = Evento {
        tipo: tipo::ENCERRAR,
        ..Default::default()
    };
    let _ = crate::eventos::publicar(CANAL_DO_TERMINAL, encerrar);
    let _ = crate::eventos::publicar(CANAL_DAS_JANELAS, encerrar);
    let _ = esperar_ate(|| !crate::superficies::foco_ativo(), 200);
    crate::superficies::devolver_foco();
    let fim = super::esperar_sem_servidor_de_janelas();
    let _ = esperar_ate(|| Medida::tirar().vazias >= inicio.vazias, 600);
    Medida::tirar().registrar("fim");
    resultado?;
    fim
}

// ---------------------------------------------------------------------------
// As rolhas: fios do kernel que seguram vagas, para a tabela ficar com as
// vazias que o caso quer
// ---------------------------------------------------------------------------

/// Até que geração as rolhas já foram soltas.
static ROLHAS_SOLTAS: AtomicU64 = AtomicU64::new(0);
/// A última geração de rolhas dada.
static ROLHAS_DADAS: AtomicU64 = AtomicU64::new(0);

/// Uma rolha: segura a vaga até a geração dela ser solta, descansando.
extern "C" fn rolha(geracao: u64) -> ! {
    while ROLHAS_SOLTAS.load(SeqCst) < geracao {
        crate::fios::descansar_ate_a_interrupcao();
    }
    crate::fios::terminar()
}

/// Fios do kernel que enchem a tabela até sobrar o que o caso pede. Um fio
/// do kernel toma qualquer vaga, também as reservadas: as rolhas medem a
/// reserva sem passar por ela. Há duas espécies: as comuns
/// ([`Rolhas::ate_sobrarem`]) são fios do kernel como os do boot, fora da
/// conta da reserva do kernel; as por demanda ([`Rolhas::por_demanda`]) são
/// como a cerimônia, o fluxo e a sessão que chega, e a ocupam — as linhas dos
/// outros baixam por elas. Soltas ao sair de escopo; quem quer a tabela de
/// volta espera [`Rolhas::sairam`].
struct Rolhas {
    geracao: u64,
    ids: Vec<u64>,
}

impl Rolhas {
    fn novas() -> Self {
        Rolhas {
            geracao: ROLHAS_DADAS.fetch_add(1, SeqCst) + 1,
            ids: Vec::new(),
        }
    }

    /// Faz nascer `n` rolhas por demanda: fios do kernel que ocupam a reserva
    /// do kernel, como os da cerimônia, dos fluxos e do diagnóstico.
    fn por_demanda(&mut self, n: usize) -> Resultado {
        for _ in 0..n {
            let id = crate::fios::criar_por_demanda_como(
                "teste-rolha-demanda",
                rolha,
                self.geracao,
                crate::autorizacao::Autoridade::Sistema,
            )?;
            self.ids.push(id.numero());
        }
        Ok(())
    }

    /// Faz nascer rolhas até a tabela ficar com `vazias` vagas vazias.
    fn ate_sobrarem(&mut self, vazias: usize) -> Resultado {
        for _ in 0..crate::fios::MAX_FIOS {
            if crate::fios::vagas_livres_de_teste() <= vazias {
                break;
            }
            let id = crate::fios::criar("teste-rolha", rolha, self.geracao)?;
            self.ids.push(id.numero());
        }
        if crate::fios::vagas_livres_de_teste() != vazias {
            crate::log_error!(
                "teste",
                "cota: {} vazias, e o caso queria {}",
                crate::fios::vagas_livres_de_teste(),
                vazias
            );
            return Err("a tabela nao ficou com as vagas vazias que o caso pediu");
        }
        Ok(())
    }

    fn soltar(&self) {
        ROLHAS_SOLTAS.fetch_max(self.geracao, SeqCst);
    }

    /// Solta as rolhas e espera o coletor recolhê-las.
    fn sairam(&self) -> Resultado {
        self.soltar();
        esperar_ate(
            || {
                self.ids
                    .iter()
                    .all(|id| !crate::fios::na_tabela_de_teste(*id))
            },
            600,
        )
        .map_err(|_| "as rolhas nao sairam da tabela")
    }
}

impl Drop for Rolhas {
    fn drop(&mut self) {
        self.soltar();
    }
}

/// As vagas vazias abaixo das quais um processo comum não nasce.
const RESERVADAS: usize = crate::fios::RESERVA_DO_KERNEL + crate::fios::RESERVA_DOS_SERVICOS;

/// Um fio do kernel que sai assim que roda — o que a cerimônia de
/// pareamento e os fluxos fazem quando a máquina precisa deles.
extern "C" fn curto(_argumento: u64) -> ! {
    crate::fios::terminar()
}

/// Espera a tabela ficar sem fio do kernel por demanda — o que os casos
/// seguintes aritméticos de `cota:` supõem, com as linhas das reservas nos
/// números cheios — e devolve o erro se algum não sai: um fluxo ou uma
/// cerimônia de um caso anterior, que ficou até o prazo do aperto.
fn sem_fios_por_demanda() -> Resultado {
    super::sem_mortos_por_recolher();
    esperar_ate(|| crate::fios::vazias_e_por_demanda_de_teste().1 == 0, 1500)
        .map_err(|_| "a tabela comecou com um fio do kernel por demanda de outro caso")
}

fn encerravel() -> String {
    alloc::format!("{}/encerravel", crate::usuario::DIRETORIO_DOS_COMPILADOS)
}

/// Fecha o Terminal e o servidor de janelas do caso, e espera saírem.
fn fechar_as_janelas() -> Resultado {
    use protocolo::usuario::evento::{CANAL_DAS_JANELAS, CANAL_DO_TERMINAL, Evento, tipo};
    let encerrar = Evento {
        tipo: tipo::ENCERRAR,
        ..Default::default()
    };
    let _ = crate::eventos::publicar(CANAL_DO_TERMINAL, encerrar);
    let _ = crate::eventos::publicar(CANAL_DAS_JANELAS, encerrar);
    let _ = esperar_ate(|| !crate::superficies::foco_ativo(), 200);
    crate::superficies::devolver_foco();
    crate::teclado::esvaziar();
    super::esperar_sem_servidor_de_janelas()
}

/// O servidor de janelas do caso, no ar, com a imagem reconhecida como o
/// serviço essencial: o lançamento do kernel a guardou.
fn servidor_no_ar(desde: u64) -> Resultado {
    super::lancar_o_servidor_de_janelas_da_suite()?;
    esperar_ate(|| linhas_do_programa(desde, "janelas: pronto") >= 1, 600)
        .map_err(|_| "o servidor de janelas nao ficou pronto")?;
    if crate::fios::servico_essencial_de_teste(crate::fios::ServicoEssencial::Janelas).is_none() {
        return Err("o lancamento do kernel nao reconheceu o servidor de janelas");
    }
    Ok(())
}

/// Pede o Terminal pela barra e espera: `true` se ele abriu, `false` se o
/// servidor disse que não o lançou.
fn abrir_o_terminal(desde: u64) -> Result<bool, &'static str> {
    let prontos = linhas_do_programa(desde, "terminal: pronto");
    let falhas = super::linhas_que_comecam(desde, "janelas: o terminal nao foi lancado");
    crate::barra::pressionar_terminal()?;
    let mut abriu = false;
    esperar_ate(
        || {
            abriu = linhas_do_programa(desde, "terminal: pronto") > prontos;
            abriu
                || super::linhas_que_comecam(desde, "janelas: o terminal nao foi lancado") > falhas
        },
        600,
    )
    .map_err(|_| "o servidor de janelas nao lancou nem recusou o terminal")?;
    Ok(abriu)
}

/// Espera o Terminal sair, e o filho do meio da bifurcação dupla sair da
/// tabela, para a conta das vazias voltar ao que era.
fn fechar_o_terminal() -> Resultado {
    use protocolo::usuario::evento::{CANAL_DO_TERMINAL, Evento, tipo};
    let _ = crate::eventos::publicar(
        CANAL_DO_TERMINAL,
        Evento {
            tipo: tipo::ENCERRAR,
            ..Default::default()
        },
    );
    esperar_ate(|| crate::eventos::estado(CANAL_DO_TERMINAL).is_none(), 600)
        .map_err(|_| "o terminal nao saiu")?;
    super::sem_mortos_por_recolher();
    Ok(())
}

// ---------------------------------------------------------------------------
// cota: a identidade
// ---------------------------------------------------------------------------

/// A identidade em cuja cota um processo conta: a mesma chave em sessões
/// diferentes é uma identidade; chaves diferentes, duas; a mesma pessoa em
/// consoles diferentes, uma; pessoas diferentes, duas; o outro dispositivo,
/// pela relação, sem a época do boot dele; e o sistema e a serial, cada um
/// por si. A sessão de pessoa que acabou não se resolve, e conta por ela.
pub(super) fn cota_a_identidade_de_quem_conta() -> Resultado {
    use crate::autorizacao::Autoridade;
    use crate::fios::IdentidadeDaCota;
    let de = IdentidadeDaCota::de;
    let k = [0x51; 32];
    let outra = [0x52; 32];
    let agente = |sessao: u8, chave| Autoridade::Sessao {
        sessao,
        chave: Some(chave),
    };
    let resultado = (|| -> Resultado {
        if de(agente(1, k)) != de(agente(6, k)) || de(agente(1, k)) != IdentidadeDaCota::Agente(k) {
            return Err("a mesma chave em duas sessoes nao e uma identidade so");
        }
        if de(agente(1, k)) == de(agente(1, outra)) {
            return Err("duas chaves na mesma sessao sao uma identidade so");
        }
        let a = super::zumbis::operador(0, "pessoa-da-identidade");
        let b = super::zumbis::operador(1, "pessoa-da-identidade");
        let c = super::zumbis::operador(2, "outra-da-identidade");
        if de(a) != de(b) || !matches!(de(a), IdentidadeDaCota::Pessoa(_)) {
            return Err("a mesma pessoa em dois consoles nao e uma identidade so");
        }
        if de(a) == de(c) {
            return Err("duas pessoas sao uma identidade so");
        }
        let remoto = |epoca: u8| Autoridade::Remoto {
            dispositivo: [7; 32],
            relacao: [8; 16],
            epoca: [epoca; 8],
        };
        if de(remoto(1)) != de(remoto(2)) {
            return Err("o outro dispositivo ganhou uma identidade a cada boot dele");
        }
        let serial = Autoridade::Sessao {
            sessao: crate::agent::sessao::SERIAL,
            chave: None,
        };
        if de(Autoridade::Sistema) != IdentidadeDaCota::Autoridade(Autoridade::Sistema)
            || de(serial) != IdentidadeDaCota::Autoridade(serial)
            || de(serial) == de(Autoridade::NENHUMA)
        {
            return Err("o sistema e a serial nao contam cada um por si");
        }
        let Autoridade::Pessoa { sessao } = a else {
            return Err("a pessoa de teste nao e uma pessoa");
        };
        crate::pessoas::sair(sessao);
        if de(a) != IdentidadeDaCota::Autoridade(a) {
            return Err("a sessao que acabou ainda se resolveu numa pessoa");
        }
        Ok(())
    })();
    crate::pessoas::esquecer_registradas();
    resultado
}

// ---------------------------------------------------------------------------
// cota: a pessoa que entra muitas vezes, e a mesma chave em varias sessoes
// ---------------------------------------------------------------------------

/// A recusa da cota de `process.run`, a última gravada: `M de M`.
fn recusa_da_cota_do_run(cota: u32) -> bool {
    super::ultimo_com_metodo("process.run").is_some_and(|e| {
        e.codigo == politica::Codigo::DenyPolicy
            && e.detalhe.contains(&alloc::format!(
                "cota de processos do papel: {cota} de {cota}"
            ))
    })
}

/// A pessoa que entra muitas vezes divide uma cota: com a cota em 2, a
/// pessoa lança um processo no console 0 e outro no console 1 — duas
/// sessões, a mesma pessoa —, e o terceiro, de um terceiro login, é recusado
/// pela cota, e gravado. Ela sai da primeira sessão: o processo dela segue
/// na tabela e na cota da pessoa, e um login novo não ganha cota nova.
/// Outra pessoa, do mesmo papel, lança o dela. Com a cota por sessão — a de
/// antes da COTA-SOMA —, cada login lançava os dois da cota dele.
pub(super) fn cota_a_pessoa_que_entra_muitas_vezes_divide_uma_cota() -> Resultado {
    use super::zumbis::{operador, politica_com_a_cota};
    use crate::autorizacao::Autoridade;
    politica_com_a_cota(2)?;
    let resultado = (|| -> Resultado {
        let primeira = operador(0, "pessoa-dos-logins");
        let segunda = operador(1, "pessoa-dos-logins");
        let terceira = operador(2, "pessoa-dos-logins");
        let outra = operador(3, "outra-dos-logins");
        crate::usuario::lancar_como(Some(&encerravel()), primeira)?;
        crate::usuario::lancar_como(Some(&encerravel()), segunda)
            .map_err(|_| "o segundo login da pessoa nao lancou o segundo da cota")?;
        if crate::usuario::lancar_como(Some(&encerravel()), terceira)
            != Err(crate::fios::COTA_ESGOTADA)
        {
            return Err("o terceiro login da pessoa ganhou uma cota nova");
        }
        if !recusa_da_cota_do_run(2) {
            return Err("a recusa da cota da pessoa nao foi gravada");
        }
        if crate::fios::contas_da_cota_de_teste(terceira) != (2, 2) {
            return Err("a conta da cota da pessoa nao somou os logins");
        }
        let Autoridade::Pessoa { sessao } = primeira else {
            return Err("a pessoa de teste nao e uma pessoa");
        };
        crate::pessoas::sair(sessao);
        let quarta = operador(4, "pessoa-dos-logins");
        if crate::usuario::lancar_como(Some(&encerravel()), quarta)
            != Err(crate::fios::COTA_ESGOTADA)
        {
            return Err("o login depois da saida ganhou uma cota nova");
        }
        crate::usuario::lancar_como(Some(&encerravel()), outra)
            .map_err(|_| "a cota de uma pessoa recusou outra")?;
        crate::log_info!(
            "teste",
            "cota: a pessoa em 4 logins ocupa {} vagas da cota 2; a outra, {}",
            crate::fios::ocupadas_de_teste(quarta),
            crate::fios::ocupadas_de_teste(outra)
        );
        Ok(())
    })();
    super::encerrar_os_encerraveis();
    crate::autorizacao::carregar();
    crate::pessoas::esquecer_registradas();
    resultado
}

/// A semente da chave de agente destes casos, e a da outra.
const SEMENTE_DA_CHAVE: [u8; 32] = [0x5c; 32];
const SEMENTE_DA_OUTRA: [u8; 32] = [0x5d; 32];

/// A mesma chave em várias sessões divide uma cota — as portas do
/// `virtio-console` e as vagas do TCP: com a cota em 3, a chave lança o
/// `colhedor` pela sessão 1 e um `encerravel` pela 2; o colhedor bifurca um
/// filho — que herda a identidade do pai —, e o segundo `fork` ouve a cota;
/// pela sessão 5, a chave também ouve a cota. Outra chave, do mesmo papel,
/// lança o dela. Com a cota por sessão, a chave somava uma cota por sessão.
pub(super) fn cota_a_mesma_chave_em_varias_sessoes_divide_uma_cota() -> Resultado {
    use super::zumbis::{Bifurcou, Colhedor, politica_com_a_cota};
    use crate::autorizacao::Autoridade;
    let chave = sigilo::publica_de(&SEMENTE_DA_CHAVE);
    let outra = sigilo::publica_de(&SEMENTE_DA_OUTRA);
    crate::identidade::registrar_agente_de_teste(chave, "chave-das-sessoes", "operador");
    crate::identidade::registrar_agente_de_teste(outra, "outra-das-sessoes", "operador");
    politica_com_a_cota(3)?;
    let pela = |sessao: u8, chave| Autoridade::Sessao {
        sessao,
        chave: Some(chave),
    };
    let mut colhedor = None;
    let resultado = (|| -> Resultado {
        let c = Colhedor::lancar(pela(1, chave))?;
        colhedor = Some(c.fio);
        crate::usuario::lancar_como(Some(&encerravel()), pela(2, chave))
            .map_err(|_| "a segunda sessao da chave nao lancou o segundo da cota")?;
        let Bifurcou::Filho(_) = c.bifurcar()? else {
            return Err("o colhedor da chave nao bifurcou o terceiro da cota");
        };
        if c.bifurcar()? != Bifurcou::Erro(protocolo::usuario::erro::NEGADO) {
            return Err("o filho bifurcado nao contou na cota da chave");
        }
        if crate::usuario::lancar_como(Some(&encerravel()), pela(5, chave))
            != Err(crate::fios::COTA_ESGOTADA)
        {
            return Err("a chave numa sessao nova ganhou uma cota nova");
        }
        if crate::fios::contas_da_cota_de_teste(pela(7, chave)) != (3, 3) {
            return Err("a conta da cota da chave nao somou as sessoes");
        }
        crate::usuario::lancar_como(Some(&encerravel()), pela(3, outra))
            .map_err(|_| "a cota de uma chave recusou outra")?;
        Ok(())
    })();
    super::zumbis::limpar(colhedor);
    for k in [chave, outra] {
        let _ = crate::identidade::revogar(&k);
    }
    crate::identidade::esquecer_lapides_de_teste();
    resultado
}

// ---------------------------------------------------------------------------
// cota: a reserva
// ---------------------------------------------------------------------------

/// Vários titulares enchem a tabela, cada um dentro da cota, e a reserva
/// segura o resto. O caso leva a tabela a `RESERVADAS + 4` vazias com
/// rolhas — o que os serviços e outros titulares ocupariam —, e duas
/// pessoas de cota 2 tomam as quatro vagas de todos, com o `encerravel`,
/// que tem quatro canais. Daí:
///
/// - a terceira pessoa, dentro da cota, não lança: só restam as reservadas;
/// - um processo comum do sistema — o `colhedor` lançado como o sistema —
///   não bifurca;
/// - um fio do kernel nasce — a cerimônia, os fluxos;
/// - o Terminal abre pela barra — a bifurcação dupla do servidor de
///   janelas, com a reserva dos serviços;
/// - a pessoa entra num console, com a senha;
/// - o sistema encerra os dois processos de uma das pessoas
///   (`process.terminate`), e a vaga volta: a terceira lança;
/// - e o `system.reboot` é aceito e chega ao fim.
pub(super) fn cota_varios_titulares_enchem_a_tabela_e_o_sistema_segue() -> Resultado {
    use super::zumbis::{Bifurcou, Colhedor, operador, politica_com_a_cota};
    use crate::autorizacao::Autoridade;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    politica_com_a_cota(2)?;
    let desde = crate::log::total_emitidos();
    let mut colhedor = None;
    let mut rolhas = Rolhas::novas();
    let resultado = (|| -> Resultado {
        servidor_no_ar(desde)?;
        let c = Colhedor::lancar(Autoridade::Sistema)?;
        colhedor = Some(c.fio);
        let titulares = [
            operador(0, "titular-a"),
            operador(1, "titular-b"),
            operador(2, "titular-c"),
        ];
        sem_fios_por_demanda()?;
        rolhas.ate_sobrarem(RESERVADAS + 4)?;
        let mut de_a = Vec::new();
        for (i, t) in titulares[..2].iter().enumerate() {
            for _ in 0..2 {
                let fio = crate::usuario::lancar_como(Some(&encerravel()), *t)
                    .map_err(|_| "um titular dentro da cota nao lancou com vaga de todos")?;
                if i == 0 {
                    de_a.push(fio);
                }
            }
        }
        if crate::fios::vagas_livres_de_teste() != RESERVADAS {
            crate::log_error!(
                "teste",
                "cota: {} vazias depois dos titulares",
                crate::fios::vagas_livres_de_teste()
            );
            return Err("os titulares nao tomaram as vagas de todos");
        }
        let terceira = crate::usuario::lancar_como(Some(&encerravel()), titulares[2]);
        let do_sistema = c.bifurcar()?;
        let do_kernel = crate::fios::criar("teste-cerimonia", curto, 0);
        crate::log_info!(
            "teste",
            "cota: {} vazias, {} reservadas; a terceira pessoa {:?}; o comum do sistema {:?}; \
             o fio do kernel {:?}",
            crate::fios::vagas_livres_de_teste(),
            RESERVADAS,
            terceira,
            do_sistema,
            do_kernel.map(|id| id.numero())
        );
        if terceira != Err(crate::fios::SO_AS_RESERVADAS) {
            return Err("a terceira pessoa nao ouviu que so restam as reservadas");
        }
        if do_sistema != Bifurcou::Erro(protocolo::usuario::erro::SEM_VAGA_DE_FIO) {
            return Err("um processo comum do sistema tomou a reserva");
        }
        let cerimonia = do_kernel.map_err(|_| "um fio do kernel nao nasceu na reserva")?;
        esperar_ate(|| !crate::fios::na_tabela_de_teste(cerimonia.numero()), 600)
            .map_err(|_| "o fio do kernel nao saiu da tabela")?;
        if !abrir_o_terminal(desde)? {
            return Err("o terminal nao abriu com a tabela cheia de titulares");
        }
        // O login de verdade, com a senha, num console: corre na tarefa do
        // console, e não pede vaga.
        const SENHA: &[u8] = b"senha da tabela cheia";
        crate::pessoas::registrar_de_teste("pessoa-da-tabela-cheia", "operador", SENHA);
        crate::pessoas::autenticar(
            crate::pessoas::Console::Terminal(9),
            "pessoa-da-tabela-cheia",
            SENHA,
        )
        .map_err(|_| "o login nao entrou com a tabela cheia")?;
        // A recuperação: o sistema encerra os processos da primeira pessoa,
        // e a vaga volta.
        for &fio in &de_a {
            let r = super::fs_pedir(
                super::sistema_aqui(),
                "process.terminate",
                &alloc::format!(r#"{{"process":{fio}}}"#),
            );
            if super::fs_texto(&r, "state").as_deref() != Some("terminating") {
                crate::log_error!("teste", "{}", r);
                return Err("o process.terminate nao agiu com a tabela cheia");
            }
        }
        esperar_ate(
            || de_a.iter().all(|f| !crate::fios::na_tabela_de_teste(*f)),
            600,
        )
        .map_err(|_| "os processos encerrados nao sairam da tabela")?;
        super::sem_mortos_por_recolher();
        crate::usuario::lancar_como(Some(&encerravel()), titulares[2])
            .map_err(|_| "a vaga nao voltou depois do process.terminate")?;
        let segura = crate::energia::Segura::de_teste();
        let r = super::fs_pedir(super::sistema_aqui(), "system.reboot", "{}");
        let aceito = super::fs_numero(&r, "record").is_some();
        drop(segura);
        let entregue = if aceito {
            super::energia_entregue()
        } else {
            None
        };
        if !aceito || entregue != Some(crate::energia::Acao::Reiniciar) {
            crate::log_error!("teste", "{}", r);
            return Err("o system.reboot nao foi aceito e entregue com a tabela cheia");
        }
        Ok(())
    })();
    let janelas = fechar_as_janelas();
    let soltas = rolhas.sairam();
    super::zumbis::limpar(colhedor);
    resultado?;
    janelas?;
    soltas
}

/// A reserva dos serviços é só deles, e é delimitada. Com a tabela em
/// `RESERVADAS` vazias:
///
/// - um processo comum do sistema — o `colhedor` lançado como o sistema —
///   não bifurca, e o sistema não lança o `ola`;
/// - o servidor de janelas com outro resumo guardado — o mesmo nome, outra
///   imagem — não é o serviço, e o Terminal não abre;
/// - com o resumo da imagem que o kernel carregou, abre.
///
/// E com a tabela em `RESERVA_DO_KERNEL` vazias — a reserva dos serviços
/// gasta —, o Terminal não abre, e um fio do kernel nasce: o serviço não
/// toma a reserva do kernel. As rolhas são fios do kernel que não nasceram
/// por demanda — como os do boot —, e não baixam as linhas: as seis do
/// kernel estão inteiras, e o caso prova que o serviço não as toma. Com
/// fios por demanda na tabela, as linhas baixam por eles: ver os casos
/// seguintes, `cota: com fios do kernel por demanda…`.
pub(super) fn cota_a_reserva_dos_servicos_e_so_deles_e_delimitada() -> Resultado {
    use super::zumbis::{Bifurcou, Colhedor};
    use crate::autorizacao::Autoridade;
    use crate::fios::ServicoEssencial;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let desde = crate::log::total_emitidos();
    let mut colhedor = None;
    let mut rolhas = Rolhas::novas();
    let mut guardado = None;
    let resultado = (|| -> Resultado {
        servidor_no_ar(desde)?;
        guardado = crate::fios::servico_essencial_de_teste(ServicoEssencial::Janelas);
        let c = Colhedor::lancar(Autoridade::Sistema)?;
        colhedor = Some(c.fio);
        sem_fios_por_demanda()?;
        rolhas.ate_sobrarem(RESERVADAS)?;
        if c.bifurcar()? != Bifurcou::Erro(protocolo::usuario::erro::SEM_VAGA_DE_FIO) {
            return Err("um processo comum do sistema tomou a reserva dos servicos");
        }
        let ola = alloc::format!("{}/ola", crate::usuario::DIRETORIO_DOS_COMPILADOS);
        if crate::usuario::lancar_como_sistema(Some(&ola)) != Err(crate::fios::SO_AS_RESERVADAS) {
            return Err("o sistema lancou um processo comum na reserva dos servicos");
        }
        let resumo = guardado.ok_or("o servidor de janelas nao foi reconhecido")?;
        let mut outro = resumo;
        outro[0] ^= 0xff;
        crate::fios::reconhecer_servico_essencial(ServicoEssencial::Janelas, outro);
        let com_outro = abrir_o_terminal(desde);
        crate::fios::reconhecer_servico_essencial(ServicoEssencial::Janelas, resumo);
        if com_outro? {
            return Err("o servidor com outra imagem tomou a reserva dos servicos");
        }
        if !abrir_o_terminal(desde)? {
            return Err("o terminal nao abriu com a reserva dos servicos livre");
        }
        let com_terminal = crate::fios::vagas_livres_de_teste();
        fechar_o_terminal()?;
        rolhas.ate_sobrarem(crate::fios::RESERVA_DO_KERNEL)?;
        let gasta = abrir_o_terminal(desde)?;
        let do_kernel = crate::fios::criar("teste-cerimonia", curto, 0);
        crate::log_info!(
            "teste",
            "cota: com o terminal, {} vazias de {} reservadas; com a reserva dos servicos \
             gasta, o terminal abriu? {}; o fio do kernel {:?}",
            com_terminal,
            RESERVADAS,
            gasta,
            do_kernel.map(|id| id.numero())
        );
        if gasta {
            return Err("o servico essencial tomou a reserva do kernel");
        }
        do_kernel.map_err(|_| "um fio do kernel nao nasceu na reserva do kernel")?;
        Ok(())
    })();
    if let Some(resumo) = guardado {
        crate::fios::reconhecer_servico_essencial(ServicoEssencial::Janelas, resumo);
    }
    let janelas = fechar_as_janelas();
    let soltas = rolhas.sairam();
    super::zumbis::limpar(colhedor);
    resultado?;
    janelas?;
    soltas
}

// ---------------------------------------------------------------------------
// cota: os nascimentos de todos os nucleos ao mesmo tempo
// ---------------------------------------------------------------------------

/// Quantas vagas comuns o caso da concorrência deixa: as que os lançadores
/// disputam.
const FOLGA: usize = 3;
/// A cota do caso da concorrência, na fase da identidade.
const COTA_DA_CORRIDA: u32 = 3;
/// Quantas vezes cada lançador tenta, por rodada.
const TENTATIVAS: usize = 4;

static RODADA: AtomicUsize = AtomicUsize::new(0);
static PARAR: AtomicBool = AtomicBool::new(false);
static VIVOS: AtomicUsize = AtomicUsize::new(0);
static LANCADOS: AtomicUsize = AtomicUsize::new(0);
static PELA_COTA: AtomicUsize = AtomicUsize::new(0);
static PELA_RESERVA: AtomicUsize = AtomicUsize::new(0);
static OUTRAS: AtomicUsize = AtomicUsize::new(0);
static MENOR: AtomicUsize = AtomicUsize::new(usize::MAX);
static QUEM: crate::trava::Mutex<
    [Option<crate::autorizacao::Autoridade>; crate::fios::MAX_NUCLEOS],
> = crate::trava::Mutex::new([None; crate::fios::MAX_NUCLEOS]);

/// Um lançador, preso a um núcleo: a cada rodada, tenta lançar o
/// `encerravel` com a autoridade da vaga `indice` de [`QUEM`], as tentativas
/// juntas, sem esperar.
extern "C" fn lancador(indice: u64) -> ! {
    let caminho = encerravel();
    let mut vista = RODADA.load(SeqCst);
    while !PARAR.load(SeqCst) {
        let rodada = RODADA.load(SeqCst);
        if rodada == vista {
            crate::fios::ceder();
            continue;
        }
        vista = rodada;
        let Some(a) = crate::arch::sem_interrupcoes(|| QUEM.lock()[indice as usize]) else {
            continue;
        };
        for _ in 0..TENTATIVAS {
            match crate::usuario::lancar_como(Some(&caminho), a) {
                Ok(_) => LANCADOS.fetch_add(1, SeqCst),
                Err(crate::fios::COTA_ESGOTADA) => PELA_COTA.fetch_add(1, SeqCst),
                Err(crate::fios::SO_AS_RESERVADAS) => PELA_RESERVA.fetch_add(1, SeqCst),
                Err(_) => OUTRAS.fetch_add(1, SeqCst),
            };
            MENOR.fetch_min(crate::fios::vagas_livres_de_teste(), SeqCst);
        }
    }
    VIVOS.fetch_sub(1, SeqCst);
    crate::fios::terminar()
}

/// Uma rodada: zera as contas, abre, e espera os lançadores tentarem tudo.
fn rodada(lancadores: usize) -> Resultado {
    for c in [&LANCADOS, &PELA_COTA, &PELA_RESERVA, &OUTRAS] {
        c.store(0, SeqCst);
    }
    MENOR.store(usize::MAX, SeqCst);
    RODADA.fetch_add(1, SeqCst);
    let total = lancadores * TENTATIVAS;
    super::esperar_cedendo(
        || {
            LANCADOS.load(SeqCst)
                + PELA_COTA.load(SeqCst)
                + PELA_RESERVA.load(SeqCst)
                + OUTRAS.load(SeqCst)
                >= total
        },
        1200,
    )
    .map_err(|_| "os lancadores nao terminaram a rodada")
}

/// Os nascimentos de todos os núcleos ao mesmo tempo, perto do limite. Um
/// lançador por núcleo ligado, preso nele, e as tentativas de uma rodada
/// juntas:
///
/// - **a reserva**: cada lançador com a sua pessoa, a tabela com
///   `RESERVADAS + FOLGA` vazias; nascem exatamente `FOLGA`, as outras
///   tentativas ouvem que só restam as reservadas, e a tabela fica com as
///   reservadas vazias — nem um a mais;
/// - **a identidade**: os lançadores com a mesma pessoa, cada um com uma
///   sessão dela, e a cota em `COTA_DA_CORRIDA`; nascem exatamente essa
///   cota, e as outras ouvem a cota.
///
/// A conta e a reserva são da mesma seção crítica que escolhe a vaga: o
/// núcleo que conta depois vê quem nasceu antes.
pub(super) fn cota_os_nascimentos_de_todos_os_nucleos_nao_passam_da_reserva_nem_da_cota()
-> Resultado {
    use super::zumbis::{operador, politica_com_a_cota};
    let nucleos: Vec<usize> = core::iter::once(0)
        .chain(super::nucleos_secundarios())
        .collect();
    PARAR.store(false, SeqCst);
    VIVOS.store(0, SeqCst);
    let mut rolhas = Rolhas::novas();
    let resultado = (|| -> Resultado {
        crate::arch::sem_interrupcoes(|| {
            let mut q = QUEM.lock();
            for (i, _) in nucleos.iter().enumerate() {
                q[i] = Some(operador(
                    10 + i as u16,
                    &alloc::format!("pessoa-da-corrida-{i}"),
                ));
            }
        });
        for (i, &n) in nucleos.iter().enumerate() {
            VIVOS.fetch_add(1, SeqCst);
            crate::fios::criar_no_nucleo("teste-lancador", lancador, i as u64, n)?;
        }
        sem_fios_por_demanda()?;
        rolhas.ate_sobrarem(RESERVADAS + FOLGA)?;
        rodada(nucleos.len())?;
        let (lancados, pela_reserva, outras, menor) = (
            LANCADOS.load(SeqCst),
            PELA_RESERVA.load(SeqCst),
            OUTRAS.load(SeqCst),
            MENOR.load(SeqCst),
        );
        let vazias = crate::fios::vagas_livres_de_teste();
        crate::log_info!(
            "teste",
            "cota: {} nucleos, {} vazias de folga sobre {} reservadas: {} nasceram, {} pela \
             reserva, {} por outro motivo; a menor vista {}, e ficaram {}",
            nucleos.len(),
            FOLGA,
            RESERVADAS,
            lancados,
            pela_reserva,
            outras,
            menor,
            vazias
        );
        if lancados != FOLGA || outras != 0 || menor < RESERVADAS || vazias != RESERVADAS {
            return Err("os nascimentos ao mesmo tempo passaram da reserva, ou nao a encheram");
        }
        if pela_reserva == 0 {
            return Err("nenhuma tentativa ouviu a reserva: a rodada nao disputou nada");
        }
        super::encerrar_os_encerraveis();
        rolhas.sairam()?;
        super::sem_mortos_por_recolher();

        // A identidade: a mesma pessoa, uma sessão por lançador.
        politica_com_a_cota(COTA_DA_CORRIDA)?;
        let mesma: Vec<_> = (0..nucleos.len())
            .map(|i| operador(30 + i as u16, "pessoa-de-todos-os-nucleos"))
            .collect();
        crate::arch::sem_interrupcoes(|| {
            let mut q = QUEM.lock();
            for (i, a) in mesma.iter().enumerate() {
                q[i] = Some(*a);
            }
        });
        rodada(nucleos.len())?;
        let (lancados, pela_cota, outras) = (
            LANCADOS.load(SeqCst),
            PELA_COTA.load(SeqCst),
            OUTRAS.load(SeqCst),
        );
        let contas = crate::fios::contas_da_cota_de_teste(mesma[0]);
        crate::log_info!(
            "teste",
            "cota: a mesma pessoa em {} sessoes, cota {}: {} nasceram, {} pela cota, {} por \
             outro motivo; a conta {:?}",
            nucleos.len(),
            COTA_DA_CORRIDA,
            lancados,
            pela_cota,
            outras,
            contas
        );
        let cota = COTA_DA_CORRIDA as usize;
        if lancados != cota || outras != 0 || contas != (cota, cota) {
            return Err("os nascimentos ao mesmo tempo passaram da cota da identidade");
        }
        if nucleos.len() * TENTATIVAS > cota && pela_cota == 0 {
            return Err("nenhuma tentativa ouviu a cota: a rodada nao disputou nada");
        }
        Ok(())
    })();
    PARAR.store(true, SeqCst);
    let _ = super::esperar_cedendo(|| VIVOS.load(SeqCst) == 0, 600);
    crate::arch::sem_interrupcoes(|| *QUEM.lock() = [None; crate::fios::MAX_NUCLEOS]);
    super::encerrar_os_encerraveis();
    let soltas = rolhas.sairam();
    crate::autorizacao::carregar();
    crate::pessoas::esquecer_registradas();
    resultado?;
    soltas
}

// ---------------------------------------------------------------------------
// cota: a sessao que acaba no meio do lancamento
// ---------------------------------------------------------------------------

/// A sessão que o gancho encerra, em bytes.
static SESSAO_DA_CORRIDA: AtomicU64 = AtomicU64::new(0);

/// O gancho de antes do nascimento: a pessoa sai.
fn sair_no_meio_do_lancamento() {
    let s = crate::pessoas::IdSessao(SESSAO_DA_CORRIDA.load(SeqCst).to_le_bytes());
    crate::pessoas::sair(s);
}

/// A sessão que acaba entre o gate e o nascimento: a identidade da cota,
/// resolvida no nascimento, já não acha a pessoa e cairia na conta vazia da
/// autoridade da sessão; a última palavra recusa, e nada nasce fora da
/// cota da pessoa.
pub(super) fn cota_a_sessao_que_acaba_no_meio_do_lancamento_nao_escapa() -> Resultado {
    use super::zumbis::{operador, politica_com_a_cota};
    use crate::autorizacao::{Autoridade, Chamador};
    politica_com_a_cota(1)?;
    let resultado = (|| -> Resultado {
        let s1 = crate::pessoas::sessao_de_teste(
            crate::pessoas::Console::Terminal(0),
            "pessoa-da-corrida",
            "operador",
        );
        SESSAO_DA_CORRIDA.store(u64::from_le_bytes(s1.0), SeqCst);
        crate::autorizacao::antes_do_nascimento_do_lancamento_de_teste(Some(
            sair_no_meio_do_lancamento,
        ));
        let r = super::fs_pedir(
            Chamador::Pessoa(s1),
            "user.run",
            &alloc::format!(r#"{{"path":"{}"}}"#, encerravel()),
        );
        crate::autorizacao::antes_do_nascimento_do_lancamento_de_teste(None);
        crate::log_info!(
            "teste",
            "cota: o lancamento da sessao que acabou no meio: {}",
            r
        );
        if super::fs_numero(&r, "thread_id").is_some() {
            return Err("nasceu um processo da sessao que acabou no meio do lancamento");
        }
        if crate::fios::contas_da_cota_de_teste(Autoridade::Pessoa { sessao: s1 }) != (0, 0) {
            return Err("a conta da sessao que acabou ficou com um processo");
        }
        let s2 = operador(1, "pessoa-da-corrida");
        crate::usuario::lancar_como(Some(&encerravel()), s2)
            .map_err(|_| "a pessoa perdeu a cota depois da corrida")?;
        Ok(())
    })();
    crate::autorizacao::antes_do_nascimento_do_lancamento_de_teste(None);
    super::encerrar_os_encerraveis();
    crate::autorizacao::carregar();
    crate::pessoas::esquecer_registradas();
    resultado
}

// ---------------------------------------------------------------------------
// cota: o terminal com sete vazias
// ---------------------------------------------------------------------------

/// Abrir o Terminal pela barra custa duas vagas da reserva dos serviços —
/// a bifurcação dupla do servidor de janelas. Com `RESERVA_DO_KERNEL + 1`
/// vazias e nenhum fio do kernel por demanda — as rolhas são fios do
/// kernel comuns, fora da conta —, o filho do servidor nasce e o neto não:
/// o Terminal não abre, e o servidor tem de dizê-lo, como diz do filho que
/// não nasce. Antes, o filho saía com zero e o servidor dizia `terminal
/// lancado`. A tabela chega a esse ponto sem os fios por demanda — com
/// Terminais já abertos, cada um com a vaga dele —; com eles, as linhas
/// baixam e o Terminal abre (`cota: com fios do kernel por demanda…`).
pub(super) fn cota_com_sete_vazias_o_servidor_diz_se_o_terminal_abriu() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let desde = crate::log::total_emitidos();
    let mut rolhas = Rolhas::novas();
    let resultado = (|| -> Resultado {
        servidor_no_ar(desde)?;
        sem_fios_por_demanda()?;
        rolhas.ate_sobrarem(crate::fios::RESERVA_DO_KERNEL + 1)?;
        let lancados = linhas_do_programa(desde, "janelas: terminal lancado");
        let prontos = linhas_do_programa(desde, "terminal: pronto");
        let falhas = super::linhas_que_comecam(desde, "janelas: o terminal nao foi lancado");
        crate::barra::pressionar_terminal()?;
        esperar_ate(
            || {
                linhas_do_programa(desde, "janelas: terminal lancado") > lancados
                    || super::linhas_que_comecam(desde, "janelas: o terminal nao foi lancado")
                        > falhas
            },
            600,
        )
        .map_err(|_| "o servidor de janelas nao disse se lancou o terminal")?;
        let disse = linhas_do_programa(desde, "janelas: terminal lancado") > lancados;
        if disse {
            let _ = esperar_ate(
                || linhas_do_programa(desde, "terminal: pronto") > prontos,
                300,
            );
        }
        let abriu = linhas_do_programa(desde, "terminal: pronto") > prontos;
        crate::log_info!(
            "teste",
            "cota: com {} vazias, o servidor disse que lancou? {}; o terminal abriu? {}",
            crate::fios::RESERVA_DO_KERNEL + 1,
            disse,
            abriu
        );
        if disse != abriu {
            return Err("o servidor disse que lancou o terminal, e o terminal nao abriu");
        }
        Ok(())
    })();
    let janelas = fechar_as_janelas();
    let soltas = rolhas.sairam();
    resultado?;
    janelas?;
    soltas
}

// ---------------------------------------------------------------------------
// cota: a imagem do servidor com a autoridade de uma pessoa
// ---------------------------------------------------------------------------

/// A imagem do servidor de janelas — o mesmo nome e o mesmo resumo, sem
/// editor — lançada por uma pessoa operadora, que pode lançar de
/// `/programas`: o servidor dela escuta o canal das janelas quando o do
/// sistema não está no ar, e bifurca pelo botão do Terminal. Com a tabela
/// em `RESERVADAS` vazias, o filho dela é comum: não toma a reserva dos
/// serviços, que é só do serviço com a autoridade do sistema.
///
/// Desde a DT-1 (a), o `escutar` é o `system.listen`, e a política padrão só
/// o dá ao sistema: o servidor da pessoa nem chega a escutar. O caso dá o
/// `system.listen` ao papel operador, na política dele, para o servidor
/// escutar — o que um dono poderia escrever —, e prova que, mesmo assim, a
/// reserva não é dele: a conferência da autoridade do sistema, no
/// reconhecimento do serviço, é a que segura.
pub(super) fn cota_a_imagem_do_servidor_com_a_autoridade_de_uma_pessoa_nao_toma_a_reserva()
-> Resultado {
    use super::zumbis::operador;
    use crate::fios::ServicoEssencial;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let desde = crate::log::total_emitidos();
    let mut rolhas = Rolhas::novas();
    let resultado = (|| -> Resultado {
        // O resumo da imagem guardado pelo lançamento do kernel, como no
        // boot; e o servidor do sistema fora do ar.
        servidor_no_ar(desde)?;
        fechar_as_janelas()?;
        if crate::fios::servico_essencial_de_teste(ServicoEssencial::Janelas).is_none() {
            return Err("o resumo do servidor nao ficou guardado");
        }
        let janelas = alloc::format!("{}/janelas", crate::usuario::DIRETORIO_DOS_COMPILADOS);
        let texto = politica::PADRAO.replace(
            "papel operador @observador ",
            "papel operador @observador system.listen ",
        );
        if texto == politica::PADRAO {
            return Err("a politica padrao nao tem a linha do papel operador");
        }
        let p = politica::Politica::ler(&texto).map_err(|_| "a politica do caso nao vale")?;
        crate::autorizacao::trocar_politica(p);
        let pessoa = operador(0, "pessoa-do-servidor");
        let antes = linhas_do_programa(desde, "janelas: pronto");
        crate::usuario::lancar_como(Some(&janelas), pessoa)
            .map_err(|_| "a pessoa nao lancou a imagem do servidor")?;
        esperar_ate(|| linhas_do_programa(desde, "janelas: pronto") > antes, 600)
            .map_err(|_| "o servidor da pessoa nao ficou pronto")?;
        super::sem_mortos_por_recolher();
        rolhas.ate_sobrarem(RESERVADAS)?;
        let lancados = linhas_do_programa(desde, "janelas: terminal lancado");
        let falhas = super::linhas_que_comecam(desde, "janelas: o terminal nao foi lancado");
        crate::barra::pressionar_terminal()?;
        esperar_ate(
            || {
                linhas_do_programa(desde, "janelas: terminal lancado") > lancados
                    || super::linhas_que_comecam(desde, "janelas: o terminal nao foi lancado")
                        > falhas
            },
            600,
        )
        .map_err(|_| "o servidor da pessoa nao disse se lancou o terminal")?;
        // O servidor diz `terminal lancado` só com o filho e o neto nascidos
        // — as duas bifurcações na reserva dos serviços.
        let lancou = linhas_do_programa(desde, "janelas: terminal lancado") > lancados;
        crate::log_info!(
            "teste",
            "cota: o servidor com a autoridade de uma pessoa, com {} vazias: lancou o terminal? {}",
            RESERVADAS,
            lancou
        );
        if lancou {
            return Err("a imagem do servidor com a autoridade de uma pessoa tomou a reserva");
        }
        Ok(())
    })();
    let janelas = fechar_as_janelas();
    let soltas = rolhas.sairam();
    crate::autorizacao::carregar();
    crate::pessoas::esquecer_registradas();
    resultado?;
    janelas?;
    soltas
}

// ---------------------------------------------------------------------------
// cota: as reservas separadas — os fios do kernel por demanda
// ---------------------------------------------------------------------------

/// As vazias em que um processo comum para, com `k` fios do kernel por
/// demanda na tabela: as seis do kernel que restam, mais as quatro dos
/// serviços, inteiras. Escrito aqui, à parte do código da reserva.
fn linha_dos_comuns(k: usize) -> usize {
    linha_dos_servicos(k) + crate::fios::RESERVA_DOS_SERVICOS
}

/// As vazias em que o filho de um serviço essencial para: as seis do kernel
/// que restam — seis menos os fios por demanda, até o teto de seis.
fn linha_dos_servicos(k: usize) -> usize {
    crate::fios::RESERVA_DO_KERNEL - k.min(crate::fios::RESERVA_DO_KERNEL)
}

/// Confere o retrato da tabela: as vazias e os fios por demanda.
fn tabela_com(vazias: usize, por_demanda: usize) -> Resultado {
    let visto = crate::fios::vazias_e_por_demanda_de_teste();
    if visto != (vazias, por_demanda) {
        crate::log_error!(
            "teste",
            "cota: a tabela tem {:?} (vazias, por demanda); o caso queria {:?}",
            visto,
            (vazias, por_demanda)
        );
        return Err("a tabela nao ficou como o caso pediu");
    }
    Ok(())
}

/// Os processos comuns, de três portas, recusados na tabela que está na
/// linha deles: o `ola` do sistema, o `encerravel` de uma pessoa, e a
/// bifurcação de um processo do sistema que não é serviço.
fn comuns_recusados(
    c: &super::zumbis::Colhedor,
    pessoa: crate::autorizacao::Autoridade,
) -> Resultado {
    use super::zumbis::Bifurcou;
    let ola = alloc::format!("{}/ola", crate::usuario::DIRETORIO_DOS_COMPILADOS);
    if crate::usuario::lancar_como_sistema(Some(&ola)) != Err(crate::fios::SO_AS_RESERVADAS) {
        return Err("o sistema lancou um processo comum na reserva dos servicos");
    }
    if crate::usuario::lancar_como(Some(&encerravel()), pessoa)
        != Err(crate::fios::SO_AS_RESERVADAS)
    {
        return Err("uma pessoa lancou um processo comum na reserva dos servicos");
    }
    if c.bifurcar()? != Bifurcou::Erro(protocolo::usuario::erro::SEM_VAGA_DE_FIO) {
        return Err("um processo comum do sistema bifurcou na reserva dos servicos");
    }
    Ok(())
}

/// Os fios do kernel por demanda gastam a reserva do kernel, e não a dos
/// serviços. Com `k` deles na tabela (um, três e seis), a tabela na linha
/// dos comuns — `10 - k` vazias:
///
/// - um comum nasce com uma vaga acima da linha, e na linha não: o do
///   sistema, o de uma pessoa e o filho de um processo do sistema que não
///   é serviço ouvem que só restam as reservadas;
/// - o Terminal ainda abre — a bifurcação dupla do servidor;
/// - com `6 - k` vazias, o que resta da reserva do kernel, o Terminal não
///   abre (com seis fios, uma vazia: o neto não cabe), e um fio do kernel
///   nasce.
pub(super) fn cota_com_fios_do_kernel_por_demanda_o_terminal_abre_na_linha_dos_comuns() -> Resultado
{
    use super::zumbis::{Colhedor, operador};
    use crate::autorizacao::Autoridade;
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let desde = crate::log::total_emitidos();
    let mut colhedor = None;
    let resultado = (|| -> Resultado {
        servidor_no_ar(desde)?;
        let c = Colhedor::lancar(Autoridade::Sistema)?;
        colhedor = Some(c.fio);
        let pessoa = operador(0, "pessoa-da-linha");
        for k in [1, 3, crate::fios::RESERVA_DO_KERNEL] {
            sem_fios_por_demanda()?;
            let mut rolhas = Rolhas::novas();
            let volta = (|| -> Resultado {
                let linha = linha_dos_comuns(k);
                rolhas.por_demanda(k)?;
                rolhas.ate_sobrarem(linha + 1)?;
                tabela_com(linha + 1, k)?;
                // Uma vaga acima da linha: o comum nasce.
                crate::usuario::lancar_como_sistema(Some(&encerravel()))
                    .map_err(|_| "um comum nao nasceu acima da linha dos comuns")?;
                tabela_com(linha, k)?;
                comuns_recusados(&c, pessoa)?;
                if !abrir_o_terminal(desde)? {
                    return Err("o terminal nao abriu na linha dos comuns, com fios por demanda");
                }
                fechar_o_terminal()?;
                super::encerrar_os_encerraveis();
                // O que resta da reserva do kernel: o serviço não a toma, e
                // o kernel sim.
                let resto = linha_dos_servicos(k).max(1);
                esperar_ate(|| crate::fios::vagas_livres_de_teste() > linha, 600)
                    .map_err(|_| "o comum e o terminal nao sairam da tabela")?;
                rolhas.ate_sobrarem(resto)?;
                let abriu = abrir_o_terminal(desde)?;
                // O filho do servidor, se nasceu, sai antes do fio do kernel.
                super::sem_mortos_por_recolher();
                let do_kernel = crate::fios::criar_por_demanda_como(
                    "teste-cerimonia",
                    curto,
                    0,
                    Autoridade::Sistema,
                );
                crate::log_info!(
                    "teste",
                    "cota: com {} fios por demanda, na linha dos comuns ({} vazias) o terminal \
                     abre; com {} vazias, abriu? {}; o fio do kernel {:?}",
                    k,
                    linha,
                    resto,
                    abriu,
                    do_kernel.map(|id| id.numero())
                );
                if abriu {
                    return Err("o servico essencial tomou o que resta da reserva do kernel");
                }
                do_kernel.map_err(|_| "um fio do kernel nao nasceu na reserva do kernel")?;
                Ok(())
            })();
            let soltas = rolhas.sairam();
            super::encerrar_os_encerraveis();
            volta?;
            soltas?;
        }
        Ok(())
    })();
    let janelas = fechar_as_janelas();
    super::zumbis::limpar(colhedor);
    crate::pessoas::esquecer_registradas();
    resultado?;
    janelas
}

/// Passando de seis fios do kernel por demanda, a reserva dos serviços cai
/// só pelo excedente. Com oito na tabela e cinco vazias, um comum nasce — a
/// linha dos comuns é a dos serviços, quatro, e não cai com o excedente —,
/// e na linha ele não nasce. O Terminal abre com as quatro vazias, e com
/// duas — o excedente de mais dois fios do kernel comeu duas vagas, e o
/// Terminal custa duas —; com uma, não.
pub(super) fn cota_com_mais_de_seis_fios_do_kernel_por_demanda_a_reserva_dos_servicos_cai_so_pelo_excedente()
-> Resultado {
    use super::zumbis::{Colhedor, operador};
    use crate::autorizacao::Autoridade;
    use crate::fios::{RESERVA_DO_KERNEL, RESERVA_DOS_SERVICOS};
    if crate::tela::tela_fisica().is_none() {
        return super::sem_framebuffer();
    }
    super::esperar_sem_servidor_de_janelas()?;
    let desde = crate::log::total_emitidos();
    let mut colhedor = None;
    let mut rolhas = Rolhas::novas();
    let resultado = (|| -> Resultado {
        servidor_no_ar(desde)?;
        let c = Colhedor::lancar(Autoridade::Sistema)?;
        colhedor = Some(c.fio);
        let pessoa = operador(0, "pessoa-do-excedente");
        sem_fios_por_demanda()?;
        let k = RESERVA_DO_KERNEL + 2;
        rolhas.por_demanda(k)?;
        rolhas.ate_sobrarem(RESERVA_DOS_SERVICOS + 1)?;
        tabela_com(RESERVA_DOS_SERVICOS + 1, k)?;
        crate::usuario::lancar_como_sistema(Some(&encerravel()))
            .map_err(|_| "um comum nao nasceu acima da linha, com mais de seis fios por demanda")?;
        tabela_com(RESERVA_DOS_SERVICOS, k)?;
        comuns_recusados(&c, pessoa)?;
        // As quatro dos serviços: o Terminal abre.
        if !abrir_o_terminal(desde)? {
            return Err("o terminal nao abriu com as quatro vagas dos servicos");
        }
        fechar_o_terminal()?;
        // O excedente come duas: restam duas, e o Terminal custa duas.
        rolhas.por_demanda(2)?;
        tabela_com(RESERVA_DOS_SERVICOS - 2, k + 2)?;
        comuns_recusados(&c, pessoa)?;
        let com_duas = abrir_o_terminal(desde)?;
        if !com_duas {
            return Err("o terminal nao abriu com as duas vagas que o excedente deixou");
        }
        fechar_o_terminal()?;
        // E mais uma: resta uma, e o neto não cabe.
        rolhas.por_demanda(1)?;
        tabela_com(RESERVA_DOS_SERVICOS - 3, k + 3)?;
        let com_uma = abrir_o_terminal(desde)?;
        crate::log_info!(
            "teste",
            "cota: com {} fios por demanda, o terminal abre com duas vazias? {}; com uma? {}",
            k + 2,
            com_duas,
            com_uma
        );
        if com_uma {
            return Err("o terminal abriu com uma vaga so");
        }
        Ok(())
    })();
    let janelas = fechar_as_janelas();
    let soltas = rolhas.sairam();
    super::encerrar_os_encerraveis();
    super::zumbis::limpar(colhedor);
    crate::pessoas::esquecer_registradas();
    resultado?;
    janelas?;
    soltas
}

/// Cada lugar que faz um fio do kernel nascer por demanda o faz como tal: a
/// sessão de fluxo que chega (o enlace) e o travamento de diagnóstico de um
/// núcleo. Sem o `por demanda` num deles, o fio gastaria a reserva dos
/// serviços antes da dele. Conta os nascimentos por demanda de cada um, e
/// espera a tabela voltar a não ter nenhum.
pub(super) fn cota_os_fios_por_demanda_do_enlace_e_do_diagnostico_contam() -> Resultado {
    sem_fios_por_demanda()?;
    let antes = crate::fios::nascidos_por_demanda_de_teste();
    crate::enlace::lancar_a_sessao_do_fluxo(u64::MAX)
        .map_err(|_| "a sessao de fluxo que chega nao nasceu")?;
    if crate::fios::nascidos_por_demanda_de_teste() != antes + 1 {
        return Err("a sessao de fluxo que chega nao nasceu como fio do kernel por demanda");
    }
    sem_fios_por_demanda()?;
    let Some(nucleo) = super::nucleos_secundarios().next() else {
        return Ok(());
    };
    let antes = crate::fios::nascidos_por_demanda_de_teste();
    crate::nucleos::travar(nucleo, 5_000)?;
    let nasceu = esperar_ate(
        || crate::fios::nascidos_por_demanda_de_teste() == antes + 1,
        600,
    );
    let ocupa = crate::fios::vazias_e_por_demanda_de_teste().1 == 1;
    crate::nucleos::soltar_travamento();
    let saiu = sem_fios_por_demanda();
    nasceu.map_err(|_| "o travamento de diagnostico nao nasceu como fio por demanda")?;
    if !ocupa {
        return Err("o fio do travamento nao esta na conta da reserva do kernel");
    }
    saiu
}

// ---------------------------------------------------------------------------
// cota: os nascimentos de todos os nucleos, com fios por demanda entrando e saindo
// ---------------------------------------------------------------------------

/// Liga e desliga o giro dos fios do kernel por demanda.
static GIRO: AtomicBool = AtomicBool::new(false);

/// Um giro, preso a um núcleo: enquanto o giro está ligado, faz nascer um
/// fio do kernel por demanda que sai na hora, e espera a tabela soltá-lo
/// antes do seguinte — no máximo um por giro vivo.
extern "C" fn giro(_argumento: u64) -> ! {
    while !PARAR.load(SeqCst) {
        if !GIRO.load(SeqCst) {
            crate::fios::ceder();
            continue;
        }
        if let Ok(id) = crate::fios::criar_por_demanda_como(
            "teste-giro",
            curto,
            0,
            crate::autorizacao::Autoridade::Sistema,
        ) {
            while crate::fios::na_tabela_de_teste(id.numero()) && !PARAR.load(SeqCst) {
                crate::fios::ceder();
            }
        } else {
            crate::fios::ceder();
        }
    }
    VIVOS.fetch_sub(1, SeqCst);
    crate::fios::terminar()
}

/// As rodadas do caso do giro.
const RODADAS_DO_GIRO: usize = 8;
/// Os fios por demanda parados do caso do giro; com os giros — um por
/// núcleo, quatro —, nunca passam do teto de seis.
const PARADOS: usize = 2;

/// Os nascimentos de todos os núcleos, com fios do kernel por demanda
/// nascendo e saindo ao mesmo tempo: dois parados na tabela, e um giro por
/// núcleo que faz nascer e sair outros — a conta dos fios por demanda
/// muda a cada rodada do escalonador. A tabela fica `FOLGA` vagas acima da
/// linha dos comuns, e cada rodada deixa nascer exatamente `FOLGA` — nem um
/// a mais, nem um a menos —, e a tabela parar na linha: as vazias e os fios
/// por demanda são contados na mesma seção crítica que escolhe a vaga, e um
/// fio do kernel que nasce ou sai noutro núcleo não abre uma brecha.
pub(super) fn cota_os_nascimentos_com_fios_por_demanda_entrando_e_saindo_respeitam_a_linha()
-> Resultado {
    use super::zumbis::operador;
    let nucleos: Vec<usize> = core::iter::once(0)
        .chain(super::nucleos_secundarios())
        .collect();
    PARAR.store(false, SeqCst);
    VIVOS.store(0, SeqCst);
    GIRO.store(false, SeqCst);
    let mut rolhas = Rolhas::novas();
    let resultado = (|| -> Resultado {
        crate::arch::sem_interrupcoes(|| {
            let mut q = QUEM.lock();
            for (i, _) in nucleos.iter().enumerate() {
                q[i] = Some(operador(
                    50 + i as u16,
                    &alloc::format!("pessoa-do-giro-{i}"),
                ));
            }
        });
        for (i, &n) in nucleos.iter().enumerate() {
            VIVOS.fetch_add(2, SeqCst);
            crate::fios::criar_no_nucleo("teste-lancador", lancador, i as u64, n)?;
            crate::fios::criar_no_nucleo("teste-giro-do-nucleo", giro, 0, n)?;
        }
        sem_fios_por_demanda()?;
        rolhas.por_demanda(PARADOS)?;
        let linha = linha_dos_comuns(PARADOS);
        rolhas.ate_sobrarem(linha + FOLGA)?;
        for volta in 0..RODADAS_DO_GIRO {
            tabela_com(linha + FOLGA, PARADOS)?;
            GIRO.store(true, SeqCst);
            // O giro esquenta antes de os lançadores tentarem.
            for _ in 0..3 {
                crate::fios::ceder();
            }
            let rodou = rodada(nucleos.len());
            GIRO.store(false, SeqCst);
            rodou?;
            esperar_ate(
                || crate::fios::vazias_e_por_demanda_de_teste().1 == PARADOS,
                1500,
            )
            .map_err(|_| "os fios do giro nao sairam da tabela")?;
            let (lancados, outras, pela_reserva) = (
                LANCADOS.load(SeqCst),
                OUTRAS.load(SeqCst),
                PELA_RESERVA.load(SeqCst),
            );
            crate::log_info!(
                "teste",
                "cota: giro, volta {}: {} nasceram de {} de folga, {} pela reserva, {} por \
                 outro motivo; a tabela {:?}",
                volta,
                lancados,
                FOLGA,
                pela_reserva,
                outras,
                crate::fios::vazias_e_por_demanda_de_teste()
            );
            if lancados != FOLGA || outras != 0 {
                return Err("os nascimentos com fios por demanda em giro passaram da linha");
            }
            // O nascimento recusado deixa o seu morto na vaga até o coletor
            // passar — e, no release da CI 573, o retrato o pegou ainda lá:
            // (7, 2), com as três da folga nascidas. Recolhidos os mortos, a
            // tabela tem de estar na linha: um nascido a mais fica, e reprova.
            super::sem_mortos_por_recolher();
            tabela_com(linha, PARADOS)?;
            super::encerrar_os_encerraveis();
            esperar_ate(
                || crate::fios::vazias_e_por_demanda_de_teste() == (linha + FOLGA, PARADOS),
                1500,
            )
            .map_err(|_| "os processos da rodada nao sairam da tabela")?;
        }
        Ok(())
    })();
    GIRO.store(false, SeqCst);
    PARAR.store(true, SeqCst);
    let _ = super::esperar_cedendo(|| VIVOS.load(SeqCst) == 0, 600);
    crate::arch::sem_interrupcoes(|| *QUEM.lock() = [None; crate::fios::MAX_NUCLEOS]);
    super::encerrar_os_encerraveis();
    let soltas = rolhas.sairam();
    crate::autorizacao::carregar();
    crate::pessoas::esquecer_registradas();
    resultado?;
    soltas
}
