//! Os casos do acolhedor do handoff — o incremento 3 do R15-HANDOFF
//! (`docs/HANDOFF.md`): HO02 a HO10, HO13 a HO17.
//!
//! A suíte faz o outro Duke — o `DeLa` dos fluxos entre dois Dukes — no papel
//! de A: abre um fluxo de `handoff.continuar` ao `acolhedor` daqui, pelo
//! enlace de verdade, manda a `OFERTA` e as mensagens que cada caso quer, e
//! lê o que o acolhedor responde. O acolhedor é o programa de verdade, da
//! imagem, lançado como a Pessoa; a pergunta é a janela dele, lida pela
//! árvore, e o clique da Pessoa é o do ponteiro.
//!
//! # O que estes casos não cobrem: o aceite
//!
//! A fonte do código do aceite em B espera a DH-4 \[C\], do dono: o
//! acolhedor de hoje **não aceita nunca**, e nenhuma porta da suíte o faz
//! aceitar — nem um aceite de teste, nem uma tecla que monte o código. Os
//! casos que só têm sentido com um aceite esperam a DH-4 e não estão aqui:
//! o HO01 (o caminho feliz), o HO04 na parte de que a `ACAO` não aceita —
//! aqui só a de que ela não recusa nem fecha, e o `ui.claim` que nega —, o
//! HO08 depois do `ACEITO`, o HO09 depois da pergunta, o HO11 (o retomado
//! que falha) e o HO12 (o filho: sem lançamento, não há filho a olhar).
//!
//! Tudo o que a pergunta sem resposta deixa para o lado seguro é conferido:
//! a recusa, o prazo, a mensagem ruim, a conexão que cai, a revogação — e
//! em cada um, **nada foi lançado**, olhado na auditoria.

use super::enlace::{VAGA, admin, relacionar};
use super::fluxo::Ponta;
use super::fluxo::par::{
    Chegada, DO_PAR, DeLa, NOME_DO_PAR, RELACAO, TETO, bia_relacionada, com_o_par, esperar_no_par,
    geracao,
};
use super::{
    NaMalha, Resultado, ditas_na_malha, dito_na_malha, encerrar_na_malha, fs_ok, fs_pedir,
    fs_texto, registros_depois, simulado_na_malha,
};
use crate::autorizacao::{Autoridade, Chamador};
use crate::fluxo::par::Mensagem;
use crate::pessoas::{Console, IdSessao};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use protocolo::handoff::{Atividade, Codigo, Continuar, Estado, Id, MAIOR_CORPO, Motivo, VERSAO};
use protocolo::quadro::Leitor;

/// O código com que o `acolhedor` sai no fim pedido.
const SAIDA: i64 = 105;

/// O código com que a `conversa` sai no fim pedido.
const SAIDA_DA_CONVERSA: i64 = 59;

/// A intenção do fluxo entre A e B.
const CONTINUAR: &str = "handoff.continuar";

/// O título da janela da pergunta.
const TITULO: &str = "Continuar aqui";

/// O id de um handoff dos casos: dezesseis bytes iguais.
fn id(n: u8) -> Id {
    Id([n; 16])
}

/// A `OFERTA` da conversa com o id `i`.
fn oferta(i: Id) -> Continuar {
    Continuar::Oferta {
        versao: VERSAO,
        id: i,
        atividade: Atividade::Conversa.numero(),
    }
}

// ---------------------------------------------------------------------------
// O acolhedor, e A fazendo o diálogo.
// ---------------------------------------------------------------------------

/// O `acolhedor` lançado como a Pessoa: os dois endpoints e o canal dele.
pub(super) struct Acolhedor {
    pub(super) p: NaMalha,
    pub(super) continuar: String,
    pub(super) retomar: String,
    pub(super) canal: String,
}

impl Acolhedor {
    /// Lança o `acolhedor` com `autoridade` e espera ele dizer que está de
    /// pé: `acolhedor: pronto <continuar> <retomar> <canal>`.
    pub(super) fn lancar(autoridade: Autoridade) -> Result<Acolhedor, &'static str> {
        let (p, resto) = NaMalha::lancar("acolhedor", autoridade, "acolhedor: pronto ")?;
        let mut partes = resto.split(' ');
        let continuar = partes.next().ok_or("o acolhedor nao disse o endpoint")?;
        let retomar = partes.next().ok_or("o acolhedor nao disse o 2o endpoint")?;
        let canal = partes.next().ok_or("o acolhedor nao disse o canal")?;
        Ok(Acolhedor {
            p,
            continuar: String::from(continuar),
            retomar: String::from(retomar),
            canal: String::from(canal),
        })
    }

    /// Pede o fim do programa e espera ele sair.
    pub(super) fn encerrar(&self) -> Resultado {
        encerrar_na_malha(&self.canal, SAIDA)
    }
}

/// A origem, A: o `DeLa` com o leitor dos quadros que o acolhedor manda.
struct DeA {
    la: DeLa,
    leitor: Leitor,
    /// O `fechar` que veio, se veio.
    fechou: Option<String>,
    /// O sentido do acolhedor acabou, ou o fluxo fechou.
    acabou: bool,
}

impl DeA {
    /// Um Duke de lá com o aperto feito, o fluxo de `handoff.continuar`
    /// aberto contra o endpoint do acolhedor — pela relação dos casos — e
    /// aceito por ele, pelo aviso.
    fn abrir(a: &Acolhedor, v: u8) -> Result<DeA, &'static str> {
        let mut la = DeA::aberto_sem_aceite(&a.continuar, v)?;
        la.la.aceito()?;
        Ok(la)
    }

    /// O aperto e o `abrir`, sem esperar o aceite.
    fn aberto_sem_aceite(endpoint: &str, v: u8) -> Result<DeA, &'static str> {
        // O limite de apertos por vaga (10 em 10 s) é do enlace, e não do
        // que estes casos conferem: cada fluxo começa com a conta zerada.
        crate::autorizacao::esquecer_apertos_do_enlace_de_teste();
        let mut la = DeLa::novo(v, geracao(), DO_PAR);
        la.apertar()?.map_err(|m| {
            crate::log_error!("teste", "{}", m);
            "o aperto do fluxo foi recusado"
        })?;
        la.abrir_em(RELACAO, endpoint, CONTINUAR)?;
        Ok(DeA {
            la,
            leitor: Leitor::novo(MAIOR_CORPO),
            fechou: None,
            acabou: false,
        })
    }

    /// Manda o corpo `corpo`, enquadrado.
    fn mandar_corpo(&mut self, corpo: &[u8]) -> Resultado {
        let q = protocolo::quadro::quadro(corpo).map_err(|_| "o corpo nao se enquadra")?;
        self.la.mandar(&Mensagem::Dados(&q))
    }

    /// Manda a mensagem `m`.
    fn mandar(&mut self, m: &Continuar) -> Resultado {
        let c = m.codificar().map_err(|_| "a mensagem nao se codifica")?;
        self.mandar_corpo(&c)
    }

    /// A próxima mensagem do acolhedor, ou `None` com o fluxo acabado.
    fn receber(&mut self) -> Result<Option<Continuar>, &'static str> {
        loop {
            match self.leitor.proximo() {
                Ok(Some(c)) => {
                    return Continuar::decodificar(&c)
                        .map(Some)
                        .map_err(|_| "o acolhedor mandou uma mensagem que nao se le");
                }
                Ok(None) => {}
                Err(_) => return Err("o acolhedor mandou um quadro acima do teto"),
            }
            if self.acabou {
                return Ok(None);
            }
            match self.la.proxima()? {
                None => self.acabou = true,
                Some(Chegada::Claro(c)) => match Mensagem::ler(&c) {
                    Some(Mensagem::Dados(d)) => self.leitor.juntar(d),
                    Some(Mensagem::Credito(_)) => {}
                    Some(Mensagem::Fim) => self.acabou = true,
                    Some(Mensagem::Fechar(m)) => {
                        self.fechou = Some(String::from(m));
                        self.acabou = true;
                    }
                    outra => {
                        crate::log_error!("teste", "{:?}", outra);
                        return Err("a sessao daqui mandou o que o fluxo nao leva");
                    }
                },
                Some(Chegada::Recusa(m)) => {
                    crate::log_error!("teste", "{}", m);
                    return Err("a sessao daqui recusou em claro");
                }
                Some(Chegada::Resposta(_)) => return Err("uma resposta de aperto fora de hora"),
            }
        }
    }

    /// O `RECUSADO` do id `i` com o motivo `m` é o que vem agora.
    fn recusado(&mut self, i: Id, m: Motivo) -> Resultado {
        match self.receber()? {
            Some(Continuar::Recusado { id: j, motivo }) if j == i && motivo == m => Ok(()),
            outra => {
                crate::log_error!("teste", "esperava recusado {:?}, veio {:?}", m, outra);
                Err("o acolhedor nao mandou o RECUSADO esperado")
            }
        }
    }

    /// O fluxo acaba sem mais nenhuma mensagem: o que sobra do sentido do
    /// acolhedor, e o fim da conexão. Devolve o `fechar` que veio.
    fn fim_sem_mais(&mut self) -> Result<Option<String>, &'static str> {
        if let Some(m) = self.receber()? {
            crate::log_error!("teste", "{:?}", m);
            return Err("o acolhedor mandou algo onde esperava-se o fim");
        }
        let f = self.la.esperar_o_fim()?;
        Ok(self.fechou.take().or(f))
    }

    /// O `CODIGO_ERRADO`, o `ESTADO`, o `DESISTO` e o resto dos tipos do
    /// protocolo chegam ao acolhedor como os corpos que são: um byte de tipo
    /// e os campos.
    fn mandar_sem_enquadrar(&mut self, bytes: &[u8]) -> Resultado {
        self.la.mandar(&Mensagem::Dados(bytes))
    }
}

// ---------------------------------------------------------------------------
// A janela da pergunta, pela árvore, e o ponteiro da Pessoa.
// ---------------------------------------------------------------------------

/// A camada da janela de título `titulo`, se ela está na tela.
pub(super) fn camada_de(titulo: &str) -> Option<u32> {
    let mut achada = None;
    crate::grafico::camadas(|c| {
        if achada.is_none()
            && c.nome == crate::superficies::NOME_DA_CAMADA
            && crate::superficies::com_descricao(c.id, |d| d.titulo == titulo) == Some(true)
        {
            achada = Some(c.id);
        }
    });
    achada
}

/// A camada da pergunta do acolhedor.
fn camada_da_pergunta() -> Option<u32> {
    camada_de(TITULO)
}

/// Espera a pergunta aparecer na tela, e devolve a camada.
fn esperar_a_pergunta() -> Result<u32, &'static str> {
    esperar_no_par(|| camada_da_pergunta().is_some(), TETO)
        .map_err(|_| "a pergunta do acolhedor nao apareceu na arvore")?;
    camada_da_pergunta().ok_or("a pergunta sumiu")
}

/// Espera a pergunta sair da tela.
fn esperar_sem_pergunta(erro: &'static str) -> Resultado {
    esperar_no_par(|| camada_da_pergunta().is_none(), TETO).map_err(|_| erro)
}

/// O valor do elemento `rotulo` da janela `camada`.
pub(super) fn valor_de(camada: u32, rotulo: &str) -> Option<String> {
    crate::superficies::com_descricao(camada, |d| {
        d.elementos
            .iter()
            .find(|e| e.rotulo == rotulo)
            .and_then(|e| e.valor.clone())
    })
    .flatten()
}

/// O que a pergunta mostra, conferido: a atividade da tabela, o nome que o
/// registro daqui dá a A, o campo do código vazio e as tentativas.
fn pergunta_confere(camada: u32, restantes: u8) -> Resultado {
    let esperado = [
        ("atividade", String::from("continuar a conversa")),
        ("de", format!("vinda de dispositivo:{NOME_DO_PAR}")),
        ("codigo", String::from("______")),
        ("tentativas", format!("tentativas: {restantes}")),
    ];
    for (rotulo, valor) in esperado {
        if valor_de(camada, rotulo).as_deref() != Some(valor.as_str()) {
            crate::log_error!("teste", "{}: {:?}", rotulo, valor_de(camada, rotulo));
            return Err("a pergunta do acolhedor nao mostra o que devia");
        }
    }
    Ok(())
}

/// A camada `camada` está na tela e visível? A janela nasce oculta, e a
/// descrição dela já existe antes do `mostrar` do programa.
pub(super) fn camada_visivel(camada: u32) -> bool {
    let mut visivel = false;
    crate::grafico::camadas(|c| {
        if c.id == camada && c.opacidade > 0 {
            visivel = true;
        }
    });
    visivel
}

/// O clique da Pessoa no centro do elemento `rotulo` da janela `camada`,
/// pelo ponteiro: o mesmo caminho do mouse, e não o da árvore.
///
/// A janela é achada pela descrição, que o programa publica antes de a
/// mostrar: o clique espera ela aparecer, como a Pessoa só clica no que vê,
/// e confere que o ponto do elemento cai nela, e não noutra. Sem isso, numa máquina
/// lenta, o clique caía fora de toda janela antes do `mostrar` (a CI 599,
/// a tela virtio-gpu do aarch64).
pub(super) fn clicar_no(camada: u32, rotulo: &str) -> Resultado {
    let tela = crate::tela::tela_fisica().ok_or("sem tela")?;
    esperar_no_par(|| camada_visivel(camada), TETO)
        .map_err(|_| "a janela nao apareceu na tela para o clique")?;
    let m = crate::superficies::com_descricao(camada, |d| {
        d.elementos
            .iter()
            .find(|e| e.rotulo == rotulo)
            .map(|e| e.moldura)
    })
    .flatten()
    .ok_or("o elemento nao esta na janela")?;
    let mut onde = None;
    crate::grafico::camadas(|c| {
        if c.id == camada {
            onde = Some((c.x, c.y));
        }
    });
    let (cx, cy) = onde.ok_or("a camada nao esta na tela")?;
    let x = (cx + (m.x + m.largura / 2) as i32).max(0) as u32;
    let y = (cy + (m.y + m.altura / 2) as i32).max(0) as u32;
    if crate::grafico::camada_em(x, y).map(|c| c.id) != Some(camada)
        || !crate::ponteiro::janela_recebe(x, y)
    {
        crate::log_error!("teste", "camada {} {} em {},{}", camada, rotulo, x, y);
        return Err("o ponto do elemento nao alcanca a janela");
    }
    crate::ponteiro::absoluto(x, y, tela.largura - 1, tela.altura - 1);
    crate::ponteiro::sincronizar();
    crate::ponteiro::botao(true);
    crate::ponteiro::botao(false);
    while crate::teclado::ler().is_some() {}
    Ok(())
}

/// Nada foi lançado depois de `antes`: nem bifurcação, nem troca de imagem,
/// nem `process.run` sobre um programa da tabela do acolhedor.
fn nada_lancado(antes: u64) -> Resultado {
    let r = registros_depois(antes, |e| {
        e.metodo == "process.fork"
            || e.metodo == "process.exec"
            || e.recurso.ends_with("/conversa")
            || e.recurso.ends_with("/formulario")
    });
    if r.is_empty() {
        return Ok(());
    }
    for (seq, e) in &r {
        crate::log_error!("teste", "{} {} {} {:?}", seq, e.metodo, e.recurso, e.codigo);
    }
    Err("o acolhedor lancou o que nao devia")
}

/// O que o acolhedor disse no log, depois de `desde`, com `prefixo`.
fn dito(desde: u64, prefixo: &str) -> Result<String, &'static str> {
    dito_na_malha(desde, prefixo)
}

/// A Pessoa dos casos: a autoridade dela, a sessão e o identificador.
struct Ela {
    autoridade: Autoridade,
    sessao: IdSessao,
    pessoa: sigilo::pessoas::IdPessoa,
}

impl Ela {
    /// O chamador que pede como a Pessoa, pela sessão dela.
    fn chamador(&self) -> Chamador {
        Chamador::Pessoa(self.sessao)
    }
}

/// Espera `ms` milissegundos do relógio da máquina, atendendo os pedidos dos
/// processos.
pub(super) fn esperar_ms(ms: u64) -> Resultado {
    let fim = crate::tempo::uptime_ms() + ms;
    let teto = u64::from(crate::tempo::frequencia_hz()) * (ms / 1000 + 2) * 3;
    esperar_no_par(|| crate::tempo::uptime_ms() >= fim, teto)
        .map_err(|_| "o relogio da maquina nao andou o que devia")
}

/// Roda `f` com o acolhedor da Pessoa de pé e o par relacionado; encerra o
/// acolhedor no fim, também quando `f` falha. `f` recebe o acolhedor, o
/// número do último registro da auditoria — o de antes de qualquer
/// lançamento dele — e a Pessoa.
fn com_o_acolhedor(f: impl FnOnce(&Acolhedor, u64, &Ela) -> Resultado) -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (autoridade, sessao, pessoa) = bia_relacionada("dispositivo")?;
        let ela = Ela {
            autoridade,
            sessao,
            pessoa,
        };
        let a = Acolhedor::lancar(ela.autoridade)?;
        let antes = crate::autorizacao::ultimo_registro();
        let r = f(&a, antes, &ela);
        let fim = a.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// HO02 — a Pessoa recusa
// ---------------------------------------------------------------------------

/// A Pessoa recusa a pergunta pelo ponteiro — o botão Recusar, e a caixa de
/// fechar da janela: cada uma manda o `RECUSADO` (a Pessoa), a pergunta
/// some, o fluxo fecha, e **nada é lançado**. A pergunta mostrou a atividade
/// da tabela, o nome que o registro daqui dá a A e o campo do código vazio.
/// A `OFERTA` sozinha não lança (a mutação M6 a faria lançar).
pub(super) fn handoff_a_pessoa_recusa() -> Resultado {
    com_o_acolhedor(|a, antes, _ela| {
        let desde = crate::log::total_emitidos();
        // O botão.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x11)))?;
        let camada = esperar_a_pergunta()?;
        pergunta_confere(camada, 3)?;
        let linha = dito(desde, "acolhedor: pergunta ")?;
        if linha != "11111111 conversa restam 3" {
            crate::log_error!("teste", "{}", linha);
            return Err("o log da pergunta nao diz o id, a atividade e as tentativas");
        }
        nada_lancado(antes)?;
        clicar_no(camada, "Recusar")?;
        de_a.recusado(id(0x11), Motivo::Pessoa)?;
        de_a.fim_sem_mais()?;
        esperar_sem_pergunta("a pergunta recusada continuou na tela")?;
        nada_lancado(antes)?;
        // A caixa de fechar.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x12)))?;
        let camada = esperar_a_pergunta()?;
        clicar_no(camada, "Fechar")?;
        de_a.recusado(id(0x12), Motivo::Pessoa)?;
        de_a.fim_sem_mais()?;
        esperar_sem_pergunta("a pergunta fechada continuou na tela")?;
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO03 — o prazo
// ---------------------------------------------------------------------------

/// A pergunta sem resposta vence em 60 s: o `RECUSADO` (prazo), e nada
/// lançado. Aos 30 s ela ainda está na tela — o prazo é dele, e não o de uma
/// outra coisa —, e o prazo vence **sozinho**: o acolhedor armou o
/// temporizador do processo (`time.wake`, a HO-D1) no prazo da pergunta, e o
/// kernel o acorda com o laço parado, sem outra mensagem de A, clique ou
/// tecla. O `RECUSADO` nunca chega antes dos 60 s — o mínimo é rigoroso —, e
/// chega bem antes dos 180 s do pior caso de antes do temporizador — o máximo
/// é folgado, pelo tempo do hospedeiro (a CI 637).
pub(super) fn handoff_o_prazo_da_pergunta() -> Resultado {
    com_o_acolhedor(|a, antes, _| {
        let mut de_a = DeA::abrir(a, VAGA)?;
        let t0 = crate::tempo::uptime_ms();
        de_a.mandar(&oferta(id(0x21)))?;
        let camada = esperar_a_pergunta()?;
        pergunta_confere(camada, 3)?;
        esperar_ms(30_000)?;
        if camada_da_pergunta() != Some(camada) {
            return Err("a pergunta sumiu antes do prazo");
        }
        // Nada acorda o acolhedor: o prazo vence com o temporizador. A
        // espera vai até perto do prazo, e o teto do par cobre o resto — a
        // leitura do par sozinha não espera os 30 s que faltam.
        let quase = (t0 + protocolo::handoff::PRAZO_DA_PERGUNTA)
            .saturating_sub(5_000)
            .saturating_sub(crate::tempo::uptime_ms());
        esperar_ms(quase)?;
        de_a.recusado(id(0x21), Motivo::Prazo)?;
        let decorrido = crate::tempo::uptime_ms().saturating_sub(t0);
        if decorrido < protocolo::handoff::PRAZO_DA_PERGUNTA {
            crate::log_error!("teste", "o prazo veio aos {} ms", decorrido);
            return Err("o RECUSADO do prazo chegou antes dos 60 s");
        }
        if decorrido > protocolo::handoff::PRAZO_DA_PERGUNTA + 90_000 {
            crate::log_error!("teste", "o prazo veio aos {} ms", decorrido);
            return Err("o RECUSADO do prazo demorou: o temporizador nao acordou o laco");
        }
        de_a.fim_sem_mais()?;
        esperar_sem_pergunta("a pergunta com o prazo vencido continuou na tela")?;
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO04 — o agente
// ---------------------------------------------------------------------------

/// O agente na janela do acolhedor: o `press`, o `confirm`, o `cancel` e o
/// `set_value` da árvore — em cada elemento da janela, a caixa de fechar
/// inclusive — não aceitam, **nem recusam, nem fecham**: a pergunta
/// continua, e o log do acolhedor não diz `recusei`; e o `ui.claim` só nega,
/// porque a janela não tem campo nenhum. (A parte de que a `ACAO` não aceita
/// espera o aceite — a DH-4.)
pub(super) fn handoff_o_agente_nao_decide_pela_pessoa() -> Resultado {
    use crate::ui::{Acao, Origem};
    com_o_acolhedor(|a, antes, ela| {
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x31)))?;
        let camada = esperar_a_pergunta()?;
        let desde = crate::log::total_emitidos();
        let elementos = crate::superficies::com_descricao(camada, |d| d.elementos.len())
            .ok_or("a pergunta nao tem descricao")?;
        let mut tentativas = 0;
        for i in 0..elementos {
            let Some(elemento) = crate::ui::id_do_elemento(camada, i) else {
                continue;
            };
            for (acao, valor) in [
                (Acao::Pressionar, None),
                (Acao::Confirmar, None),
                (Acao::Cancelar, None),
                (Acao::DefinirValor, Some("123456")),
            ] {
                // A árvore pode recusar o que a janela não declara; o que
                // ela entrega, o acolhedor ignora.
                let _ = crate::ui::agir(elemento, acao, valor, Origem::Agente(0));
                tentativas += 1;
            }
            // O `ui.claim`: a janela não tem campo, e o pedido só nega.
            let r = fs_pedir(
                ela.chamador(),
                "ui.claim",
                &format!(r#"{{"id":{elemento}}}"#),
            );
            if !r.contains(r#""ok":false"#) {
                crate::log_error!("teste", "{}", r);
                return Err("o ui.claim arrendou um elemento da janela do acolhedor");
            }
        }
        if tentativas == 0 {
            return Err("a pergunta nao tem elemento a acionar");
        }
        // Os eventos da árvore entram no canal do acolhedor antes de
        // qualquer coisa que A mande: dê tempo a ele de lê-los.
        esperar_ms(500)?;
        if camada_da_pergunta() != Some(camada) {
            return Err("uma acao da arvore fechou a pergunta do acolhedor");
        }
        pergunta_confere(camada, 3)?;
        // A não ouviu nada: o `DESISTO` seu é o que o acolhedor lê a
        // seguir, e a pergunta some sem `RECUSADO` — nada tinha sido
        // recusado, nem aceito.
        de_a.mandar(&Continuar::Desisto { id: id(0x31) })?;
        de_a.fim_sem_mais()?;
        esperar_sem_pergunta("o DESISTO nao tirou a pergunta")?;
        if !ditas_na_malha(desde, "acolhedor: recusei ").is_empty() {
            return Err("uma acao da arvore recusou pela Pessoa");
        }
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO05 — o replay e a CONSULTA
// ---------------------------------------------------------------------------

/// A mesma `OFERTA` numa sessão nova — o id já visto — é `RECUSADO`
/// (repetido), sem pergunta nem lançamento; a `CONSULTA` de um id que não
/// continuou, visto ou não, responde `DESCONHECIDO`. (A `CONSULTA` de
/// um id que continuou espera o aceite; a do id em curso não se alcança aqui:
/// o teto de um fluxo por relação recusa o segundo fluxo da relação com a
/// pergunta aberta — o caso da máquina pura, em `protocolo::handoff`.)
pub(super) fn handoff_o_replay_e_a_consulta() -> Resultado {
    com_o_acolhedor(|a, antes, _| {
        // O primeiro handoff, recusado pela Pessoa: o id fica na tabela.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x41)))?;
        let camada = esperar_a_pergunta()?;
        clicar_no(camada, "Recusar")?;
        de_a.recusado(id(0x41), Motivo::Pessoa)?;
        de_a.fim_sem_mais()?;
        esperar_sem_pergunta("a pergunta recusada continuou na tela")?;
        // O replay: a mesma `OFERTA`, numa sessão nova.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x41)))?;
        de_a.recusado(id(0x41), Motivo::Repetido)?;
        de_a.fim_sem_mais()?;
        if camada_da_pergunta().is_some() {
            return Err("o replay abriu uma pergunta");
        }
        // A `CONSULTA` do id visto e recusado, e a de um que nunca veio.
        for i in [id(0x41), id(0x4f)] {
            let mut c = DeA::abrir(a, VAGA)?;
            c.mandar(&Continuar::Consulta { id: i })?;
            match c.receber()? {
                Some(Continuar::Desconhecido { id: j }) if j == i => {}
                outra => {
                    crate::log_error!("teste", "{:?}", outra);
                    return Err("a CONSULTA de um id que nao continuou nao ouviu DESCONHECIDO");
                }
            }
            c.fim_sem_mais()?;
        }
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO06 — a duplicação no fluxo
// ---------------------------------------------------------------------------

/// A segunda `OFERTA` no mesmo fluxo acaba o fluxo: a pergunta some, sem
/// `RECUSADO`, e o acolhedor diz `protocolo` no log. O id foi lembrado: uma
/// `OFERTA` com ele, noutro fluxo, é `RECUSADO` (repetido).
pub(super) fn handoff_a_oferta_duplicada_acaba_o_fluxo() -> Resultado {
    com_o_acolhedor(|a, antes, _| {
        let desde = crate::log::total_emitidos();
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x51)))?;
        esperar_a_pergunta()?;
        de_a.mandar(&oferta(id(0x51)))?;
        de_a.fim_sem_mais()?;
        esperar_sem_pergunta("a OFERTA duplicada nao tirou a pergunta")?;
        dito(desde, "acolhedor: protocolo no fluxo ")?;
        let mut outra = DeA::abrir(a, VAGA)?;
        outra.mandar(&oferta(id(0x51)))?;
        outra.recusado(id(0x51), Motivo::Repetido)?;
        outra.fim_sem_mais()?;
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO07 — as mensagens ruins
// ---------------------------------------------------------------------------

/// Uma mensagem ruim, montada para o id da rodada.
type Ruim = fn(Id) -> Result<Vec<u8>, &'static str>;

/// O corpo de uma mensagem do protocolo, codificado.
fn corpo(m: &Continuar) -> Result<Vec<u8>, &'static str> {
    m.codificar().map_err(|_| "a mensagem nao se codifica")
}

/// Cada mensagem que não é do protocolo — ou não é da hora — acaba o fluxo
/// e nada é lançado:
///
/// - antes da `OFERTA`: o `ACEITO`, o `ESTADO`, o tipo desconhecido, o
///   tipo de outro domínio, o corpo vazio, o quadro acima do teto;
/// - depois da `OFERTA`, na pergunta: o `ESTADO` antes do `ACEITO`, o
///   `CODIGO_ERRADO`, o tipo desconhecido, o `ESTADO` acima do teto, o id
///   trocado;
/// - a versão, que B não fala: `RECUSADO` (versão), sem pergunta;
/// - a atividade fora da tabela: `RECUSADO` (atividade), sem pergunta — e
///   sem lançar nada: a atividade desconhecida não vira a conversa (M8).
pub(super) fn handoff_as_mensagens_ruins() -> Resultado {
    com_o_acolhedor(|a, antes, _| {
        let i = id(0x60);
        // Antes da `OFERTA`: o fluxo acaba, sem pergunta e sem resposta.
        let aceito = corpo(&Continuar::Aceito {
            id: i,
            codigo: Codigo::de_digitos(b"123456").ok_or("o codigo dos casos")?,
        })?;
        let estado = corpo(&Continuar::Estado {
            id: i,
            estado: Vec::new(),
        })?;
        let antes_da_oferta: [Vec<u8>; 5] = [
            aceito,
            estado,
            alloc::vec![99],
            alloc::vec![protocolo::handoff::tipo::PEDIR, 1],
            Vec::new(),
        ];
        for c in &antes_da_oferta {
            let mut de_a = DeA::abrir(a, VAGA)?;
            de_a.mandar_corpo(c)?;
            de_a.fim_sem_mais()?;
            if camada_da_pergunta().is_some() {
                return Err("uma mensagem antes da OFERTA abriu uma pergunta");
            }
        }
        // Um quadro que anuncia mais que o teto do corpo.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar_sem_enquadrar(&9000u32.to_le_bytes())?;
        de_a.fim_sem_mais()?;
        // A versão, e a atividade.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&Continuar::Oferta {
            versao: VERSAO + 1,
            id: id(0x62),
            atividade: 1,
        })?;
        de_a.recusado(id(0x62), Motivo::Versao)?;
        de_a.fim_sem_mais()?;
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&Continuar::Oferta {
            versao: VERSAO,
            id: id(0x63),
            atividade: 9,
        })?;
        de_a.recusado(id(0x63), Motivo::Atividade)?;
        de_a.fim_sem_mais()?;
        if camada_da_pergunta().is_some() {
            return Err("a versao ou a atividade recusadas abriram uma pergunta");
        }
        // Na pergunta, cada mensagem da hora errada: o fluxo acaba e a
        // pergunta some. Cada rodada tem o id dela — o acolhedor lembra os
        // que começaram um handoff.
        let ruins: [Ruim; 5] = [
            |i| {
                corpo(&Continuar::Estado {
                    id: i,
                    estado: Vec::new(),
                })
            },
            |i| {
                corpo(&Continuar::CodigoErrado {
                    id: i,
                    restantes: 2,
                })
            },
            |_| Ok(alloc::vec![99]),
            // Um `ESTADO` que anuncia mais que o teto: o corpo acaba no
            // comprimento, e o decodificador recusa antes de olhar os bytes.
            |i| {
                let mut grande = alloc::vec![protocolo::handoff::tipo::ESTADO];
                grande.extend_from_slice(&i.0);
                let n = protocolo::handoff::TETO_DO_ESTADO + 1;
                grande.extend_from_slice(&(n as u16).to_le_bytes());
                Ok(grande)
            },
            // Outro id no fluxo do handoff em curso.
            |_| corpo(&Continuar::Desisto { id: id(0x6f) }),
        ];
        for (k, ruim) in ruins.iter().enumerate() {
            let rodada = id(0x70 + k as u8);
            let desde = crate::log::total_emitidos();
            let mut de_a = DeA::abrir(a, VAGA)?;
            de_a.mandar(&oferta(rodada))?;
            esperar_a_pergunta()?;
            de_a.mandar_corpo(&ruim(rodada)?)?;
            de_a.fim_sem_mais()?;
            esperar_sem_pergunta("uma mensagem ruim nao tirou a pergunta")?;
            dito(desde, "acolhedor: protocolo no fluxo ")?;
        }
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO08 — a queda da conexão
// ---------------------------------------------------------------------------

/// A conexão cai antes do `ESTADO`: A fecha o fluxo, ou termina o sentido
/// dele, ou desiste (`DESISTO`) — a pergunta some e nada é lançado. O
/// acolhedor segue de pé: a `OFERTA` seguinte pergunta de novo.
pub(super) fn handoff_a_queda_antes_do_estado() -> Resultado {
    com_o_acolhedor(|a, antes, _| {
        // A fecha o fluxo.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x71)))?;
        esperar_a_pergunta()?;
        de_a.la.mandar(&Mensagem::Fechar("a conexao caiu"))?;
        esperar_sem_pergunta("o fechar de A nao tirou a pergunta")?;
        let _ = de_a.la.esperar_o_fim()?;
        // A termina o sentido dele.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x72)))?;
        esperar_a_pergunta()?;
        de_a.la.mandar(&Mensagem::Fim)?;
        esperar_sem_pergunta("o fim do sentido de A nao tirou a pergunta")?;
        let _ = de_a.la.esperar_o_fim()?;
        // A desiste.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x73)))?;
        esperar_a_pergunta()?;
        de_a.mandar(&Continuar::Desisto { id: id(0x73) })?;
        esperar_sem_pergunta("o DESISTO nao tirou a pergunta")?;
        de_a.fim_sem_mais()?;
        nada_lancado(antes)?;
        // De pé: a seguinte pergunta de novo.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x74)))?;
        let camada = esperar_a_pergunta()?;
        clicar_no(camada, "Recusar")?;
        de_a.recusado(id(0x74), Motivo::Pessoa)?;
        de_a.fim_sem_mais()?;
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO09 — a revogação concorrente, na pergunta
// ---------------------------------------------------------------------------

/// Cada revogação com a pergunta na tela acaba o fluxo na hora, com o motivo
/// de sempre, e a pergunta some, sem lançar: o dispositivo suspenso, a
/// relação revogada, a política que tirou a intenção do dispositivo e a
/// relação esquecida pela Pessoa. (As fases depois da pergunta esperam o
/// aceite.)
pub(super) fn handoff_a_revogacao_na_pergunta() -> Resultado {
    use politica::fluxo::motivo;
    com_o_acolhedor(|a, antes, ela| {
        // O dispositivo suspenso.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x81)))?;
        esperar_a_pergunta()?;
        admin("device.suspend", r#"{"device":"dispositivo:par"}"#, None)?;
        match de_a.la.esperar_o_fim()? {
            Some(m) if m == motivo::DISPOSITIVO_SUSPENSO => {}
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                return Err("a suspensao nao encerrou o fluxo com o motivo");
            }
        }
        esperar_sem_pergunta("a suspensao nao tirou a pergunta")?;
        crate::contencao::esquecer_de_teste();
        // A relação revogada.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x82)))?;
        esperar_a_pergunta()?;
        admin("device.revoke", r#"{"name":"par"}"#, None)?;
        match de_a.la.esperar_o_fim()? {
            Some(m) if m == motivo::DISPOSITIVO_REVOGADO => {}
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                return Err("a revogacao nao encerrou o fluxo com o motivo");
            }
        }
        esperar_sem_pergunta("a revogacao nao tirou a pergunta")?;
        crate::dispositivos::esquecer_de_teste();
        relacionar(ela.pessoa, NOME_DO_PAR, DO_PAR, "dispositivo", RELACAO)?;
        // A política sem `handoff.continuar` no dispositivo: o `dados` de A
        // decide de novo, e o fluxo acaba.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x83)))?;
        esperar_a_pergunta()?;
        let guardada = crate::autorizacao::com_politica(|p| p.clone());
        let texto = guardada.texto();
        let sem = texto.replace(
            "recurso dispositivo fabric.stream intencao:imagem.compartilhar intencao:pdf.anotar intencao:handoff.continuar",
            "recurso dispositivo fabric.stream intencao:imagem.compartilhar intencao:pdf.anotar",
        );
        if sem == texto {
            return Err("a troca da politica nao achou o trecho");
        }
        let nova = politica::Politica::ler(&sem).map_err(|_| "a politica sem a intencao")?;
        crate::autorizacao::restaurar_politica(nova);
        let mandou = de_a.mandar(&Continuar::Desisto { id: id(0x83) });
        let fim = de_a.la.esperar_o_fim();
        crate::autorizacao::restaurar_politica(guardada);
        mandou?;
        match fim? {
            Some(m) if m.starts_with("DENY_") => {}
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                return Err("a politica sem a intencao nao encerrou o fluxo com a recusa");
            }
        }
        esperar_sem_pergunta("a politica sem a intencao nao tirou a pergunta")?;
        // A relação esquecida pela Pessoa.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0x84)))?;
        esperar_a_pergunta()?;
        let r = fs_pedir(
            ela.chamador(),
            "device.forget",
            &format!(r#"{{"device":"dispositivo:{NOME_DO_PAR}"}}"#),
        );
        if !r.contains(r#""forgotten":true"#) {
            crate::log_error!("teste", "{}", r);
            return Err("device.forget nao passou");
        }
        match de_a.la.esperar_o_fim()? {
            Some(m) if m == motivo::RELACAO => {}
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                return Err("a relacao esquecida nao encerrou o fluxo com o motivo");
            }
        }
        esperar_sem_pergunta("o esquecimento nao tirou a pergunta")?;
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO10 — o de outro titular
// ---------------------------------------------------------------------------

/// Um `acolhedor` de outra Pessoa oferece `handoff.continuar` no mesmo
/// Duke: o fluxo de A, pela relação da Pessoa dele, não chega a ele — é a
/// mesma recusa de um endpoint que não existe (`DENY_RESOURCE`) —, e a
/// pergunta dela não abre. O da Pessoa da relação, ao lado, pergunta.
pub(super) fn handoff_o_acolhedor_de_outro_titular() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (bia, _, _) = bia_relacionada("dispositivo")?;
        let edu = crate::pessoas::sessao_de_teste(Console::Terminal(342), "edu", "operador");
        let dele = Acolhedor::lancar(Autoridade::Pessoa { sessao: edu })?;
        let dela = Acolhedor::lancar(bia)?;
        let r = (|| -> Resultado {
            let mut la = DeA::aberto_sem_aceite(&dele.continuar, VAGA)?;
            let (codigo, _) = la.la.recusado()?;
            if codigo != "DENY_RESOURCE" {
                crate::log_error!("teste", "{}", codigo);
                return Err("o endpoint de outra pessoa nao foi o mesmo que um que nao existe");
            }
            la.la.esperar_o_fim()?;
            if camada_da_pergunta().is_some() {
                return Err("o fluxo recusado abriu uma pergunta no acolhedor de outro titular");
            }
            // O acolhedor dela, o da relação, abre a pergunta.
            let mut de_a = DeA::abrir(&dela, VAGA)?;
            de_a.mandar(&oferta(id(0x91)))?;
            let camada = esperar_a_pergunta()?;
            clicar_no(camada, "Recusar")?;
            de_a.recusado(id(0x91), Motivo::Pessoa)?;
            de_a.fim_sem_mais()?;
            Ok(())
        })();
        let f1 = dele.encerrar();
        let f2 = dela.encerrar();
        r.and(f1).and(f2)
    })
}

// ---------------------------------------------------------------------------
// HO13 — ocupado
// ---------------------------------------------------------------------------

/// Com um handoff em curso, o de outro fluxo não pergunta: o teto de um
/// fluxo por relação o recusa antes, ou a `OFERTA` ouve `RECUSADO` (ocupado)
/// — e a pergunta do primeiro fica como estava. Acabado o primeiro, o
/// acolhedor aceita outro.
pub(super) fn handoff_ocupado() -> Resultado {
    com_o_acolhedor(|a, antes, _| {
        let mut primeiro = DeA::abrir(a, VAGA)?;
        primeiro.mandar(&oferta(id(0xa1)))?;
        let camada = esperar_a_pergunta()?;
        // O segundo fluxo, da mesma relação.
        let mut segundo = DeA::aberto_sem_aceite(&a.continuar, VAGA + 1)?;
        let m = segundo.la.mensagem()?;
        match Mensagem::ler(&m) {
            Some(Mensagem::Recusado { codigo, .. }) => {
                crate::log_info!("teste", "o segundo fluxo recusado pela cota: {}", codigo);
                segundo.la.esperar_o_fim()?;
            }
            Some(Mensagem::Aceito(_)) => {
                segundo.mandar(&oferta(id(0xa2)))?;
                segundo.recusado(id(0xa2), Motivo::Ocupado)?;
                segundo.fim_sem_mais()?;
            }
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("o segundo fluxo nao foi aceito nem recusado");
            }
        }
        if camada_da_pergunta() != Some(camada) {
            return Err("o segundo handoff mexeu na pergunta do primeiro");
        }
        pergunta_confere(camada, 3)?;
        // O primeiro acaba; o acolhedor aceita outro.
        primeiro.mandar(&Continuar::Desisto { id: id(0xa1) })?;
        primeiro.fim_sem_mais()?;
        esperar_sem_pergunta("o DESISTO nao tirou a pergunta")?;
        let mut terceiro = DeA::abrir(a, VAGA)?;
        terceiro.mandar(&oferta(id(0xa3)))?;
        let camada = esperar_a_pergunta()?;
        clicar_no(camada, "Recusar")?;
        terceiro.recusado(id(0xa3), Motivo::Pessoa)?;
        terceiro.fim_sem_mais()?;
        nada_lancado(antes)
    })
}

// ---------------------------------------------------------------------------
// HO15 — o fluxo local
// ---------------------------------------------------------------------------

/// O handoff é entre dois Dukes: um fluxo de `handoff.continuar` aberto por
/// um programa **daqui** — um processo da mesma Pessoa, no mesmo Duke, que o
/// gate deixa abrir — é fechado pelo acolhedor ao aceitá-lo: nenhuma pergunta
/// abre, e nada é lançado. (É a tabela do acolhedor restringindo: o gate o deixaria.)
pub(super) fn handoff_o_fluxo_local_nao_pergunta() -> Resultado {
    com_o_acolhedor(|a, antes, ela| {
        let desde = crate::log::total_emitidos();
        let local = Ponta::lancar(ela.autoridade)?;
        let r = (|| -> Resultado {
            let r = fs_pedir(
                local.quem(),
                "stream.open",
                &format!(r#"{{"endpoint":"{}","intent":"{CONTINUAR}"}}"#, a.continuar),
            );
            let id = fs_texto(&r, "stream").ok_or_else(|| {
                crate::log_error!("teste", "{}", r);
                "o programa daqui nao abriu o fluxo de handoff.continuar"
            })?;
            esperar_no_par(
                || {
                    ditas_na_malha(desde, "acolhedor: ")
                        .iter()
                        .any(|l| l.contains("sem dispositivo, fechado"))
                },
                TETO,
            )
            .map_err(|_| "o acolhedor nao fechou o fluxo local")?;
            // Quem abriu não escreve num sentido que ninguém lê.
            super::fluxo::recusado_com(
                &super::fluxo::escrever(local.quem(), &id, b"x"),
                "CONFLICT",
                "fechado pela ponta",
                "o fluxo local ficou aberto",
            )?;
            if camada_da_pergunta().is_some() {
                return Err("um fluxo local abriu a pergunta");
            }
            nada_lancado(antes)
        })();
        let fim = local.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// HO14 — o foco
// ---------------------------------------------------------------------------

/// A camada da janela da conversa que não é `outra`, esperada.
pub(super) fn janela_da_conversa(outra: Option<u32>) -> Result<u32, &'static str> {
    janela_titulada("Conversa", outra).map_err(|_| "a janela da conversa nao apareceu na arvore")
}

/// A camada da janela de título `titulo` que não é `outra`, esperada.
pub(super) fn janela_titulada(titulo: &str, outra: Option<u32>) -> Result<u32, &'static str> {
    let mut achada = None;
    let _ = esperar_no_par(
        || {
            crate::grafico::camadas(|c| {
                if achada.is_none()
                    && Some(c.id) != outra
                    && c.nome == crate::superficies::NOME_DA_CAMADA
                    && crate::superficies::com_descricao(c.id, |d| d.titulo == titulo) == Some(true)
                {
                    achada = Some(c.id);
                }
            });
            achada.is_some()
        },
        TETO,
    );
    achada.ok_or("a janela esperada nao apareceu na arvore")
}

/// Se a janela `camada` tem o foco do teclado.
pub(super) fn com_o_foco(camada: u32) -> bool {
    crate::superficies::janela_com_foco().is_some_and(|j| j.camada == camada)
}

/// O foco é da Pessoa: a pergunta do acolhedor não o toma de quem digita
/// noutra janela — ele não declara `system.listen` —, e, com o foco nela
/// depois do clique da Pessoa, uma janela que abre durante a pergunta não o
/// tira dela.
pub(super) fn handoff_o_foco() -> Resultado {
    com_o_acolhedor(|a, _antes, ela| {
        let bia = ela.autoridade;
        // Uma conversa da Pessoa, com o foco dela.
        let (_c1, pronta1) = NaMalha::lancar("conversa", bia, "conversa: pronta ")?;
        let canal1 = String::from(pronta1.split_once(' ').map_or("", |(_, c)| c));
        let r = (|| -> Resultado {
            let janela1 = janela_da_conversa(None)?;
            clicar_no(janela1, "titulo")?;
            esperar_no_par(|| com_o_foco(janela1), TETO)
                .map_err(|_| "o clique da Pessoa nao deu o foco a conversa")?;
            // A pergunta abre: o foco continua na conversa.
            let mut de_a = DeA::abrir(a, VAGA)?;
            de_a.mandar(&oferta(id(0xb1)))?;
            let pergunta = esperar_a_pergunta()?;
            esperar_ms(500)?;
            if !com_o_foco(janela1) {
                return Err("a pergunta do acolhedor tomou o foco da Pessoa ao abrir");
            }
            // O clique da Pessoa na pergunta: o foco vai a ela.
            clicar_no(pergunta, "instrucao")?;
            esperar_no_par(|| com_o_foco(pergunta), TETO)
                .map_err(|_| "o clique da Pessoa nao deu o foco a pergunta")?;
            // Uma janela nova abre durante a pergunta: o foco fica nela.
            let (_c2, pronta2) = NaMalha::lancar("conversa", bia, "conversa: pronta ")?;
            let canal2 = String::from(pronta2.split_once(' ').map_or("", |(_, c)| c));
            let r2 = (|| -> Resultado {
                janela_da_conversa(Some(janela1))?;
                esperar_ms(500)?;
                if !com_o_foco(pergunta) {
                    return Err("a janela que abriu tirou o foco da pergunta");
                }
                Ok(())
            })();
            let fim2 = encerrar_na_malha(&canal2, SAIDA_DA_CONVERSA);
            clicar_no(pergunta, "Recusar")?;
            de_a.recusado(id(0xb1), Motivo::Pessoa)?;
            de_a.fim_sem_mais()?;
            r2.and(fim2)
        })();
        let fim1 = encerrar_na_malha(&canal1, SAIDA_DA_CONVERSA);
        r.and(fim1)
    })
}

// ---------------------------------------------------------------------------
// HO16 — nada de A no log, e as entregas descartadas
// ---------------------------------------------------------------------------

/// A marca que A põe em tudo o que escolhe: ela não aparece em linha
/// nenhuma do acolhedor.
const MARCA: &str = "MARCA-DE-A";

/// O que A escolhe não chega ao log do acolhedor — nem o texto de um
/// `ESTADO` fora de hora, nem o motivo do `fechar` que A manda (o kernel o
/// guarda como `par: <texto>`) —, e uma entrega ao endpoint de
/// `handoff.continuar`, de um processo da Pessoa, é descartada: confirmada
/// (`acked`) sem resposta, e nada lançado.
pub(super) fn handoff_nada_de_a_no_log() -> Resultado {
    com_o_acolhedor(|a, antes, ela| {
        let desde = crate::log::total_emitidos();
        // O `ESTADO` com o texto de A, na pergunta: protocolo, e o fluxo
        // acaba.
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0xc1)))?;
        esperar_a_pergunta()?;
        let estado = Estado::Conversa {
            linhas: alloc::vec![String::from(MARCA)],
            rascunho: String::from(MARCA),
        }
        .codificar()
        .map_err(|_| "o estado dos casos nao se codifica")?;
        de_a.mandar(&Continuar::Estado {
            id: id(0xc1),
            estado,
        })?;
        de_a.fim_sem_mais()?;
        esperar_sem_pergunta("o ESTADO fora de hora nao tirou a pergunta")?;
        sem_a_marca(desde)?;
        // O `fechar` de A, com o motivo dele.
        let desde = crate::log::total_emitidos();
        let mut de_a = DeA::abrir(a, VAGA)?;
        de_a.mandar(&oferta(id(0xc2)))?;
        esperar_a_pergunta()?;
        de_a.la.mandar(&Mensagem::Fechar(MARCA))?;
        esperar_sem_pergunta("o fechar de A nao tirou a pergunta")?;
        let _ = de_a.la.esperar_o_fim()?;
        dito(desde, "acolhedor: fluxo ")?;
        sem_a_marca(desde)?;
        // A entrega ao endpoint: confirmada sem resposta.
        let desde = crate::log::total_emitidos();
        let quem = simulado_na_malha(7_898_100, ela.autoridade, "fabric.send");
        let r = fs_pedir(
            quem,
            "fabric.send",
            &format!(
                r#"{{"endpoint":"{}","intent":"{CONTINUAR}","body":"{MARCA}","nonce":1}}"#,
                a.continuar
            ),
        );
        let entrega = fs_texto(&r, "id").ok_or_else(|| {
            crate::log_error!("teste", "{}", r);
            "a entrega ao acolhedor nao saiu"
        })?;
        let status = || fs_pedir(quem, "fabric.status", &format!(r#"{{"id":"{entrega}"}}"#));
        let confirmada = |r: &str| fs_ok(r) && fs_texto(r, "state").as_deref() == Some("acked");
        if esperar_no_par(|| confirmada(&status()), TETO).is_err() {
            crate::log_error!("teste", "{}", status());
            return Err("o acolhedor nao descartou a entrega");
        }
        sem_a_marca(desde)?;
        if camada_da_pergunta().is_some() {
            return Err("a entrega abriu uma pergunta");
        }
        nada_lancado(antes)
    })
}

/// Nenhuma linha de programa depois de `desde` tem a [`MARCA`] — o
/// acolhedor escreve no log pelo subsistema `usuario`.
fn sem_a_marca(desde: u64) -> Resultado {
    let mut com_a_marca = None;
    crate::log::ultimos(usize::MAX, crate::log::Level::Trace, |r| {
        if com_a_marca.is_none()
            && r.seq >= desde
            && r.subsistema == "usuario"
            && r.mensagem().contains(MARCA)
        {
            com_a_marca = Some(String::from(r.mensagem()));
        }
    });
    match com_a_marca {
        None => Ok(()),
        Some(l) => {
            crate::log_error!("teste", "{}", l);
            Err("o texto de A chegou ao log do acolhedor")
        }
    }
}

// ---------------------------------------------------------------------------
// HO17 — o nome inteiro do dispositivo
// ---------------------------------------------------------------------------

/// Um nome de dispositivo do tamanho mais longo que o registro aceita (32).
const NOME_LONGO: &str = "notebook-do-escritorio-da-bia-01";

/// A pergunta mostra o nome que o registro daqui dá a A **inteiro**, também o
/// mais longo que o registro aceita: dois dispositivos da Pessoa que só
/// diferem no fim do nome não aparecem iguais na pergunta.
pub(super) fn handoff_o_nome_inteiro_do_dispositivo() -> Resultado {
    com_o_acolhedor(|a, antes, ela| {
        if NOME_LONGO.len() != 32 {
            return Err("o nome longo dos casos nao tem 32 bytes");
        }
        crate::dispositivos::esquecer_de_teste();
        relacionar(ela.pessoa, NOME_LONGO, DO_PAR, "dispositivo", RELACAO)?;
        // O `fabric.accepted` da Pessoa sobre o nome novo: a leitura do
        // acolhedor — a ponta que aceitou o fluxo de A — decide sobre ele
        // (a HO-I1).
        let guardada = crate::autorizacao::com_politica(|p| p.clone());
        let texto = guardada.texto();
        let linha = "recurso operador fabric.accepted dispositivo:par dispositivo:par-2";
        let com = texto.replace(linha, &format!("{linha} dispositivo:{NOME_LONGO}"));
        if com == texto {
            return Err("a troca da politica nao achou o trecho");
        }
        let nova = politica::Politica::ler(&com).map_err(|_| "a politica com o nome longo")?;
        crate::autorizacao::restaurar_politica(nova);
        let r = (|| -> Resultado {
            let mut de_a = DeA::abrir(a, VAGA)?;
            de_a.mandar(&oferta(id(0xe1)))?;
            let camada = esperar_a_pergunta()?;
            let esperado = format!("vinda de dispositivo:{NOME_LONGO}");
            let de = valor_de(camada, "de");
            let mostrou = if de.as_deref() == Some(esperado.as_str()) {
                Ok(())
            } else {
                crate::log_error!("teste", "{:?}", de);
                Err("a pergunta cortou o nome do dispositivo")
            };
            clicar_no(camada, "Recusar")?;
            de_a.recusado(id(0xe1), Motivo::Pessoa)?;
            de_a.fim_sem_mais()?;
            mostrou
        })();
        crate::autorizacao::restaurar_politica(guardada);
        crate::dispositivos::esquecer_de_teste();
        let refeita = relacionar(ela.pessoa, NOME_DO_PAR, DO_PAR, "dispositivo", RELACAO);
        r.and(refeita).and_then(|()| nada_lancado(antes))
    })
}
