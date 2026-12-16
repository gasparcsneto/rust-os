//! Os casos da origem e do retomado do handoff — o incremento 4 do
//! R15-HANDOFF (`docs/HANDOFF.md`): HO20 a HO36, na `conversa`; e o
//! incremento 6, o `formulario` como a segunda atividade: HO37 a HO41, no
//! submódulo [`formulario`], que usa os mesmos auxiliares (a origem, o par B
//! da suíte, a Pessoa) com o programa dele no lugar.
//!
//! A origem é o programa de verdade, da imagem, lançado como a Pessoa: a
//! janela dela é lida pela árvore, e o que a Pessoa faz — clicar, digitar o
//! nome do outro Duke — é o do ponteiro e do teclado. **B é a suíte**: o
//! [`ParQueAceita`], o Duke de lá aceitando o fluxo que A abre, com a chave de
//! teste do dispositivo relacionado, e a descoberta de A no dispositivo é
//! respondida pelo [`ParQueResponde`] do enlace. A suíte lê o código na janela
//! de A — na árvore, como um agente que a Pessoa deixa ler — e o devolve no
//! `ACEITO`, como a Pessoa o digitaria em B.
//!
//! # Por que B é o par da suíte, e não o acolhedor
//!
//! A fonte do código do aceite em B espera a DH-4 \[C\], do dono: o acolhedor
//! de verdade não aceita nunca, e nenhuma porta da suíte o faz aceitar. A
//! origem, porém, não depende disso — ela gera e mostra o código —, e o que
//! ela faz com cada resposta de B é o que estes casos conferem. O retomado
//! (HO30) tem o lado dele do acolhedor feito pela suíte, um processo
//! simulado de nome `acolhedor` que responde o `PEDIR`; o acolhedor de verdade
//! entra no HO31, onde não há estado a entregar.
//!
//! # O que cada caso confere, além do desfecho
//!
//! O código nunca está numa mensagem de A, nem no log; o estado também não. A
//! origem só solta depois do `CONTINUADO` — a saída da conversa é o que a
//! suíte espera, e a ausência dela, o que ela prova.

use super::enlace::{ParQueResponde, admin, pessoa_com_sessao, privada_de_dispositivo, relacionar};
use super::fluxo::par::{
    DO_PAR, NOME_DO_PAR, ParQueAceita, RELACAO, TETO, bia_relacionada, com_o_par,
    esperar_a_sessao_acabar, esperar_no_par, fechar_a_linha, lancar_a_sessao_saindo,
};
use super::fluxo::{Ponta, aceitar, escrever, estado, ler, lidos, sobre};
use super::handoff::{
    Acolhedor, camada_de, clicar_no, com_o_foco, esperar_ms, janela_da_conversa, valor_de,
};
use super::{
    NaMalha, Resultado, TETO_DA_MALHA, digitar_pelo_teclado, ditas_na_malha, dito_na_malha,
    encerrar_na_malha, esperar_ate, fs_ok, fs_pedir, fs_texto, linhas_do_programa, so_a_janela,
};
use crate::autorizacao::{Autoridade, Chamador};
use crate::fluxo::par::Mensagem;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use protocolo::handoff::{
    Atividade, Codigo, Continuar, DIGITOS, Estado, Id, MAIOR_CORPO, Motivo, Retomar, TENTATIVAS,
    VERSAO,
};
use protocolo::quadro::{Leitor, quadro};

pub(super) mod formulario;

/// A atividade que a origem dos casos lança: o programa, a janela dele e os
/// códigos com que ele sai.
#[derive(Clone, Copy)]
struct Atv {
    /// O nome do programa, e o prefixo do log dele.
    nome: &'static str,
    /// O título da janela.
    titulo: &'static str,
    /// A linha com que ele diz que está pronto.
    pronta: &'static str,
    /// O canal de eventos, se é um nome fixo; senão, a linha `pronta` o diz.
    canal: Option<&'static str>,
    /// O código de saída no fim pedido, e quando a atividade continuou em
    /// outro Duke.
    saida: i64,
    continuada: i64,
    atividade: Atividade,
}

/// A `conversa`.
const CONVERSA: Atv = Atv {
    nome: "conversa",
    titulo: "Conversa",
    pronta: "conversa: pronta ",
    canal: None,
    saida: SAIDA_DA_CONVERSA,
    continuada: SAIDA_CONTINUADA,
    atividade: Atividade::Conversa,
};

/// O código com que a `conversa` sai no fim pedido, e com que sai quando a
/// atividade continuou em outro Duke.
const SAIDA_DA_CONVERSA: i64 = 59;
const SAIDA_CONTINUADA: i64 = 60;

/// A intenção do fluxo entre A e B, e a do fluxo local do retomado.
const CONTINUAR: &str = "handoff.continuar";
const RETOMAR: &str = "handoff.retomar";

/// O endpoint do acolhedor de lá, como a descoberta de A o acha: o que o
/// `abrir` de A deve nomear — e a `CONSULTA` também.
const ENDPOINT_DE_LA: &str = "e0e0e0e0e0e0e0e0:3";

/// Um rascunho que só tem letras, para o teclado produzi-lo sem shift, e que
/// o log não pode mostrar.
const RASCUNHO: &str = "rascunhoxyz";

// ---------------------------------------------------------------------------
// A conversa de A, e a Pessoa diante dela.
// ---------------------------------------------------------------------------

/// A conversa de A lançada como a Pessoa: o endpoint, o canal e a janela.
struct A {
    atv: Atv,
    /// O fio do processo da atividade.
    fio: u64,
    canal: String,
    camada: u32,
    saiu: core::cell::Cell<bool>,
}

impl A {
    /// Lança a atividade `atv` e espera a janela dela na árvore.
    fn lancar_de(atv: Atv, autoridade: Autoridade) -> Result<A, &'static str> {
        let (p, resto) = NaMalha::lancar(atv.nome, autoridade, atv.pronta)?;
        let canal = match atv.canal {
            Some(c) => String::from(c),
            None => {
                let (_, c) = resto
                    .split_once(' ')
                    .ok_or("a atividade nao disse o canal")?;
                String::from(c)
            }
        };
        let camada = super::handoff::janela_titulada(atv.titulo, None)?;
        Ok(A {
            atv,
            fio: p.fio,
            canal,
            camada,
            saiu: core::cell::Cell::new(false),
        })
    }

    /// O texto do elemento `rotulo` da janela.
    fn valor(&self, rotulo: &str) -> String {
        valor_de(self.camada, rotulo).unwrap_or_default()
    }

    /// A Pessoa clica no elemento, e a janela fica com o foco.
    fn clicar(&self, rotulo: &str) -> Resultado {
        clicar_no(self.camada, rotulo)?;
        esperar_no_par(|| com_o_foco(self.camada), TETO)
            .map_err(|_| "o clique da Pessoa nao deu o foco a conversa")
    }

    /// A Pessoa clica no campo e digita.
    fn digitar(&self, campo: &str, texto: &str) -> Resultado {
        self.clicar(campo)?;
        digitar_pelo_teclado(texto)?;
        // Na suíte não há a tarefa do interpretador: quem entrega a tecla à
        // janela com o foco é o caso.
        so_a_janela();
        Ok(())
    }

    /// A situação do handoff, como a janela a mostra.
    fn situacao(&self) -> String {
        // As linhas da janela são só quebras de largura: a frase é uma.
        self.valor("situacao")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Espera a situação conter `trecho`.
    fn esperar_situacao(&self, trecho: &str) -> Resultado {
        esperar_no_par(|| self.situacao().contains(trecho), TETO).map_err(|_| {
            crate::log_error!(
                "teste",
                "esperava `{}`, a janela diz `{}`",
                trecho,
                self.situacao()
            );
            "a janela nao diz o que devia sobre o handoff"
        })
    }

    /// O código que a janela mostra: os seis dígitos de "digite NNNNNN no …".
    fn codigo(&self) -> Result<[u8; DIGITOS], &'static str> {
        let s = self.situacao();
        let resto = s
            .split_once("digite ")
            .map(|(_, r)| r)
            .ok_or("a janela nao mostra o codigo")?;
        let digitos: Vec<u8> = resto.bytes().take(DIGITOS).collect();
        Codigo::de_digitos(&digitos).ok_or("o codigo da janela nao tem seis digitos")?;
        let mut d = [0u8; DIGITOS];
        d.copy_from_slice(&digitos);
        Ok(d)
    }

    /// A Pessoa digita o nome do outro Duke e clica em "Continuar em".
    fn continuar_em(&self, nome: &str) -> Resultado {
        // O campo pode ter o nome de antes: apaga-o, e digita.
        self.digitar(
            "nome do outro Duke",
            &format!("{}{nome}", "\u{8}".repeat(40)),
        )?;
        self.clicar("Continuar em")
    }

    /// A conversa saiu com `codigo`: o processo acabou.
    fn esperar_a_saida(&self, desde: u64, codigo: i64) -> Resultado {
        esperar_ate(
            || linhas_do_programa(desde, &format!("processo encerrou com codigo {codigo}")) == 1,
            TETO_DA_MALHA,
        )
        .map_err(|_| "a conversa nao saiu com o codigo esperado")?;
        self.saiu.set(true);
        Ok(())
    }

    /// A conversa continua de pé, mesmo depois de dar a B tempo de a soltar.
    fn continua(&self, desde: u64) -> Resultado {
        esperar_ms(700)?;
        if linhas_do_programa(
            desde,
            &format!("processo encerrou com codigo {}", self.atv.continuada),
        ) != 0
            || camada_de(self.atv.titulo) != Some(self.camada)
        {
            return Err("a origem soltou sem dever");
        }
        Ok(())
    }

    /// Pede o fim da conversa, se ela ainda está de pé.
    fn encerrar(&self) -> Resultado {
        if self.saiu.get() {
            return Ok(());
        }
        encerrar_na_malha(&self.canal, self.atv.saida)
    }
}

/// A Pessoa dos casos.
struct Ela {
    autoridade: Autoridade,
    pessoa: sigilo::pessoas::IdPessoa,
}

impl Ela {
    fn chamador(&self) -> Chamador {
        let Autoridade::Pessoa { sessao } = self.autoridade else {
            unreachable!("a Pessoa dos casos tem sessao");
        };
        Chamador::Pessoa(sessao)
    }
}

/// A Pessoa `bia` com a sessão no teclado da máquina — o console físico —, que
/// é de quem digita nas janelas, e o dispositivo do par relacionado a ela.
fn bia_no_teclado() -> Result<(Autoridade, sigilo::pessoas::IdPessoa), &'static str> {
    let sessao =
        crate::pessoas::sessao_de_teste(crate::pessoas::Console::Fisico, "bia", "operador");
    let pessoa =
        crate::pessoas::dona_da_sessao(sessao).ok_or("a sessao de teste nao tem pessoa")?;
    relacionar(pessoa, NOME_DO_PAR, DO_PAR, "dispositivo", RELACAO)?;
    Ok((Autoridade::Pessoa { sessao }, pessoa))
}

/// Roda `f` com a conversa de A de pé, lançada como a Pessoa, e o par
/// relacionado; encerra a conversa no fim, também quando `f` falha.
fn com_a_conversa(f: impl FnOnce(&A, &Ela) -> Resultado) -> Resultado {
    com_a(CONVERSA, f)
}

/// [`com_a_conversa`] para a atividade `atv`.
fn com_a(atv: Atv, f: impl FnOnce(&A, &Ela) -> Resultado) -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (autoridade, pessoa) = bia_no_teclado()?;
        let ela = Ela { autoridade, pessoa };
        let a = A::lancar_de(atv, autoridade)?;
        let r = f(&a, &ela);
        let fim = a.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// A descoberta de A no outro Duke, respondida pela suíte.
// ---------------------------------------------------------------------------

/// O resumo que o acolhedor de lá atesta: o de uma imagem qualquer.
const RESUMO_DE_LA: &str = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a";

/// A resposta de lá à descoberta: os `endpoints` que o Duke de lá achou.
fn resposta_da_descoberta(candidatos: &[(&str, &str, &str, Option<&str>)]) -> String {
    let mut lista = String::new();
    for (i, (endpoint, programa, resumo, editor)) in candidatos.iter().enumerate() {
        if i > 0 {
            lista.push(',');
        }
        let publisher = editor
            .map(|e| format!(r#","publisher":"{e}""#))
            .unwrap_or_default();
        lista.push_str(&format!(
            r#"{{"endpoint":"{endpoint}","program":"{programa}","digest":"{resumo}"{publisher},"since_ms":1}}"#
        ));
    }
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true,"intent":"{CONTINUAR}","endpoints":[{lista}]}}}}"#
    )
}

/// Serve a descoberta que A pediu ao outro Duke: espera o pedido na fila do
/// enlace e o leva ao par de teste, que responde `resposta`.
fn servir_a_descoberta(resposta: &str) -> Resultado {
    let mut tomado = None;
    esperar_no_par(
        || {
            tomado = crate::enlace::tomar();
            tomado.is_some()
        },
        TETO,
    )
    .map_err(|_| "A nao pediu a descoberta ao outro Duke")?;
    let t = tomado.ok_or("o pedido de descoberta nao entrou na fila")?;
    let mut via = ParQueResponde::novo(privada_de_dispositivo(DO_PAR), Some(resposta));
    crate::enlace::levar_pela_via_de_teste(&t, &mut via);
    if !via.viu_mensagem.contains("fabric.discover") || !via.viu_mensagem.contains(CONTINUAR) {
        crate::log_error!("teste", "{}", via.viu_mensagem);
        return Err("a descoberta que A levou nao foi a de handoff.continuar");
    }
    Ok(())
}

/// A resposta de lá com o acolhedor de verdade: um só, da imagem.
fn o_acolhedor_de_la() -> String {
    resposta_da_descoberta(&[(ENDPOINT_DE_LA, "acolhedor", RESUMO_DE_LA, None)])
}

// ---------------------------------------------------------------------------
// B: o Duke de lá, aceitando o fluxo que A abre.
// ---------------------------------------------------------------------------

/// O Duke de lá com o fluxo de A aceito.
struct DeB {
    par: ParQueAceita,
    leitor: Leitor,
    /// O `fechar` que veio, se veio.
    fechou: Option<String>,
    /// O fluxo acabou, ou o fecho veio.
    acabou: bool,
    /// Tudo o que A mandou neste fluxo, byte a byte: a prova de que o código
    /// não viajou.
    visto: Vec<u8>,
    /// A atividade que A oferece: a `OFERTA` e o `ESTADO` são dela.
    atividade: Atividade,
}

/// O número do fluxo que A diz ter aberto, depois de `desde`: a linha
/// `conversa: handoff <id> <o que> no fluxo <n>`.
fn fluxo_de_a(desde: u64, o_que: &str) -> Result<u64, &'static str> {
    let procurado = format!(" {o_que} no fluxo ");
    let mut achado = None;
    esperar_no_par(
        || {
            // A origem diz a linha com o nome do programa dela: `conversa:` ou
            // `formulario:`.
            achado = ["conversa: handoff ", "formulario: handoff "]
                .iter()
                .flat_map(|p| ditas_na_malha(desde, p))
                .find_map(|l| l.split_once(&procurado).map(|(_, n)| String::from(n)))
                .and_then(|n| n.trim().parse::<u64>().ok());
            achado.is_some()
        },
        TETO,
    )
    .map_err(|_| "A nao abriu o fluxo ao outro Duke")?;
    achado.ok_or("a linha do fluxo de A nao tem numero")
}

impl DeB {
    /// B aceita o fluxo que A abriu (`o_que` é "oferecido" ou "consulta"),
    /// depois de `desde`: conduz o aperto, confere que o `abrir` é de
    /// `handoff.continuar` e vai ao `endpoint` que a descoberta deu, e aceita.
    fn aceitar(desde: u64, o_que: &str, endpoint: &str) -> Result<DeB, &'static str> {
        let n = fluxo_de_a(desde, o_que)?;
        lancar_a_sessao_saindo(n)?;
        let mut par = ParQueAceita::novo(DO_PAR);
        par.aceitar_o_aperto()?;
        let abrir = par.mensagem()?;
        match Mensagem::ler(&abrir) {
            Some(Mensagem::Abrir(a)) if a.intencao == CONTINUAR && a.endpoint == endpoint => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao abriu o fluxo de handoff.continuar ao acolhedor achado");
            }
        }
        par.mandar(&Mensagem::Aceito("e0e0e0e0e0e0e0e0:9"))?;
        Ok(DeB {
            par,
            leitor: Leitor::novo(MAIOR_CORPO),
            fechou: None,
            acabou: false,
            visto: Vec::new(),
            atividade: Atividade::Conversa,
        })
    }

    /// B manda a mensagem `m` a A.
    fn mandar(&mut self, m: &Continuar) -> Resultado {
        let corpo = m.codificar().map_err(|_| "a mensagem nao se codifica")?;
        let q = quadro(&corpo).map_err(|_| "o corpo nao se enquadra")?;
        self.par.mandar(&Mensagem::Dados(&q))
    }

    /// A próxima mensagem de A, ou `None` com o fluxo acabado.
    fn receber(&mut self) -> Result<Option<Continuar>, &'static str> {
        loop {
            match self.leitor.proximo() {
                Ok(Some(c)) => {
                    return Continuar::decodificar(&c)
                        .map(Some)
                        .map_err(|_| "A mandou uma mensagem que nao se le");
                }
                Ok(None) => {}
                Err(_) => return Err("A mandou um quadro acima do teto"),
            }
            if self.acabou {
                return Ok(None);
            }
            let Some(claro) = self.par.proxima()? else {
                self.acabou = true;
                continue;
            };
            match Mensagem::ler(&claro) {
                Some(Mensagem::Dados(d)) => {
                    self.visto.extend_from_slice(d);
                    self.leitor.juntar(d);
                }
                Some(Mensagem::Credito(_)) => {}
                Some(Mensagem::Fim) => self.acabou = true,
                Some(Mensagem::Fechar(m)) => {
                    self.fechou = Some(String::from(m));
                    self.acabou = true;
                }
                outra => {
                    crate::log_error!("teste", "{:?}", outra);
                    return Err("a sessao de A mandou o que o fluxo nao leva");
                }
            }
        }
    }

    /// A mensagem de A é a `OFERTA` da conversa; devolve o id.
    fn oferta(&mut self) -> Result<Id, &'static str> {
        match self.receber()? {
            Some(Continuar::Oferta {
                versao,
                id,
                atividade,
            }) if versao == VERSAO && atividade == self.atividade.numero() => Ok(id),
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                Err("A nao mandou a OFERTA da conversa")
            }
        }
    }

    /// B manda o `ACEITO` com o código `codigo`.
    fn aceito(&mut self, id: Id, codigo: &[u8; DIGITOS]) -> Resultado {
        let codigo = Codigo::de_digitos(codigo).ok_or("codigo mal formado")?;
        self.mandar(&Continuar::Aceito { id, codigo })
    }

    /// A mensagem de A é o `ESTADO` do id `id`; devolve o estado conferido.
    fn estado(&mut self, id: Id) -> Result<Estado, &'static str> {
        match self.receber()? {
            Some(Continuar::Estado { id: i, estado }) if i == id => {
                Estado::conferir(self.atividade, &estado).map_err(|_| "o estado de A nao confere")
            }
            outra => {
                crate::log_error!("teste", "esperava o ESTADO: {:?}", outra);
                Err("A nao mandou o ESTADO")
            }
        }
    }

    /// A mensagem de A é o `CODIGO_ERRADO` com `restantes` tentativas.
    fn codigo_errado(&mut self, id: Id, restantes: u8) -> Resultado {
        match self.receber()? {
            Some(Continuar::CodigoErrado {
                id: i,
                restantes: r,
            }) if i == id && r == restantes => Ok(()),
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                Err("A nao mandou o CODIGO_ERRADO esperado")
            }
        }
    }

    /// Nada mais de A: o fluxo acaba. Devolve o `fechar` que veio.
    fn fim_sem_mais(&mut self) -> Result<Option<String>, &'static str> {
        if let Some(m) = self.receber()? {
            crate::log_error!("teste", "{:?}", m);
            return Err("A mandou algo onde esperava-se o fim");
        }
        esperar_a_sessao_acabar()?;
        Ok(self.fechou.take())
    }

    /// A conexão cai: a sessão de A ouve a linha fechar.
    fn cair(&mut self) -> Resultado {
        fechar_a_linha();
        esperar_a_sessao_acabar()
    }
}

/// Começa um handoff a `par` com o acolhedor achado: a Pessoa digita o nome e
/// clica; a suíte responde a descoberta; B aceita o fluxo e lê a `OFERTA`.
/// Devolve B, o id e o código que a janela mostra.
fn comecar(a: &A, desde: u64) -> Result<(DeB, Id, [u8; DIGITOS]), &'static str> {
    a.continuar_em(NOME_DO_PAR)?;
    servir_a_descoberta(&o_acolhedor_de_la())?;
    let mut b = DeB::aceitar(desde, &format!("{} oferecido", a.atv.nome), ENDPOINT_DE_LA)?;
    b.atividade = a.atv.atividade;
    let id = b.oferta()?;
    let codigo = a.codigo()?;
    Ok((b, id, codigo))
}

/// Um código que não é o `codigo`: o último dígito mudado.
fn errado(codigo: &[u8; DIGITOS]) -> [u8; DIGITOS] {
    let mut c = *codigo;
    c[DIGITOS - 1] = if c[DIGITOS - 1] == b'0' { b'1' } else { b'0' };
    c
}

/// O texto do código, para procurar nos bytes e no log.
fn texto_do(codigo: &[u8; DIGITOS]) -> String {
    String::from_utf8_lossy(codigo).into_owned()
}

/// Nenhuma linha do log de programa, desde `desde`, tem `texto`.
fn sem_no_log(desde: u64, texto: &str, erro: &'static str) -> Resultado {
    let mut achada = None;
    crate::log::ultimos(usize::MAX, crate::log::Level::Trace, |r| {
        if achada.is_none()
            && r.seq >= desde
            && r.subsistema == "usuario"
            && r.mensagem().contains(texto)
        {
            achada = Some(String::from(r.mensagem()));
        }
    });
    match achada {
        None => Ok(()),
        Some(l) => {
            crate::log_error!("teste", "{}", l);
            Err(erro)
        }
    }
}

/// Digita o rascunho e um Enter no campo da mensagem: sem a outra conversa, a
/// linha "(ninguem para conversar)" entra, e o rascunho fica no campo.
fn com_estado(a: &A) -> Resultado {
    a.digitar("mensagem", RASCUNHO)?;
    digitar_pelo_teclado("\n")?;
    so_a_janela();
    esperar_no_par(
        || a.valor("linha 0").contains("ninguem para conversar"),
        TETO,
    )
    .map_err(|_| {
        crate::log_error!(
            "teste",
            "mensagem={:?} linha0={:?} foco={} fila={}",
            a.valor("mensagem"),
            a.valor("linha 0"),
            com_o_foco(a.camada),
            crate::teclado::teclas_para_a_janela()
        );
        "a conversa nao mostrou a linha"
    })?;
    if a.valor("mensagem") != RASCUNHO {
        return Err("o rascunho nao ficou no campo");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HO20 — o caminho feliz
// ---------------------------------------------------------------------------

/// O caminho feliz da origem: a Pessoa digita o nome e clica; a janela mostra
/// o código; B o devolve no `ACEITO`; A manda o `ESTADO` — a fotografia das
/// linhas e do rascunho —, congela a edição, **e continua de pé** até o
/// `CONTINUADO`; só então manda o `SOLTO` e sai com o código de quem soltou.
/// Congelada, nem a caixa de fechar a fecha. O código não está em mensagem
/// nenhuma de A, e nem ele nem o estado estão no log. (A mutação M1 — soltar no `ACEITO` ou ao mandar o `ESTADO` — e a
/// M13 — o código na `OFERTA` — são mortas aqui.)
pub(super) fn handoff_origem_o_caminho_feliz() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        // A situação diz o que a Pessoa deve fazer: o código e o nome do outro
        // Duke.
        let s = a.situacao();
        if !s.contains(&format!("digite {} no {NOME_DO_PAR}", texto_do(&codigo)))
            || !s.contains("tentativas: 3")
        {
            crate::log_error!("teste", "{}", s);
            return Err("a janela nao diz o codigo e o nome do outro Duke");
        }
        // A origem continua editando enquanto espera: o rascunho muda.
        a.digitar("mensagem", "mais")?;
        esperar_no_par(|| a.valor("mensagem") == format!("{RASCUNHO}mais"), TETO)
            .map_err(|_| "a Pessoa nao editou enquanto A esperava o ACEITO")?;
        // O `ACEITO` com o código que a janela mostra.
        let desde_do_aceito = crate::log::total_emitidos();
        b.aceito(id, &codigo)?;
        let e = b.estado(id)?;
        match &e {
            Estado::Conversa { linhas, rascunho }
                if linhas.len() == 1
                    && linhas[0].contains("ninguem para conversar")
                    && *rascunho == format!("{RASCUNHO}mais") => {}
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                return Err("o estado de A nao e a fotografia da janela");
            }
        }
        // A edição está congelada, e A **não soltou**: a Pessoa digita, e o
        // campo não muda; a situação diz que continua.
        a.esperar_situacao("continuando em par")?;
        a.digitar("mensagem", "xx")?;
        esperar_ms(300)?;
        if a.valor("mensagem") != format!("{RASCUNHO}mais") {
            return Err("a edicao nao ficou congelada");
        }
        // A caixa de fechar espera: o estado está a caminho de B, e fechar
        // agora perderia a atividade nos dois.
        let moldura = crate::ui::id_do_elemento(a.camada, 0)
            .ok_or("a moldura da conversa nao tem id na arvore")?;
        let desde_do_fechar = crate::log::total_emitidos();
        crate::ui::agir(
            moldura,
            crate::ui::Acao::Pressionar,
            None,
            crate::ui::Origem::Agente(0),
        )
        .map_err(|_| "o agente nao apertou a caixa de fechar")?;
        dito_na_malha(desde_do_fechar, "conversa: fechar espera o handoff")
            .map_err(|_| "a caixa de fechar nao esperou o handoff")?;
        a.continua(desde_do_aceito)?;
        // O `CONTINUADO`: A manda o `SOLTO` e sai.
        let desde_do_continuado = crate::log::total_emitidos();
        b.mandar(&Continuar::Continuado { id })?;
        match b.receber()? {
            Some(Continuar::Solto { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o SOLTO");
            }
        }
        a.esperar_a_saida(desde_do_continuado, SAIDA_CONTINUADA)?;
        dito_na_malha(desde_do_continuado, "conversa: continuada em par")?;
        b.fim_sem_mais()?;
        // Nenhum byte de A, em mensagem nenhuma, levou o código.
        if b.visto.windows(DIGITOS).any(|w| w == codigo) {
            return Err("o codigo viajou numa mensagem de A");
        }
        // O código e o estado não estão no log de ninguém.
        sem_no_log(desde, &texto_do(&codigo), "o codigo chegou ao log")?;
        sem_no_log(desde, RASCUNHO, "o estado chegou ao log")?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// HO21 — o código errado três vezes
// ---------------------------------------------------------------------------

/// B devolve o código errado: A responde com as tentativas que restam — a
/// janela também —, e na terceira acaba o fluxo e **fica**: nenhum `ESTADO`,
/// a janela diz por quê, e a Pessoa continua editando. Um handoff novo, depois,
/// recomeça com outro código.
pub(super) fn handoff_origem_o_codigo_errado_tres_vezes() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        let ruim = errado(&codigo);
        for restantes in (1..TENTATIVAS).rev() {
            b.aceito(id, &ruim)?;
            b.codigo_errado(id, restantes)?;
            a.esperar_situacao(&format!("tentativas: {restantes}"))?;
            // O código na tela continua o mesmo: é o do handoff.
            if a.codigo()? != codigo {
                return Err("o codigo mudou depois de um erro");
            }
        }
        b.aceito(id, &ruim)?;
        b.fim_sem_mais()?;
        a.esperar_situacao("o codigo errou tres vezes")?;
        if a.situacao().contains(&texto_do(&codigo)) {
            return Err("o codigo ficou na janela depois do fim do handoff");
        }
        // A fica, e volta a editar.
        a.digitar("mensagem", "z")?;
        esperar_no_par(|| a.valor("mensagem") == format!("{RASCUNHO}z"), TETO)
            .map_err(|_| "a Pessoa nao voltou a editar")?;
        a.continua(desde)?;
        // O código certo, depois de três, de nada serve: o handoff acabou. Um
        // novo tem outro fluxo e outro id.
        let desde2 = crate::log::total_emitidos();
        esperar_a_sessao_acabar()?;
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        if id2 == id {
            return Err("o handoff novo repetiu o id");
        }
        b2.aceito(id2, &codigo2)?;
        let _ = b2.estado(id2)?;
        b2.mandar(&Continuar::Recusado {
            id: id2,
            motivo: Motivo::Estado,
        })?;
        a.esperar_situacao("nao continuou")?;
        sem_no_log(desde, &texto_do(&codigo), "o codigo chegou ao log")?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// HO22 — o RECUSADO
// ---------------------------------------------------------------------------

/// A Pessoa recusa em B: A **fica** — nenhum `ESTADO` sai, a janela diz que a
/// Pessoa recusou, e a edição volta. O `RECUSADO` do estado, mais tarde, também
/// a deixa com a atividade.
pub(super) fn handoff_origem_o_recusado() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, _) = comecar(a, desde)?;
        b.mandar(&Continuar::Recusado {
            id,
            motivo: Motivo::Pessoa,
        })?;
        b.fim_sem_mais()?;
        a.esperar_situacao("a Pessoa recusou em par")?;
        a.digitar("mensagem", "z")?;
        esperar_no_par(|| a.valor("mensagem") == format!("{RASCUNHO}z"), TETO)
            .map_err(|_| "a Pessoa nao voltou a editar")?;
        a.continua(desde)?;
        // O `RECUSADO` do retomado, depois do `ESTADO`: A fica também.
        let desde2 = crate::log::total_emitidos();
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        b2.aceito(id2, &codigo2)?;
        let _ = b2.estado(id2)?;
        b2.mandar(&Continuar::Recusado {
            id: id2,
            motivo: Motivo::Retomado,
        })?;
        b2.fim_sem_mais()?;
        a.esperar_situacao("o programa nao abriu em par")?;
        a.continua(desde2)
    })
}

// ---------------------------------------------------------------------------
// HO23 — o CONTINUADO perdido
// ---------------------------------------------------------------------------

/// O `CONTINUADO` perdido: a dúvida. Na primeira vez B se cala, e o prazo
/// vence **sozinho** — o temporizador da conversa (`time.wake`, a HO-D1)
/// acorda o laço aos 40 s, sem aviso do fluxo, clique nem tecla; a tecla da
/// Pessoa no meio da espera é ignorada, com a edição congelada; na segunda, a
/// conexão cai. A janela diz "nao sei se continuou", a edição volta, e **Conferir** abre um
/// fluxo novo ao **mesmo** acolhedor e manda a `CONSULTA` do id: com o
/// `DESCONHECIDO`, A fica; com o `CONTINUADO`, solta — e o `SOLTO` vai no fluxo
/// da consulta.
pub(super) fn handoff_origem_o_continuado_perdido() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        // A primeira vez: B responde `DESCONHECIDO`.
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let estado = b.estado(id)?;
        // A tecla da Pessoa com a edição congelada não é lida.
        if !com_o_foco(a.camada) {
            return Err("a conversa perdeu o foco antes da tecla");
        }
        digitar_pelo_teclado("z")?;
        so_a_janela();
        // B se cala; o prazo passa com o laço dormindo, e o temporizador o
        // acorda — sem nenhum aviso do fluxo, clique nem tecla.
        esperar_ms(protocolo::handoff::PRAZO_DO_CONTINUADO + 1500)?;
        a.esperar_situacao("nao sei se continuou em par")
            .map_err(|_| "o temporizador nao acordou o prazo da origem")?;
        // A dúvida fechou o fluxo do handoff.
        let _ = b.fim_sem_mais();
        esperar_a_sessao_acabar()?;
        // A edição voltou — e a tecla de antes não foi lida.
        a.digitar("mensagem", "q")?;
        esperar_no_par(|| a.valor("mensagem") == format!("{RASCUNHO}q"), TETO)
            .map_err(|_| "a edicao nao voltou na duvida")?;
        a.continua(desde)?;
        let desde_da_consulta = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c = DeB::aceitar(desde_da_consulta, "consulta", ENDPOINT_DE_LA)?;
        match c.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou a CONSULTA do id");
            }
        }
        c.mandar(&Continuar::Desconhecido { id })?;
        c.fim_sem_mais()?;
        a.esperar_situacao("nao tem este handoff")?;
        a.continua(desde)?;
        drop(estado);
        // A segunda: o `CONTINUADO` na consulta, sem edição depois da
        // fotografia — o estado é o mesmo.
        esperar_a_sessao_acabar()?;
        let desde2 = crate::log::total_emitidos();
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        b2.aceito(id2, &codigo2)?;
        let _ = b2.estado(id2)?;
        b2.cair()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        let desde_da_consulta2 = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c2 = DeB::aceitar(desde_da_consulta2, "consulta", ENDPOINT_DE_LA)?;
        match c2.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id2 => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou a CONSULTA do id novo");
            }
        }
        c2.mandar(&Continuar::Continuado { id: id2 })?;
        match c2.receber()? {
            Some(Continuar::Solto { id: i }) if i == id2 => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o SOLTO na consulta");
            }
        }
        a.esperar_a_saida(desde_da_consulta2, SAIDA_CONTINUADA)?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// HO24 — a dúvida com edição depois da fotografia
// ---------------------------------------------------------------------------

/// Na dúvida a Pessoa edita — as duas cópias já são diferentes: o
/// `CONTINUADO` da `CONSULTA` **não solta**. A fica, a janela diz que mudou
/// aqui depois, e nenhum `SOLTO` sai. (A mutação M9 — soltar com edição — é
/// morta aqui.)
pub(super) fn handoff_origem_a_duvida_com_edicao() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let _ = b.estado(id)?;
        b.cair()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        a.digitar("mensagem", "depois")?;
        esperar_no_par(|| a.valor("mensagem") == format!("{RASCUNHO}depois"), TETO)
            .map_err(|_| "a edicao nao voltou na duvida")?;
        let desde_da_consulta = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c = DeB::aceitar(desde_da_consulta, "consulta", ENDPOINT_DE_LA)?;
        match c.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou a CONSULTA");
            }
        }
        c.mandar(&Continuar::Continuado { id })?;
        // A não manda o `SOLTO`: o fluxo acaba sem mais nada.
        c.fim_sem_mais()?;
        a.esperar_situacao("mudou aqui depois")?;
        a.continua(desde)
    })
}

// ---------------------------------------------------------------------------
// HO25 — o CONTINUADO de outro id, ou antes do ESTADO
// ---------------------------------------------------------------------------

/// O `CONTINUADO` fora do lugar: antes do `ESTADO` é protocolo, e A **fica**;
/// de outro id, depois do `ESTADO`, A não solta — a dúvida. Nenhum dos dois faz
/// A sair.
pub(super) fn handoff_origem_o_continuado_fora_do_lugar() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        // Antes do `ESTADO`: depois da `OFERTA`, o `CONTINUADO` do id.
        let desde = crate::log::total_emitidos();
        let (mut b, id, _) = comecar(a, desde)?;
        b.mandar(&Continuar::Continuado { id })?;
        b.fim_sem_mais()?;
        a.esperar_situacao("mandou o que nao devia")?;
        a.continua(desde)?;
        // De outro id, depois do `ESTADO`.
        esperar_a_sessao_acabar()?;
        let desde2 = crate::log::total_emitidos();
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        b2.aceito(id2, &codigo2)?;
        let _ = b2.estado(id2)?;
        let outro = Id([0x42; 16]);
        b2.mandar(&Continuar::Continuado { id: outro })?;
        b2.fim_sem_mais()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        a.continua(desde2)?;
        // O `RECUSADO` de outro id, na `OFERTA`: o fluxo acaba, e A fica. A
        // dúvida de antes se esquece com "Continuar aqui".
        a.clicar("Continuar aqui")?;
        a.esperar_situacao("continua aqui")?;
        esperar_a_sessao_acabar()?;
        let desde3 = crate::log::total_emitidos();
        let (mut b3, _, _) = comecar(a, desde3)?;
        b3.mandar(&Continuar::Recusado {
            id: outro,
            motivo: Motivo::Pessoa,
        })?;
        b3.fim_sem_mais()?;
        a.esperar_situacao("mandou o que nao devia")?;
        a.continua(desde3)
    })
}

// ---------------------------------------------------------------------------
// HO26 — a revogação no meio
// ---------------------------------------------------------------------------

/// A revogação em A no meio: a relação esquecida antes do `ESTADO` — A fica;
/// o dispositivo suspenso depois do `ESTADO` — a dúvida, e nunca o soltar; e a
/// retirada do `fabric.remote` do papel, que tira o fluxo de A. Nada do que o
/// outro Duke manda depois chega a A.
pub(super) fn handoff_origem_a_revogacao_no_meio() -> Resultado {
    com_a_conversa(|a, ela| {
        com_estado(a)?;
        // A relação esquecida pela Pessoa, antes do `ESTADO`.
        let desde = crate::log::total_emitidos();
        let (mut b, id, _) = comecar(a, desde)?;
        let r = fs_pedir(
            ela.chamador(),
            "device.forget",
            &format!(r#"{{"device":"dispositivo:{NOME_DO_PAR}"}}"#),
        );
        if !r.contains(r#""forgotten":true"#) {
            crate::log_error!("teste", "{}", r);
            return Err("device.forget nao passou");
        }
        a.esperar_situacao("a conexao com par caiu")?;
        let _ = b.fim_sem_mais();
        a.continua(desde)?;
        // O dispositivo suspenso, depois do `ESTADO`: a dúvida.
        crate::dispositivos::esquecer_de_teste();
        relacionar(ela.pessoa, NOME_DO_PAR, DO_PAR, "dispositivo", RELACAO)?;
        esperar_a_sessao_acabar()?;
        let desde2 = crate::log::total_emitidos();
        let (mut b2, id2, codigo2) = comecar(a, desde2)?;
        b2.aceito(id2, &codigo2)?;
        let _ = b2.estado(id2)?;
        admin("device.suspend", r#"{"device":"dispositivo:par"}"#, None)?;
        a.esperar_situacao("nao sei se continuou em par")?;
        // O `CONTINUADO` que B ainda manda não chega: o fluxo acabou.
        let _ = b2.mandar(&Continuar::Continuado { id: id2 });
        a.continua(desde2)?;
        crate::contencao::esquecer_de_teste();
        let _ = id;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// HO27 — a morte da origem no meio (M-EXEC)
// ---------------------------------------------------------------------------

/// A morte da origem no meio — antes do `ACEITO`, e depois do `ESTADO`: o
/// fluxo acaba para B, que **vê o fim**. (O `exec` da origem fecha os fluxos
/// pelo mesmo caminho do fim do processo, coberto pelos casos do fluxo, e o
/// que B faz do estado que não recebeu inteiro é do acolhedor, nos casos do
/// incremento 3.)
pub(super) fn handoff_origem_a_morte_no_meio() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, _, _) = comecar(a, desde)?;
        encerrar_na_malha(&a.canal, SAIDA_DA_CONVERSA)?;
        a.saiu.set(true);
        b.fim_sem_mais()?;
        Ok(())
    })?;
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let _ = b.estado(id)?;
        encerrar_na_malha(&a.canal, SAIDA_DA_CONVERSA)?;
        a.saiu.set(true);
        b.fim_sem_mais()?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// HO28 — o nome que não existe, e o de outra Pessoa
// ---------------------------------------------------------------------------

/// O nome que não existe e o dispositivo de outra Pessoa são a **mesma**
/// recusa, e A fica: nenhum pedido sai pelo enlace, nenhum fluxo abre, e a
/// janela diz a recusa do gate. Um nome fora do alfabeto do registro nem chega
/// ao gate.
pub(super) fn handoff_origem_o_nome_que_nao_existe() -> Resultado {
    com_a_conversa(|a, _| {
        let (_, edu) = pessoa_com_sessao("edu", "operador")?;
        relacionar(
            edu,
            "dele",
            8,
            "dispositivo",
            "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2",
        )?;
        let desde = crate::log::total_emitidos();
        let mut textos = Vec::new();
        for nome in ["naoexiste", "dele"] {
            a.continuar_em(nome)?;
            // A situação de antes ainda está lá até a nova: espera pelo nome.
            a.esperar_situacao(&format!("sem resposta de {nome}"))?;
            if !a.situacao().contains("DENY_") {
                return Err("a recusa do gate nao esta na janela");
            }
            textos.push(a.situacao().replace(nome, "<nome>"));
            if crate::enlace::pedidos() != 0 {
                return Err("a recusa do gate deixou um pedido na fila do enlace");
            }
        }
        if textos[0] != textos[1] {
            crate::log_error!("teste", "{:?}", textos);
            return Err("o nome que nao existe e o de outra Pessoa nao tem a mesma recusa");
        }
        // Um nome fora do alfabeto não chega ao gate.
        a.continuar_em("a/b")?;
        a.esperar_situacao("nome invalido")?;
        if crate::fluxo::contagem().1 != 0 {
            return Err("um fluxo abriu para o nome que nao existe");
        }
        a.continua(desde)
    })
}

// ---------------------------------------------------------------------------
// HO29 — a relação ocupada
// ---------------------------------------------------------------------------

/// Os fluxos daqui a outros dispositivos já estão no teto (DF-6: dois): a
/// abertura do handoff é recusada pela cota — `DENY_POLICY` —, A **fica**, e a
/// janela diz por quê. A cota que A encontra ao abrir é essa: o teto de um por
/// relação (`REMOTOS_POR_RELACAO`) é dos fluxos que o outro Duke abre para cá.
pub(super) fn handoff_origem_a_relacao_ocupada() -> Resultado {
    com_a_conversa(|a, ela| {
        // Os fluxos daqui a outros dispositivos, abertos por outro programa da
        // Pessoa — o `fluxos` — pela mesma relação: o teto é de dois
        // (`REMOTOS_QUE_SAEM`; o de um por relação, `REMOTOS_POR_RELACAO`, é
        // dos que o outro Duke abre para cá), e eles ficam pedidos.
        let outro = Ponta::lancar(ela.autoridade)?;
        let r = (|| -> Resultado {
            for n in [7, 8] {
                let r = fs_pedir(
                    outro.quem(),
                    "stream.open",
                    &format!(
                        r#"{{"endpoint":"e0e0e0e0e0e0e0e0:{n}","intent":"imagem.compartilhar","device":"dispositivo:{NOME_DO_PAR}"}}"#
                    ),
                );
                if fs_texto(&r, "stream").is_none() {
                    crate::log_error!("teste", "{}", r);
                    return Err("o outro programa nao abriu o fluxo que ocupa a relacao");
                }
            }
            let desde = crate::log::total_emitidos();
            a.continuar_em(NOME_DO_PAR)?;
            servir_a_descoberta(&o_acolhedor_de_la())?;
            a.esperar_situacao("nao abri em par")?;
            if !a.situacao().contains("DENY_POLICY") {
                crate::log_error!("teste", "{}", a.situacao());
                return Err("a janela nao diz por que a abertura foi recusada");
            }
            // Nada de handoff abriu: nenhum fluxo de A, e A fica de pé.
            if !ditas_na_malha(desde, "conversa: handoff ").is_empty() {
                return Err("a recusa da cota deixou um handoff pela metade");
            }
            a.continua(desde)
        })();
        let fim = outro.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// HO30 — o retomado
// ---------------------------------------------------------------------------

/// O retomado: a conversa pede o estado ao acolhedor local **antes** da
/// janela. Sem acolhedor, ela começa vazia, como sempre; com o acolhedor de
/// verdade, que não tem estado — o aceite espera a DH-4 —, o `PEDIR` chega a
/// ele, a resposta é `NADA`, e ela começa vazia também, sem dizer `ASSUMI`.
///
/// O que o `TOMA` faz — conferir como entrada não confiável, mostrar sem os
/// caracteres de direção, e só depois `ASSUMI` — não tem como correr aqui: o
/// acolhedor de verdade só tem estado depois do aceite, e a suíte não
/// oferece o nome `acolhedor` por um processo simulado — a descoberta só
/// mostra quem tem dono vivo. O trecho puro está no hospedeiro
/// (`protocolo::handoff`: o estado, a escolha do acolhedor e o texto para a
/// tela); o resto fica para a bancada de duas máquinas, com a DH-4.
pub(super) fn handoff_origem_o_retomado() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (autoridade, _, _) = bia_relacionada("dispositivo")?;
        let vazia = |camada: u32| -> Resultado {
            for i in 0..6 {
                if !valor_de(camada, &format!("linha {i}"))
                    .unwrap_or_default()
                    .is_empty()
                {
                    return Err("a conversa do retomado nao comecou vazia");
                }
            }
            if !valor_de(camada, "mensagem").unwrap_or_default().is_empty() {
                return Err("o rascunho do retomado nao comecou vazio");
            }
            Ok(())
        };
        // Sem acolhedor: começa vazia, como sempre.
        let desde = crate::log::total_emitidos();
        let (_p, resto) = NaMalha::lancar("conversa", autoridade, "conversa: pronta ")?;
        let canal = String::from(resto.split_once(' ').map_or("", |(_, c)| c));
        let camada = janela_da_conversa(None)?;
        let r = vazia(camada).and_then(|()| {
            if ditas_na_malha(desde, "conversa: assumi ").is_empty() {
                Ok(())
            } else {
                Err("a conversa assumiu sem estado")
            }
        });
        encerrar_na_malha(&canal, SAIDA_DA_CONVERSA)?;
        r?;
        // Com o acolhedor de verdade, sem estado: `PEDIR` e `NADA`.
        let a = Acolhedor::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let desde = crate::log::total_emitidos();
            let (_p, resto) = NaMalha::lancar("conversa", autoridade, "conversa: pronta ")?;
            let canal = String::from(resto.split_once(' ').map_or("", |(_, c)| c));
            let camada = janela_da_conversa(None)?;
            let r = vazia(camada).and_then(|()| {
                // O acolhedor leu o `PEDIR` (tipo 21) — a conversa perguntou — e
                // a conversa não assumiu nada.
                let leu = ditas_na_malha(desde, "acolhedor: recebi ")
                    .iter()
                    .any(|l| l.contains(" tipo 21 "));
                if !leu {
                    return Err("o acolhedor nao recebeu o PEDIR da conversa");
                }
                if !ditas_na_malha(desde, "conversa: assumi ").is_empty() {
                    return Err("a conversa assumiu sem estado");
                }
                Ok(())
            });
            encerrar_na_malha(&canal, SAIDA_DA_CONVERSA)?;
            r
        })();
        let fim = a.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// HO31 — outro programa pedindo o estado
// ---------------------------------------------------------------------------

/// Outro programa — que não é a conversa — pede ao acolhedor de verdade o
/// estado dela: `NADA`, e o acolhedor fecha o fluxo. (Sem estado em curso a
/// resposta já seria `NADA`; o que o acolhedor confere do programa que pede é
/// dos casos da máquina, no hospedeiro.)
pub(super) fn handoff_origem_outro_pede_o_estado() -> Resultado {
    com_o_par(|| {
        let (autoridade, _, _) = bia_relacionada("dispositivo")?;
        let a = Acolhedor::lancar(autoridade)?;
        // O outro programa: o `fluxos`, um processo de verdade da Pessoa.
        let outro = Ponta::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let quem = outro.quem();
            let r = fs_pedir(
                quem,
                "stream.open",
                &format!(r#"{{"endpoint":"{}","intent":"{RETOMAR}"}}"#, a.retomar),
            );
            let id = fs_texto(&r, "stream").ok_or_else(|| {
                crate::log_error!("teste", "{}", r);
                "o gate nao deixou o outro programa abrir handoff.retomar"
            })?;
            esperar_no_par(|| estado(quem, &id).0.as_deref() == Some("open"), TETO).map_err(
                |_| {
                    crate::log_error!("teste", "{:?}", estado(quem, &id));
                    "o acolhedor nao aceitou o fluxo local"
                },
            )?;
            let corpo = Retomar::Pedir {
                atividade: Atividade::Conversa,
            }
            .codificar()
            .map_err(|_| "o PEDIR nao se codifica")?;
            let q = quadro(&corpo).map_err(|_| "o PEDIR nao se enquadra")?;
            let w = escrever(quem, &id, &q);
            if !fs_ok(&w) {
                crate::log_error!("teste", "{}", w);
                return Err("o PEDIR nao saiu");
            }
            let mut leitor = Leitor::novo(MAIOR_CORPO);
            let mut achada = None;
            esperar_no_par(
                || {
                    if let Some((bytes, _)) = lidos(&ler(quem, &id, 4096)) {
                        leitor.juntar(&bytes);
                    }
                    if let Ok(Some(m)) = leitor.proximo() {
                        achada = Some(m);
                    }
                    achada.is_some()
                },
                TETO,
            )
            .map_err(|_| "o acolhedor nao respondeu ao PEDIR")?;
            match Retomar::decodificar(&achada.ok_or("sem resposta")?) {
                Ok(Retomar::Nada) => {}
                _ => return Err("o acolhedor deu o estado a quem nao e a conversa"),
            }
            let _ = sobre(quem, "stream.close", &id);
            Ok(())
        })();
        let fim = a.encerrar();
        let fim2 = outro.encerrar();
        r.and(fim).and(fim2)
    })
}

// ---------------------------------------------------------------------------
// HO32 — desistir antes do estado
// ---------------------------------------------------------------------------

/// A Pessoa desiste em A com o código na tela — "Continuar aqui", antes do
/// `ESTADO`: A manda o `DESISTO`, fecha o fluxo e fica; o botão fora da hora
/// (sem handoff) não faz nada.
pub(super) fn handoff_origem_desistir() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        // Sem handoff, o botão não faz nada.
        a.clicar("Continuar aqui")?;
        a.clicar("Conferir")?;
        esperar_ms(300)?;
        if !a.situacao().trim().is_empty() {
            return Err("um botao do handoff agiu sem handoff");
        }
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        a.clicar("Continuar aqui")?;
        match b.receber()? {
            Some(Continuar::Desisto { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o DESISTO");
            }
        }
        b.fim_sem_mais()?;
        a.esperar_situacao("a Pessoa desistiu")?;
        // O código antigo, depois da desistência, não vale.
        let mut c = b;
        let _ = c.aceito(id, &codigo);
        a.continua(desde)
    })
}

// ---------------------------------------------------------------------------
// HO33 — a escolha do acolhedor
// ---------------------------------------------------------------------------

/// A origem escolhe o acolhedor pelo que o kernel de lá atestou, e não só pelo
/// nome: nenhum candidato de nome `acolhedor` — outro nome; um selado de fora
/// com o nome — e A **fica**; dois de imagens diferentes com o nome, também.
/// Com dois da mesma imagem, o primeiro serve.
pub(super) fn handoff_origem_a_escolha_do_acolhedor() -> Resultado {
    com_a_conversa(|a, _| {
        let desde = crate::log::total_emitidos();
        let casos: [(&str, String); 3] = [
            (
                "nenhum acolhedor em par",
                resposta_da_descoberta(&[
                    ("e0e0e0e0e0e0e0e0:4", "conversa", RESUMO_DE_LA, None),
                    (
                        "e0e0e0e0e0e0e0e0:5",
                        "acolhedor",
                        RESUMO_DE_LA,
                        Some("aa11"),
                    ),
                ]),
            ),
            (
                "acolhedores diferentes em par",
                resposta_da_descoberta(&[
                    ("e0e0e0e0e0e0e0e0:4", "acolhedor", RESUMO_DE_LA, None),
                    (
                        "e0e0e0e0e0e0e0e0:5",
                        "acolhedor",
                        "0000000000000000000000000000000000000000000000000000000000000001",
                        None,
                    ),
                ]),
            ),
            ("nenhum acolhedor em par", resposta_da_descoberta(&[])),
        ];
        for (mensagem, resposta) in casos {
            a.continuar_em(NOME_DO_PAR)?;
            servir_a_descoberta(&resposta)?;
            a.esperar_situacao(mensagem)?;
            if crate::fluxo::contagem().1 != 0 {
                return Err("A abriu um fluxo sem acolhedor");
            }
        }
        // Dois da mesma imagem: o primeiro serve, e o `abrir` vai a ele.
        a.continuar_em(NOME_DO_PAR)?;
        servir_a_descoberta(&resposta_da_descoberta(&[
            (ENDPOINT_DE_LA, "acolhedor", RESUMO_DE_LA, None),
            ("e0e0e0e0e0e0e0e0:8", "acolhedor", RESUMO_DE_LA, None),
        ]))?;
        let mut b = DeB::aceitar(desde, "conversa oferecido", ENDPOINT_DE_LA)?;
        let _ = b.oferta()?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// HO34 — o prazo: o CONTINUADO tardio não vale
// ---------------------------------------------------------------------------

/// O `CONTINUADO` que chega depois dos 40 s do `ESTADO` não solta. Com o
/// temporizador do processo (`time.wake`, a HO-D1), a origem acorda **sozinha**
/// no prazo e duvida — o fluxo do handoff fecha —, de modo que a mensagem
/// tardia chega a um fluxo que a origem já fechou. (A leitura do relógio antes
/// de cada mensagem, que mata o `CONTINUADO` tardio quando o temporizador não
/// armou, continua no `Continuacao::andar`; com o temporizador armado, quem o
/// vence é o evento do relógio, e a mutação que tira o `tempo()` antes do
/// `receber` só se vê com o temporizador desarmado.)
pub(super) fn handoff_origem_o_continuado_tardio() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let _ = b.estado(id)?;
        // O prazo passa sem nenhum aviso de A, clique ou tecla: o processo
        // dorme no laço, e o temporizador o acorda.
        esperar_ms(protocolo::handoff::PRAZO_DO_CONTINUADO + 1500)?;
        a.esperar_situacao("nao sei se continuou em par")
            .map_err(|_| "o temporizador nao acordou o prazo da origem")?;
        // O `CONTINUADO` tardio chega a um fluxo que a origem já fechou — se
        // chega —, e nada solta.
        let _ = b.mandar(&Continuar::Continuado { id });
        a.esperar_situacao("nao sei se continuou em par")?;
        a.continua(desde)?;
        let _ = b.fim_sem_mais();
        Ok(())
    })
}

/// Um fio que não existe, para encher o teto do titular no caso seguinte —
/// fora dos que a suíte cria, e dos do caso do teto (`testes::temporizador`).
const FIO_FALSO_DO_TETO: u64 = 9_200_000;

/// O `CONTINUADO` tardio **sem** o temporizador: com o teto do titular cheio
/// (16 armados de fios que não existem, da identidade da cota da conversa),
/// o `time.wake` da conversa é recusado (`DENY_QUOTA`), e ela segue como antes
/// do temporizador — a falha aberta de `programas::relogio` —: dorme até a
/// mensagem seguinte, e o laço lê o relógio **antes** de cada mensagem. O
/// prazo já passou: a dúvida, e o tardio não solta. (A mutação que tira o
/// `tempo()` antes do `receber`, que o temporizador esconde no caso de cima,
/// é morta aqui.)
pub(super) fn handoff_origem_o_continuado_tardio_sem_temporizador() -> Resultado {
    com_a_conversa(|a, _| {
        let cota = crate::fios::identidade_do_processo(a.fio)
            .ok_or("a conversa nao tem identidade da cota")?;
        let chave = crate::eventos::Chave {
            vaga: 0,
            geracao: 0,
        };
        let r = (|| -> Resultado {
            if crate::temporizador::armado_de_teste(a.fio).is_some() {
                return Err("a conversa ja tinha um temporizador antes do handoff");
            }
            for k in 0..crate::temporizador::TETO_POR_TITULAR as u64 {
                crate::temporizador::armar_como_de_teste(
                    FIO_FALSO_DO_TETO + k,
                    chave,
                    cota,
                    600_000,
                )
                .map_err(|_| "o teto do titular nao encheu")?;
            }
            com_estado(a)?;
            let desde = crate::log::total_emitidos();
            let (mut b, id, codigo) = comecar(a, desde)?;
            b.aceito(id, &codigo)?;
            let _ = b.estado(id)?;
            // Sem o temporizador: o que vence o prazo é a leitura do relógio.
            if crate::temporizador::armado_de_teste(a.fio).is_some() {
                return Err("a conversa armou o temporizador com o teto cheio");
            }
            esperar_ms(protocolo::handoff::PRAZO_DO_CONTINUADO + 1500)?;
            b.mandar(&Continuar::Continuado { id })?;
            a.esperar_situacao("nao sei se continuou em par")?;
            a.continua(desde)?;
            let _ = b.fim_sem_mais();
            Ok(())
        })();
        crate::temporizador::esvaziar_de_teste();
        r
    })
}

// ---------------------------------------------------------------------------
// HO35 — o agente na janela da origem
// ---------------------------------------------------------------------------

/// O agente na árvore da conversa de A. Antes do handoff, o `set_value` põe no
/// campo um texto com a marca de direção, a de largura zero e o separador de
/// linha: o campo é do agente e fica como veio, mas o estado que viaja leva o
/// texto como a janela o mostra, com `?` no lugar deles. Com a edição
/// congelada — depois do `ESTADO` —, nem o `set_value` seguinte nem o
/// `cancel`, que esvazia o campo, o mudam: nem o que B tem, nem o que A
/// guarda, divergem pela mão de um agente.
pub(super) fn handoff_origem_o_agente_na_janela() -> Resultado {
    use crate::ui::{Acao, Origem};
    com_a_conversa(|a, _| {
        let indice = crate::superficies::com_descricao(a.camada, |d| {
            d.elementos.iter().position(|e| e.rotulo == "mensagem")
        })
        .flatten()
        .ok_or("a janela nao tem o campo da mensagem")?;
        let elemento = crate::ui::id_do_elemento(a.camada, indice)
            .ok_or("o campo da mensagem nao tem id na arvore")?;
        let hostil = "a\u{202e}b\u{200b}c\u{2028}d";
        crate::ui::agir(
            elemento,
            Acao::DefinirValor,
            Some(hostil),
            Origem::Agente(0),
        )
        .map_err(|_| "o agente nao pos o texto no campo")?;
        esperar_no_par(
            || valor_de(a.camada, "mensagem").as_deref() == Some(hostil),
            TETO,
        )
        .map_err(|_| "o campo nao ficou com o texto do agente")?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        match b.estado(id)? {
            Estado::Conversa { linhas, rascunho } if linhas.is_empty() && rascunho == "a?b?c?d" => {
            }
            outro => {
                crate::log_error!("teste", "{:?}", outro);
                return Err("o estado nao leva o rascunho como a janela o mostra");
            }
        }
        // Congelada: o agente não muda o campo.
        a.esperar_situacao("continuando em par")?;
        let _ = crate::ui::agir(
            elemento,
            Acao::DefinirValor,
            Some("intruso"),
            Origem::Agente(0),
        );
        esperar_ms(500)?;
        if valor_de(a.camada, "mensagem").as_deref() != Some(hostil) {
            return Err("o agente mudou o campo com a edicao congelada");
        }
        // Nem o `cancel`, que esvazia o campo: congelado, ele fica.
        let _ = crate::ui::agir(elemento, Acao::Cancelar, None, Origem::Agente(0));
        esperar_ms(500)?;
        if valor_de(a.camada, "mensagem").as_deref() != Some(hostil) {
            return Err("o agente esvaziou o campo com a edicao congelada");
        }
        a.continua(desde)?;
        // E o estado que B tem continua o da fotografia.
        b.mandar(&Continuar::Continuado { id })?;
        match b.receber()? {
            Some(Continuar::Solto { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o SOLTO");
            }
        }
        a.esperar_a_saida(desde, SAIDA_CONTINUADA)
    })
}

// ---------------------------------------------------------------------------
// HO48 — a ação da árvore não começa o handoff (a HO-A3)
// ---------------------------------------------------------------------------

/// A HO-A3, a (b), decidida em 7/12/2026: começar o handoff exige a
/// manifestação da Pessoa, e a ação genérica da árvore não basta. Com o nome
/// do par no campo, o `press` no "Continuar em" e o `confirm` no campo do
/// nome — de um agente e da Pessoa pelo console, as duas origens da árvore —
/// não começam nada: a atividade diz no log que ignorou cada um, não pede a
/// descoberta ao outro Duke e não mostra código. Depois, o clique da Pessoa
/// pelo ponteiro começa o handoff, e B o recusa. (A mutação que tirasse o
/// braço da árvore morre aqui: a primeira ação pediria a descoberta.)
pub(super) fn handoff_origem_a_acao_da_arvore() -> Resultado {
    a_acao_da_arvore(CONVERSA)
}

/// O corpo de [`handoff_origem_a_acao_da_arvore`] para a atividade `atv`.
fn a_acao_da_arvore(atv: Atv) -> Resultado {
    use crate::ui::{Acao, Origem};
    com_a(atv, |a, _| {
        let id_de = |rotulo: &str| -> Result<u32, &'static str> {
            let indice = crate::superficies::com_descricao(a.camada, |d| {
                d.elementos.iter().position(|e| e.rotulo == rotulo)
            })
            .flatten()
            .ok_or("a janela nao tem o elemento")?;
            crate::ui::id_do_elemento(a.camada, indice).ok_or("o elemento nao tem id na arvore")
        };
        let botao = id_de("Continuar em")?;
        let campo = id_de("nome do outro Duke")?;
        let ignorado = format!(
            "{}: o Continuar em pela arvore nao comeca o handoff",
            a.atv.nome
        );
        let desde = crate::log::total_emitidos();
        // O `confirm` pede o arrendamento do campo, que é de quem o editou
        // por último: o agente põe o nome com `set_value` e age; depois a
        // Pessoa digita — e toma o campo, pela preempção dela — e age.
        let agente = Origem::Agente(0);
        crate::ui::agir(campo, Acao::DefinirValor, Some(NOME_DO_PAR), agente)
            .map_err(|_| "a arvore recusou o set_value, e o caso nao prova nada")?;
        let acoes = [
            (botao, Acao::Pressionar, agente),
            (campo, Acao::Confirmar, agente),
            (botao, Acao::Pressionar, Origem::Pessoa),
            (campo, Acao::Confirmar, Origem::Pessoa),
        ];
        for (n, (id, acao, origem)) in acoes.into_iter().enumerate() {
            if n == 2 {
                a.digitar(
                    "nome do outro Duke",
                    &format!("{}{}", "\u{8}".repeat(40), NOME_DO_PAR),
                )?;
            }
            crate::ui::agir(id, acao, None, origem)
                .map_err(|_| "a arvore recusou a acao, e o caso nao prova nada")?;
            esperar_ate(|| linhas_do_programa(desde, &ignorado) == n + 1, TETO).map_err(|_| {
                crate::log_error!("teste", "acao {} de {:?}", n, origem);
                "a atividade nao disse que ignorou a acao da arvore"
            })?;
        }
        // Nada começou: nenhuma descoberta na fila do enlace, nenhum código.
        esperar_ms(500)?;
        if crate::enlace::tomar().is_some() {
            return Err("a acao da arvore pediu a descoberta ao outro Duke");
        }
        if a.situacao().contains("digite") {
            return Err("a acao da arvore mostrou o codigo");
        }
        // O clique da Pessoa começa.
        let (mut b, id, _) = comecar(a, desde)?;
        b.mandar(&Continuar::Recusado {
            id,
            motivo: Motivo::Pessoa,
        })?;
        b.fim_sem_mais()?;
        a.esperar_situacao("a Pessoa recusou em par")?;
        a.continua(desde)
    })
}

// ---------------------------------------------------------------------------
// HO36 — o retomado com o TOMA
// ---------------------------------------------------------------------------

/// A conversa lançada como a Pessoa, sem esperar a janela: o retomado pede o
/// estado **antes** de dizer `pronta`, e quem responde no lugar do acolhedor
/// precisa responder enquanto ela espera.
fn lancar_sem_esperar(autoridade: Autoridade) -> Result<u64, &'static str> {
    let caminho = format!("{}/conversa", crate::usuario::DIRETORIO_DOS_COMPILADOS);
    crate::usuario::lancar_como(Some(&caminho), autoridade)
}

/// Espera a conversa lançada depois de `desde` dizer `pronta`, e devolve o
/// canal dela.
fn canal_da_pronta(desde: u64) -> Result<String, &'static str> {
    let resto = dito_na_malha(desde, "conversa: pronta ")?;
    Ok(String::from(resto.split_once(' ').map_or("", |(_, c)| c)))
}

/// O fluxo que espera no `endpoint` de `quem`, aceito — no máximo um
/// `stream.accept` a cada 100 ms: o aceite é do plano de controle, e gasta o
/// balde da sessão da Pessoa, o mesmo de que a conversa precisa para começar.
fn aceitar_devagar(quem: Chamador, endpoint: &str, ultimo: &mut u64) -> Option<String> {
    let agora = crate::tempo::uptime_ms();
    if agora < ultimo.saturating_add(100) {
        return None;
    }
    *ultimo = agora;
    fs_texto(&aceitar(quem, endpoint), "stream")
}

/// Encerra a conversa do `canal` e espera a janela dela sair da árvore: a
/// próxima conversa do caso não pode achar a janela desta.
fn encerrar_e_esperar(canal: &str) -> Resultado {
    encerrar_na_malha(canal, SAIDA_DA_CONVERSA)?;
    esperar_no_par(|| camada_de("Conversa").is_none(), TETO)
        .map_err(|_| "a janela da conversa encerrada nao saiu da arvore")
}

/// O retomado com um `TOMA` de verdade — o que o HO30 não alcança: o processo
/// do **acolhedor de verdade** (a imagem `acolhedor`, sem editor) tem o
/// endpoint de `handoff.retomar` trocado por um sem aviso — retirado e
/// oferecido de novo pela suíte, como o processo dele —, e a suíte responde
/// por esse endpoint no lugar do laço do acolhedor. Nenhum programa novo na
/// imagem e nenhuma porta no programa: é a conversa de sempre, escolhendo
/// pelo nome e pela imagem atestados.
///
/// - Um programa da Pessoa que **não** é o acolhedor (o `fluxos`) oferece
///   `handoff.retomar`: a conversa não o escolhe — nenhum fluxo chega a ele —,
///   e começa vazia.
/// - O `TOMA` com a marca de direção, a de largura zero e uma linha comum: a
///   conversa confere, **mostra** — com `?` no lugar dos invisíveis — e só
///   então diz `ASSUMI`: quando o `ASSUMI` chega, a janela já mostra o estado.
/// - O `TOMA` que não confere (um caractere de controle): `NAO_ASSUMI`, e a
///   conversa começa vazia.
pub(super) fn handoff_origem_o_retomado_com_o_toma() -> Resultado {
    if crate::tela::tela_fisica().is_none() {
        return Err("esta maquina deveria ter framebuffer e nao tem");
    }
    com_o_par(|| {
        let (autoridade, _, _) = bia_relacionada("dispositivo")?;
        // Quem não é o acolhedor oferece `handoff.retomar`: nada chega a ele.
        let outro = Ponta::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let quem = outro.quem();
            let r = fs_pedir(
                quem,
                "fabric.offer",
                &format!(r#"{{"intent":"{RETOMAR}"}}"#),
            );
            let e = fs_texto(&r, "endpoint").ok_or_else(|| {
                crate::log_error!("teste", "{}", r);
                "o fluxos nao ofereceu handoff.retomar"
            })?;
            let desde = crate::log::total_emitidos();
            lancar_sem_esperar(autoridade)?;
            let mut aberto = false;
            let mut pronta = false;
            let mut ultimo = 0;
            let _ = esperar_no_par(
                || {
                    if aceitar_devagar(quem, &e, &mut ultimo).is_some() {
                        aberto = true;
                    }
                    pronta = !ditas_na_malha(desde, "conversa: pronta ").is_empty();
                    aberto || pronta
                },
                TETO,
            );
            if aberto {
                return Err("a conversa pediu o estado a quem nao e o acolhedor");
            }
            let canal = canal_da_pronta(desde)?;
            // Depois de pronta, também nada espera no endpoint do `fluxos`.
            let tarde = fs_texto(&aceitar(quem, &e), "stream").is_some();
            let r = if tarde {
                Err("a conversa pediu o estado a quem nao e o acolhedor")
            } else if !ditas_na_malha(desde, "conversa: assumi ").is_empty() {
                Err("a conversa assumiu sem acolhedor")
            } else {
                Ok(())
            };
            encerrar_e_esperar(&canal)?;
            r
        })();
        let fim = outro.encerrar();
        r?;
        fim?;
        // O acolhedor de verdade, com o endpoint do retomado trocado por um
        // sem aviso: quem aceita por ele é a suíte.
        let ac = Acolhedor::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let quem = ac.p.chamador();
            let w = fs_pedir(
                quem,
                "fabric.withdraw",
                &format!(r#"{{"endpoint":"{}"}}"#, ac.retomar),
            );
            if !fs_ok(&w) {
                crate::log_error!("teste", "{}", w);
                return Err("o endpoint do retomado nao saiu");
            }
            let r = fs_pedir(
                quem,
                "fabric.offer",
                &format!(r#"{{"intent":"{RETOMAR}"}}"#),
            );
            let e2 = fs_texto(&r, "endpoint").ok_or_else(|| {
                crate::log_error!("teste", "{}", r);
                "o acolhedor nao ofereceu de novo handoff.retomar"
            })?;
            if e2 == ac.retomar {
                return Err("a oferta nova devolveu o endpoint retirado");
            }
            // Responde um `TOMA` com `estado` a uma conversa que acaba de
            // começar, e devolve a resposta dela e o canal.
            let tomar = |estado: Vec<u8>| -> Result<(Retomar, String, u64), &'static str> {
                let desde = crate::log::total_emitidos();
                lancar_sem_esperar(autoridade)?;
                let mut id = None;
                let mut ultimo = 0;
                esperar_no_par(
                    || {
                        id = aceitar_devagar(quem, &e2, &mut ultimo);
                        id.is_some()
                    },
                    TETO,
                )
                .map_err(|_| "a conversa nao pediu o estado ao acolhedor")?;
                let id = id.ok_or("sem o fluxo do retomado")?;
                let mut leitor = Leitor::novo(MAIOR_CORPO);
                let mut proxima = || -> Result<Vec<u8>, &'static str> {
                    let mut achada = None;
                    esperar_no_par(
                        || {
                            if let Some((bytes, _)) = lidos(&ler(quem, &id, 4096)) {
                                leitor.juntar(&bytes);
                            }
                            if let Ok(Some(m)) = leitor.proximo() {
                                achada = Some(m);
                            }
                            achada.is_some()
                        },
                        TETO,
                    )
                    .map_err(|_| "o retomado nao mandou a mensagem esperada")?;
                    achada.ok_or("sem mensagem")
                };
                match Retomar::decodificar(&proxima()?) {
                    Ok(Retomar::Pedir {
                        atividade: Atividade::Conversa,
                    }) => {}
                    _ => return Err("o retomado nao mandou o PEDIR da conversa"),
                }
                let corpo = Retomar::Toma { estado }
                    .codificar()
                    .map_err(|_| "o TOMA nao se codifica")?;
                let q = quadro(&corpo).map_err(|_| "o TOMA nao se enquadra")?;
                if !fs_ok(&escrever(quem, &id, &q)) {
                    return Err("o TOMA nao saiu");
                }
                let resposta = Retomar::decodificar(&proxima()?)
                    .map_err(|_| "o retomado respondeu o que nao se le")?;
                let _ = sobre(quem, "stream.close", &id);
                let canal = canal_da_pronta(desde)?;
                Ok((resposta, canal, desde))
            };
            // O estado com a direção e a largura zero.
            let estado = Estado::Conversa {
                linhas: alloc::vec![String::from("a\u{202e}b"), String::from("ok")],
                rascunho: String::from("r\u{200b}s"),
            }
            .codificar()
            .map_err(|_| "o estado do caso nao se codifica")?;
            let (resposta, canal, desde) = tomar(estado)?;
            let camada = janela_da_conversa(None)?;
            // Sem esperar: o `ASSUMI` já chegou, e a janela já o mostrava.
            let mostrou = valor_de(camada, "linha 0").as_deref() == Some("a?b")
                && valor_de(camada, "linha 1").as_deref() == Some("ok")
                && valor_de(camada, "mensagem").as_deref() == Some("r?s");
            let r = match resposta {
                Retomar::Assumi if mostrou => {
                    dito_na_malha(desde, "conversa: assumi 2 linhas").map(|_| ())
                }
                Retomar::Assumi => {
                    crate::log_error!(
                        "teste",
                        "linha0={:?} linha1={:?} mensagem={:?}",
                        valor_de(camada, "linha 0"),
                        valor_de(camada, "linha 1"),
                        valor_de(camada, "mensagem")
                    );
                    Err("o retomado disse ASSUMI sem mostrar o estado como a janela mostra")
                }
                _ => Err("o retomado nao assumiu um estado que confere"),
            };
            encerrar_e_esperar(&canal)?;
            r?;
            // O estado que não confere: uma linha com um caractere de
            // controle (o BEL).
            let ruim = alloc::vec![1, 3, 0, b'a', 0x07, b'b', 0, 0];
            let (resposta, canal, desde) = tomar(ruim)?;
            let camada = janela_da_conversa(None)?;
            let vazia = (0..6).all(|i| {
                valor_de(camada, &format!("linha {i}"))
                    .unwrap_or_default()
                    .is_empty()
            });
            let r = match resposta {
                Retomar::NaoAssumi if vazia => {
                    if ditas_na_malha(desde, "conversa: assumi ").is_empty() {
                        Ok(())
                    } else {
                        Err("a conversa assumiu um estado que nao confere")
                    }
                }
                Retomar::NaoAssumi => Err("a conversa mostrou um estado que nao confere"),
                _ => Err("o retomado nao disse NAO_ASSUMI a um estado que nao confere"),
            };
            encerrar_e_esperar(&canal)?;
            r
        })();
        let fim = ac.encerrar();
        r.and(fim)
    })
}

// ---------------------------------------------------------------------------
// A I-4a — o handoff fixado no dispositivo e na relação da escolha
// ---------------------------------------------------------------------------

/// O dispositivo de teste que toma o nome do par depois da escolha: outra
/// chave.
const QUEM_TOMA_O_NOME: u8 = 9;

/// A relação de um pareamento novo com o mesmo nome.
const RELACAO_NOVA: &str = "f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3";

/// A Pessoa desfaz a relação com o par, pelo nome (`device.forget`).
fn esquecer_o_par(ela: &Ela) -> Resultado {
    let r = fs_pedir(
        ela.chamador(),
        "device.forget",
        &format!(r#"{{"device":"dispositivo:{NOME_DO_PAR}"}}"#),
    );
    if !r.contains(r#""forgotten":true"#) {
        crate::log_error!("teste", "{}", r);
        return Err("device.forget nao passou");
    }
    Ok(())
}

/// Espera a origem dizer, depois de `desde`, a linha `handoff <id> <fim>` —
/// `duvida`, `consulta recusada: <codigo>`.
fn esperar_a_linha(a: &A, desde: u64, fim: &str) -> Resultado {
    let prefixo = format!("{}: handoff ", a.atv.nome);
    esperar_no_par(
        || {
            ditas_na_malha(desde, &prefixo)
                .iter()
                .any(|l| l.ends_with(fim))
        },
        TETO,
    )
    .map_err(|_| {
        crate::log_error!("teste", "esperava `handoff <id> {}`", fim);
        "a origem nao disse o que se esperava do handoff"
    })
}

/// A Pessoa clica em Conferir, na dúvida, e a abertura da `CONSULTA` é
/// recusada com `codigo`: nenhum fluxo de consulta abriu — o id do handoff não
/// foi a ninguém —, e a origem continua na dúvida, com a recusa na janela.
fn conferir_recusado(a: &A, codigo: &str) -> Resultado {
    let desde = crate::log::total_emitidos();
    a.clicar("Conferir")?;
    esperar_a_linha(a, desde, &format!("consulta recusada: {codigo}"))?;
    let prefixo = format!("{}: handoff ", a.atv.nome);
    if ditas_na_malha(desde, &prefixo)
        .iter()
        .any(|l| l.contains(" consulta no fluxo "))
    {
        return Err("a CONSULTA abriu um fluxo depois da recusa");
    }
    a.esperar_situacao(&format!("nao abri: {codigo}"))?;
    a.esperar_situacao("nao sei se continuou em par")
}

/// HO45 — o `stream.open` fixado, no kernel: com `expect_key` e
/// `expect_relation` — a chave do dispositivo e a relação que a descoberta deu
/// —, o fluxo ao par só abre se o nome, decidido agora pelo gate, ainda é
/// daquela chave **e** daquela relação. Outra chave com a mesma relação, ou a
/// mesma chave com outra relação: `CONFLICT`, e nada entra na tabela. Os dois
/// vão juntos e só com `device`, e a forma errada é recusada
/// (`INVALID_ARGUMENT`) — nunca ignorada. (Mata as mutações da conferência
/// tirada do kernel, da que compara só a chave e da que compara só a relação,
/// e a do par que aceita um só dos dois.)
pub(super) fn handoff_origem_o_dispositivo_fixado() -> Resultado {
    com_o_par(|| {
        let (autoridade, _) = bia_no_teclado()?;
        let p = Ponta::lancar(autoridade)?;
        let r = (|| -> Resultado {
            let chave = sigilo::hex(&super::enlace::chave_de_dispositivo(DO_PAR));
            let outra = sigilo::hex(&super::enlace::chave_de_dispositivo(QUEM_TOMA_O_NOME));
            let abrir = |device: bool, extra: &str| {
                let device = if device {
                    format!(r#","device":"dispositivo:{NOME_DO_PAR}""#)
                } else {
                    String::new()
                };
                fs_pedir(
                    p.quem(),
                    "stream.open",
                    &format!(
                        r#"{{"endpoint":"e0e0e0e0e0e0e0e0:7","intent":"imagem.compartilhar"{device}{extra}}}"#
                    ),
                )
            };
            // A chave em maiúsculas, e com um `+` no lugar de um dígito: a
            // leitura do número aceitaria as duas, e nenhuma é a forma.
            let maiuscula = chave.to_uppercase();
            if maiuscula == chave {
                return Err("a chave de teste nao tem letra para a forma maiuscula");
            }
            let com_mais = format!("+{}", &chave[1..]);
            let antes = crate::fluxo::contagem();
            let antes_da_auditoria = crate::autorizacao::ultimo_registro();
            let casos = [
                (
                    true,
                    format!(r#","expect_key":"{chave}""#),
                    "INVALID_ARGUMENT",
                ),
                (
                    true,
                    format!(r#","expect_key":"{maiuscula}","expect_relation":"{RELACAO}""#),
                    "INVALID_ARGUMENT",
                ),
                (
                    true,
                    format!(r#","expect_key":"{com_mais}","expect_relation":"{RELACAO}""#),
                    "INVALID_ARGUMENT",
                ),
                (
                    true,
                    format!(r#","expect_relation":"{RELACAO}""#),
                    "INVALID_ARGUMENT",
                ),
                (
                    true,
                    format!(
                        r#","expect_key":"{}","expect_relation":"{RELACAO}""#,
                        &chave[..62]
                    ),
                    "INVALID_ARGUMENT",
                ),
                // O começo da relação, como o `from.relation` o mostra, não é
                // a relação.
                (
                    true,
                    format!(
                        r#","expect_key":"{chave}","expect_relation":"{}""#,
                        &RELACAO[..8]
                    ),
                    "INVALID_ARGUMENT",
                ),
                (
                    false,
                    format!(r#","expect_key":"{chave}","expect_relation":"{RELACAO}""#),
                    "INVALID_ARGUMENT",
                ),
                (
                    true,
                    format!(r#","expect_key":"{outra}","expect_relation":"{RELACAO}""#),
                    "CONFLICT",
                ),
                (
                    true,
                    format!(r#","expect_key":"{chave}","expect_relation":"{RELACAO_NOVA}""#),
                    "CONFLICT",
                ),
            ];
            for (device, extra, codigo) in &casos {
                let r = abrir(*device, extra);
                if !super::recusa_de_mensagem(&r, codigo) || fs_texto(&r, "stream").is_some() {
                    crate::log_error!("teste", "{} -> {}", extra, r);
                    return Err("o stream.open fixado nao recusou o que devia");
                }
            }
            if crate::fluxo::contagem() != antes {
                return Err("uma abertura recusada deixou um fluxo na tabela");
            }
            // Cada forma errada foi gravada, com o motivo dela.
            let invalidas = casos
                .iter()
                .filter(|(_, _, codigo)| *codigo == "INVALID_ARGUMENT")
                .count();
            let gravadas = super::registros_depois(antes_da_auditoria, |e| {
                e.metodo == "stream.open"
                    && e.codigo == politica::Codigo::InvalidArgument
                    && e.detalhe.contains("expect_")
            });
            if gravadas.len() != invalidas {
                crate::log_error!(
                    "teste",
                    "{} de {}: {:?}",
                    gravadas.len(),
                    invalidas,
                    gravadas
                );
                return Err("a recusa da forma errada do fixado nao foi gravada");
            }
            // A chave e a relação de agora: abre.
            let r = abrir(
                true,
                &format!(r#","expect_key":"{chave}","expect_relation":"{RELACAO}""#),
            );
            if fs_texto(&r, "stream").is_none() {
                crate::log_error!("teste", "{}", r);
                return Err("o stream.open fixado no dispositivo de agora nao abriu");
            }
            Ok(())
        })();
        let fim = p.encerrar();
        r.and(fim)
    })
}

/// HO46 — o nome não redireciona a `CONSULTA`. Na dúvida:
///
/// 1. a conexão caiu, e a `CONSULTA` vai ao **mesmo** dispositivo, pela mesma
///    relação — o aperto com a chave dele, ao mesmo acolhedor —: a volta dele
///    continua valendo; ele cai de novo sem responder, e A segue na dúvida;
/// 2. a Pessoa desfaz a relação: o gate recusa a `CONSULTA` (o nome não
///    existe), e A segue na dúvida;
/// 3. o nome é pareado de novo com **outra chave** — e a mesma relação, que
///    quem registra primeiro sorteia —: o kernel recusa a abertura
///    (`CONFLICT`) antes de ela sair, e o id do handoff não vai a quem tomou o
///    nome;
/// 4. o nome volta à **mesma chave** por um **pareamento novo** (outra
///    relação): também `CONFLICT`;
/// 5. "Continuar aqui" esquece o handoff. A nunca soltou.
///
/// (Mata as mutações da `CONSULTA` aberta pelo nome sem o fixado, da
/// conferência tirada do kernel, da que compara só a chave e da que compara só
/// a relação.)
pub(super) fn handoff_origem_a_consulta_nao_muda_de_dispositivo() -> Resultado {
    com_a_conversa(|a, ela| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let _ = b.estado(id)?;
        b.cair()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        // 1. A perda da conexão, e a volta do mesmo dispositivo.
        let desde1 = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c = DeB::aceitar(desde1, "consulta", ENDPOINT_DE_LA)?;
        match c.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("a CONSULTA nao foi ao mesmo dispositivo");
            }
        }
        c.cair()?;
        esperar_a_linha(a, desde1, " duvida")?;
        a.esperar_situacao("nao sei se continuou em par")?;
        // 2. A relação desfeita.
        esquecer_o_par(ela)?;
        conferir_recusado(a, "DENY_RESOURCE")?;
        // 3. O mesmo nome, outra chave, a mesma relação.
        relacionar(
            ela.pessoa,
            NOME_DO_PAR,
            QUEM_TOMA_O_NOME,
            "dispositivo",
            RELACAO,
        )?;
        conferir_recusado(a, "CONFLICT")?;
        // 4. O mesmo nome e a mesma chave, por um pareamento novo.
        esquecer_o_par(ela)?;
        relacionar(ela.pessoa, NOME_DO_PAR, DO_PAR, "dispositivo", RELACAO_NOVA)?;
        conferir_recusado(a, "CONFLICT")?;
        // 5. A Pessoa fica com a atividade.
        a.clicar("Continuar aqui")?;
        a.esperar_situacao("continua aqui")?;
        a.continua(desde)
    })
}

/// HO47 — a resposta de outro dispositivo. Na dúvida, a `CONSULTA` abre ao
/// dispositivo da escolha, e quem responde à sessão é **outro** — a chave de
/// outro dispositivo, no endereço do par —: ele não lê o aperto, que vai
/// cifrado para a chave fixada pela relação, e nada do que ele mandasse
/// chegaria à origem. A conexão cai, e A segue na dúvida, sem soltar. Depois,
/// o dispositivo da escolha responde a uma `CONSULTA` nova com o `CONTINUADO`,
/// e só então A solta. (É a demonstração do que o enlace já garante — D1 a
/// D10 — no caminho do handoff; a mutação que soltasse no fim da consulta sem
/// o `CONTINUADO` morre aqui.)
pub(super) fn handoff_origem_a_resposta_de_outro_dispositivo() -> Resultado {
    com_a_conversa(|a, _| {
        com_estado(a)?;
        let desde = crate::log::total_emitidos();
        let (mut b, id, codigo) = comecar(a, desde)?;
        b.aceito(id, &codigo)?;
        let _ = b.estado(id)?;
        b.cair()?;
        a.esperar_situacao("nao sei se continuou em par")?;
        let desde1 = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let n = fluxo_de_a(desde1, "consulta")?;
        lancar_a_sessao_saindo(n)?;
        let mut outro = ParQueAceita::novo(QUEM_TOMA_O_NOME);
        if outro.aceitar_o_aperto().is_ok() {
            return Err("outro dispositivo leu o aperto da CONSULTA");
        }
        fechar_a_linha();
        esperar_a_sessao_acabar()?;
        esperar_a_linha(a, desde1, " duvida")?;
        a.esperar_situacao("nao sei se continuou em par")?;
        a.continua(desde)?;
        // O dispositivo da escolha, numa CONSULTA nova.
        let desde2 = crate::log::total_emitidos();
        a.clicar("Conferir")?;
        let mut c = DeB::aceitar(desde2, "consulta", ENDPOINT_DE_LA)?;
        match c.receber()? {
            Some(Continuar::Consulta { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("a CONSULTA nova nao foi ao dispositivo da escolha");
            }
        }
        c.mandar(&Continuar::Continuado { id })?;
        match c.receber()? {
            Some(Continuar::Solto { id: i }) if i == id => {}
            outra => {
                crate::log_error!("teste", "{:?}", outra);
                return Err("A nao mandou o SOLTO ao dispositivo da escolha");
            }
        }
        a.esperar_a_saida(desde2, SAIDA_CONTINUADA)
    })
}
