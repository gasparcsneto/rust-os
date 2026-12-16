//! A continuação de uma atividade em outro Duke, do lado de **A** e do
//! **retomado**: a origem que oferece, mostra o código, manda o estado e solta,
//! e o programa lançado em B que pede o estado ao acolhedor.
//!
//! É o runtime da origem do handoff (`docs/HANDOFF.md`, incremento 4), sobre a
//! máquina pura de [`protocolo::handoff`] — a [`Origem`] decide cada passo; este
//! módulo faz o que ela manda: descobre o acolhedor, abre o fluxo, escreve,
//! lê, fecha — e lhe diz o que aconteceu. A janela é do programa da atividade
//! (a `conversa`): ele pede [`Continuacao::iniciar`], dá a fotografia do estado
//! quando a máquina a pede ([`Efeito::Fotografar`]), e mostra o texto de
//! [`Continuacao::situacao`].
//!
//! # O que este módulo é, e o que não é
//!
//! - **Não é autoridade.** Cada operação daqui — a descoberta no outro Duke,
//!   a abertura, a escrita, a leitura, o `random.read` — é um pedido ao gate de
//!   A, com a autoridade da Pessoa que lançou o programa e o manifesto dele. O
//!   que viaja é o id, a atividade, o estado e, de B para A, o código: nunca
//!   identidade, papel, permissão nem decisão.
//! - **O código não viaja.** Ele sai do `random.read`, aparece na tela de A
//!   ([`Continuacao::situacao`]) e é conferido aqui contra o que B mandou no
//!   `ACEITO`. Nenhuma mensagem de A o leva, e ele não vai ao log.
//! - **Na dúvida, a origem não solta.** A origem só solta com o `CONTINUADO` do
//!   id em curso, no fluxo que ela abriu, ou — na dúvida — com o do fluxo da
//!   `CONSULTA`, se nada mudou desde a fotografia. Antes de cada mensagem o
//!   laço lê o relógio e deixa a máquina vencer os prazos: um `CONTINUADO`
//!   tardio não vale.
//!
//! # A escolha do acolhedor
//!
//! A Pessoa digita o nome que deu ao outro Duke no pareamento, e a descoberta
//! o procura **no dispositivo dela com esse nome** (`fabric.send` e
//! `fabric.remote`, decididos pelo gate de A). O acolhedor é o candidato que
//! [`escolher_acolhedor`](protocolo::handoff::escolher_acolhedor) aceita: o
//! nome do manifesto e a imagem do disco dos programas de lá, sem editor — o
//! que o kernel de B atestou, e não só o nome. O endpoint escolhido fica
//! guardado: a `CONSULTA` vai a ele, e não ao primeiro `acolhedor` que a
//! descoberta de agora achar — dois acolhedores da Pessoa em B têm tabelas
//! separadas.
//!
//! # O dispositivo escolhido, fixado (a I-4a)
//!
//! O nome serve para a Pessoa escolher, e só: no momento em que ela escolhe,
//! a descoberta devolve, com a resposta, a chave do dispositivo que
//! respondeu e a relação de pareamento por onde ela veio ([`malha::Fixo`]) —
//! a identidade que o enlace prova e a relação que o gate de A resolveu. A
//! origem guarda as duas, e **toda** abertura seguinte — a do handoff e a de
//! cada `CONSULTA` — as devolve ao kernel
//! ([`fluxo::abrir_no_par_fixado_avisando`]): se o nome passou a outro
//! dispositivo, ou a outra relação — a relação desfeita e o nome pareado de
//! novo, com outra chave ou com a mesma —, a abertura é recusada (`CONFLICT`)
//! antes de chegar a ele, e a origem fica na dúvida. As mensagens e as
//! respostas vêm só pelos fluxos assim abertos, que o kernel prende àquela
//! chave e àquela relação, e acaba se a relação sai.
//!
//! # O que fica no log
//!
//! O id (8 hex), a atividade e o desfecho. Nunca o estado, o código, nem o nome
//! que a Pessoa digitou a não ser no fim (`continuada em <nome>`).
//!
//! # Os prazos
//!
//! Os prazos de A — 90 s do `OFERTA` ao `ACEITO`, 40 s do `ESTADO` ao
//! `CONTINUADO` e da `CONSULTA` à resposta — não esperam mais o acordar de
//! outro: [`Continuacao::proximo_prazo`] diz o mais próximo, e o programa da
//! atividade o arma no temporizador do processo (`time.wake`, a HO-D1, pela
//! [`Passagem`](crate::passagem::Passagem)). O kernel acorda o laço no prazo
//! com um evento
//! [`Relogio`](crate::laco::Acontecimento::Relogio), e [`Continuacao::tempo`]
//! faz o que o prazo manda — como sempre, pela leitura do relógio. O evento só
//! acorda. O temporizador que não se arma deixa a origem como era: o prazo
//! vence no acordar seguinte, e o laço lê o relógio **antes** de cada
//! mensagem, de modo que um `CONTINUADO` tardio nunca vale.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use protocolo::handoff::{
    self as proto, Atividade, BYTES_DO_ACASO, Candidatura, Continuar, FaseOrigem, MAIOR_CORPO,
    Motivo, Origem, Passo, PorQue, Retomar, id_e_codigo_do_acaso, nome_de_dispositivo_valido,
    quebrar_em_linhas, zerar,
};
use protocolo::quadro::{Leitor, quadro};

use crate::escreverln;
use crate::fluxo::{self, EscritaPendente, Fluxo, MAIOR_PEDACO};
use crate::handoff::{CONTINUAR, RETOMAR};
use crate::laco::Laco;
use crate::malha::{self, Candidato, Fixo};
use crate::nativo;
use crate::quadro::{Entrada, Lido};

/// Quantos caracteres cabem numa linha da situação: a largura da janela da
/// conversa.
pub const LARGURA: usize = 34;

/// Quantas linhas a situação tem, no máximo.
pub const LINHAS_DA_SITUACAO: usize = 4;

/// O pedido de estado do retomado: cada espera do acolhedor, em
/// milissegundos, e quantas — 8 s no total, abaixo dos 10 s que o acolhedor dá.
const ESPERA_DO_RETOMADO_MS: u64 = 500;
const ESPERAS_DO_RETOMADO: usize = 16;

/// Quanto o retomado espera o fluxo local abrir ao escrever o `PEDIR`.
const ESPERA_DA_ABERTURA_MS: u64 = 1000;
const ESPERAS_DA_ABERTURA: usize = 8;

// ---------------------------------------------------------------------------
// O sorteio do id e do código.
// ---------------------------------------------------------------------------

/// `n` bytes do `random.read`, pelo gate. `None` sem gerador, ou com um pedido
/// que não deu os bytes: quem pede falha fechado.
fn acaso(n: usize) -> Option<Vec<u8>> {
    let r = nativo::pedir("random.read", |w| w.field_u64("bytes", n as u64)).ok()?;
    let res = r.resultado().ok()?;
    let hex = res
        .member("content")
        .and_then(|c| c.as_str())
        .filter(|h| h.len() == 2 * n)?;
    let mut bytes = Vec::with_capacity(n);
    for par in hex.as_bytes().chunks(2) {
        let alto = (par[0] as char).to_digit(16)?;
        let baixo = (par[1] as char).to_digit(16)?;
        bytes.push((alto * 16 + baixo) as u8);
    }
    Some(bytes)
}

/// O id e o código de um handoff novo, do `random.read`. `None`, sem handoff,
/// se o acaso falta ou não é de confiança (ver [`id_e_codigo_do_acaso`]).
fn sortear() -> Option<(proto::Id, proto::Codigo)> {
    let mut bytes = acaso(BYTES_DO_ACASO)?;
    let r = id_e_codigo_do_acaso(&bytes);
    zerar(&mut bytes);
    r
}

// ---------------------------------------------------------------------------
// A origem.
// ---------------------------------------------------------------------------

/// O que a origem fez, para o programa da atividade reagir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Efeito {
    /// O código conferiu: o programa **congela a edição**, tira a fotografia
    /// do estado e a entrega a [`Continuacao::fotografia`].
    Fotografar,
    /// A origem soltou: B continuou. O programa esquece o estado e sai.
    Soltou,
    /// A origem ficou com a atividade, sem continuar: a edição volta.
    Ficou,
    /// A dúvida: a atividade fica, a edição volta, e a Pessoa pode conferir
    /// ou continuar aqui.
    Duvida,
}

/// Um fluxo da origem, com o que espera para sair e o que já chegou.
struct Fio {
    f: Fluxo,
    saida: EscritaPendente,
    entrada: Entrada,
    /// A ponta já abriu: o primeiro aviso de um fluxo aberto daqui é o da
    /// abertura, e antes dele escrever seria recusado.
    aberto: bool,
}

impl Fio {
    fn novo(f: Fluxo) -> Fio {
        Fio {
            f,
            saida: EscritaPendente::nova(),
            entrada: Entrada::nova(MAIOR_CORPO),
            aberto: false,
        }
    }

    fn numero(&self) -> Option<u64> {
        self.f.numero()
    }

    /// Fecha o fluxo, depois de escoar o que esperava — o `SOLTO`, o
    /// `DESISTO` —, e esquece o que escreveu: o estado já foi.
    fn encerrar(mut self) {
        if self.aberto {
            let _ = self.saida.escoar(&self.f);
        }
        self.saida.esquecer();
        let _ = self.f.fechar();
    }
}

/// Qual dos dois fluxos de uma origem: o do handoff ou o da `CONSULTA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Qual {
    Principal,
    Consulta,
}

/// A origem de um handoff: a máquina, o dispositivo e o acolhedor escolhido, e
/// os fluxos.
pub struct Continuacao {
    maquina: Origem,
    /// O nome que a Pessoa deu ao outro Duke, como ela o digitou — já válido.
    nome: String,
    /// `dispositivo:<nome>`, o espaço do gate de A.
    dispositivo: String,
    /// O dispositivo e a relação que responderam à descoberta, quando a
    /// Pessoa escolheu: toda abertura os fixa, e o nome não os troca.
    fixo: Fixo,
    /// O endpoint do acolhedor escolhido: o da `CONSULTA` também.
    endpoint: String,
    principal: Option<Fio>,
    consulta: Option<Fio>,
    /// O último relógio lido, em milissegundos: o tempo não anda para trás.
    agora: u64,
    /// As tentativas que restam ao código, para a tela.
    restantes: u8,
    /// Por que ficou, se ficou.
    ficou: Option<PorQue>,
    /// A última nota de uma conferência que não andou, para a tela da dúvida.
    nota: Option<String>,
    /// O nome do programa da atividade, com que as linhas do log começam
    /// (`conversa: handoff …`, `formulario: handoff …`).
    programa: &'static str,
}

impl Continuacao {
    /// Começa o handoff da `atividade` para o outro Duke que a Pessoa chamou
    /// de `nome`: o relógio, o `random.read`, a descoberta do acolhedor no
    /// dispositivo dela, o fluxo aberto com o aviso no `laco`, e a `OFERTA` na
    /// fila — ela sai com o aviso da abertura. O erro é o texto que a tela
    /// diz, e nada ficou aberto.
    pub fn iniciar(nome: &str, atividade: Atividade, laco: &Laco) -> Result<Continuacao, String> {
        if !nome_de_dispositivo_valido(nome) {
            return Err(String::from("nome invalido"));
        }
        // Sem relógio os prazos não valem, e quem oferece sem prazo não oferece.
        let agora = nativo::uptime_ms();
        if agora == 0 {
            return Err(String::from("sem relogio"));
        }
        let dispositivo = format!("dispositivo:{nome}");
        // A mesma recusa para o nome que não existe e para o dispositivo de
        // outra Pessoa: o gate não as distingue, e a tela também não. A
        // resposta traz quem respondeu — a chave e a relação —, e é nisso que
        // o handoff fica, daqui em diante: não no nome.
        let (candidatos, fixo) = malha::Par(&dispositivo)
            .descobrir_fixando(CONTINUAR)
            .map_err(|f| format!("sem resposta de {nome}: {}", f.codigo()))?;
        let endpoint = escolher(&candidatos).map_err(|e| match e {
            proto::SemAcolhedor::Nenhum => format!("nenhum acolhedor em {nome}"),
            proto::SemAcolhedor::Divergentes => format!("acolhedores diferentes em {nome}"),
        })?;
        let (id, mut codigo) = sortear().ok_or_else(|| String::from("sem acaso"))?;
        let (maquina, oferta) = Origem::nova(id, codigo, atividade, agora);
        // A máquina tem o dela; esta cópia não serve mais.
        codigo.zerar();
        let f =
            fluxo::abrir_no_par_fixado_avisando(&dispositivo, &fixo, &endpoint, CONTINUAR, laco)
                .map_err(|e| format!("nao abri em {nome}: {} {}", e.codigo(), e.motivo()))?;
        let mut c = Continuacao {
            maquina,
            nome: String::from(nome),
            dispositivo,
            fixo,
            endpoint,
            principal: Some(Fio::novo(f)),
            consulta: None,
            agora,
            restantes: proto::TENTATIVAS,
            ficou: None,
            nota: None,
            programa: atividade.programa(),
        };
        let _ = escreverln!(
            "{}: handoff {} {} oferecido no fluxo {}",
            c.programa,
            c.maquina.id(),
            atividade.programa(),
            c.principal.as_ref().and_then(Fio::numero).unwrap_or(0)
        );
        if !c.enfileirar(Qual::Principal, oferta) {
            // A fila não aceita uma `OFERTA` de 19 bytes: não acontece, e o
            // fluxo não fica aberto sem ela.
            c.fechar_tudo();
            return Err(String::from("a oferta nao se montou"));
        }
        Ok(c)
    }

    /// O relógio de agora, sem andar para trás. Sem resposta do relógio, o
    /// último que se leu.
    fn relogio(&mut self) -> u64 {
        let t = nativo::uptime_ms();
        if t > self.agora {
            self.agora = t;
        }
        self.agora
    }

    /// Se `numero` é um dos fluxos desta origem.
    pub fn e_do_fluxo(&self, numero: u64) -> bool {
        [&self.principal, &self.consulta]
            .into_iter()
            .flatten()
            .any(|f| f.numero() == Some(numero))
    }

    /// Onde a máquina está.
    pub fn fase(&self) -> FaseOrigem {
        self.maquina.fase()
    }

    /// A origem acabou: soltou, ou ficou com a atividade.
    pub fn acabou(&self) -> bool {
        matches!(self.fase(), FaseOrigem::Solta | FaseOrigem::Ficou)
    }

    /// Quando o próximo prazo da origem vence, no relógio do `system.uptime`,
    /// em milissegundos — o 90 s da `OFERTA`, o 40 s do `ESTADO` ou da
    /// `CONSULTA` —, ou `None` sem prazo: na dúvida, e depois de acabar.
    pub fn proximo_prazo(&self) -> Option<u64> {
        if self.acabou() {
            return None;
        }
        self.maquina.proximo_prazo()
    }

    /// O último relógio que a origem leu, em milissegundos: com ele, o
    /// programa diz ao temporizador quanto falta.
    pub fn agora(&self) -> u64 {
        self.agora
    }

    /// O nome do outro Duke, como a Pessoa o digitou.
    pub fn nome(&self) -> &str {
        &self.nome
    }

    /// O código que a origem mostra na tela dela, enquanto espera o `ACEITO`.
    pub fn codigo_na_tela(&self) -> Option<&[u8; proto::DIGITOS]> {
        self.maquina.codigo_na_tela()
    }

    /// A edição está congelada: do código que conferiu até o `CONTINUADO`, o
    /// prazo ou o fim do fluxo.
    pub fn congelada(&self) -> bool {
        matches!(self.fase(), FaseOrigem::Fotografando | FaseOrigem::Enviado)
    }

    /// O texto da janela sobre o handoff, em linhas de até [`LARGURA`]
    /// caracteres: o código a digitar, o que se espera, a dúvida, o desfecho.
    pub fn situacao(&self) -> String {
        let nome = &self.nome;
        let texto = match self.fase() {
            FaseOrigem::Oferecida => match self.maquina.codigo_na_tela() {
                Some(d) => format!(
                    "digite {} no {nome}\ntentativas: {}",
                    core::str::from_utf8(d).unwrap_or("??????"),
                    self.restantes
                ),
                None => format!("esperando {nome}"),
            },
            FaseOrigem::Fotografando | FaseOrigem::Enviado => {
                format!("continuando em {nome}...")
            }
            FaseOrigem::Duvida => {
                let mut t = format!("nao sei se continuou em {nome}\nConferir ou Continuar aqui");
                if let Some(n) = &self.nota {
                    t.push('\n');
                    t.push_str(n);
                }
                t
            }
            FaseOrigem::Consultando => format!("conferindo em {nome}..."),
            FaseOrigem::Solta => format!("continuada em {nome}"),
            FaseOrigem::Ficou => format!("nao continuou: {}", self.motivo_do_fim()),
        };
        quebrar_em_linhas(&texto, LARGURA, LINHAS_DA_SITUACAO)
    }

    /// O que a tela diz de por que a origem ficou.
    fn motivo_do_fim(&self) -> String {
        let nome = &self.nome;
        match self.ficou {
            Some(PorQue::Recusado(m)) => match m {
                Motivo::Pessoa => format!("a Pessoa recusou em {nome}"),
                Motivo::Prazo => format!("o prazo da pergunta em {nome}"),
                Motivo::Ocupado => format!("{nome} esta ocupado"),
                Motivo::Repetido => format!("{nome} ja viu este pedido"),
                Motivo::Atividade => format!("{nome} nao tem esta atividade"),
                Motivo::Versao => format!("{nome} fala outra versao"),
                Motivo::Estado => format!("{nome} nao aceitou o estado"),
                Motivo::Retomado => format!("o programa nao abriu em {nome}"),
            },
            Some(PorQue::Prazo) => format!("{nome} nao respondeu a tempo"),
            Some(PorQue::CodigoErrado) => String::from("o codigo errou tres vezes"),
            Some(PorQue::Caiu) => format!("a conexao com {nome} caiu"),
            Some(PorQue::Protocolo) => format!("{nome} mandou o que nao devia"),
            Some(PorQue::Desistiu) => String::from("a Pessoa desistiu"),
            Some(PorQue::EstadoInvalido) => String::from("o estado nao se montou"),
            Some(PorQue::EditadaDepois) => {
                format!("continuou em {nome}, mas mudou aqui depois")
            }
            Some(PorQue::Desconhecido) => format!("{nome} nao tem este handoff"),
            Some(PorQue::ContinuarAqui) => String::from("continua aqui"),
            None => String::from("-"),
        }
    }

    // -----------------------------------------------------------------------
    // Os fluxos.
    // -----------------------------------------------------------------------

    fn fio(&mut self, qual: Qual) -> Option<&mut Fio> {
        match qual {
            Qual::Principal => self.principal.as_mut(),
            Qual::Consulta => self.consulta.as_mut(),
        }
    }

    /// Fecha o fluxo `qual`, se está aberto.
    fn fechar(&mut self, qual: Qual) {
        let fio = match qual {
            Qual::Principal => self.principal.take(),
            Qual::Consulta => self.consulta.take(),
        };
        if let Some(fio) = fio {
            fio.encerrar();
        }
    }

    fn fechar_tudo(&mut self) {
        self.fechar(Qual::Principal);
        self.fechar(Qual::Consulta);
    }

    /// Põe `m` na saída do fluxo `qual`, e a escoa se o fluxo já abriu. `false`
    /// se não se montou, ou não há o fluxo.
    fn enfileirar(&mut self, qual: Qual, mut m: Continuar) -> bool {
        let corpo = m.codificar();
        if let Continuar::Estado { estado, .. } = &mut m {
            zerar(estado);
        }
        let Ok(mut corpo) = corpo else {
            return false;
        };
        let q = quadro(&corpo);
        zerar(&mut corpo);
        let Ok(mut q) = q else {
            return false;
        };
        let Some(fio) = self.fio(qual) else {
            zerar(&mut q);
            return false;
        };
        fio.saida.juntar(&q);
        zerar(&mut q);
        true
    }

    /// Escoa a saída do fluxo `qual`. `Err` quando o fluxo não aceita mais.
    fn escoar(&mut self, qual: Qual) -> Result<(), ()> {
        match self.fio(qual) {
            Some(fio) if fio.aberto => fio.saida.escoar(&fio.f).map(|_| ()).map_err(|_| ()),
            _ => Ok(()),
        }
    }

    // -----------------------------------------------------------------------
    // O que a máquina manda fazer.
    // -----------------------------------------------------------------------

    /// Faz o que a máquina mandou, no fluxo `qual`, e devolve o que o programa
    /// da atividade precisa saber.
    fn executar(&mut self, passo: Passo, qual: Qual) -> Vec<Efeito> {
        match passo {
            Passo::Esperar => Vec::new(),
            Passo::Mandar(m) => {
                if let Continuar::CodigoErrado { restantes, .. } = &m {
                    self.restantes = *restantes;
                }
                if self.enfileirar(qual, m) && self.escoar(qual).is_ok() {
                    return Vec::new();
                }
                // Não saiu: o fluxo acabou, e o que a máquina faz com isso
                // é o que vale.
                let passo = match qual {
                    Qual::Principal => self.maquina.fim(),
                    Qual::Consulta => self.maquina.fim_da_consulta(),
                };
                self.executar_sem_mandar(passo, qual)
            }
            Passo::Fotografar => vec_um(Efeito::Fotografar),
            Passo::Fica { porque, mandar } => {
                if let Some(m) = mandar {
                    // O `DESISTO`: só informa, e sai se o fluxo ainda aceita.
                    if self.enfileirar(qual, m) {
                        let _ = self.escoar(qual);
                    }
                }
                self.fechar_tudo();
                self.ficou = Some(porque);
                let _ = escreverln!("{}: handoff {} ficou", self.programa, self.maquina.id());
                vec_um(Efeito::Ficou)
            }
            Passo::Duvida => {
                self.fechar(qual);
                let _ = escreverln!("{}: handoff {} duvida", self.programa, self.maquina.id());
                vec_um(Efeito::Duvida)
            }
            Passo::Solta(m) => {
                // O `SOLTO` só informa: sai, e o fluxo fecha logo atrás.
                if self.enfileirar(qual, m) {
                    let _ = self.escoar(qual);
                }
                self.fechar_tudo();
                let _ = escreverln!("{}: continuada em {}", self.programa, self.nome);
                vec_um(Efeito::Soltou)
            }
        }
    }

    /// [`Continuacao::executar`] para o passo que o fim de um fluxo que não
    /// aceitou a escrita produziu: ele não manda de novo — o fluxo acabou.
    fn executar_sem_mandar(&mut self, passo: Passo, qual: Qual) -> Vec<Efeito> {
        match passo {
            Passo::Mandar(_) => {
                self.fechar(qual);
                Vec::new()
            }
            outro => self.executar(outro, qual),
        }
    }

    /// Qual fluxo a máquina está usando agora.
    fn qual_agora(&self) -> Qual {
        if self.maquina.fase() == FaseOrigem::Consultando {
            Qual::Consulta
        } else {
            Qual::Principal
        }
    }

    /// Deixa o tempo passar: os prazos. Sem mudança, nada.
    pub fn tempo(&mut self) -> Vec<Efeito> {
        let agora = self.relogio();
        let qual = self.qual_agora();
        let passo = self.maquina.tempo(agora);
        self.executar(passo, qual)
    }

    /// O aviso do fluxo `numero`: escoa o que esperava, lê as mensagens
    /// inteiras e as dá à máquina, uma a uma — **depois de deixar o tempo
    /// passar**: um `CONTINUADO` que chega depois do prazo não vale, e vira a
    /// dúvida antes de ser lido. `atual` dá os bytes do estado de agora, para a
    /// `CONSULTA`.
    pub fn andar(&mut self, numero: u64, mut atual: impl FnMut() -> Vec<u8>) -> Vec<Efeito> {
        let qual = if self.principal.as_ref().and_then(Fio::numero) == Some(numero) {
            Qual::Principal
        } else if self.consulta.as_ref().and_then(Fio::numero) == Some(numero) {
            Qual::Consulta
        } else {
            return Vec::new();
        };
        let mut efeitos = Vec::new();
        {
            let Some(fio) = self.fio(qual) else {
                return efeitos;
            };
            // O primeiro aviso de um fluxo aberto daqui é o da abertura.
            fio.aberto = true;
        }
        if self.escoar(qual).is_err() {
            let passo = match qual {
                Qual::Principal => self.maquina.fim(),
                Qual::Consulta => self.maquina.fim_da_consulta(),
            };
            return self.executar_sem_mandar(passo, qual);
        }
        // Lê tudo o que já chegou antes de dar à máquina: o fim do fluxo vem
        // depois das mensagens que o precederam.
        let mut chegou = Vec::new();
        let mut fim = false;
        if let Some(fio) = self.fio(qual) {
            loop {
                match fio.entrada.ler(&fio.f) {
                    Ok(Lido::Mensagem(m)) => chegou.push(m),
                    Ok(Lido::Falta) => break,
                    Ok(Lido::Fim) | Err(_) => {
                        fim = true;
                        break;
                    }
                }
            }
        }
        for mut m in chegou {
            if self.fio(qual).is_none() || self.acabou() {
                zerar(&mut m);
                continue;
            }
            // O tempo primeiro: se o prazo passou, a máquina já mudou de fase
            // e a mensagem chega a uma fase em que não vale.
            efeitos.extend(self.tempo());
            if self.fio(qual).is_none() || self.acabou() {
                zerar(&mut m);
                continue;
            }
            let agora = self.agora;
            let passo = match qual {
                Qual::Principal => self.maquina.receber(&m, agora),
                Qual::Consulta => {
                    let mut estado = atual();
                    let p = self.maquina.receber_consulta(&m, &estado, agora);
                    zerar(&mut estado);
                    p
                }
            };
            zerar(&mut m);
            efeitos.extend(self.executar(passo, qual));
        }
        if fim && self.fio(qual).is_some() {
            let passo = match qual {
                Qual::Principal => self.maquina.fim(),
                Qual::Consulta => self.maquina.fim_da_consulta(),
            };
            efeitos.extend(self.executar_sem_mandar(passo, qual));
        }
        efeitos
    }

    /// A fotografia do estado, tirada pelo programa com a edição congelada,
    /// depois de [`Efeito::Fotografar`]. A origem a manda no `ESTADO`.
    pub fn fotografia(&mut self, estado: &[u8]) -> Vec<Efeito> {
        let agora = self.relogio();
        let passo = self.maquina.fotografia(estado, agora);
        self.executar(passo, Qual::Principal)
    }

    /// A Pessoa pediu para conferir, na dúvida: a `CONSULTA` vai ao **mesmo**
    /// acolhedor do handoff, num fluxo novo — no **mesmo** dispositivo e pela
    /// **mesma** relação da escolha ([`Fixo`]). Se o nome agora é de outro, o
    /// kernel recusa a abertura (`CONFLICT`) antes de o pedido sair, e a
    /// origem continua na dúvida: o id do handoff não vai a quem tomou o nome.
    pub fn conferir(&mut self, laco: &Laco) -> Vec<Efeito> {
        let agora = self.relogio();
        let Some(consulta) = self.maquina.consultar(agora) else {
            return Vec::new();
        };
        self.nota = None;
        match fluxo::abrir_no_par_fixado_avisando(
            &self.dispositivo,
            &self.fixo,
            &self.endpoint,
            CONTINUAR,
            laco,
        ) {
            Ok(f) => {
                let _ = escreverln!(
                    "{}: handoff {} consulta no fluxo {}",
                    self.programa,
                    self.maquina.id(),
                    f.numero().unwrap_or(0)
                );
                self.consulta = Some(Fio::novo(f));
                if self.enfileirar(Qual::Consulta, consulta) {
                    return Vec::new();
                }
                self.fechar(Qual::Consulta);
            }
            Err(e) => {
                // A recusa do gate (o nome que não existe mais) e a do kernel
                // (o nome que agora é de outro dispositivo, `CONFLICT`): a
                // `CONSULTA` não sai, e a origem continua na dúvida.
                let _ = escreverln!(
                    "{}: handoff {} consulta recusada: {}",
                    self.programa,
                    self.maquina.id(),
                    e.codigo()
                );
                self.nota = Some(format!("nao abri: {}", e.codigo()));
            }
        }
        let passo = self.maquina.fim_da_consulta();
        self.executar_sem_mandar(passo, Qual::Consulta)
    }

    /// "Continuar aqui": antes do `ESTADO`, desiste (o `DESISTO`); na dúvida,
    /// esquece o handoff. Depois do `ESTADO` e antes da dúvida não há o que
    /// fazer: B já tem o estado, e a origem espera o `CONTINUADO` ou o prazo.
    pub fn ficar_aqui(&mut self) -> Vec<Efeito> {
        let qual = self.qual_agora();
        let passo = match self.fase() {
            FaseOrigem::Oferecida | FaseOrigem::Fotografando => self.maquina.desistir(),
            FaseOrigem::Duvida | FaseOrigem::Consultando => self.maquina.continuar_aqui(),
            _ => Passo::Esperar,
        };
        self.executar(passo, qual)
    }
}

impl Drop for Continuacao {
    fn drop(&mut self) {
        self.fechar_tudo();
        // A máquina esquece o código e a fotografia ao ser largada; o nome é
        // da Pessoa, e o resto não é segredo.
    }
}

fn vec_um(e: Efeito) -> Vec<Efeito> {
    alloc::vec![e]
}

/// O endpoint do acolhedor entre os candidatos de uma descoberta, ou por que
/// nenhum.
fn escolher(candidatos: &[Candidato]) -> Result<String, proto::SemAcolhedor> {
    let c: Vec<Candidatura<'_>> = candidatos
        .iter()
        .map(|c| Candidatura {
            programa: &c.programa,
            resumo: &c.resumo,
            editor: c.editor.as_deref(),
        })
        .collect();
    proto::escolher_acolhedor(&c).map(|i| candidatos[i].endpoint.clone())
}

// ---------------------------------------------------------------------------
// O retomado.
// ---------------------------------------------------------------------------

/// O fluxo local do retomado com o acolhedor, depois do `TOMA`: ele diz
/// [`Retomada::assumi`] ou [`Retomada::nao_assumi`] quando conferiu e mostrou
/// o estado.
pub struct Retomada {
    f: Fluxo,
}

/// Pede o estado ao acolhedor da Pessoa em B, antes de abrir a janela: procura
/// localmente quem oferece `handoff.retomar`, fica com o acolhedor da imagem,
/// abre o fluxo e manda o `PEDIR` com a `atividade`. `Some` só com o `TOMA`: o
/// estado codificado — **entrada não confiável**, de quem o confere com
/// [`protocolo::handoff::Estado::conferir`] — e o fluxo para responder. Sem
/// acolhedor, com `NADA`, ou com qualquer outra coisa — a atividade começa
/// vazia, como sempre começou.
///
/// Espera, no máximo, uns 8 s. Quem não responde no prazo do acolhedor (10 s)
/// já foi recusado por ele.
pub fn pedir_o_estado(atividade: Atividade) -> Option<(Vec<u8>, Retomada)> {
    let candidatos = malha::descobrir(RETOMAR).ok()?;
    let endpoint = escolher(&candidatos).ok()?;
    let f = match fluxo::abrir(&endpoint, RETOMAR) {
        Ok(f) => f,
        Err(e) => {
            let _ = escreverln!(
                "{}: retomar: nao abri: {}",
                atividade.programa(),
                e.codigo()
            );
            return None;
        }
    };
    let mut pedir = Retomar::Pedir { atividade }.codificar().ok()?;
    let q = quadro(&pedir).ok();
    zerar(&mut pedir);
    let escrito = q.and_then(|q| {
        f.escrever_tudo(&q, ESPERA_DA_ABERTURA_MS, ESPERAS_DA_ABERTURA)
            .ok()
    });
    if escrito.is_none() {
        let _ = escreverln!("{}: retomar: o PEDIR nao saiu", atividade.programa());
        let _ = f.fechar();
        return None;
    }
    let mut leitor = Leitor::novo(MAIOR_CORPO);
    for _ in 0..ESPERAS_DO_RETOMADO {
        let Ok((bytes, fim)) = f.ler(MAIOR_PEDACO, ESPERA_DO_RETOMADO_MS) else {
            break;
        };
        leitor.juntar(&bytes);
        match leitor.proximo() {
            Ok(Some(mut m)) => {
                let r = Retomar::decodificar(&m);
                zerar(&mut m);
                return match r {
                    Ok(Retomar::Toma { estado }) => Some((estado, Retomada { f })),
                    _ => {
                        // `NADA`, ou o que não é do diálogo: começa vazia.
                        let _ = f.fechar();
                        None
                    }
                };
            }
            Ok(None) if !fim => {}
            _ => break,
        }
    }
    let _ = f.fechar();
    None
}

impl Retomada {
    fn dizer(self, m: Retomar) {
        if let Ok(mut c) = m.codificar()
            && let Ok(q) = quadro(&c)
        {
            let _ = self
                .f
                .escrever_tudo(&q, ESPERA_DA_ABERTURA_MS, ESPERAS_DA_ABERTURA);
            zerar(&mut c);
        }
        let _ = self.f.fechar();
    }

    /// O retomado conferiu o estado e o mostrou: o acolhedor grava o id como
    /// continuado e avisa A.
    pub fn assumi(self) {
        self.dizer(Retomar::Assumi);
    }

    /// O estado não confere: o acolhedor o esquece, e a atividade começa
    /// vazia.
    pub fn nao_assumi(self) {
        self.dizer(Retomar::NaoAssumi);
    }
}
