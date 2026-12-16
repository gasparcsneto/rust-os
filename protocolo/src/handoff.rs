//! O handoff entre dois Dukes da Pessoa: as mensagens, o estado das
//! atividades e as duas máquinas — a da origem e a do acolhedor.
//!
//! É o protocolo **entre programas** do primeiro marco do handoff (a
//! R15-HANDOFF, com o desenho em `docs/HANDOFF.md`): o programa da atividade
//! em A (a origem) manda o estado ao acolhedor da Pessoa em B por um fluxo da
//! malha, e o acolhedor o entrega ao programa que ele lança ali (o retomado)
//! por um fluxo local. Mora aqui, e não no runtime, para ser testado no
//! hospedeiro, como o [`quadro`](crate::quadro): cada mensagem é o corpo de
//! um quadro. Não é do kernel, e não entra no contrato do SDK (DS-2).
//!
//! # Dois domínios, um diálogo por fluxo
//!
//! - [`Continuar`] — `handoff.continuar`, entre A e B, pelo enlace;
//! - [`Retomar`] — `handoff.retomar`, dentro de B, entre o retomado e o
//!   acolhedor.
//!
//! O primeiro byte do corpo é o tipo ([`tipo`]); os campos seguem em tamanho
//! fixo, o estado com o comprimento antes. O conjunto é **fechado**: um tipo
//! desconhecido no domínio — o de um domínio no fluxo do outro também —, um
//! corpo curto ou com sobra, um campo acima do teto, um código que não é de
//! seis dígitos, um motivo ou uma contagem fora da tabela são um [`Erro`], e
//! cada máquina trata um erro como o fim do diálogo.
//!
//! # O que viaja, e o que nunca viaja
//!
//! Viajam o [`Id`] do handoff e a [`Atividade`] (um número de uma tabela
//! fechada, nunca um nome ou um caminho), o [`Codigo`] no `ACEITO` — de B para
//! A, o que a Pessoa digitou —, e o estado no `ESTADO` e no `TOMA`. Nenhuma
//! mensagem tem campo para identidade, papel, permissão, recurso, credencial,
//! chave, sessão ou decisão: o estado é texto da Pessoa ([`Estado`]),
//! conferido como entrada não confiável por quem o recebe — o acolhedor, e de
//! novo o retomado. O id e o código vêm do gerador do kernel e não derivam de
//! chave nenhuma.
//!
//! # As máquinas, puras
//!
//! [`Origem`] e [`Acolhedor`] não leem relógio, não abrem fluxo e não decidem
//! nada: recebem os bytes que chegaram, o tempo (`agora`, em milissegundos de
//! um relógio monotônico) e o que a Pessoa fez, e dizem o que o programa faz
//! — mandar, fechar, perguntar, lançar, soltar. Cada operação que o programa
//! fizer depois continua sendo uma decisão do gate de cada lado. Nenhuma
//! resposta daqui autoriza nada: o `ACEITO`, o `CONTINUADO`, a [`Tabela`] e o
//! código só fazem um programa **restringir** o que faz com os próprios dados.
//!
//! - **Na dúvida, a origem não solta.** A origem só solta com o `CONTINUADO`
//!   do id em curso, depois de ter mandado o `ESTADO` ([`Passo::Solta`]). O
//!   fim do fluxo, o prazo ou um erro **antes** do `ESTADO` a deixam com a
//!   atividade ([`Passo::Fica`]); **depois**, deixam a dúvida
//!   ([`Passo::Duvida`]), que só a `CONSULTA` resolve — e solta só se nada
//!   mudou desde a fotografia.
//! - **O código** confere em tempo constante ([`Codigo::confere`]), vale para
//!   um id e dá [`TENTATIVAS`] tentativas.
//! - **A tabela** do acolhedor lembra os últimos [`LEMBRADOS`] ids, voláteis:
//!   um id repetido é recusado.
//! - **O `TOMA` é de uma vez**: o estado sai da memória do acolhedor ali.
//!
//! O que fica fora daqui: o fluxo, a janela e o lançamento (o runtime e os
//! programas, os incrementos seguintes do desenho); e a **fonte do código do
//! aceite** em B — as teclas da janela ou o console —, que espera a DH-4: o
//! [`Acolhedor`] recebe o código já montado ([`Acolhedor::digitou`]) e não
//! sabe de onde ele veio.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// A versão do protocolo, na `OFERTA`.
pub const VERSAO: u8 = 1;

/// O tamanho do id do handoff, em bytes.
pub const TAMANHO_DO_ID: usize = 16;

/// Quantos dígitos tem o código.
pub const DIGITOS: usize = 6;

/// Quantas vezes a Pessoa pode digitar o código, por handoff.
pub const TENTATIVAS: u8 = 3;

/// O teto do estado de uma atividade: 8 KiB, numa mensagem só.
pub const TETO_DO_ESTADO: usize = 8 * 1024;

/// O maior texto de um campo do estado — uma linha da conversa, o rascunho,
/// um campo do formulário —, em bytes de UTF-8. O mesmo do campo do toolkit.
pub const MAIOR_TEXTO: usize = 512;

/// Quantas linhas da conversa viajam: as últimas que a janela mostra.
pub const LINHAS: usize = 6;

/// Quantos ids o acolhedor lembra.
pub const LEMBRADOS: usize = 32;

/// O maior corpo de mensagem do handoff: o `ESTADO` com o estado no teto. É o
/// teto do leitor de quadros de quem lê (`quadro::Leitor::novo`).
pub const MAIOR_CORPO: usize = 1 + TAMANHO_DO_ID + 2 + TETO_DO_ESTADO;

/// B: a pergunta à Pessoa, em milissegundos. Depois dele, `RECUSADO` (prazo).
pub const PRAZO_DA_PERGUNTA: u64 = 60_000;
/// B: o `ESTADO` depois do `ACEITO`. Depois dele, o fluxo acaba e nada se
/// lança.
pub const PRAZO_DO_ESTADO: u64 = 30_000;
/// B: o `PEDIR` do retomado, e depois o `ASSUMI`, cada um. Depois dele,
/// `RECUSADO` (o retomado falhou), e o estado é esquecido.
pub const PRAZO_DO_RETOMADO: u64 = 10_000;
/// A: do `OFERTA` ao `ACEITO` certo. Depois dele, A acaba o fluxo e fica com a
/// atividade.
pub const PRAZO_DO_ACEITO: u64 = 90_000;
/// A: do `ESTADO` ao `CONTINUADO`. Depois dele, a dúvida.
pub const PRAZO_DO_CONTINUADO: u64 = 40_000;
/// A: a resposta à `CONSULTA`. Depois dele, a dúvida continua. O desenho não
/// lhe dá um número; é o do `CONTINUADO`, que ela substitui.
pub const PRAZO_DA_CONSULTA: u64 = PRAZO_DO_CONTINUADO;

/// Os tipos, o primeiro byte do corpo.
pub mod tipo {
    /// A → B: a versão, o id e a atividade.
    pub const OFERTA: u8 = 1;
    /// B → A: o id e o código que a Pessoa digitou em B.
    pub const ACEITO: u8 = 2;
    /// B → A: o id e o motivo.
    pub const RECUSADO: u8 = 3;
    /// A → B: o id e as tentativas que restam.
    pub const CODIGO_ERRADO: u8 = 4;
    /// A → B: o id e o estado.
    pub const ESTADO: u8 = 5;
    /// B → A: o retomado assumiu.
    pub const CONTINUADO: u8 = 6;
    /// A → B: a Pessoa desistiu em A, antes do `ESTADO`.
    pub const DESISTO: u8 = 7;
    /// A → B, num fluxo novo, depois de uma dúvida.
    pub const CONSULTA: u8 = 8;
    /// B → A: este id não continuou aqui.
    pub const DESCONHECIDO: u8 = 9;
    /// A → B: A soltou — só informa.
    pub const SOLTO: u8 = 10;
    /// retomado → acolhedor: a atividade.
    pub const PEDIR: u8 = 21;
    /// acolhedor → retomado: o estado.
    pub const TOMA: u8 = 22;
    /// acolhedor → retomado: não há estado.
    pub const NADA: u8 = 23;
    /// retomado → acolhedor: conferiu e mostrou o estado.
    pub const ASSUMI: u8 = 24;
    /// retomado → acolhedor: o estado não confere.
    pub const NAO_ASSUMI: u8 = 25;
}

/// Por que uma mensagem, ou um estado, não se lê.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Erro {
    /// O corpo vazio: nem o tipo.
    Vazia,
    /// Um tipo que não é do domínio do fluxo.
    Tipo(u8),
    /// O corpo curto, ou com bytes depois do último campo.
    Tamanho,
    /// Um campo acima do teto dele: o comprimento que veio.
    Grande(usize),
    /// O código não é de [`DIGITOS`] dígitos ASCII.
    Codigo,
    /// Um motivo de `RECUSADO` fora da tabela.
    Motivo(u8),
    /// As tentativas restantes de `CODIGO_ERRADO` fora de `1..TENTATIVAS`.
    Restantes(u8),
    /// Uma atividade fora da tabela (no `PEDIR`).
    Atividade(u8),
    /// Um texto do estado que não é UTF-8.
    Utf8,
    /// Um caractere de controle num texto do estado.
    Controle,
    /// O estado sem a forma da atividade (linhas demais).
    Forma,
}

/// A atividade: um número de uma tabela fechada, e não um nome, um caminho ou
/// um resumo — quem pede não escolhe o que se lança.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Atividade {
    /// A conversa: as últimas linhas mostradas e o rascunho.
    Conversa = 1,
    /// O formulário: os dois campos.
    Formulario = 2,
}

impl Atividade {
    /// A atividade do número, se está na tabela.
    pub fn de(numero: u8) -> Option<Atividade> {
        match numero {
            1 => Some(Atividade::Conversa),
            2 => Some(Atividade::Formulario),
            _ => None,
        }
    }

    /// O número dela no fio.
    pub fn numero(self) -> u8 {
        self as u8
    }

    /// O nome do programa dela na imagem — o acolhedor lança o caminho da
    /// tabela dele, com este nome, e nunca um caminho que veio de fora.
    pub fn programa(self) -> &'static str {
        match self {
            Atividade::Conversa => "conversa",
            Atividade::Formulario => "formulario",
        }
    }
}

/// O id de um handoff: 16 bytes do gerador do kernel, novo a cada handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id(pub [u8; TAMANHO_DO_ID]);

impl fmt::Display for Id {
    /// Os 8 primeiros dígitos hexadecimais, para o log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// O código do aceite: seis dígitos ASCII.
///
/// A origem o sorteia e o mostra só na tela dela; ele não vai em mensagem
/// nenhuma de A. O `ACEITO` de B traz o que a Pessoa digitou lá, e só a
/// origem confere. A igualdade é a conferência em tempo constante, e o
/// `Debug` não mostra os dígitos.
#[derive(Clone, Copy)]
pub struct Codigo([u8; DIGITOS]);

/// O maior múltiplo de 10⁶ que cabe num `u32`: o sorteio recusa o que fica
/// acima, e o resto da divisão não tem viés.
const LIMITE_DO_SORTEIO: u32 = (u32::MAX / 1_000_000) * 1_000_000;

impl Codigo {
    /// Sorteia o código com os `u32` de `fonte` (do `random.read`), por
    /// rejeição: um número acima do maior múltiplo de 10⁶ que cabe é
    /// descartado, e o seguinte é tirado. Sem viés.
    pub fn sortear(mut fonte: impl FnMut() -> u32) -> Codigo {
        loop {
            let x = fonte();
            if x < LIMITE_DO_SORTEIO {
                return Codigo::de_numero(x % 1_000_000);
            }
        }
    }

    /// Como [`Codigo::sortear`], com no máximo `tentativas` números da
    /// `fonte`: uma fonte que só devolve o que a rejeição descarta — uma
    /// constante alta, um gerador quebrado — esgota as tentativas e dá
    /// `None`, e quem sorteia **falha fechado**, sem código e sem handoff, em
    /// vez de girar para sempre. Cada tentativa é descartada com a
    /// probabilidade de 0,02 %: 16 seguidas não acontecem por acaso.
    pub fn sortear_limitado(mut fonte: impl FnMut() -> u32, tentativas: usize) -> Option<Codigo> {
        for _ in 0..tentativas {
            let x = fonte();
            if x < LIMITE_DO_SORTEIO {
                return Some(Codigo::de_numero(x % 1_000_000));
            }
        }
        None
    }

    /// O código de um número de 0 a 999 999, com zeros à esquerda.
    fn de_numero(mut n: u32) -> Codigo {
        let mut d = [b'0'; DIGITOS];
        for c in d.iter_mut().rev() {
            *c = b'0' + (n % 10) as u8;
            n /= 10;
        }
        Codigo(d)
    }

    /// Esquece os dígitos na memória (ver [`zerar`]): o melhor que o Rust dá —
    /// o que já foi copiado para outro lugar não se alcança.
    pub fn zerar(&mut self) {
        zerar(&mut self.0);
    }

    /// O código de seis dígitos ASCII, e só deles.
    pub fn de_digitos(digitos: &[u8]) -> Option<Codigo> {
        let d: [u8; DIGITOS] = digitos.try_into().ok()?;
        d.iter().all(u8::is_ascii_digit).then_some(Codigo(d))
    }

    /// Os dígitos, para mostrar na tela de quem sorteou.
    pub fn digitos(&self) -> &[u8; DIGITOS] {
        &self.0
    }

    /// Confere `outro` com este, em tempo constante: todos os dígitos são
    /// comparados, acerte ou erre o primeiro.
    pub fn confere(&self, outro: &Codigo) -> bool {
        let mut diferenca = 0u8;
        for (a, b) in self.0.iter().zip(outro.0.iter()) {
            diferenca |= core::hint::black_box(a ^ b);
        }
        core::hint::black_box(diferenca) == 0
    }
}

impl PartialEq for Codigo {
    fn eq(&self, outro: &Codigo) -> bool {
        self.confere(outro)
    }
}

impl Eq for Codigo {}

impl fmt::Debug for Codigo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Codigo(******)")
    }
}

/// O nome que o manifesto do acolhedor diz, e pelo qual a origem e o retomado
/// o escolhem entre os que oferecem a intenção.
pub const ACOLHEDOR: &str = "acolhedor";

/// Um candidato da descoberta, como a origem e o retomado o veem: o nome que o
/// manifesto diz, o resumo da imagem — o que o kernel atestou — e o editor
/// que a selou, se veio de fora da imagem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidatura<'a> {
    /// O nome do manifesto.
    pub programa: &'a str,
    /// O resumo da imagem, em hexadecimal.
    pub resumo: &'a str,
    /// O editor que a selou, se ela não é da imagem do disco dos programas.
    pub editor: Option<&'a str>,
}

/// Por que nenhum candidato serviu de acolhedor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemAcolhedor {
    /// Nenhum se chama `acolhedor` e é da imagem, sem editor.
    Nenhum,
    /// Há mais de um, de imagens diferentes: a origem não escolhe entre eles.
    Divergentes,
}

/// O acolhedor entre os `candidatos` de uma descoberta: o que se chama
/// [`ACOLHEDOR`] e é **da imagem** — sem editor, o código do disco dos
/// programas do Duke de lá, e não um selado de fora que pôs o mesmo nome. Se
/// há mais de um, todos têm de ser da mesma imagem (o mesmo resumo
/// atestado): dois acolhedores iguais — a Pessoa lançou o programa duas vezes
/// — dão o primeiro; imagens diferentes com o nome do acolhedor, nenhum. A
/// origem não tem como saber qual é o resumo "certo" de um acolhedor em outro
/// Duke: o que ela confere é o que o kernel de lá atestou, e que esse atestado
/// não é ambíguo.
pub fn escolher_acolhedor(candidatos: &[Candidatura<'_>]) -> Result<usize, SemAcolhedor> {
    let mut escolhido: Option<usize> = None;
    for (i, c) in candidatos.iter().enumerate() {
        if c.programa != ACOLHEDOR || c.editor.is_some() {
            continue;
        }
        match escolhido {
            None => escolhido = Some(i),
            Some(j) if candidatos[j].resumo == c.resumo => {}
            Some(_) => return Err(SemAcolhedor::Divergentes),
        }
    }
    escolhido.ok_or(SemAcolhedor::Nenhum)
}

/// Quantos números de 32 bits o sorteio do código tira do acaso, no máximo:
/// o limite com que a origem falha fechado.
pub const TENTATIVAS_DO_SORTEIO: usize = 16;

/// Quantos bytes do `random.read` o começo de um handoff pede: o id e as
/// tentativas do código.
pub const BYTES_DO_ACASO: usize = TAMANHO_DO_ID + 4 * TENTATIVAS_DO_SORTEIO;

/// O id e o código de um handoff, dos [`BYTES_DO_ACASO`] bytes que o
/// `random.read` deu — e `None`, **sem handoff**, se o acaso não é de
/// confiança: o tamanho que não é o pedido, bytes todos iguais (uma fonte
/// parada, uma constante) ou números que a rejeição descartou todos. O
/// gerador do kernel não dá nada disso; o que o programa não confere é o que
/// uma fonte quebrada faria passar.
pub fn id_e_codigo_do_acaso(acaso: &[u8]) -> Option<(Id, Codigo)> {
    if acaso.len() != BYTES_DO_ACASO || acaso.iter().all(|b| *b == acaso[0]) {
        return None;
    }
    let mut id = [0u8; TAMANHO_DO_ID];
    id.copy_from_slice(&acaso[..TAMANHO_DO_ID]);
    let mut numeros = acaso[TAMANHO_DO_ID..].as_chunks::<4>().0.iter();
    let codigo = Codigo::sortear_limitado(
        || numeros.next().map_or(u32::MAX, |n| u32::from_le_bytes(*n)),
        TENTATIVAS_DO_SORTEIO,
    )?;
    Some((Id(id), codigo))
}

/// O motivo de um `RECUSADO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motivo {
    /// A Pessoa recusou em B.
    Pessoa = 1,
    /// A pergunta passou do prazo.
    Prazo = 2,
    /// Um handoff já em curso.
    Ocupado = 3,
    /// Um id que o acolhedor já viu.
    Repetido = 4,
    /// Uma atividade fora da tabela de B.
    Atividade = 5,
    /// Uma versão que B não fala.
    Versao = 6,
    /// O estado não confere.
    Estado = 7,
    /// O retomado não pediu, não assumiu, ou não se lançou.
    Retomado = 8,
}

impl Motivo {
    /// O motivo do número, se está na tabela.
    pub fn de(numero: u8) -> Option<Motivo> {
        Some(match numero {
            1 => Motivo::Pessoa,
            2 => Motivo::Prazo,
            3 => Motivo::Ocupado,
            4 => Motivo::Repetido,
            5 => Motivo::Atividade,
            6 => Motivo::Versao,
            7 => Motivo::Estado,
            8 => Motivo::Retomado,
            _ => return None,
        })
    }
}

/// Uma mensagem de `handoff.continuar`, entre A e B.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Continuar {
    /// A primeira, de A. A versão e a atividade vão como vieram, para B
    /// recusá-las com o motivo — `Versao`, `Atividade` — e o id.
    Oferta {
        /// A versão de A.
        versao: u8,
        /// O id do handoff.
        id: Id,
        /// O número da atividade.
        atividade: u8,
    },
    /// De B: o código que a Pessoa digitou lá.
    Aceito {
        /// O id.
        id: Id,
        /// O código digitado.
        codigo: Codigo,
    },
    /// De B: não continua.
    Recusado {
        /// O id.
        id: Id,
        /// Por quê.
        motivo: Motivo,
    },
    /// De A: o código não conferiu.
    CodigoErrado {
        /// O id.
        id: Id,
        /// As tentativas que restam, de 1 a `TENTATIVAS - 1`.
        restantes: u8,
    },
    /// De A: o estado, depois do código certo.
    Estado {
        /// O id.
        id: Id,
        /// O estado codificado da atividade, até [`TETO_DO_ESTADO`].
        estado: Vec<u8>,
    },
    /// De B: o retomado assumiu.
    Continuado {
        /// O id.
        id: Id,
    },
    /// De A: a Pessoa desistiu, antes do `ESTADO`.
    Desisto {
        /// O id.
        id: Id,
    },
    /// De A, num fluxo novo: este id continuou?
    Consulta {
        /// O id.
        id: Id,
    },
    /// De B: este id não continuou aqui.
    Desconhecido {
        /// O id.
        id: Id,
    },
    /// De A: soltou. Só informa.
    Solto {
        /// O id.
        id: Id,
    },
}

/// Uma mensagem de `handoff.retomar`, dentro de B.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Retomar {
    /// Do retomado: a atividade dele.
    Pedir {
        /// A atividade.
        atividade: Atividade,
    },
    /// Do acolhedor: o estado aceito.
    Toma {
        /// O estado codificado, até [`TETO_DO_ESTADO`].
        estado: Vec<u8>,
    },
    /// Do acolhedor: não há estado.
    Nada,
    /// Do retomado: conferiu e mostrou.
    Assumi,
    /// Do retomado: o estado não confere.
    NaoAssumi,
}

/// Quem lê os campos de um corpo, do começo ao fim.
struct Ler<'a>(&'a [u8]);

impl<'a> Ler<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Erro> {
        if self.0.len() < n {
            return Err(Erro::Tamanho);
        }
        let (b, resto) = self.0.split_at(n);
        self.0 = resto;
        Ok(b)
    }

    fn byte(&mut self) -> Result<u8, Erro> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<usize, Erro> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
    }

    fn id(&mut self) -> Result<Id, Erro> {
        let mut id = [0u8; TAMANHO_DO_ID];
        id.copy_from_slice(self.bytes(TAMANHO_DO_ID)?);
        Ok(Id(id))
    }

    /// O estado: o comprimento em 2 bytes LE e os bytes, até o teto — que
    /// recusa pelo comprimento, antes de olhar os bytes.
    fn estado(&mut self) -> Result<Vec<u8>, Erro> {
        let n = self.u16()?;
        if n > TETO_DO_ESTADO {
            return Err(Erro::Grande(n));
        }
        Ok(self.bytes(n)?.to_vec())
    }

    /// Um texto do estado: o comprimento em 2 bytes LE, até [`MAIOR_TEXTO`],
    /// UTF-8, sem controle.
    fn texto(&mut self) -> Result<String, Erro> {
        let n = self.u16()?;
        if n > MAIOR_TEXTO {
            return Err(Erro::Grande(n));
        }
        let s = core::str::from_utf8(self.bytes(n)?).map_err(|_| Erro::Utf8)?;
        if s.chars().any(char::is_control) {
            return Err(Erro::Controle);
        }
        Ok(String::from(s))
    }

    fn fim(&self) -> Result<(), Erro> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Erro::Tamanho)
        }
    }
}

/// Escreve o estado, com o comprimento antes; o teto recusa.
fn escrever_estado(v: &mut Vec<u8>, estado: &[u8]) -> Result<(), Erro> {
    if estado.len() > TETO_DO_ESTADO {
        return Err(Erro::Grande(estado.len()));
    }
    v.extend_from_slice(&(estado.len() as u16).to_le_bytes());
    v.extend_from_slice(estado);
    Ok(())
}

impl Continuar {
    /// O id de que a mensagem fala — todas falam de um.
    pub fn id(&self) -> Id {
        match self {
            Continuar::Oferta { id, .. }
            | Continuar::Aceito { id, .. }
            | Continuar::Recusado { id, .. }
            | Continuar::CodigoErrado { id, .. }
            | Continuar::Estado { id, .. }
            | Continuar::Continuado { id }
            | Continuar::Desisto { id }
            | Continuar::Consulta { id }
            | Continuar::Desconhecido { id }
            | Continuar::Solto { id } => *id,
        }
    }

    /// O corpo da mensagem. `Err` só para um estado acima do teto.
    pub fn codificar(&self) -> Result<Vec<u8>, Erro> {
        let mut v = Vec::new();
        let (t, id) = match self {
            Continuar::Oferta { id, .. } => (tipo::OFERTA, id),
            Continuar::Aceito { id, .. } => (tipo::ACEITO, id),
            Continuar::Recusado { id, .. } => (tipo::RECUSADO, id),
            Continuar::CodigoErrado { id, .. } => (tipo::CODIGO_ERRADO, id),
            Continuar::Estado { id, .. } => (tipo::ESTADO, id),
            Continuar::Continuado { id } => (tipo::CONTINUADO, id),
            Continuar::Desisto { id } => (tipo::DESISTO, id),
            Continuar::Consulta { id } => (tipo::CONSULTA, id),
            Continuar::Desconhecido { id } => (tipo::DESCONHECIDO, id),
            Continuar::Solto { id } => (tipo::SOLTO, id),
        };
        v.push(t);
        if let Continuar::Oferta { versao, .. } = self {
            v.push(*versao);
        }
        v.extend_from_slice(&id.0);
        match self {
            Continuar::Oferta { atividade, .. } => v.push(*atividade),
            Continuar::Aceito { codigo, .. } => v.extend_from_slice(codigo.digitos()),
            Continuar::Recusado { motivo, .. } => v.push(*motivo as u8),
            Continuar::CodigoErrado { restantes, .. } => v.push(*restantes),
            Continuar::Estado { estado, .. } => escrever_estado(&mut v, estado)?,
            _ => {}
        }
        Ok(v)
    }

    /// A mensagem do corpo, ou por que ele não é uma de `handoff.continuar`.
    pub fn decodificar(corpo: &[u8]) -> Result<Continuar, Erro> {
        let (&t, resto) = corpo.split_first().ok_or(Erro::Vazia)?;
        let mut l = Ler(resto);
        let m = match t {
            tipo::OFERTA => {
                let versao = l.byte()?;
                let id = l.id()?;
                let atividade = l.byte()?;
                Continuar::Oferta {
                    versao,
                    id,
                    atividade,
                }
            }
            tipo::ACEITO => {
                let id = l.id()?;
                let codigo = Codigo::de_digitos(l.bytes(DIGITOS)?).ok_or(Erro::Codigo)?;
                Continuar::Aceito { id, codigo }
            }
            tipo::RECUSADO => {
                let id = l.id()?;
                let n = l.byte()?;
                let motivo = Motivo::de(n).ok_or(Erro::Motivo(n))?;
                Continuar::Recusado { id, motivo }
            }
            tipo::CODIGO_ERRADO => {
                let id = l.id()?;
                let restantes = l.byte()?;
                if restantes == 0 || restantes >= TENTATIVAS {
                    return Err(Erro::Restantes(restantes));
                }
                Continuar::CodigoErrado { id, restantes }
            }
            tipo::ESTADO => {
                let id = l.id()?;
                let estado = l.estado()?;
                Continuar::Estado { id, estado }
            }
            tipo::CONTINUADO => Continuar::Continuado { id: l.id()? },
            tipo::DESISTO => Continuar::Desisto { id: l.id()? },
            tipo::CONSULTA => Continuar::Consulta { id: l.id()? },
            tipo::DESCONHECIDO => Continuar::Desconhecido { id: l.id()? },
            tipo::SOLTO => Continuar::Solto { id: l.id()? },
            _ => return Err(Erro::Tipo(t)),
        };
        l.fim()?;
        Ok(m)
    }
}

impl Retomar {
    /// O corpo da mensagem. `Err` só para um estado acima do teto.
    pub fn codificar(&self) -> Result<Vec<u8>, Erro> {
        let mut v = Vec::new();
        match self {
            Retomar::Pedir { atividade } => {
                v.push(tipo::PEDIR);
                v.push(atividade.numero());
            }
            Retomar::Toma { estado } => {
                v.push(tipo::TOMA);
                escrever_estado(&mut v, estado)?;
            }
            Retomar::Nada => v.push(tipo::NADA),
            Retomar::Assumi => v.push(tipo::ASSUMI),
            Retomar::NaoAssumi => v.push(tipo::NAO_ASSUMI),
        }
        Ok(v)
    }

    /// A mensagem do corpo, ou por que ele não é uma de `handoff.retomar`.
    pub fn decodificar(corpo: &[u8]) -> Result<Retomar, Erro> {
        let (&t, resto) = corpo.split_first().ok_or(Erro::Vazia)?;
        let mut l = Ler(resto);
        let m = match t {
            tipo::PEDIR => {
                let n = l.byte()?;
                Retomar::Pedir {
                    atividade: Atividade::de(n).ok_or(Erro::Atividade(n))?,
                }
            }
            tipo::TOMA => Retomar::Toma {
                estado: l.estado()?,
            },
            tipo::NADA => Retomar::Nada,
            tipo::ASSUMI => Retomar::Assumi,
            tipo::NAO_ASSUMI => Retomar::NaoAssumi,
            _ => return Err(Erro::Tipo(t)),
        };
        l.fim()?;
        Ok(m)
    }
}

/// O estado de uma atividade: só texto da Pessoa, que não nomeia recurso
/// nenhum do Duke. Quem o recebe o confere ([`Estado::conferir`]) como
/// entrada não confiável.
///
/// A forma, no fio: cada texto com o comprimento em 2 bytes LE antes; a
/// conversa com o número de linhas (um byte) antes delas, e o rascunho
/// depois; o formulário com o nome e o sobrenome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Estado {
    /// A conversa: as últimas [`LINHAS`] linhas mostradas e o rascunho do
    /// campo. Nada do fluxo com a outra conversa.
    Conversa {
        /// As linhas, da mais velha à mais nova.
        linhas: Vec<String>,
        /// O rascunho.
        rascunho: String,
    },
    /// O formulário: o texto dos dois campos. Nada do arrendamento nem da
    /// versão da coordenação.
    Formulario {
        /// O nome.
        nome: String,
        /// O sobrenome.
        sobrenome: String,
    },
}

/// Se `s` cabe num texto do estado: até [`MAIOR_TEXTO`] bytes, sem controle.
pub fn texto_valido(s: &str) -> bool {
    s.len() <= MAIOR_TEXTO && !s.chars().any(char::is_control)
}

/// `s` como um texto do estado: sem os caracteres de controle, e cortado em
/// [`MAIOR_TEXTO`] bytes, na fronteira de um caractere. É o que a origem faz
/// com o que mostra antes da fotografia — uma linha recebida pode ter
/// controle, ou passar do teto.
pub fn ajustar(s: &str) -> String {
    let mut r = String::new();
    for c in s.chars().filter(|c| !c.is_control()) {
        if r.len() + c.len_utf8() > MAIOR_TEXTO {
            break;
        }
        r.push(c);
    }
    r
}

/// Se `c` é um caractere que não se vê, ou que muda o que se vê em volta:
/// o hífen suave, o juntador de grafemas (U+034F), o separador de texto do
/// árabe (U+061C), os preenchimentos do hangul (U+115F, U+1160, U+3164 e
/// U+FFA0), as vogais inerentes do khmer (U+17B4 e U+17B5), os seletores de
/// forma e o separador de vogal mongóis (U+180B a U+180F), os de largura
/// zero e as marcas de direção (U+200B a U+200F), os separadores de linha e
/// de parágrafo e os de direção embutida (U+2028 a U+202E), o juntador de
/// palavras, os invisíveis e os isoladores de direção (U+2060 a U+206F), os
/// seletores de variação (U+FE00 a U+FE0F e U+E0100 a U+E01EF), o U+FEFF,
/// as anotações entrelinhas (U+FFF9 a U+FFFB), os controles de formato dos
/// hieróglifos (U+13430 a U+1343F), da taquigrafia (U+1BCA0 a U+1BCA3) e da
/// música (U+1D173 a U+1D17A), e as etiquetas (U+E0000 a U+E007F). O estado
/// da atividade os aceita — é texto da Pessoa, e o leitor só recusa o
/// controle —, mas a janela não os mostra como vieram: quem lê uma linha da
/// conversa vê o que ela é. Um seletor de variação some sem deixar marca —
/// por isso vira `?` também o U+FE0F que pede a forma de emoji: o emoji
/// continua, com o `?` ao lado.
pub fn invisivel(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

/// `s` como a janela o mostra: cada caractere de controle e cada
/// [`invisivel`] vira `?`, e o resto fica como veio. Mostrar não muda o
/// que é a decisão de ninguém — a janela só deixa de enganar quem lê: uma
/// marca de direção não vira o fim de uma linha do começo dela, e um
/// separador de linha não a parte em duas.
pub fn para_a_tela(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || invisivel(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Esquece `bytes` na memória: cada um vira zero por uma escrita volátil,
/// que o compilador não tira por o valor não ser lido depois, e uma barreira
/// o segura antes do que vem. É o melhor que o Rust dá — uma cópia que o
/// programa já fez em outro lugar, ou num registrador, não se alcança.
pub fn zerar(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` é uma referência válida e alinhada a um `u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Se `nome` é um nome de dispositivo como o registro o escreve: de 1 a 32
/// letras minúsculas, dígitos, `-`, `_` e `.` — a regra de
/// `politica::arquivo::nome_valido`. É só a forma que a janela aceita antes de
/// perguntar ao gate: que o nome exista, e seja da Pessoa, é do gate, e a
/// mesma recusa vale para o que não existe e para o de outra Pessoa.
pub fn nome_de_dispositivo_valido(nome: &str) -> bool {
    !nome.is_empty()
        && nome.len() <= 32
        && nome
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

/// Quebra `texto` em linhas de até `largura` caracteres — nas palavras, e no
/// meio de uma palavra que sozinha não cabe —, respeita o `\n` e fica com
/// as primeiras `max` linhas. É o texto que a janela da atividade mostra
/// sobre o handoff, que não rola nem quebra por si.
pub fn quebrar_em_linhas(texto: &str, largura: usize, max: usize) -> String {
    let largura = largura.max(1);
    let mut linhas: Vec<String> = Vec::new();
    for paragrafo in texto.split('\n') {
        let mut atual = String::new();
        for palavra in paragrafo.split(' ').filter(|p| !p.is_empty()) {
            let mut resto = palavra;
            loop {
                let separador = usize::from(!atual.is_empty());
                if atual.chars().count() + separador + resto.chars().count() <= largura {
                    if separador == 1 {
                        atual.push(' ');
                    }
                    atual.push_str(resto);
                    break;
                }
                if !atual.is_empty() {
                    linhas.push(core::mem::take(&mut atual));
                    continue;
                }
                // Uma palavra maior que a linha: parte-a.
                let corte = resto
                    .char_indices()
                    .nth(largura)
                    .map_or(resto.len(), |(i, _)| i);
                linhas.push(String::from(&resto[..corte]));
                resto = &resto[corte..];
                if resto.is_empty() {
                    break;
                }
            }
        }
        linhas.push(atual);
    }
    linhas.truncate(max);
    linhas.join("\n")
}

/// Escreve um texto do estado, conferido.
fn escrever_texto(v: &mut Vec<u8>, s: &str) -> Result<(), Erro> {
    if s.len() > MAIOR_TEXTO {
        return Err(Erro::Grande(s.len()));
    }
    if s.chars().any(char::is_control) {
        return Err(Erro::Controle);
    }
    v.extend_from_slice(&(s.len() as u16).to_le_bytes());
    v.extend_from_slice(s.as_bytes());
    Ok(())
}

impl Estado {
    /// A atividade deste estado.
    pub fn atividade(&self) -> Atividade {
        match self {
            Estado::Conversa { .. } => Atividade::Conversa,
            Estado::Formulario { .. } => Atividade::Formulario,
        }
    }

    /// Os bytes do estado — os mesmos que [`Estado::conferir`] aceita, ou
    /// `Err`: linhas demais, um texto grande ou com controle.
    pub fn codificar(&self) -> Result<Vec<u8>, Erro> {
        let mut v = Vec::new();
        match self {
            Estado::Conversa { linhas, rascunho } => {
                if linhas.len() > LINHAS {
                    return Err(Erro::Forma);
                }
                v.push(linhas.len() as u8);
                for l in linhas {
                    escrever_texto(&mut v, l)?;
                }
                escrever_texto(&mut v, rascunho)?;
            }
            Estado::Formulario { nome, sobrenome } => {
                escrever_texto(&mut v, nome)?;
                escrever_texto(&mut v, sobrenome)?;
            }
        }
        if v.len() > TETO_DO_ESTADO {
            return Err(Erro::Grande(v.len()));
        }
        Ok(v)
    }

    /// Confere `bytes` como o estado de `atividade`, como entrada não
    /// confiável: o teto, a forma da atividade, cada texto em UTF-8 válido,
    /// no teto dele e sem controle, e nada depois do último campo.
    pub fn conferir(atividade: Atividade, bytes: &[u8]) -> Result<Estado, Erro> {
        if bytes.len() > TETO_DO_ESTADO {
            return Err(Erro::Grande(bytes.len()));
        }
        let mut l = Ler(bytes);
        let e = match atividade {
            Atividade::Conversa => {
                let n = l.byte()? as usize;
                if n > LINHAS {
                    return Err(Erro::Forma);
                }
                let mut linhas = Vec::with_capacity(n);
                for _ in 0..n {
                    linhas.push(l.texto()?);
                }
                let rascunho = l.texto()?;
                Estado::Conversa { linhas, rascunho }
            }
            Atividade::Formulario => {
                let nome = l.texto()?;
                let sobrenome = l.texto()?;
                Estado::Formulario { nome, sobrenome }
            }
        };
        l.fim()?;
        Ok(e)
    }
}

/// Se o prazo `prazo`, contado de `desde`, já passou em `agora`.
fn passou(desde: u64, agora: u64, prazo: u64) -> bool {
    agora.saturating_sub(desde) >= prazo
}

/// A tabela do acolhedor: os últimos [`LEMBRADOS`] ids de handoffs que ele
/// começou, e quais continuaram. Volátil — morre com o acolhedor —, e não é
/// política: ela só tira (um id repetido é recusado), e responde à
/// `CONSULTA`.
#[derive(Clone, Debug)]
pub struct Tabela {
    ids: [Option<(Id, bool)>; LEMBRADOS],
    proximo: usize,
}

impl Default for Tabela {
    fn default() -> Tabela {
        Tabela::nova()
    }
}

impl Tabela {
    /// A tabela vazia.
    pub const fn nova() -> Tabela {
        Tabela {
            ids: [None; LEMBRADOS],
            proximo: 0,
        }
    }

    fn achar(&self, id: &Id) -> Option<usize> {
        self.ids
            .iter()
            .position(|x| x.is_some_and(|(i, _)| i == *id))
    }

    /// Se o id está na tabela.
    pub fn viu(&self, id: &Id) -> bool {
        self.achar(id).is_some()
    }

    /// Se o id está na tabela como continuado.
    pub fn continuado(&self, id: &Id) -> bool {
        self.achar(id)
            .is_some_and(|i| self.ids[i].is_some_and(|(_, c)| c))
    }

    /// Lembra o id, ainda não continuado; o mais velho sai, com a tabela
    /// cheia.
    pub fn lembrar(&mut self, id: Id) {
        if self.viu(&id) {
            return;
        }
        self.ids[self.proximo] = Some((id, false));
        self.proximo = (self.proximo + 1) % LEMBRADOS;
    }

    /// Marca o id como continuado — e o lembra, se já tinha saído.
    pub fn continuou(&mut self, id: Id) {
        if !self.viu(&id) {
            self.lembrar(id);
        }
        if let Some(i) = self.achar(&id) {
            self.ids[i] = Some((id, true));
        }
    }
}

/// Onde está a origem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaseOrigem {
    /// Mandou a `OFERTA`; espera o `ACEITO`.
    Oferecida,
    /// O código conferiu; espera a fotografia do programa
    /// ([`Origem::fotografia`]).
    Fotografando,
    /// Mandou o `ESTADO`; espera o `CONTINUADO`.
    Enviado,
    /// A dúvida: a atividade fica, e a Pessoa pode conferir.
    Duvida,
    /// Mandou a `CONSULTA`; espera a resposta.
    Consultando,
    /// Soltou: acabou, continuada em B.
    Solta,
    /// Ficou com a atividade: acabou, sem continuar.
    Ficou,
}

/// Por que a origem ficou com a atividade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PorQue {
    /// B recusou, com o motivo.
    Recusado(Motivo),
    /// O `ACEITO` não veio no prazo.
    Prazo,
    /// O código errado nas [`TENTATIVAS`].
    CodigoErrado,
    /// O fluxo acabou antes do `ESTADO`: a conexão, a revogação.
    Caiu,
    /// Uma mensagem fora do conjunto, da ordem ou do id, antes do `ESTADO`.
    Protocolo,
    /// A Pessoa desistiu em A.
    Desistiu,
    /// O estado da fotografia não confere — a origem não o manda.
    EstadoInvalido,
    /// Continuou em B, mas a Pessoa editou em A depois da fotografia: as
    /// duas cópias são diferentes, e A fica com a dela.
    EditadaDepois,
    /// A `CONSULTA` ouviu que B não conhece o id.
    Desconhecido,
    /// A Pessoa escolheu continuar aqui, na dúvida.
    ContinuarAqui,
}

/// O que o programa da origem faz agora.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Passo {
    /// Nada: continua esperando.
    Esperar,
    /// Manda a mensagem no fluxo, e continua.
    Mandar(Continuar),
    /// O código conferiu: congela a edição, tira a fotografia do estado e a
    /// entrega a [`Origem::fotografia`].
    Fotografar,
    /// Fecha o fluxo — depois de mandar `mandar`, se houver — e fica com a
    /// atividade: volta a editar.
    Fica {
        /// Por quê.
        porque: PorQue,
        /// A última mensagem, se houver (o `DESISTO`).
        mandar: Option<Continuar>,
    },
    /// Fecha o fluxo: a dúvida. A atividade fica, a edição volta, e a Pessoa
    /// pode conferir ([`Origem::consultar`]) ou continuar aqui.
    Duvida,
    /// Manda o `SOLTO`, fecha o fluxo e **solta**: esquece o estado e sai.
    Solta(Continuar),
}

/// A máquina da origem: o programa da atividade em A, num handoff.
///
/// Só solta com o `CONTINUADO` do id dela, depois do `ESTADO`, no fluxo que
/// abriu — ou, na dúvida, na resposta à `CONSULTA`, se nada mudou desde a
/// fotografia.
///
/// O estado da fotografia e o código moram aqui só o tempo de serem
/// precisos: o código é esquecido (ver [`zerar`]) assim que confere, ou que o
/// handoff acaba; a fotografia, quando a origem solta ou fica. O `Debug` não
/// mostra nenhum dos dois, e largar a máquina também os esquece.
#[derive(Clone)]
pub struct Origem {
    id: Id,
    codigo: Codigo,
    atividade: Atividade,
    restantes: u8,
    fase: FaseOrigem,
    desde: u64,
    fotografia: Vec<u8>,
}

impl fmt::Debug for Origem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Origem")
            .field("id", &self.id)
            .field("atividade", &self.atividade)
            .field("fase", &self.fase)
            .field("restantes", &self.restantes)
            .finish_non_exhaustive()
    }
}

impl Drop for Origem {
    fn drop(&mut self) {
        self.esquecer();
    }
}

impl Origem {
    /// Começa o handoff `id` da `atividade`, com o `codigo` que a origem
    /// mostra na tela dela; devolve a máquina e a `OFERTA` a mandar. O código
    /// não vai nela.
    pub fn nova(id: Id, codigo: Codigo, atividade: Atividade, agora: u64) -> (Origem, Continuar) {
        let o = Origem {
            id,
            codigo,
            atividade,
            restantes: TENTATIVAS,
            fase: FaseOrigem::Oferecida,
            desde: agora,
            fotografia: Vec::new(),
        };
        let oferta = Continuar::Oferta {
            versao: VERSAO,
            id,
            atividade: atividade.numero(),
        };
        (o, oferta)
    }

    /// O id do handoff.
    pub fn id(&self) -> Id {
        self.id
    }

    /// A atividade.
    pub fn atividade(&self) -> Atividade {
        self.atividade
    }

    /// Onde está.
    pub fn fase(&self) -> FaseOrigem {
        self.fase
    }

    /// Esquece o código e a fotografia na memória.
    fn esquecer(&mut self) {
        self.codigo.zerar();
        zerar(&mut self.fotografia);
        self.fotografia.clear();
    }

    /// Os dígitos que a origem mostra na tela dela — só enquanto espera o
    /// `ACEITO` (a fase [`FaseOrigem::Oferecida`]); depois disso o código já
    /// foi esquecido, e é `None`.
    pub fn codigo_na_tela(&self) -> Option<&[u8; DIGITOS]> {
        (self.fase == FaseOrigem::Oferecida).then(|| self.codigo.digitos())
    }

    fn ficar(&mut self, porque: PorQue, mandar: Option<Continuar>) -> Passo {
        self.fase = FaseOrigem::Ficou;
        self.esquecer();
        Passo::Fica { porque, mandar }
    }

    fn duvidar(&mut self) -> Passo {
        self.fase = FaseOrigem::Duvida;
        Passo::Duvida
    }

    fn soltar(&mut self) -> Passo {
        self.fase = FaseOrigem::Solta;
        self.esquecer();
        Passo::Solta(Continuar::Solto { id: self.id })
    }

    /// O fluxo do handoff acabou com um erro, ou acabou: antes do `ESTADO`,
    /// fica; depois, a dúvida.
    fn sem_o_fluxo(&mut self, porque: PorQue) -> Passo {
        match self.fase {
            FaseOrigem::Oferecida | FaseOrigem::Fotografando => self.ficar(porque, None),
            FaseOrigem::Enviado => self.duvidar(),
            _ => Passo::Esperar,
        }
    }

    /// Chegou `corpo` no fluxo do handoff.
    pub fn receber(&mut self, corpo: &[u8], _agora: u64) -> Passo {
        if !matches!(
            self.fase,
            FaseOrigem::Oferecida | FaseOrigem::Fotografando | FaseOrigem::Enviado
        ) {
            // O fluxo já devia estar fechado: nada que chegue nele muda o
            // desfecho — nem solta.
            return Passo::Esperar;
        }
        let m = match Continuar::decodificar(corpo) {
            Ok(m) if m.id() == self.id => m,
            _ => return self.sem_o_fluxo(PorQue::Protocolo),
        };
        match (self.fase, m) {
            (FaseOrigem::Oferecida, Continuar::Aceito { codigo, .. }) => {
                if self.codigo.confere(&codigo) {
                    // O código serviu: esquecido já, e não só no fim.
                    self.codigo.zerar();
                    self.fase = FaseOrigem::Fotografando;
                    Passo::Fotografar
                } else {
                    self.restantes = self.restantes.saturating_sub(1);
                    if self.restantes == 0 {
                        self.ficar(PorQue::CodigoErrado, None)
                    } else {
                        Passo::Mandar(Continuar::CodigoErrado {
                            id: self.id,
                            restantes: self.restantes,
                        })
                    }
                }
            }
            (FaseOrigem::Oferecida, Continuar::Recusado { motivo, .. }) => {
                self.ficar(PorQue::Recusado(motivo), None)
            }
            (FaseOrigem::Enviado, Continuar::Continuado { .. }) => self.soltar(),
            (
                FaseOrigem::Enviado,
                Continuar::Recusado {
                    motivo: motivo @ (Motivo::Estado | Motivo::Retomado),
                    ..
                },
            ) => self.ficar(PorQue::Recusado(motivo), None),
            _ => self.sem_o_fluxo(PorQue::Protocolo),
        }
    }

    /// A fotografia do estado, tirada pelo programa depois de
    /// [`Passo::Fotografar`], com a edição congelada. Conferida aqui também:
    /// a origem não manda o que B recusaria.
    pub fn fotografia(&mut self, estado: &[u8], agora: u64) -> Passo {
        if self.fase != FaseOrigem::Fotografando {
            return Passo::Esperar;
        }
        if Estado::conferir(self.atividade, estado).is_err() {
            return self.ficar(PorQue::EstadoInvalido, None);
        }
        self.fotografia = estado.to_vec();
        self.fase = FaseOrigem::Enviado;
        self.desde = agora;
        Passo::Mandar(Continuar::Estado {
            id: self.id,
            estado: estado.to_vec(),
        })
    }

    /// O tempo passou: os prazos.
    pub fn tempo(&mut self, agora: u64) -> Passo {
        match self.fase {
            FaseOrigem::Oferecida | FaseOrigem::Fotografando
                if passou(self.desde, agora, PRAZO_DO_ACEITO) =>
            {
                self.ficar(PorQue::Prazo, None)
            }
            FaseOrigem::Enviado if passou(self.desde, agora, PRAZO_DO_CONTINUADO) => self.duvidar(),
            FaseOrigem::Consultando if passou(self.desde, agora, PRAZO_DA_CONSULTA) => {
                self.duvidar()
            }
            _ => Passo::Esperar,
        }
    }

    /// Quando o próximo prazo da origem vence, no relógio de `agora` de
    /// [`Origem::tempo`] — o relógio é o do programa, em milissegundos —, ou
    /// `None` sem prazo pendente: a dúvida, e as fases que acabaram, não
    /// têm. É o que o programa arma no temporizador do kernel (`time.wake`):
    /// ao vencer, `tempo` faz o que o prazo manda.
    pub fn proximo_prazo(&self) -> Option<u64> {
        let prazo = match self.fase {
            FaseOrigem::Oferecida | FaseOrigem::Fotografando => PRAZO_DO_ACEITO,
            FaseOrigem::Enviado => PRAZO_DO_CONTINUADO,
            FaseOrigem::Consultando => PRAZO_DA_CONSULTA,
            FaseOrigem::Duvida | FaseOrigem::Solta | FaseOrigem::Ficou => return None,
        };
        Some(self.desde.saturating_add(prazo))
    }

    /// O fluxo do handoff acabou — a conexão caiu, a relação foi revogada, o
    /// outro fechou: antes do `ESTADO`, fica; depois, a dúvida.
    pub fn fim(&mut self) -> Passo {
        self.sem_o_fluxo(PorQue::Caiu)
    }

    /// A Pessoa desistiu em A: o `DESISTO`, só antes do `ESTADO`.
    pub fn desistir(&mut self) -> Passo {
        match self.fase {
            FaseOrigem::Oferecida | FaseOrigem::Fotografando => {
                let id = self.id;
                self.ficar(PorQue::Desistiu, Some(Continuar::Desisto { id }))
            }
            _ => Passo::Esperar,
        }
    }

    /// A Pessoa pediu para conferir, na dúvida: a `CONSULTA` a mandar num
    /// fluxo novo.
    pub fn consultar(&mut self, agora: u64) -> Option<Continuar> {
        if self.fase != FaseOrigem::Duvida {
            return None;
        }
        self.fase = FaseOrigem::Consultando;
        self.desde = agora;
        Some(Continuar::Consulta { id: self.id })
    }

    /// Chegou `corpo` no fluxo da consulta; `atual` é o estado da atividade
    /// agora. Solta só com o `CONTINUADO` do id e com `atual` igual à
    /// fotografia.
    pub fn receber_consulta(&mut self, corpo: &[u8], atual: &[u8], _agora: u64) -> Passo {
        if self.fase != FaseOrigem::Consultando {
            return Passo::Esperar;
        }
        match Continuar::decodificar(corpo) {
            Ok(Continuar::Continuado { id }) if id == self.id => {
                if atual == self.fotografia.as_slice() {
                    self.soltar()
                } else {
                    self.ficar(PorQue::EditadaDepois, None)
                }
            }
            Ok(Continuar::Desconhecido { id }) if id == self.id => {
                self.ficar(PorQue::Desconhecido, None)
            }
            _ => self.duvidar(),
        }
    }

    /// O fluxo da consulta acabou sem resposta: a dúvida continua.
    pub fn fim_da_consulta(&mut self) -> Passo {
        if self.fase == FaseOrigem::Consultando {
            self.duvidar()
        } else {
            Passo::Esperar
        }
    }

    /// A Pessoa escolheu continuar aqui, na dúvida: o handoff é esquecido.
    pub fn continuar_aqui(&mut self) -> Passo {
        match self.fase {
            FaseOrigem::Duvida | FaseOrigem::Consultando => self.ficar(PorQue::ContinuarAqui, None),
            _ => Passo::Esperar,
        }
    }
}

/// O que o programa do acolhedor faz agora. Os fluxos são os números que o
/// programa deu a eles (o descritor), e as mensagens já estão prontas para
/// [`Continuar::codificar`] e [`Retomar::codificar`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Saida {
    /// Manda no fluxo de `handoff.continuar`.
    Mandar(u64, Continuar),
    /// Responde no fluxo local de `handoff.retomar`.
    Responder(u64, Retomar),
    /// Fecha o fluxo.
    Fechar(u64),
    /// Mostra a pergunta: a atividade, da tabela de B, e as tentativas que
    /// restam. Nenhum texto de A.
    Perguntar {
        /// A atividade.
        atividade: Atividade,
        /// As tentativas que restam.
        restantes: u8,
    },
    /// A pergunta some.
    TirarPergunta,
    /// Lança o programa da atividade: o caminho da tabela do acolhedor,
    /// pelo gate de B.
    Lancar(Atividade),
    /// Para o log: o id continuou aqui.
    Continuou(Id),
    /// Para o log: uma mensagem fora do protocolo no fluxo.
    Protocolo(u64),
}

/// Onde está o handoff em curso no acolhedor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaseAcolhedor {
    /// A pergunta está na tela.
    Perguntando,
    /// Mandou o `ACEITO`; espera o `ESTADO` ou o `CODIGO_ERRADO`.
    Aceitou,
    /// O estado conferiu e o programa foi lançado; espera o `PEDIR` dele.
    Entregando,
    /// Mandou o `TOMA`; espera o `ASSUMI`.
    Entregue,
}

#[derive(Clone, Debug)]
struct Curso {
    fluxo: u64,
    vivo: bool,
    id: Id,
    atividade: Atividade,
    fase: FaseAcolhedor,
    desde: u64,
    aceitos: u8,
    estado: Vec<u8>,
    local: Option<u64>,
}

/// A máquina do acolhedor: o programa da Pessoa em B que oferece
/// `handoff.continuar` e `handoff.retomar`. Um handoff de cada vez.
#[derive(Clone, Debug, Default)]
pub struct Acolhedor {
    tabela: Tabela,
    curso: Option<Curso>,
    saindo: Option<(u64, Id)>,
}

impl Acolhedor {
    /// O acolhedor sem handoff, com a tabela vazia.
    pub fn novo() -> Acolhedor {
        Acolhedor::default()
    }

    /// A tabela dos ids.
    pub fn tabela(&self) -> &Tabela {
        &self.tabela
    }

    /// O handoff em curso: o id, a atividade e a fase.
    pub fn em_curso(&self) -> Option<(Id, Atividade, FaseAcolhedor)> {
        self.curso.as_ref().map(|c| (c.id, c.atividade, c.fase))
    }

    /// Acaba o handoff em curso: fecha o fluxo dele — com o `RECUSADO`
    /// antes, se `motivo` —, o local, se houver, e a pergunta; o estado é
    /// esquecido.
    fn acabar(&mut self, motivo: Option<Motivo>, s: &mut Vec<Saida>) {
        let Some(c) = self.curso.take() else {
            return;
        };
        if c.vivo {
            if let Some(motivo) = motivo {
                s.push(Saida::Mandar(
                    c.fluxo,
                    Continuar::Recusado { id: c.id, motivo },
                ));
            }
            s.push(Saida::Fechar(c.fluxo));
        }
        if let Some(l) = c.local {
            s.push(Saida::Fechar(l));
        }
        if matches!(c.fase, FaseAcolhedor::Perguntando | FaseAcolhedor::Aceitou) {
            s.push(Saida::TirarPergunta);
        }
    }

    /// O fluxo do handoff em curso acabou, ou deu erro: antes do `TOMA`, o
    /// handoff acaba e o estado é esquecido — B só lança e entrega com o
    /// fluxo vivo —; depois, o retomado já o tem, e o acolhedor ainda espera
    /// o `ASSUMI` para lembrar o id como continuado.
    fn perdeu_o_fluxo(&mut self, s: &mut Vec<Saida>) {
        let Some(c) = self.curso.as_mut() else {
            return;
        };
        if c.fase == FaseAcolhedor::Entregue {
            c.vivo = false;
            s.push(Saida::Fechar(c.fluxo));
        } else {
            self.acabar(None, s);
        }
    }

    fn eh_do_curso(&self, fluxo: u64) -> bool {
        self.curso
            .as_ref()
            .is_some_and(|c| c.vivo && c.fluxo == fluxo)
    }

    /// Chegou `corpo` no fluxo `fluxo` de `handoff.continuar`.
    pub fn chegou(&mut self, fluxo: u64, corpo: &[u8], agora: u64) -> Vec<Saida> {
        let mut s = Vec::new();
        if let Some((f, id)) = self.saindo
            && f == fluxo
        {
            // Depois do `CONTINUADO`, só o `SOLTO`: e o fluxo fecha.
            self.saindo = None;
            if Continuar::decodificar(corpo) != Ok(Continuar::Solto { id }) {
                s.push(Saida::Protocolo(fluxo));
            }
            s.push(Saida::Fechar(fluxo));
            return s;
        }
        let m = match Continuar::decodificar(corpo) {
            Ok(m) => m,
            Err(_) => {
                s.push(Saida::Protocolo(fluxo));
                if self.eh_do_curso(fluxo) {
                    self.perdeu_o_fluxo(&mut s);
                } else {
                    s.push(Saida::Fechar(fluxo));
                }
                return s;
            }
        };
        if self.eh_do_curso(fluxo) {
            self.no_curso(fluxo, m, agora, &mut s);
            return s;
        }
        match m {
            Continuar::Oferta {
                versao,
                id,
                atividade,
            } => self.oferta(fluxo, versao, id, atividade, agora, &mut s),
            Continuar::Consulta { id } => {
                if self.curso.as_ref().is_some_and(|c| c.id == id) {
                    // O id ainda em curso não tem desfecho: nem continuou
                    // nem deixou de continuar. Sem resposta, a origem segue
                    // na dúvida, e a próxima `CONSULTA` ouve a verdade.
                    s.push(Saida::Fechar(fluxo));
                    return s;
                }
                let r = if self.tabela.continuado(&id) {
                    Continuar::Continuado { id }
                } else {
                    Continuar::Desconhecido { id }
                };
                s.push(Saida::Mandar(fluxo, r));
                s.push(Saida::Fechar(fluxo));
            }
            _ => {
                s.push(Saida::Protocolo(fluxo));
                s.push(Saida::Fechar(fluxo));
            }
        }
        s
    }

    /// A `OFERTA` num fluxo novo: a versão, o id que não viu, a atividade da
    /// tabela, nenhum handoff em curso — senão `RECUSADO`, e o fluxo fecha.
    fn oferta(
        &mut self,
        fluxo: u64,
        versao: u8,
        id: Id,
        atividade: u8,
        agora: u64,
        s: &mut Vec<Saida>,
    ) {
        let recusa = if versao != VERSAO {
            Err(Motivo::Versao)
        } else if self.tabela.viu(&id) {
            Err(Motivo::Repetido)
        } else if let Some(a) = Atividade::de(atividade) {
            if self.curso.is_some() {
                Err(Motivo::Ocupado)
            } else {
                Ok(a)
            }
        } else {
            Err(Motivo::Atividade)
        };
        match recusa {
            Err(motivo) => {
                s.push(Saida::Mandar(fluxo, Continuar::Recusado { id, motivo }));
                s.push(Saida::Fechar(fluxo));
            }
            Ok(atividade) => {
                self.tabela.lembrar(id);
                self.curso = Some(Curso {
                    fluxo,
                    vivo: true,
                    id,
                    atividade,
                    fase: FaseAcolhedor::Perguntando,
                    desde: agora,
                    aceitos: 0,
                    estado: Vec::new(),
                    local: None,
                });
                s.push(Saida::Perguntar {
                    atividade,
                    restantes: TENTATIVAS,
                });
            }
        }
    }

    /// Uma mensagem no fluxo do handoff em curso.
    fn no_curso(&mut self, fluxo: u64, m: Continuar, agora: u64, s: &mut Vec<Saida>) {
        let Some(c) = self.curso.as_mut() else {
            return;
        };
        if m.id() != c.id {
            s.push(Saida::Protocolo(fluxo));
            return self.perdeu_o_fluxo(s);
        }
        match (c.fase, m) {
            (FaseAcolhedor::Perguntando | FaseAcolhedor::Aceitou, Continuar::Desisto { .. }) => {
                self.acabar(None, s)
            }
            (FaseAcolhedor::Aceitou, Continuar::CodigoErrado { restantes, .. })
                if restantes == TENTATIVAS - c.aceitos =>
            {
                c.fase = FaseAcolhedor::Perguntando;
                c.desde = agora;
                s.push(Saida::Perguntar {
                    atividade: c.atividade,
                    restantes,
                });
            }
            (FaseAcolhedor::Aceitou, Continuar::Estado { estado, .. }) => {
                if Estado::conferir(c.atividade, &estado).is_ok() {
                    c.fase = FaseAcolhedor::Entregando;
                    c.desde = agora;
                    c.estado = estado;
                    s.push(Saida::TirarPergunta);
                    s.push(Saida::Lancar(c.atividade));
                } else {
                    self.acabar(Some(Motivo::Estado), s);
                }
            }
            _ => {
                s.push(Saida::Protocolo(fluxo));
                self.perdeu_o_fluxo(s);
            }
        }
    }

    /// A Pessoa digitou o código em B — da fonte que a DH-4 decidir — e deu
    /// Enter: o `ACEITO` com ele.
    pub fn digitou(&mut self, codigo: Codigo, agora: u64) -> Vec<Saida> {
        let mut s = Vec::new();
        if let Some(c) = self.curso.as_mut()
            && c.fase == FaseAcolhedor::Perguntando
            && c.aceitos < TENTATIVAS
        {
            c.aceitos += 1;
            c.fase = FaseAcolhedor::Aceitou;
            c.desde = agora;
            s.push(Saida::Mandar(
                c.fluxo,
                Continuar::Aceito { id: c.id, codigo },
            ));
        }
        s
    }

    /// A Pessoa recusou em B — o botão, a caixa de fechar —, antes do
    /// `ESTADO`.
    pub fn recusar(&mut self, _agora: u64) -> Vec<Saida> {
        let mut s = Vec::new();
        if self
            .curso
            .as_ref()
            .is_some_and(|c| matches!(c.fase, FaseAcolhedor::Perguntando | FaseAcolhedor::Aceitou))
        {
            self.acabar(Some(Motivo::Pessoa), &mut s);
        }
        s
    }

    /// O lançamento do programa da atividade falhou (o gate recusou o
    /// `process.run`, o `executar` voltou com erro).
    pub fn nao_lancou(&mut self, _agora: u64) -> Vec<Saida> {
        let mut s = Vec::new();
        if self
            .curso
            .as_ref()
            .is_some_and(|c| c.fase == FaseAcolhedor::Entregando)
        {
            self.acabar(Some(Motivo::Retomado), &mut s);
        }
        s
    }

    /// Chegou `corpo` no fluxo local `local` de `handoff.retomar`. `quem` é a
    /// atividade do programa que abriu o fluxo — o `from.program` que o
    /// kernel de B conferiu, da tabela, e sem editor —, ou `None`.
    pub fn pediu(
        &mut self,
        local: u64,
        quem: Option<Atividade>,
        corpo: &[u8],
        agora: u64,
    ) -> Vec<Saida> {
        let mut s = Vec::new();
        let m = Retomar::decodificar(corpo);
        let do_curso = self
            .curso
            .as_ref()
            .is_some_and(|c| c.fase == FaseAcolhedor::Entregue && c.local == Some(local));
        if do_curso {
            match m {
                Ok(Retomar::Assumi) => {
                    let Some(c) = self.curso.take() else {
                        return s;
                    };
                    self.tabela.continuou(c.id);
                    s.push(Saida::Continuou(c.id));
                    if c.vivo {
                        s.push(Saida::Mandar(c.fluxo, Continuar::Continuado { id: c.id }));
                        if let Some((f, _)) = self.saindo.replace((c.fluxo, c.id)) {
                            s.push(Saida::Fechar(f));
                        }
                    }
                    s.push(Saida::Fechar(local));
                }
                Ok(Retomar::NaoAssumi) => self.acabar(Some(Motivo::Retomado), &mut s),
                _ => {
                    s.push(Saida::Protocolo(local));
                    self.acabar(Some(Motivo::Retomado), &mut s);
                }
            }
            return s;
        }
        match m {
            Ok(Retomar::Pedir { atividade }) => {
                let resposta = match self.curso.as_mut() {
                    Some(c)
                        if c.fase == FaseAcolhedor::Entregando
                            && c.vivo
                            && c.atividade == atividade
                            && quem == Some(atividade) =>
                    {
                        c.fase = FaseAcolhedor::Entregue;
                        c.desde = agora;
                        c.local = Some(local);
                        Retomar::Toma {
                            estado: core::mem::take(&mut c.estado),
                        }
                    }
                    _ => Retomar::Nada,
                };
                let nada = resposta == Retomar::Nada;
                s.push(Saida::Responder(local, resposta));
                if nada {
                    s.push(Saida::Fechar(local));
                }
            }
            _ => {
                s.push(Saida::Protocolo(local));
                s.push(Saida::Fechar(local));
            }
        }
        s
    }

    /// O fluxo `fluxo` de `handoff.continuar` acabou.
    pub fn fim(&mut self, fluxo: u64) -> Vec<Saida> {
        let mut s = Vec::new();
        if self.saindo.is_some_and(|(f, _)| f == fluxo) {
            self.saindo = None;
        }
        if self.eh_do_curso(fluxo) {
            self.perdeu_o_fluxo(&mut s);
            // O fluxo já acabou: não há o que fechar nele.
            s.retain(|x| *x != Saida::Fechar(fluxo));
        }
        s
    }

    /// O fluxo local `local` de `handoff.retomar` acabou — o retomado morreu,
    /// ou fechou antes do `ASSUMI`.
    pub fn fim_local(&mut self, local: u64) -> Vec<Saida> {
        let mut s = Vec::new();
        if self
            .curso
            .as_ref()
            .is_some_and(|c| c.fase == FaseAcolhedor::Entregue && c.local == Some(local))
        {
            self.acabar(Some(Motivo::Retomado), &mut s);
            s.retain(|x| *x != Saida::Fechar(local));
        }
        s
    }

    /// O tempo passou: os prazos.
    pub fn tempo(&mut self, agora: u64) -> Vec<Saida> {
        let mut s = Vec::new();
        let Some(c) = self.curso.as_ref() else {
            return s;
        };
        let (prazo, motivo) = match c.fase {
            FaseAcolhedor::Perguntando => (PRAZO_DA_PERGUNTA, Some(Motivo::Prazo)),
            FaseAcolhedor::Aceitou => (PRAZO_DO_ESTADO, None),
            FaseAcolhedor::Entregando | FaseAcolhedor::Entregue => {
                (PRAZO_DO_RETOMADO, Some(Motivo::Retomado))
            }
        };
        if passou(c.desde, agora, prazo) {
            self.acabar(motivo, &mut s);
        }
        s
    }

    /// Quando o próximo prazo do handoff em curso vence, no relógio de
    /// [`Acolhedor::tempo`], ou `None` sem handoff: o que o programa arma no
    /// temporizador do kernel (`time.wake`). Os mesmos prazos de `tempo`, e
    /// a mesma conta — um não anda sem o outro.
    pub fn proximo_prazo(&self) -> Option<u64> {
        let c = self.curso.as_ref()?;
        let prazo = match c.fase {
            FaseAcolhedor::Perguntando => PRAZO_DA_PERGUNTA,
            FaseAcolhedor::Aceitou => PRAZO_DO_ESTADO,
            FaseAcolhedor::Entregando | FaseAcolhedor::Entregue => PRAZO_DO_RETOMADO,
        };
        Some(c.desde.saturating_add(prazo))
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use alloc::vec;

    const ID: Id = Id([0xa7; TAMANHO_DO_ID]);
    const OUTRO: Id = Id([0xb9; TAMANHO_DO_ID]);
    const F: u64 = 10;
    const F2: u64 = 11;
    const L: u64 = 20;
    const L2: u64 = 21;

    fn cod(d: &[u8]) -> Codigo {
        Codigo::de_digitos(d).unwrap()
    }

    fn c(m: &Continuar) -> Vec<u8> {
        m.codificar().unwrap()
    }

    fn r(m: &Retomar) -> Vec<u8> {
        m.codificar().unwrap()
    }

    fn conversa() -> Vec<u8> {
        Estado::Conversa {
            linhas: vec!["> ola".into(), "< oi, tudo bem?".into()],
            rascunho: "tudo".into(),
        }
        .codificar()
        .unwrap()
    }

    fn oferta(id: Id) -> Vec<u8> {
        c(&Continuar::Oferta {
            versao: VERSAO,
            id,
            atividade: Atividade::Conversa.numero(),
        })
    }

    /// Ida e volta de cada mensagem dos dois domínios, com os tamanhos do
    /// fio: tipo, campos fixos, o estado com o comprimento antes.
    #[test]
    fn as_mensagens_ida_e_volta() {
        let estado = conversa();
        let continuar = [
            (
                Continuar::Oferta {
                    versao: VERSAO,
                    id: ID,
                    atividade: 2,
                },
                19,
            ),
            (
                Continuar::Aceito {
                    id: ID,
                    codigo: cod(b"482913"),
                },
                23,
            ),
            (
                Continuar::Recusado {
                    id: ID,
                    motivo: Motivo::Retomado,
                },
                18,
            ),
            (
                Continuar::CodigoErrado {
                    id: ID,
                    restantes: 2,
                },
                18,
            ),
            (
                Continuar::Estado {
                    id: ID,
                    estado: estado.clone(),
                },
                19 + estado.len(),
            ),
            (Continuar::Continuado { id: ID }, 17),
            (Continuar::Desisto { id: ID }, 17),
            (Continuar::Consulta { id: ID }, 17),
            (Continuar::Desconhecido { id: ID }, 17),
            (Continuar::Solto { id: ID }, 17),
        ];
        for (i, (m, n)) in continuar.iter().enumerate() {
            let b = c(m);
            assert_eq!(b.len(), *n, "{m:?}");
            assert_eq!(b[0], i as u8 + 1, "o tipo de {m:?}");
            assert_eq!(Continuar::decodificar(&b), Ok(m.clone()));
            assert_eq!(m.id(), ID);
        }
        for m in 1..=8 {
            let x = Continuar::Recusado {
                id: ID,
                motivo: Motivo::de(m).unwrap(),
            };
            assert_eq!(c(&x)[17], m);
            assert_eq!(Continuar::decodificar(&c(&x)), Ok(x));
        }
        let retomar = [
            (
                Retomar::Pedir {
                    atividade: Atividade::Formulario,
                },
                2,
            ),
            (
                Retomar::Toma {
                    estado: estado.clone(),
                },
                3 + estado.len(),
            ),
            (Retomar::Nada, 1),
            (Retomar::Assumi, 1),
            (Retomar::NaoAssumi, 1),
        ];
        for (i, (m, n)) in retomar.iter().enumerate() {
            let b = r(m);
            assert_eq!(b.len(), *n, "{m:?}");
            assert_eq!(b[0], i as u8 + 21, "o tipo de {m:?}");
            assert_eq!(Retomar::decodificar(&b), Ok(m.clone()));
        }
        // O estado no teto: a mensagem do maior corpo.
        let cheio = Continuar::Estado {
            id: ID,
            estado: vec![b'x'; TETO_DO_ESTADO],
        };
        assert_eq!(c(&cheio).len(), MAIOR_CORPO);
        assert_eq!(Continuar::decodificar(&c(&cheio)), Ok(cheio));
        let toma = Retomar::Toma {
            estado: vec![b'x'; TETO_DO_ESTADO],
        };
        assert_eq!(Retomar::decodificar(&r(&toma)), Ok(toma));
        const { assert!(MAIOR_CORPO <= crate::quadro::MAIOR_CORPO) };
        // O log diz 8 hex.
        assert_eq!(alloc::format!("{ID}"), "a7a7a7a7");
    }

    /// O conjunto fechado: o tipo de fora do domínio, o corpo curto ou com
    /// sobra, o código, o motivo, as tentativas e a atividade fora da tabela,
    /// e o estado acima do teto — recusado pelo comprimento (M7).
    #[test]
    fn o_conjunto_fechado() {
        assert_eq!(Continuar::decodificar(&[]), Err(Erro::Vazia));
        assert_eq!(Retomar::decodificar(&[]), Err(Erro::Vazia));
        for t in 0..=255u8 {
            let mut b = vec![t];
            b.extend_from_slice(&[0u8; 40]);
            if !(1..=10).contains(&t) {
                assert_eq!(Continuar::decodificar(&b), Err(Erro::Tipo(t)), "{t}");
            }
            if !(21..=25).contains(&t) {
                assert_eq!(Retomar::decodificar(&b), Err(Erro::Tipo(t)), "{t}");
            }
        }
        // Cada mensagem, curta de um byte e com um byte a mais.
        let todas = [
            oferta(ID),
            c(&Continuar::Aceito {
                id: ID,
                codigo: cod(b"000000"),
            }),
            c(&Continuar::Recusado {
                id: ID,
                motivo: Motivo::Pessoa,
            }),
            c(&Continuar::CodigoErrado {
                id: ID,
                restantes: 1,
            }),
            c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            c(&Continuar::Continuado { id: ID }),
            c(&Continuar::Desisto { id: ID }),
            c(&Continuar::Consulta { id: ID }),
            c(&Continuar::Desconhecido { id: ID }),
            c(&Continuar::Solto { id: ID }),
        ];
        for b in &todas {
            assert_eq!(
                Continuar::decodificar(&b[..b.len() - 1]),
                Err(Erro::Tamanho)
            );
            let mut mais = b.clone();
            mais.push(0);
            assert_eq!(Continuar::decodificar(&mais), Err(Erro::Tamanho));
        }
        for m in [
            Retomar::Pedir {
                atividade: Atividade::Conversa,
            },
            Retomar::Toma { estado: conversa() },
        ] {
            let b = r(&m);
            assert_eq!(Retomar::decodificar(&b[..b.len() - 1]), Err(Erro::Tamanho));
        }
        for m in [Retomar::Nada, Retomar::Assumi, Retomar::NaoAssumi] {
            let mut b = r(&m);
            b.push(0);
            assert_eq!(Retomar::decodificar(&b), Err(Erro::Tamanho));
        }
        // O código: seis dígitos ASCII, e só.
        let mut b = c(&Continuar::Aceito {
            id: ID,
            codigo: cod(b"123456"),
        });
        for x in [b'a', b' ', b'/', b':', 0, 0xff] {
            b[22] = x;
            assert_eq!(Continuar::decodificar(&b), Err(Erro::Codigo));
        }
        // O motivo, as tentativas e a atividade fora da tabela.
        let mut b = c(&Continuar::Recusado {
            id: ID,
            motivo: Motivo::Pessoa,
        });
        for x in [0u8, 9, 255] {
            b[17] = x;
            assert_eq!(Continuar::decodificar(&b), Err(Erro::Motivo(x)));
        }
        let mut b = c(&Continuar::CodigoErrado {
            id: ID,
            restantes: 1,
        });
        for x in [0u8, TENTATIVAS, 255] {
            b[17] = x;
            assert_eq!(Continuar::decodificar(&b), Err(Erro::Restantes(x)));
        }
        for x in [0u8, 3, 255] {
            assert_eq!(
                Retomar::decodificar(&[tipo::PEDIR, x]),
                Err(Erro::Atividade(x))
            );
        }
        // O estado acima do teto: recusado pelo comprimento, com os bytes
        // todos lá ou sem eles.
        let n = TETO_DO_ESTADO + 1;
        let mut b = vec![tipo::ESTADO];
        b.extend_from_slice(&ID.0);
        b.extend_from_slice(&(n as u16).to_le_bytes());
        assert_eq!(Continuar::decodificar(&b), Err(Erro::Grande(n)));
        b.extend_from_slice(&vec![b'x'; n]);
        assert_eq!(Continuar::decodificar(&b), Err(Erro::Grande(n)));
        let mut b = vec![tipo::TOMA];
        b.extend_from_slice(&(n as u16).to_le_bytes());
        b.extend_from_slice(&vec![b'x'; n]);
        assert_eq!(Retomar::decodificar(&b), Err(Erro::Grande(n)));
        // Quem escreve também tem o teto.
        let grande = vec![b'x'; n];
        assert_eq!(
            Continuar::Estado {
                id: ID,
                estado: grande.clone()
            }
            .codificar(),
            Err(Erro::Grande(n))
        );
        assert_eq!(
            Retomar::Toma { estado: grande }.codificar(),
            Err(Erro::Grande(n))
        );
        // O comprimento que diz mais do que veio.
        let mut b = c(&Continuar::Estado {
            id: ID,
            estado: conversa(),
        });
        b.pop();
        assert_eq!(Continuar::decodificar(&b), Err(Erro::Tamanho));
    }

    /// O estado das duas atividades: a forma de cada uma, o teto de cada
    /// texto, o UTF-8 inválido, o controle e o que sobra.
    #[test]
    fn o_estado_das_atividades() {
        // O maior estado da conversa cabe, e de longe, no teto.
        let linha = "é".repeat(MAIOR_TEXTO / 2);
        assert_eq!(linha.len(), MAIOR_TEXTO);
        let maior = Estado::Conversa {
            linhas: vec![linha.clone(); LINHAS],
            rascunho: linha.clone(),
        };
        let b = maior.codificar().unwrap();
        assert!(b.len() <= TETO_DO_ESTADO);
        assert_eq!(Estado::conferir(Atividade::Conversa, &b), Ok(maior));
        let f = Estado::Formulario {
            nome: "Ana".into(),
            sobrenome: "Souza".into(),
        };
        let b = f.codificar().unwrap();
        assert_eq!(f.atividade(), Atividade::Formulario);
        assert_eq!(Estado::conferir(Atividade::Formulario, &b), Ok(f));
        let vazia = Estado::Conversa {
            linhas: Vec::new(),
            rascunho: String::new(),
        };
        assert_eq!(vazia.codificar().unwrap(), vec![0, 0, 0]);
        // Linhas demais.
        let demais = Estado::Conversa {
            linhas: vec![String::from("x"); LINHAS + 1],
            rascunho: String::new(),
        };
        assert_eq!(demais.codificar(), Err(Erro::Forma));
        assert_eq!(
            Estado::conferir(Atividade::Conversa, &[LINHAS as u8 + 1, 0, 0]),
            Err(Erro::Forma)
        );
        // Um texto acima do teto, dos dois lados.
        let grande = "x".repeat(MAIOR_TEXTO + 1);
        let e = Estado::Formulario {
            nome: grande.clone(),
            sobrenome: String::new(),
        };
        assert_eq!(e.codificar(), Err(Erro::Grande(MAIOR_TEXTO + 1)));
        let mut b = ((MAIOR_TEXTO + 1) as u16).to_le_bytes().to_vec();
        b.extend_from_slice(grande.as_bytes());
        b.extend_from_slice(&[0, 0]);
        assert_eq!(
            Estado::conferir(Atividade::Formulario, &b),
            Err(Erro::Grande(MAIOR_TEXTO + 1))
        );
        // O UTF-8 inválido.
        for ruim in [&[0xffu8][..], &[0xc3], &[0xe2, 0x82], &[0xed, 0xa0, 0x80]] {
            let mut b = (ruim.len() as u16).to_le_bytes().to_vec();
            b.extend_from_slice(ruim);
            b.extend_from_slice(&[0, 0]);
            assert_eq!(Estado::conferir(Atividade::Formulario, &b), Err(Erro::Utf8));
        }
        // O controle no texto, de cada lado.
        for t in ["a\nb", "\x1b[2J", "a\u{85}", "\t", "\0", "\u{7f}"] {
            let e = Estado::Conversa {
                linhas: vec![t.into()],
                rascunho: String::new(),
            };
            assert_eq!(e.codificar(), Err(Erro::Controle), "{t:?}");
            let mut b = vec![1u8];
            b.extend_from_slice(&(t.len() as u16).to_le_bytes());
            b.extend_from_slice(t.as_bytes());
            b.extend_from_slice(&[0, 0]);
            assert_eq!(
                Estado::conferir(Atividade::Conversa, &b),
                Err(Erro::Controle),
                "{t:?}"
            );
        }
        // O que sobra, o que falta, a forma da outra atividade, o teto.
        let mut b = conversa();
        b.push(0);
        assert_eq!(
            Estado::conferir(Atividade::Conversa, &b),
            Err(Erro::Tamanho)
        );
        let b = conversa();
        assert_eq!(
            Estado::conferir(Atividade::Conversa, &b[..b.len() - 1]),
            Err(Erro::Tamanho)
        );
        assert!(Estado::conferir(Atividade::Formulario, &conversa()).is_err());
        assert_eq!(
            Estado::conferir(Atividade::Conversa, &[]),
            Err(Erro::Tamanho)
        );
        assert_eq!(
            Estado::conferir(Atividade::Conversa, &vec![0u8; TETO_DO_ESTADO + 1]),
            Err(Erro::Grande(TETO_DO_ESTADO + 1))
        );
        // O ajuste da origem: sem controle, cortado no teto, na fronteira.
        assert_eq!(ajustar("a\nb\x1bc"), "abc");
        let longo = "é".repeat(MAIOR_TEXTO);
        let a = ajustar(&longo);
        assert_eq!(a.len(), MAIOR_TEXTO);
        assert!(texto_valido(&a));
        let a = ajustar(&alloc::format!("x{longo}"));
        assert_eq!(a.len(), MAIOR_TEXTO - 1);
        assert!(texto_valido(&a));
        assert!(!texto_valido("a\tb"));
        assert!(!texto_valido(&grande));
    }

    /// O código: o sorteio por rejeição, sem viés; só seis dígitos; a
    /// conferência que olha todos; o `Debug` que não os mostra.
    #[test]
    fn o_codigo() {
        let mut saidas = [u32::MAX, LIMITE_DO_SORTEIO, LIMITE_DO_SORTEIO - 1].into_iter();
        let k = Codigo::sortear(|| saidas.next().unwrap());
        assert_eq!(k.digitos(), b"999999");
        assert_eq!(saidas.next(), None);
        assert_eq!(Codigo::sortear(|| 42).digitos(), b"000042");
        assert_eq!(Codigo::sortear(|| 1_000_000).digitos(), b"000000");
        assert_eq!(LIMITE_DO_SORTEIO % 1_000_000, 0);
        assert!(LIMITE_DO_SORTEIO.checked_add(1_000_000).is_none());
        assert!(Codigo::de_digitos(b"12345").is_none());
        assert!(Codigo::de_digitos(b"1234567").is_none());
        assert!(Codigo::de_digitos(b"12345a").is_none());
        assert!(Codigo::de_digitos(b"\xd9\xa1\xd9\xa2\xd9\xa3").is_none());
        let k = cod(b"482913");
        assert!(k.confere(&cod(b"482913")));
        for i in 0..DIGITOS {
            let mut d = *k.digitos();
            d[i] = if d[i] == b'9' { b'0' } else { d[i] + 1 };
            assert!(!k.confere(&cod(&d)), "{i}");
            assert_ne!(k, cod(&d));
        }
        assert_eq!(alloc::format!("{k:?}"), "Codigo(******)");
    }

    /// A tabela: os 32 últimos; o 33º tira o mais velho; o continuado.
    #[test]
    fn a_tabela() {
        let id = |n: usize| {
            let mut b = [0u8; TAMANHO_DO_ID];
            b[..8].copy_from_slice(&(n as u64).to_le_bytes());
            Id(b)
        };
        let mut t = Tabela::nova();
        assert!(!t.viu(&id(0)));
        for n in 0..LEMBRADOS {
            t.lembrar(id(n));
        }
        t.lembrar(id(0));
        for n in 0..LEMBRADOS {
            assert!(t.viu(&id(n)), "{n}");
            assert!(!t.continuado(&id(n)));
        }
        t.continuou(id(5));
        assert!(t.continuado(&id(5)));
        t.lembrar(id(LEMBRADOS));
        assert!(!t.viu(&id(0)), "o mais velho sai");
        assert!(t.viu(&id(1)) && t.viu(&id(LEMBRADOS)));
        // O continuado que já saiu volta, continuado.
        t.continuou(id(0));
        assert!(t.continuado(&id(0)));
        assert!(!t.viu(&id(1)));
    }

    /// A origem, do começo ao fim: a `OFERTA` sem o código; o código certo;
    /// a fotografia; o `CONTINUADO`; solta, e mais nada a muda.
    #[test]
    fn a_origem_solta_com_o_continuado() {
        let k = cod(b"482913");
        let (mut o, of) = Origem::nova(ID, k, Atividade::Conversa, 1000);
        let b = c(&of);
        assert!(!b.windows(DIGITOS).any(|w| w == k.digitos()));
        assert_eq!(
            Continuar::decodificar(&b),
            Ok(Continuar::Oferta {
                versao: VERSAO,
                id: ID,
                atividade: 1
            })
        );
        assert_eq!(o.fase(), FaseOrigem::Oferecida);
        let aceito = c(&Continuar::Aceito { id: ID, codigo: k });
        assert_eq!(o.receber(&aceito, 2000), Passo::Fotografar);
        let e = conversa();
        assert_eq!(
            o.fotografia(&e, 3000),
            Passo::Mandar(Continuar::Estado {
                id: ID,
                estado: e.clone()
            })
        );
        assert_eq!(o.fase(), FaseOrigem::Enviado);
        assert_eq!(o.tempo(3000 + PRAZO_DO_CONTINUADO - 1), Passo::Esperar);
        assert_eq!(
            o.receber(&c(&Continuar::Continuado { id: ID }), 4000),
            Passo::Solta(Continuar::Solto { id: ID })
        );
        assert_eq!(o.fase(), FaseOrigem::Solta);
        for x in [&aceito, &c(&Continuar::Continuado { id: ID })] {
            assert_eq!(o.receber(x, 5000), Passo::Esperar);
        }
        assert_eq!(o.fim(), Passo::Esperar);
        assert_eq!(o.tempo(u64::MAX), Passo::Esperar);
        assert_eq!(o.fase(), FaseOrigem::Solta);
    }

    /// O código errado: duas vezes com as tentativas que restam; na
    /// terceira, A fica (M4). E o certo depois de um errado continua.
    #[test]
    fn o_codigo_errado_tres_vezes() {
        let k = cod(b"482913");
        let (mut o, _) = Origem::nova(ID, k, Atividade::Conversa, 0);
        let errado = c(&Continuar::Aceito {
            id: ID,
            codigo: cod(b"482914"),
        });
        assert_eq!(
            o.receber(&errado, 1),
            Passo::Mandar(Continuar::CodigoErrado {
                id: ID,
                restantes: 2
            })
        );
        assert_eq!(
            o.receber(&errado, 2),
            Passo::Mandar(Continuar::CodigoErrado {
                id: ID,
                restantes: 1
            })
        );
        assert_eq!(
            o.receber(&errado, 3),
            Passo::Fica {
                porque: PorQue::CodigoErrado,
                mandar: None
            }
        );
        // Nem o certo, depois.
        assert_eq!(
            o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 4),
            Passo::Esperar
        );
        assert_eq!(o.fase(), FaseOrigem::Ficou);
        // Um errado, depois o certo.
        let (mut o, _) = Origem::nova(ID, k, Atividade::Conversa, 0);
        assert!(matches!(o.receber(&errado, 1), Passo::Mandar(_)));
        assert_eq!(
            o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 2),
            Passo::Fotografar
        );
    }

    /// Antes do `ESTADO`, tudo o que não é o `ACEITO` certo deixa A com a
    /// atividade — o `CONTINUADO` adiantado também (M1) —, e nada solta.
    #[test]
    fn a_origem_fica_antes_do_estado() {
        let k = cod(b"111111");
        let nova = || Origem::nova(ID, k, Atividade::Conversa, 0).0;
        for m in 1..=8 {
            let motivo = Motivo::de(m).unwrap();
            let mut o = nova();
            assert_eq!(
                o.receber(&c(&Continuar::Recusado { id: ID, motivo }), 1),
                Passo::Fica {
                    porque: PorQue::Recusado(motivo),
                    mandar: None
                }
            );
        }
        let protocolo = Passo::Fica {
            porque: PorQue::Protocolo,
            mandar: None,
        };
        for corpo in [
            c(&Continuar::Continuado { id: ID }),
            c(&Continuar::Aceito {
                id: OUTRO,
                codigo: k,
            }),
            c(&Continuar::Recusado {
                id: OUTRO,
                motivo: Motivo::Pessoa,
            }),
            c(&Continuar::Desconhecido { id: ID }),
            c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            oferta(ID),
            vec![99],
            vec![],
            r(&Retomar::Toma { estado: conversa() }),
        ] {
            let mut o = nova();
            assert_eq!(o.receber(&corpo, 1), protocolo, "{corpo:?}");
            assert_eq!(o.fase(), FaseOrigem::Ficou);
        }
        // Já com o código certo, à espera da fotografia.
        let mut o = nova();
        assert_eq!(
            o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 1),
            Passo::Fotografar
        );
        assert_eq!(
            o.receber(&c(&Continuar::Continuado { id: ID }), 2),
            protocolo
        );
        // O fluxo que cai, a relação revogada: fica.
        for fotografando in [false, true] {
            let mut o = nova();
            if fotografando {
                o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 1);
            }
            assert_eq!(
                o.fim(),
                Passo::Fica {
                    porque: PorQue::Caiu,
                    mandar: None
                }
            );
        }
        // A Pessoa desiste: o `DESISTO`, e fica.
        let mut o = nova();
        assert_eq!(
            o.desistir(),
            Passo::Fica {
                porque: PorQue::Desistiu,
                mandar: Some(Continuar::Desisto { id: ID })
            }
        );
        // A fotografia que não confere não sai.
        let mut o = nova();
        o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 1);
        assert_eq!(
            o.fotografia(&[7, 0], 2),
            Passo::Fica {
                porque: PorQue::EstadoInvalido,
                mandar: None
            }
        );
        // E fora da hora não sai.
        let mut o = nova();
        assert_eq!(o.fotografia(&conversa(), 1), Passo::Esperar);
        assert_eq!(o.fase(), FaseOrigem::Oferecida);
    }

    /// Depois do `ESTADO`: só o `CONTINUADO` do id solta; o `RECUSADO` do
    /// estado ou do retomado deixa A com a atividade; o resto é a dúvida —
    /// nunca soltar (M1).
    #[test]
    fn a_origem_depois_do_estado() {
        let k = cod(b"222222");
        let enviado = || {
            let (mut o, _) = Origem::nova(ID, k, Atividade::Conversa, 0);
            o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 1);
            assert!(matches!(o.fotografia(&conversa(), 2), Passo::Mandar(_)));
            o
        };
        for motivo in [Motivo::Estado, Motivo::Retomado] {
            let mut o = enviado();
            assert_eq!(
                o.receber(&c(&Continuar::Recusado { id: ID, motivo }), 3),
                Passo::Fica {
                    porque: PorQue::Recusado(motivo),
                    mandar: None
                }
            );
        }
        for corpo in [
            c(&Continuar::Continuado { id: OUTRO }),
            c(&Continuar::Recusado {
                id: ID,
                motivo: Motivo::Pessoa,
            }),
            c(&Continuar::Desconhecido { id: ID }),
            c(&Continuar::Aceito { id: ID, codigo: k }),
            vec![0],
            r(&Retomar::Assumi),
        ] {
            let mut o = enviado();
            assert_eq!(o.receber(&corpo, 3), Passo::Duvida, "{corpo:?}");
            assert_eq!(o.fase(), FaseOrigem::Duvida);
        }
        let mut o = enviado();
        assert_eq!(o.fim(), Passo::Duvida);
        // Depois do `ESTADO`, não se desiste.
        let mut o = enviado();
        assert_eq!(o.desistir(), Passo::Esperar);
        assert_eq!(o.fase(), FaseOrigem::Enviado);
        // Um `CONTINUADO` que chega no fluxo velho, já na dúvida, não solta.
        let mut o = enviado();
        o.fim();
        assert_eq!(
            o.receber(&c(&Continuar::Continuado { id: ID }), 4),
            Passo::Esperar
        );
        assert_eq!(o.fase(), FaseOrigem::Duvida);
    }

    /// Os prazos da origem, cada um na fronteira: 90 s até o `ACEITO`; 40 s
    /// do `ESTADO` ao `CONTINUADO` — a dúvida, e não soltar (M1) —; 40 s na
    /// consulta.
    #[test]
    fn os_prazos_da_origem() {
        let k = cod(b"333333");
        let t0 = 5_000;
        let (mut o, _) = Origem::nova(ID, k, Atividade::Formulario, t0);
        assert_eq!(o.tempo(t0 + PRAZO_DO_ACEITO - 1), Passo::Esperar);
        assert_eq!(
            o.tempo(t0 + PRAZO_DO_ACEITO),
            Passo::Fica {
                porque: PorQue::Prazo,
                mandar: None
            }
        );
        // O relógio que volta não adianta nem atrasa nada.
        let (mut o, _) = Origem::nova(ID, k, Atividade::Formulario, t0);
        assert_eq!(o.tempo(0), Passo::Esperar);
        // O prazo do `ACEITO` conta da `OFERTA`, também com o código errado.
        let (mut o, _) = Origem::nova(ID, k, Atividade::Formulario, t0);
        o.receber(
            &c(&Continuar::Aceito {
                id: ID,
                codigo: cod(b"000000"),
            }),
            t0 + 80_000,
        );
        assert!(matches!(
            o.tempo(t0 + PRAZO_DO_ACEITO),
            Passo::Fica {
                porque: PorQue::Prazo,
                ..
            }
        ));
        // Do `ESTADO` ao `CONTINUADO`.
        let (mut o, _) = Origem::nova(ID, k, Atividade::Formulario, t0);
        o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), t0 + 1);
        let e = Estado::Formulario {
            nome: "a".into(),
            sobrenome: "b".into(),
        }
        .codificar()
        .unwrap();
        let t1 = t0 + 60_000;
        o.fotografia(&e, t1);
        assert_eq!(o.tempo(t0 + PRAZO_DO_ACEITO + 1), Passo::Esperar);
        assert_eq!(o.tempo(t1 + PRAZO_DO_CONTINUADO - 1), Passo::Esperar);
        assert_eq!(o.tempo(t1 + PRAZO_DO_CONTINUADO), Passo::Duvida);
        assert_eq!(o.fase(), FaseOrigem::Duvida);
        // A consulta.
        let t2 = t1 + 100_000;
        assert_eq!(o.consultar(t2), Some(Continuar::Consulta { id: ID }));
        assert_eq!(o.tempo(t2 + PRAZO_DA_CONSULTA - 1), Passo::Esperar);
        assert_eq!(o.tempo(t2 + PRAZO_DA_CONSULTA), Passo::Duvida);
    }

    /// O próximo prazo da origem é o que o `tempo` vence — na fronteira, e em
    /// cada fase —, e some onde não há prazo: a dúvida e o fim. É o que o
    /// programa arma no temporizador do kernel (HO-D1).
    #[test]
    fn o_proximo_prazo_da_origem_e_o_que_o_tempo_vence() {
        let k = cod(b"333333");
        let t0 = 5_000;
        let (mut o, _) = Origem::nova(ID, k, Atividade::Formulario, t0);
        assert_eq!(o.proximo_prazo(), Some(t0 + PRAZO_DO_ACEITO));
        o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), t0 + 1);
        assert_eq!(o.fase(), FaseOrigem::Fotografando);
        assert_eq!(o.proximo_prazo(), Some(t0 + PRAZO_DO_ACEITO));
        let e = Estado::Formulario {
            nome: "a".into(),
            sobrenome: "b".into(),
        }
        .codificar()
        .unwrap();
        let t1 = t0 + 60_000;
        o.fotografia(&e, t1);
        assert_eq!(o.fase(), FaseOrigem::Enviado);
        assert_eq!(o.proximo_prazo(), Some(t1 + PRAZO_DO_CONTINUADO));
        // A fronteira é a mesma do `tempo`: um milissegundo antes, nada.
        let prazo = o.proximo_prazo().unwrap();
        assert_eq!(o.tempo(prazo - 1), Passo::Esperar);
        assert_eq!(o.tempo(prazo), Passo::Duvida);
        // A dúvida não tem prazo; a consulta tem, e conta de novo.
        assert_eq!(o.proximo_prazo(), None);
        let t2 = t1 + 100_000;
        assert_eq!(o.consultar(t2), Some(Continuar::Consulta { id: ID }));
        assert_eq!(o.proximo_prazo(), Some(t2 + PRAZO_DA_CONSULTA));
        assert_eq!(o.tempo(t2 + PRAZO_DA_CONSULTA), Passo::Duvida);
        assert_eq!(o.proximo_prazo(), None);
        // O `ACEITO` que não veio: o prazo vence, a origem fica, e acabou.
        let (mut o, _) = Origem::nova(ID, k, Atividade::Formulario, t0);
        let prazo = o.proximo_prazo().unwrap();
        assert!(matches!(o.tempo(prazo), Passo::Fica { .. }));
        assert_eq!(o.proximo_prazo(), None);
    }

    /// A dúvida: a `CONSULTA` solta com o `CONTINUADO` só se nada mudou
    /// desde a fotografia (M9); com edição, A fica; o `DESCONHECIDO`, A
    /// fica; o resto, a dúvida continua; continuar aqui esquece.
    #[test]
    fn a_duvida_com_e_sem_edicao() {
        let k = cod(b"444444");
        let e = conversa();
        let duvida = || {
            let (mut o, _) = Origem::nova(ID, k, Atividade::Conversa, 0);
            o.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 1);
            o.fotografia(&e, 2);
            assert_eq!(o.fim(), Passo::Duvida);
            o
        };
        let continuado = c(&Continuar::Continuado { id: ID });
        // Sem edição: solta.
        let mut o = duvida();
        assert_eq!(o.consultar(3), Some(Continuar::Consulta { id: ID }));
        assert_eq!(o.consultar(3), None);
        assert_eq!(
            o.receber_consulta(&continuado, &e, 4),
            Passo::Solta(Continuar::Solto { id: ID })
        );
        // Com edição depois da fotografia: fica.
        let editado = Estado::Conversa {
            linhas: vec!["> ola".into(), "< oi, tudo bem?".into()],
            rascunho: "tudo certo".into(),
        }
        .codificar()
        .unwrap();
        let mut o = duvida();
        o.consultar(3);
        assert_eq!(
            o.receber_consulta(&continuado, &editado, 4),
            Passo::Fica {
                porque: PorQue::EditadaDepois,
                mandar: None
            }
        );
        // O `DESCONHECIDO`: fica.
        let mut o = duvida();
        o.consultar(3);
        assert_eq!(
            o.receber_consulta(&c(&Continuar::Desconhecido { id: ID }), &e, 4),
            Passo::Fica {
                porque: PorQue::Desconhecido,
                mandar: None
            }
        );
        // Outro id, outra mensagem, o fim do fluxo: a dúvida continua, e
        // pode-se conferir de novo.
        for corpo in [
            c(&Continuar::Continuado { id: OUTRO }),
            c(&Continuar::Desconhecido { id: OUTRO }),
            c(&Continuar::Recusado {
                id: ID,
                motivo: Motivo::Retomado,
            }),
            vec![],
        ] {
            let mut o = duvida();
            o.consultar(3);
            assert_eq!(o.receber_consulta(&corpo, &e, 4), Passo::Duvida);
            assert_eq!(o.consultar(5), Some(Continuar::Consulta { id: ID }));
        }
        let mut o = duvida();
        o.consultar(3);
        assert_eq!(o.fim_da_consulta(), Passo::Duvida);
        // Sem consulta em curso, a resposta não solta.
        let mut o = duvida();
        assert_eq!(o.receber_consulta(&continuado, &e, 4), Passo::Esperar);
        assert_eq!(o.fase(), FaseOrigem::Duvida);
        // Continuar aqui.
        let mut o = duvida();
        assert_eq!(
            o.continuar_aqui(),
            Passo::Fica {
                porque: PorQue::ContinuarAqui,
                mandar: None
            }
        );
        assert_eq!(o.consultar(5), None);
    }

    /// O acolhedor do começo ao fim: a pergunta, o `ACEITO`, o estado
    /// conferido e o lançamento, o `TOMA`, o `ASSUMI`, o `CONTINUADO`, o
    /// `SOLTO`.
    #[test]
    fn o_acolhedor_do_comeco_ao_fim() {
        let mut b = Acolhedor::novo();
        let k = cod(b"555555");
        let e = conversa();
        assert_eq!(
            b.chegou(F, &oferta(ID), 0),
            vec![Saida::Perguntar {
                atividade: Atividade::Conversa,
                restantes: TENTATIVAS
            }]
        );
        assert_eq!(
            b.em_curso(),
            Some((ID, Atividade::Conversa, FaseAcolhedor::Perguntando))
        );
        assert_eq!(
            b.digitou(k, 1),
            vec![Saida::Mandar(F, Continuar::Aceito { id: ID, codigo: k })]
        );
        assert_eq!(b.digitou(k, 1), vec![], "um aceite por pergunta");
        assert_eq!(
            b.chegou(
                F,
                &c(&Continuar::Estado {
                    id: ID,
                    estado: e.clone()
                }),
                2
            ),
            vec![Saida::TirarPergunta, Saida::Lancar(Atividade::Conversa)]
        );
        assert_eq!(
            b.pediu(
                L,
                Some(Atividade::Conversa),
                &r(&Retomar::Pedir {
                    atividade: Atividade::Conversa
                }),
                3
            ),
            vec![Saida::Responder(L, Retomar::Toma { estado: e })]
        );
        assert!(!b.tabela().continuado(&ID));
        assert_eq!(
            b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::Assumi), 4),
            vec![
                Saida::Continuou(ID),
                Saida::Mandar(F, Continuar::Continuado { id: ID }),
                Saida::Fechar(L)
            ]
        );
        assert!(b.tabela().continuado(&ID));
        assert_eq!(b.em_curso(), None);
        assert_eq!(
            b.chegou(F, &c(&Continuar::Solto { id: ID }), 5),
            vec![Saida::Fechar(F)]
        );
    }

    /// As recusas da `OFERTA`: a versão, a atividade de fora da tabela, o id
    /// repetido (M3), o ocupado; cada uma com o id, e o fluxo fecha.
    #[test]
    fn as_recusas_da_oferta() {
        let recusa = |f, id, motivo| {
            vec![
                Saida::Mandar(f, Continuar::Recusado { id, motivo }),
                Saida::Fechar(f),
            ]
        };
        let mut b = Acolhedor::novo();
        let v2 = c(&Continuar::Oferta {
            versao: 2,
            id: ID,
            atividade: 1,
        });
        assert_eq!(b.chegou(F, &v2, 0), recusa(F, ID, Motivo::Versao));
        for a in [0u8, 3, 255] {
            let x = c(&Continuar::Oferta {
                versao: VERSAO,
                id: OUTRO,
                atividade: a,
            });
            assert_eq!(b.chegou(F, &x, 0), recusa(F, OUTRO, Motivo::Atividade));
        }
        assert_eq!(b.em_curso(), None);
        // O id que só foi recusado não foi visto: pode começar.
        assert!(matches!(
            b.chegou(F, &oferta(ID), 0)[..],
            [Saida::Perguntar { .. }]
        ));
        // Outro fluxo, com um handoff em curso: ocupado.
        assert_eq!(
            b.chegou(F2, &oferta(OUTRO), 0),
            recusa(F2, OUTRO, Motivo::Ocupado)
        );
        // A Pessoa recusa; o mesmo id de novo é repetido.
        assert_eq!(
            b.recusar(1),
            vec![
                Saida::Mandar(
                    F,
                    Continuar::Recusado {
                        id: ID,
                        motivo: Motivo::Pessoa
                    }
                ),
                Saida::Fechar(F),
                Saida::TirarPergunta
            ]
        );
        assert_eq!(
            b.chegou(F2, &oferta(ID), 2),
            recusa(F2, ID, Motivo::Repetido)
        );
        assert_eq!(b.em_curso(), None);
        // O continuado também.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), 0);
        b.digitou(cod(b"000000"), 0);
        b.chegou(
            F,
            &c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            0,
        );
        b.pediu(
            L,
            Some(Atividade::Conversa),
            &r(&Retomar::Pedir {
                atividade: Atividade::Conversa,
            }),
            0,
        );
        b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::Assumi), 0);
        assert_eq!(
            b.chegou(F2, &oferta(ID), 1),
            recusa(F2, ID, Motivo::Repetido)
        );
    }

    /// Fora de ordem, o id trocado, a segunda `OFERTA` no mesmo fluxo, o
    /// tipo desconhecido: `protocolo`, e o handoff acaba sem lançar nada.
    #[test]
    fn o_acolhedor_fora_de_ordem() {
        let k = cod(b"666666");
        let acabou = vec![Saida::Protocolo(F), Saida::Fechar(F), Saida::TirarPergunta];
        let perguntando = || {
            let mut b = Acolhedor::novo();
            b.chegou(F, &oferta(ID), 0);
            b
        };
        for corpo in [
            oferta(ID),
            oferta(OUTRO),
            c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            c(&Continuar::Continuado { id: ID }),
            c(&Continuar::CodigoErrado {
                id: ID,
                restantes: 2,
            }),
            c(&Continuar::Desisto { id: OUTRO }),
            c(&Continuar::Consulta { id: ID }),
            r(&Retomar::Pedir {
                atividade: Atividade::Conversa,
            }),
            vec![42, 1, 2],
            vec![],
        ] {
            let mut b = perguntando();
            assert_eq!(b.chegou(F, &corpo, 1), acabou, "{corpo:?}");
            assert_eq!(b.em_curso(), None);
        }
        // Depois do `ACEITO`: o estado de outro id, as tentativas trocadas.
        for corpo in [
            c(&Continuar::Estado {
                id: OUTRO,
                estado: conversa(),
            }),
            c(&Continuar::CodigoErrado {
                id: ID,
                restantes: 1,
            }),
            c(&Continuar::Aceito { id: ID, codigo: k }),
        ] {
            let mut b = perguntando();
            b.digitou(k, 1);
            assert_eq!(b.chegou(F, &corpo, 2), acabou, "{corpo:?}");
        }
        // Num fluxo novo, a primeira mensagem é a `OFERTA` ou a `CONSULTA`.
        for corpo in [
            c(&Continuar::Aceito { id: ID, codigo: k }),
            c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            c(&Continuar::Solto { id: ID }),
            vec![7],
        ] {
            let mut b = Acolhedor::novo();
            assert_eq!(
                b.chegou(F, &corpo, 0),
                vec![Saida::Protocolo(F), Saida::Fechar(F)]
            );
        }
        // Depois do `ESTADO`, antes do `TOMA`: o estado é esquecido.
        let mut b = perguntando();
        b.digitou(k, 1);
        b.chegou(
            F,
            &c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            2,
        );
        assert_eq!(
            b.chegou(F, &c(&Continuar::Desisto { id: ID }), 3),
            vec![Saida::Protocolo(F), Saida::Fechar(F)]
        );
        assert_eq!(
            b.pediu(
                L,
                Some(Atividade::Conversa),
                &r(&Retomar::Pedir {
                    atividade: Atividade::Conversa
                }),
                4
            ),
            vec![Saida::Responder(L, Retomar::Nada), Saida::Fechar(L)]
        );
        // Depois do `CONTINUADO`, só o `SOLTO`.
        let mut b = perguntando();
        b.digitou(k, 1);
        b.chegou(
            F,
            &c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            2,
        );
        b.pediu(
            L,
            Some(Atividade::Conversa),
            &r(&Retomar::Pedir {
                atividade: Atividade::Conversa,
            }),
            3,
        );
        b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::Assumi), 4);
        assert_eq!(
            b.chegou(F, &c(&Continuar::Solto { id: OUTRO }), 5),
            vec![Saida::Protocolo(F), Saida::Fechar(F)]
        );
    }

    /// O código errado no acolhedor: a pergunta volta com as tentativas que
    /// A diz, e só a contagem certa; o terceiro aceite é o último.
    #[test]
    fn o_codigo_errado_no_acolhedor() {
        let k = cod(b"777777");
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), 0);
        for restantes in [2u8, 1] {
            assert_eq!(b.digitou(k, 1).len(), 1);
            assert_eq!(
                b.chegou(F, &c(&Continuar::CodigoErrado { id: ID, restantes }), 2),
                vec![Saida::Perguntar {
                    atividade: Atividade::Conversa,
                    restantes
                }]
            );
        }
        assert_eq!(b.digitou(k, 3).len(), 1);
        assert_eq!(b.digitou(k, 3), vec![]);
        // A acaba o fluxo na terceira: nada se lança.
        assert_eq!(b.fim(F), vec![Saida::TirarPergunta]);
        assert_eq!(b.em_curso(), None);
    }

    /// O estado que não confere: `RECUSADO` (estado), e nada se lança.
    #[test]
    fn o_estado_invalido_no_acolhedor() {
        let k = cod(b"888888");
        for ruim in [
            vec![7u8],
            vec![1, 1, 0, b'\n', 0, 0],
            vec![1, 1, 0, 0xff, 0, 0],
            Estado::Formulario {
                nome: "a".into(),
                sobrenome: "b".into(),
            }
            .codificar()
            .unwrap(),
        ] {
            let mut b = Acolhedor::novo();
            b.chegou(F, &oferta(ID), 0);
            b.digitou(k, 1);
            assert_eq!(
                b.chegou(
                    F,
                    &c(&Continuar::Estado {
                        id: ID,
                        estado: ruim
                    }),
                    2
                ),
                vec![
                    Saida::Mandar(
                        F,
                        Continuar::Recusado {
                            id: ID,
                            motivo: Motivo::Estado
                        }
                    ),
                    Saida::Fechar(F),
                    Saida::TirarPergunta
                ]
            );
            assert_eq!(b.em_curso(), None);
        }
    }

    fn entregando() -> Acolhedor {
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), 0);
        b.digitou(cod(b"999999"), 1);
        b.chegou(
            F,
            &c(&Continuar::Estado {
                id: ID,
                estado: conversa(),
            }),
            2,
        );
        assert_eq!(
            b.em_curso(),
            Some((ID, Atividade::Conversa, FaseAcolhedor::Entregando))
        );
        b
    }

    fn pedir() -> Vec<u8> {
        r(&Retomar::Pedir {
            atividade: Atividade::Conversa,
        })
    }

    /// O `TOMA` é de uma vez, e só ao programa da atividade que o kernel
    /// conferiu: outro pedido ouve `NADA`.
    #[test]
    fn o_toma_de_uma_vez() {
        let nada = |l| vec![Saida::Responder(l, Retomar::Nada), Saida::Fechar(l)];
        // Sem handoff, um programa que pede ouve `NADA`.
        let mut b = Acolhedor::novo();
        assert_eq!(b.pediu(L, Some(Atividade::Conversa), &pedir(), 0), nada(L));
        // Quem abriu não é o programa da atividade, ou pede outra.
        let mut b = entregando();
        assert_eq!(b.pediu(L, None, &pedir(), 3), nada(L));
        assert_eq!(
            b.pediu(L, Some(Atividade::Formulario), &pedir(), 3),
            nada(L)
        );
        let form = r(&Retomar::Pedir {
            atividade: Atividade::Formulario,
        });
        assert_eq!(b.pediu(L, Some(Atividade::Formulario), &form, 3), nada(L));
        // O primeiro da atividade leva; o segundo ouve `NADA`.
        assert!(matches!(
            &b.pediu(L, Some(Atividade::Conversa), &pedir(), 3)[..],
            [Saida::Responder(L, Retomar::Toma { .. })]
        ));
        assert_eq!(
            b.pediu(L2, Some(Atividade::Conversa), &pedir(), 4),
            nada(L2)
        );
        // O primeiro do fluxo local é o `PEDIR`.
        let mut b = entregando();
        assert_eq!(
            b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::Assumi), 3),
            vec![Saida::Protocolo(L), Saida::Fechar(L)]
        );
        assert_eq!(b.pediu(L, Some(Atividade::Conversa), &[9], 3).len(), 2);
    }

    /// O retomado que não assume, que fala fora do protocolo, que morre, ou
    /// que não se lança: `RECUSADO` (o retomado), e A fica.
    #[test]
    fn o_retomado_que_falha() {
        let falhou = vec![
            Saida::Mandar(
                F,
                Continuar::Recusado {
                    id: ID,
                    motivo: Motivo::Retomado,
                },
            ),
            Saida::Fechar(F),
        ];
        let entregue = || {
            let mut b = entregando();
            b.pediu(L, Some(Atividade::Conversa), &pedir(), 3);
            b
        };
        let mut com_local = falhou.clone();
        com_local.push(Saida::Fechar(L));
        let mut b = entregue();
        assert_eq!(
            b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::NaoAssumi), 4),
            com_local
        );
        assert!(!b.tabela().continuado(&ID));
        let mut b = entregue();
        let mut protocolo = vec![Saida::Protocolo(L)];
        protocolo.extend(com_local.clone());
        assert_eq!(
            b.pediu(L, Some(Atividade::Conversa), &pedir(), 4),
            protocolo
        );
        let mut b = entregue();
        assert_eq!(b.fim_local(L), falhou);
        assert_eq!(b.em_curso(), None);
        let mut b = entregando();
        assert_eq!(b.nao_lancou(3), falhou);
        assert_eq!(b.nao_lancou(3), vec![]);
        // Depois do `ESTADO`, a Pessoa em B não recusa mais.
        let mut b = entregando();
        assert_eq!(b.recusar(3), vec![]);
    }

    /// O fluxo de A que cai — a conexão, a revogação: antes do `TOMA`, nada
    /// se entrega; depois, o retomado já tem o estado, e o `ASSUMI` grava o
    /// id como continuado, para a `CONSULTA`, sem o `CONTINUADO`.
    #[test]
    fn o_fluxo_que_cai_no_acolhedor() {
        // Na pergunta.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), 0);
        assert_eq!(b.fim(F2), vec![]);
        assert_eq!(b.fim(F), vec![Saida::TirarPergunta]);
        assert_eq!(b.em_curso(), None);
        // Lançado, antes do `PEDIR`: o estado é esquecido.
        let mut b = entregando();
        assert_eq!(b.fim(F), vec![]);
        assert_eq!(b.em_curso(), None);
        assert_eq!(
            b.pediu(L, Some(Atividade::Conversa), &pedir(), 3),
            vec![Saida::Responder(L, Retomar::Nada), Saida::Fechar(L)]
        );
        // Depois do `TOMA`.
        let mut b = entregando();
        b.pediu(L, Some(Atividade::Conversa), &pedir(), 3);
        assert_eq!(b.fim(F), vec![]);
        assert_eq!(
            b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::Assumi), 4),
            vec![Saida::Continuou(ID), Saida::Fechar(L)]
        );
        assert_eq!(
            b.chegou(F2, &c(&Continuar::Consulta { id: ID }), 5),
            vec![
                Saida::Mandar(F2, Continuar::Continuado { id: ID }),
                Saida::Fechar(F2)
            ]
        );
        assert_eq!(
            b.chegou(F2, &c(&Continuar::Consulta { id: OUTRO }), 5),
            vec![
                Saida::Mandar(F2, Continuar::Desconhecido { id: OUTRO }),
                Saida::Fechar(F2)
            ]
        );
        // A Pessoa desiste em A, antes do `ESTADO`.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), 0);
        b.digitou(cod(b"123123"), 1);
        assert_eq!(
            b.chegou(F, &c(&Continuar::Desisto { id: ID }), 2),
            vec![Saida::Fechar(F), Saida::TirarPergunta]
        );
    }

    /// Os prazos do acolhedor, cada um na fronteira.
    #[test]
    fn os_prazos_do_acolhedor() {
        let t0 = 1_000;
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), t0);
        assert_eq!(b.tempo(t0 + PRAZO_DA_PERGUNTA - 1), vec![]);
        assert_eq!(
            b.tempo(t0 + PRAZO_DA_PERGUNTA),
            vec![
                Saida::Mandar(
                    F,
                    Continuar::Recusado {
                        id: ID,
                        motivo: Motivo::Prazo
                    }
                ),
                Saida::Fechar(F),
                Saida::TirarPergunta
            ]
        );
        // O `ESTADO` depois do `ACEITO`: o fluxo acaba, sem mensagem.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), t0);
        let t1 = t0 + 50_000;
        b.digitou(cod(b"000001"), t1);
        assert_eq!(b.tempo(t0 + PRAZO_DA_PERGUNTA), vec![]);
        assert_eq!(b.tempo(t1 + PRAZO_DO_ESTADO - 1), vec![]);
        assert_eq!(
            b.tempo(t1 + PRAZO_DO_ESTADO),
            vec![Saida::Fechar(F), Saida::TirarPergunta]
        );
        // A pergunta de novo, depois do código errado, conta de novo.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), t0);
        b.digitou(cod(b"000001"), t0 + 1);
        let t2 = t0 + 59_000;
        b.chegou(
            F,
            &c(&Continuar::CodigoErrado {
                id: ID,
                restantes: 2,
            }),
            t2,
        );
        assert_eq!(b.tempo(t2 + PRAZO_DA_PERGUNTA - 1), vec![]);
        assert_eq!(b.tempo(t2 + PRAZO_DA_PERGUNTA).len(), 3);
        // O `PEDIR` e o `ASSUMI`, 10 s cada.
        let falhou = vec![
            Saida::Mandar(
                F,
                Continuar::Recusado {
                    id: ID,
                    motivo: Motivo::Retomado,
                },
            ),
            Saida::Fechar(F),
        ];
        let mut b = entregando();
        assert_eq!(b.tempo(2 + PRAZO_DO_RETOMADO - 1), vec![]);
        assert_eq!(b.tempo(2 + PRAZO_DO_RETOMADO), falhou);
        let mut b = entregando();
        b.pediu(L, Some(Atividade::Conversa), &pedir(), 5_000);
        assert_eq!(b.tempo(5_000 + PRAZO_DO_RETOMADO - 1), vec![]);
        let mut com_local = falhou.clone();
        com_local.push(Saida::Fechar(L));
        assert_eq!(b.tempo(5_000 + PRAZO_DO_RETOMADO), com_local);
        assert_eq!(b.em_curso(), None);
    }

    /// O próximo prazo do acolhedor é o que o `tempo` vence: sem handoff,
    /// nenhum; em cada fase, o `desde` dela mais o prazo dela — e, no
    /// vencimento, o `tempo` acaba o handoff e o prazo some. É o que o
    /// programa arma no temporizador do kernel (HO-D1): 60 s na pergunta,
    /// 30 s no `ESTADO`, 10 s no `PEDIR` e no `ASSUMI`.
    #[test]
    fn o_proximo_prazo_do_acolhedor_e_o_que_o_tempo_vence() {
        let t0 = 1_000;
        let mut b = Acolhedor::novo();
        assert_eq!(b.proximo_prazo(), None);
        b.chegou(F, &oferta(ID), t0);
        assert_eq!(b.proximo_prazo(), Some(t0 + PRAZO_DA_PERGUNTA));
        let prazo = b.proximo_prazo().unwrap();
        assert_eq!(b.tempo(prazo - 1), vec![]);
        assert!(!b.tempo(prazo).is_empty());
        assert_eq!(b.proximo_prazo(), None);
        // O `ESTADO` depois do `ACEITO`: o `desde` é o do aceite.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), t0);
        let t1 = t0 + 50_000;
        b.digitou(cod(b"000001"), t1);
        assert_eq!(b.proximo_prazo(), Some(t1 + PRAZO_DO_ESTADO));
        let prazo = b.proximo_prazo().unwrap();
        assert_eq!(b.tempo(prazo - 1), vec![]);
        assert!(!b.tempo(prazo).is_empty());
        assert_eq!(b.proximo_prazo(), None);
        // O `PEDIR` e o `ASSUMI`: 10 s cada, contados de cada passo.
        let mut b = entregando();
        assert_eq!(b.proximo_prazo(), Some(2 + PRAZO_DO_RETOMADO));
        b.pediu(L, Some(Atividade::Conversa), &pedir(), 5_000);
        assert_eq!(b.proximo_prazo(), Some(5_000 + PRAZO_DO_RETOMADO));
        let prazo = b.proximo_prazo().unwrap();
        assert_eq!(b.tempo(prazo - 1), vec![]);
        assert!(!b.tempo(prazo).is_empty());
        assert_eq!(b.proximo_prazo(), None);
    }

    /// Os prazos ficam abaixo da inatividade do fluxo (120 s), e o
    /// acolhedor desiste do retomado antes de a origem duvidar.
    #[test]
    fn os_prazos_cabem() {
        const INATIVIDADE_DO_FLUXO: u64 = 120_000;
        for p in [
            PRAZO_DA_PERGUNTA,
            PRAZO_DO_ESTADO,
            PRAZO_DO_RETOMADO,
            PRAZO_DO_ACEITO,
            PRAZO_DO_CONTINUADO,
            PRAZO_DA_CONSULTA,
        ] {
            assert!(p < INATIVIDADE_DO_FLUXO);
        }
        const { assert!(PRAZO_DA_PERGUNTA < PRAZO_DO_ACEITO) };
        const { assert!(2 * PRAZO_DO_RETOMADO < PRAZO_DO_CONTINUADO) };
    }

    /// A origem e o acolhedor ligados pelos bytes, com o retomado que
    /// confere o estado; `perder` descarta a mensagem de B a A que casar.
    struct Par {
        a: Origem,
        b: Acolhedor,
        lancado: bool,
        assumido: Option<Estado>,
    }

    impl Par {
        fn novo(k: Codigo, b: Acolhedor) -> (Par, Vec<u8>) {
            let (a, of) = Origem::nova(ID, k, Atividade::Conversa, 0);
            let p = Par {
                a,
                b,
                lancado: false,
                assumido: None,
            };
            (p, c(&of))
        }

        /// Leva as saídas de B: o que vai a A, o lançamento, o retomado.
        fn de_b(&mut self, saidas: Vec<Saida>, perder: impl Fn(&Continuar) -> bool) -> Vec<Passo> {
            let mut passos = Vec::new();
            let mut fila = saidas;
            while !fila.is_empty() {
                let mut proximas = Vec::new();
                for s in fila {
                    match s {
                        Saida::Mandar(F, m) if !perder(&m) => {
                            passos.push(self.a.receber(&c(&m), 0));
                        }
                        Saida::Lancar(atividade) => {
                            self.lancado = true;
                            let pedido = r(&Retomar::Pedir { atividade });
                            proximas.extend(self.b.pediu(L, Some(atividade), &pedido, 0));
                        }
                        Saida::Responder(L, Retomar::Toma { estado }) => {
                            let e = Estado::conferir(Atividade::Conversa, &estado).unwrap();
                            self.assumido = Some(e);
                            proximas.extend(self.b.pediu(
                                L,
                                Some(Atividade::Conversa),
                                &r(&Retomar::Assumi),
                                0,
                            ));
                        }
                        _ => {}
                    }
                }
                fila = proximas;
            }
            passos
        }
    }

    /// Ponta a ponta: o caminho feliz; o `CONTINUADO` perdido e a dúvida,
    /// com e sem edição; o acolhedor que reiniciou; a `OFERTA` repetida.
    #[test]
    fn ponta_a_ponta() {
        let k = cod(b"482913");
        let estado = Estado::Conversa {
            linhas: vec!["> ola".into()],
            rascunho: "e ai".into(),
        };
        let e = estado.codificar().unwrap();
        // O caminho feliz.
        let (mut p, of) = Par::novo(k, Acolhedor::novo());
        assert!(matches!(
            &p.b.chegou(F, &of, 0)[..],
            [Saida::Perguntar { .. }]
        ));
        let s = p.b.digitou(k, 0);
        assert_eq!(p.de_b(s, |_| false), vec![Passo::Fotografar]);
        let Passo::Mandar(m) = p.a.fotografia(&e, 0) else {
            panic!("a origem nao mandou o estado");
        };
        let s = p.b.chegou(F, &c(&m), 0);
        assert_eq!(
            p.de_b(s, |_| false),
            vec![Passo::Solta(Continuar::Solto { id: ID })]
        );
        assert!(p.lancado);
        assert_eq!(p.assumido.as_ref(), Some(&estado));
        assert_eq!(p.a.fase(), FaseOrigem::Solta);
        // A mesma `OFERTA`, de novo, noutro fluxo: repetida, nada se lança.
        p.lancado = false;
        let s = p.b.chegou(F2, &of, 1);
        assert_eq!(
            s[0],
            Saida::Mandar(
                F2,
                Continuar::Recusado {
                    id: ID,
                    motivo: Motivo::Repetido
                }
            )
        );
        p.de_b(s, |_| false);
        assert!(!p.lancado);
        // O `CONTINUADO` perdido: a atividade fica nos dois; a `CONSULTA`
        // resolve — e solta só sem edição.
        for editou in [false, true] {
            let (mut p, of) = Par::novo(k, Acolhedor::novo());
            p.b.chegou(F, &of, 0);
            let s = p.b.digitou(k, 0);
            p.de_b(s, |_| false);
            let Passo::Mandar(m) = p.a.fotografia(&e, 0) else {
                panic!("a origem nao mandou o estado");
            };
            let s = p.b.chegou(F, &c(&m), 0);
            let perdido = |m: &Continuar| matches!(m, Continuar::Continuado { .. });
            assert_eq!(p.de_b(s, perdido), vec![]);
            assert_eq!(p.assumido.as_ref(), Some(&estado));
            assert_eq!(p.a.tempo(PRAZO_DO_CONTINUADO), Passo::Duvida);
            let consulta = p.a.consultar(PRAZO_DO_CONTINUADO).unwrap();
            let s = p.b.chegou(F2, &c(&consulta), 0);
            let Saida::Mandar(F2, resposta) = &s[0] else {
                panic!("o acolhedor nao respondeu");
            };
            let atual = if editou {
                Estado::Conversa {
                    linhas: vec!["> ola".into()],
                    rascunho: "e ai, tudo".into(),
                }
                .codificar()
                .unwrap()
            } else {
                e.clone()
            };
            let passo = p.a.receber_consulta(&c(resposta), &atual, 0);
            if editou {
                assert_eq!(
                    passo,
                    Passo::Fica {
                        porque: PorQue::EditadaDepois,
                        mandar: None
                    }
                );
            } else {
                assert_eq!(passo, Passo::Solta(Continuar::Solto { id: ID }));
            }
        }
        // O acolhedor reiniciou: a tabela se foi, e A fica.
        let (mut p, of) = Par::novo(k, Acolhedor::novo());
        p.b.chegou(F, &of, 0);
        let s = p.b.digitou(k, 0);
        p.de_b(s, |_| false);
        let Passo::Mandar(m) = p.a.fotografia(&e, 0) else {
            panic!("a origem nao mandou o estado");
        };
        let s = p.b.chegou(F, &c(&m), 0);
        p.de_b(s, |m| matches!(m, Continuar::Continuado { .. }));
        assert_eq!(p.a.fim(), Passo::Duvida);
        let consulta = p.a.consultar(1).unwrap();
        let mut b = Acolhedor::novo();
        let s = b.chegou(F2, &c(&consulta), 1);
        let Saida::Mandar(F2, resposta) = &s[0] else {
            panic!("o acolhedor nao respondeu");
        };
        assert_eq!(
            p.a.receber_consulta(&c(resposta), &e, 1),
            Passo::Fica {
                porque: PorQue::Desconhecido,
                mandar: None
            }
        );
    }

    /// A `CONSULTA` de um id que o acolhedor viu e que não continuou — o
    /// fluxo caiu antes do `TOMA`, o retomado não assumiu, a Pessoa recusou
    /// — ouve `DESCONHECIDO`: ter visto não é ter continuado, e um
    /// `CONTINUADO` ali faria A soltar o que não continuou (DH-1(a)).
    #[test]
    fn a_consulta_do_id_visto_que_nao_continuou() {
        let desconhecido = vec![
            Saida::Mandar(F2, Continuar::Desconhecido { id: ID }),
            Saida::Fechar(F2),
        ];
        let consulta = c(&Continuar::Consulta { id: ID });
        // Lançado, e o fluxo de A caiu antes do `PEDIR`.
        let mut b = entregando();
        b.fim(F);
        assert!(b.tabela().viu(&ID));
        assert_eq!(b.chegou(F2, &consulta, 3), desconhecido);
        // O retomado não assumiu.
        let mut b = entregando();
        b.pediu(L, Some(Atividade::Conversa), &pedir(), 3);
        b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::NaoAssumi), 4);
        assert!(b.tabela().viu(&ID));
        assert_eq!(b.chegou(F2, &consulta, 5), desconhecido);
        // A Pessoa recusou em B.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), 0);
        b.recusar(1);
        assert!(b.tabela().viu(&ID));
        assert_eq!(b.chegou(F2, &consulta, 2), desconhecido);
    }

    /// O número de um fluxo que acabou pode voltar noutro fluxo: depois de o
    /// fluxo de A cair com o `TOMA` já entregue, o que chega com aquele
    /// número é de um fluxo novo, e não do handoff em curso — que continua, e
    /// ainda grava o id no `ASSUMI`.
    #[test]
    fn o_numero_do_fluxo_que_volta() {
        let mut b = entregando();
        b.pediu(L, Some(Atividade::Conversa), &pedir(), 3);
        assert_eq!(b.fim(F), vec![]);
        assert_eq!(
            b.chegou(F, &oferta(OUTRO), 4),
            vec![
                Saida::Mandar(
                    F,
                    Continuar::Recusado {
                        id: OUTRO,
                        motivo: Motivo::Ocupado
                    }
                ),
                Saida::Fechar(F)
            ]
        );
        assert_eq!(
            b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::Assumi), 5),
            vec![Saida::Continuou(ID), Saida::Fechar(L)]
        );
    }

    /// O `TOMA` tira o estado da memória do acolhedor: depois dele, nenhuma
    /// cópia fica no curso.
    #[test]
    fn o_toma_tira_o_estado_da_memoria() {
        let mut b = entregando();
        assert!(!alloc::format!("{b:?}").contains("estado: []"));
        b.pediu(L, Some(Atividade::Conversa), &pedir(), 3);
        assert!(alloc::format!("{b:?}").contains("estado: []"));
    }

    /// A `CONSULTA` do id ainda em curso — o fluxo de A caiu depois do
    /// `TOMA`, e o `ASSUMI` não veio — não tem resposta: o id nem continuou
    /// nem deixou de continuar. O `DESCONHECIDO` ali faria A ficar e dizer
    /// "não continuou" enquanto o retomado assume. Sem resposta, A segue na
    /// dúvida, e a próxima `CONSULTA`, depois do desfecho, ouve a verdade.
    #[test]
    fn a_consulta_do_id_em_curso() {
        let consulta = c(&Continuar::Consulta { id: ID });
        let mut b = entregando();
        b.pediu(L, Some(Atividade::Conversa), &pedir(), 3);
        assert_eq!(b.fim(F), vec![]);
        assert_eq!(b.chegou(F2, &consulta, 4), vec![Saida::Fechar(F2)]);
        assert!(b.em_curso().is_some());
        // Do lado de A: sem resposta, a dúvida continua.
        let k = cod(b"482913");
        let (mut a, _) = Origem::nova(ID, k, Atividade::Conversa, 0);
        a.receber(&c(&Continuar::Aceito { id: ID, codigo: k }), 1);
        a.fotografia(&conversa(), 2);
        assert_eq!(a.fim(), Passo::Duvida);
        assert!(a.consultar(4).is_some());
        assert_eq!(a.fim_da_consulta(), Passo::Duvida);
        // O `ASSUMI` chega: a próxima `CONSULTA` ouve o `CONTINUADO`, e A
        // solta.
        b.pediu(L, Some(Atividade::Conversa), &r(&Retomar::Assumi), 5);
        assert_eq!(
            b.chegou(F2, &consulta, 6),
            vec![
                Saida::Mandar(F2, Continuar::Continuado { id: ID }),
                Saida::Fechar(F2)
            ]
        );
        assert!(a.consultar(6).is_some());
        assert_eq!(
            a.receber_consulta(&c(&Continuar::Continuado { id: ID }), &conversa(), 7),
            Passo::Solta(Continuar::Solto { id: ID })
        );
        // Na pergunta, também sem resposta; outro id responde como sempre.
        let mut b = Acolhedor::novo();
        b.chegou(F, &oferta(ID), 0);
        assert_eq!(b.chegou(F2, &consulta, 1), vec![Saida::Fechar(F2)]);
        assert_eq!(
            b.chegou(F2, &c(&Continuar::Consulta { id: OUTRO }), 1),
            vec![
                Saida::Mandar(F2, Continuar::Desconhecido { id: OUTRO }),
                Saida::Fechar(F2)
            ]
        );
    }

    /// O sorteio com limite: a fonte que só dá o que a rejeição descarta — a
    /// constante alta de um gerador quebrado — esgota as tentativas e falha
    /// fechado (`None`), em vez de girar; com zero tentativas, também; e uma
    /// rejeição no começo não impede o código de sair.
    #[test]
    fn o_sorteio_limitado_falha_fechado() {
        assert!(Codigo::sortear_limitado(|| u32::MAX, 16).is_none());
        assert!(Codigo::sortear_limitado(|| LIMITE_DO_SORTEIO, 1000).is_none());
        assert!(Codigo::sortear_limitado(|| 7, 0).is_none());
        let mut n = 0u32;
        let k = Codigo::sortear_limitado(
            || {
                n += 1;
                if n < 3 { u32::MAX } else { 482_913 }
            },
            16,
        )
        .unwrap();
        assert_eq!(k.digitos(), b"482913");
        assert_eq!(n, 3);
        // Com a tentativa certa na última, ainda sai; na seguinte, não.
        let mut m = 0u32;
        let ultima = Codigo::sortear_limitado(
            || {
                m += 1;
                if m < 4 { u32::MAX } else { 5 }
            },
            4,
        );
        assert_eq!(ultima.unwrap().digitos(), b"000005");
        let mut m = 0u32;
        let tarde = Codigo::sortear_limitado(
            || {
                m += 1;
                if m < 5 { u32::MAX } else { 5 }
            },
            4,
        );
        assert!(tarde.is_none());
        // O mesmo resultado do sorteio sem limite, quando a fonte coopera.
        for x in [0u32, 1, 999_999, 1_000_000, 482_913, LIMITE_DO_SORTEIO - 1] {
            assert_eq!(
                Codigo::sortear_limitado(|| x, 1).unwrap().digitos(),
                Codigo::sortear(|| x).digitos()
            );
        }
    }

    /// Esquecer na memória: os bytes viram zero, e o código também.
    #[test]
    fn o_esquecimento_zera() {
        let mut b = *b"estado da Pessoa";
        zerar(&mut b);
        assert_eq!(b, [0u8; 16]);
        zerar(&mut []);
        let mut k = cod(b"482913");
        k.zerar();
        assert_eq!(k.digitos(), &[0u8; DIGITOS]);
    }

    /// A origem esquece: o código só aparece na tela enquanto espera o
    /// `ACEITO`; conferido ele é zerado, e a fotografia some quando a
    /// origem solta ou fica; o `Debug` não mostra nenhum dos dois.
    #[test]
    fn a_origem_esquece_o_codigo_e_o_estado() {
        let k = cod(b"482913");
        let (mut o, _) = Origem::nova(ID, k, Atividade::Conversa, 0);
        assert_eq!(o.codigo_na_tela(), Some(b"482913"));
        let d = alloc::format!("{o:?}");
        assert!(!d.contains("482913") && !d.contains("913"), "{d}");
        // Um erro não o esquece: a Pessoa tenta de novo.
        let errado = c(&Continuar::Aceito {
            id: ID,
            codigo: cod(b"000000"),
        });
        assert!(matches!(o.receber(&errado, 1), Passo::Mandar(_)));
        assert_eq!(o.codigo_na_tela(), Some(b"482913"));
        let aceito = c(&Continuar::Aceito { id: ID, codigo: k });
        assert_eq!(o.receber(&aceito, 2), Passo::Fotografar);
        assert_eq!(o.codigo_na_tela(), None);
        assert_eq!(o.codigo.digitos(), &[0u8; DIGITOS]);
        let e = conversa();
        o.fotografia(&e, 3);
        assert_eq!(o.fotografia, e);
        let d = alloc::format!("{o:?}");
        assert!(!d.contains("tudo bem"), "{d}");
        o.receber(&c(&Continuar::Continuado { id: ID }), 4);
        assert_eq!(o.fase(), FaseOrigem::Solta);
        assert!(o.fotografia.is_empty());
        // Ficar também: depois de um código errado nas três, o código sai.
        let (mut o, _) = Origem::nova(ID, k, Atividade::Conversa, 0);
        for i in 0..TENTATIVAS {
            let p = o.receber(&errado, 1 + u64::from(i));
            assert!(matches!(p, Passo::Mandar(_) | Passo::Fica { .. }));
        }
        assert_eq!(o.fase(), FaseOrigem::Ficou);
        assert_eq!(o.codigo_na_tela(), None);
        assert_eq!(o.codigo.digitos(), &[0u8; DIGITOS]);
    }

    /// O que a janela mostra: o controle e os invisíveis viram `?`, e o
    /// resto — o acento, o emoji, o árabe sem marca — fica como veio.
    #[test]
    fn o_texto_para_a_tela() {
        assert_eq!(para_a_tela("ola, tudo bem?"), "ola, tudo bem?");
        assert_eq!(
            para_a_tela("coração ação 日本 \u{1f600}"),
            "coração ação 日本 \u{1f600}"
        );
        // A direção (U+202E inverte o resto da linha), o de largura zero, os
        // separadores e o U+FEFF.
        for c in [
            '\u{202e}',
            '\u{202a}',
            '\u{202b}',
            '\u{202c}',
            '\u{202d}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
            '\u{200e}',
            '\u{200f}',
            '\u{061c}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{2060}',
            '\u{feff}',
            '\u{2028}',
            '\u{2029}',
            '\u{00ad}',
            '\u{180e}',
            '\u{206a}',
            '\u{fff9}',
            '\u{e0001}',
            '\u{e007f}',
            // Os que não reordenam nada, mas não se veem (I-2 do adversário
            // do incremento 4).
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180d}',
            '\u{180f}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{13430}',
            '\u{1343f}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{0}',
            '\u{7}',
            '\u{1b}',
            '\u{85}',
            '\n',
            '\t',
        ] {
            assert_eq!(
                para_a_tela(&alloc::format!("a{c}b")),
                "a?b",
                "U+{:04X}",
                c as u32
            );
        }
        // O que está ao lado dos intervalos não é tocado.
        for c in [
            '\u{200a}',
            '\u{2010}',
            '\u{2027}',
            '\u{202f}',
            '\u{205f}',
            '\u{2070}',
            '\u{fffc}',
            '\u{e0080}',
            '\u{034e}',
            '\u{0350}',
            '\u{115e}',
            '\u{1161}',
            '\u{17b3}',
            '\u{17b6}',
            '\u{180a}',
            '\u{1810}',
            '\u{3163}',
            '\u{3165}',
            '\u{fdff}',
            '\u{fe10}',
            '\u{ff9f}',
            '\u{ffa1}',
            '\u{1342f}',
            '\u{13440}',
            '\u{1bc9f}',
            '\u{1bca4}',
            '\u{1d172}',
            '\u{1d17b}',
            '\u{e00ff}',
            '\u{e01f0}',
        ] {
            assert!(!invisivel(c), "U+{:04X}", c as u32);
        }
        // Não muda o tamanho em caracteres, e o resultado é um texto do estado.
        let hostil = "x\u{202e}y\u{2028}z";
        assert_eq!(para_a_tela(hostil).chars().count(), hostil.chars().count());
        assert!(texto_valido(&para_a_tela(hostil)));
    }

    /// O id e o código do acaso: o tamanho do pedido, a fonte constante e a
    /// que só dá o que a rejeição descarta falham fechado; uma rejeição no
    /// começo não impede.
    #[test]
    fn o_id_e_o_codigo_do_acaso() {
        let mut b = alloc::vec![0u8; BYTES_DO_ACASO];
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        // O primeiro número é descartado (os quatro bytes de 0xff), o seguinte vale.
        b[TAMANHO_DO_ID..TAMANHO_DO_ID + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        b[TAMANHO_DO_ID + 4..TAMANHO_DO_ID + 8].copy_from_slice(&482_913u32.to_le_bytes());
        let (id, k) = id_e_codigo_do_acaso(&b).unwrap();
        assert_eq!(id.0, b[..TAMANHO_DO_ID]);
        assert_eq!(k.digitos(), b"482913");
        // Um tamanho que não é o pedido.
        assert!(id_e_codigo_do_acaso(&b[1..]).is_none());
        assert!(id_e_codigo_do_acaso(&[]).is_none());
        let mut longo = b.clone();
        longo.push(1);
        assert!(id_e_codigo_do_acaso(&longo).is_none());
        // A fonte parada: bytes iguais, de qualquer valor — também o que daria
        // um código e um id válidos.
        for v in [0u8, 1, 0x7f, 0xff] {
            assert!(
                id_e_codigo_do_acaso(&alloc::vec![v; BYTES_DO_ACASO]).is_none(),
                "{v}"
            );
        }
        // Todos os números descartados: o limite acaba, sem girar.
        let mut tudo = b.clone();
        for n in tudo[TAMANHO_DO_ID..].as_chunks_mut::<4>().0 {
            *n = u32::MAX.to_le_bytes();
        }
        assert!(id_e_codigo_do_acaso(&tudo).is_none());
        // O último número ainda vale.
        let mut ultimo = tudo.clone();
        let n = ultimo.len();
        ultimo[n - 4..].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(
            id_e_codigo_do_acaso(&ultimo).unwrap().1.digitos(),
            b"000007"
        );
    }

    /// A escolha do acolhedor entre os candidatos: o nome e a imagem, sem
    /// editor; dois iguais dão o primeiro; imagens diferentes, nenhum.
    #[test]
    fn a_escolha_do_acolhedor() {
        let c = |programa, resumo, editor| Candidatura {
            programa,
            resumo,
            editor,
        };
        assert_eq!(escolher_acolhedor(&[]), Err(SemAcolhedor::Nenhum));
        assert_eq!(
            escolher_acolhedor(&[c("conversa", "aa", None), c("correio", "bb", None)]),
            Err(SemAcolhedor::Nenhum)
        );
        assert_eq!(escolher_acolhedor(&[c("acolhedor", "aa", None)]), Ok(0));
        assert_eq!(
            escolher_acolhedor(&[c("conversa", "bb", None), c("acolhedor", "aa", None)]),
            Ok(1)
        );
        // Um selado de fora, com o mesmo nome, nao e o da imagem.
        assert_eq!(
            escolher_acolhedor(&[c("acolhedor", "aa", Some("editor"))]),
            Err(SemAcolhedor::Nenhum)
        );
        assert_eq!(
            escolher_acolhedor(&[
                c("acolhedor", "aa", Some("editor")),
                c("acolhedor", "bb", None)
            ]),
            Ok(1)
        );
        // Dois da mesma imagem: o primeiro. De imagens diferentes: nenhum.
        assert_eq!(
            escolher_acolhedor(&[c("acolhedor", "aa", None), c("acolhedor", "aa", None)]),
            Ok(0)
        );
        assert_eq!(
            escolher_acolhedor(&[c("acolhedor", "aa", None), c("acolhedor", "bb", None)]),
            Err(SemAcolhedor::Divergentes)
        );
        assert_eq!(
            escolher_acolhedor(&[
                c("acolhedor", "aa", None),
                c("outro", "cc", None),
                c("acolhedor", "aa", None),
                c("acolhedor", "bb", None),
            ]),
            Err(SemAcolhedor::Divergentes)
        );
        // O nome e exato.
        assert_eq!(
            escolher_acolhedor(&[c("Acolhedor", "aa", None), c("acolhedor ", "aa", None)]),
            Err(SemAcolhedor::Nenhum)
        );
    }

    /// O nome do dispositivo que a janela aceita, e a situação quebrada em
    /// linhas que cabem.
    #[test]
    fn o_nome_e_as_linhas_da_situacao() {
        for ok in ["par", "a", "notebook-do-escritorio-da-bia-01", "p_1.x", "9"] {
            assert!(nome_de_dispositivo_valido(ok), "{ok}");
        }
        let longo = "x".repeat(33);
        for ruim in [
            "",
            "Par",
            "par ",
            " par",
            "pa r",
            "par;x",
            "dispositivo:par",
            "*",
            "p\u{e3}o",
            "a\nb",
            "a/b",
            "a:b",
            &longo,
        ] {
            assert!(!nome_de_dispositivo_valido(ruim), "{ruim:?}");
        }
        assert_eq!(
            quebrar_em_linhas("digite 482913 no par\ntentativas: 3", 34, 4),
            "digite 482913 no par\ntentativas: 3"
        );
        // O nome de 32 caracteres, depois do prefixo, passa para a linha seguinte.
        let nome = "n".repeat(32);
        let q = quebrar_em_linhas(&alloc::format!("digite 482913 no {nome}"), 34, 4);
        assert_eq!(q, alloc::format!("digite 482913 no\n{nome}"));
        // Uma palavra maior que a linha é partida; as linhas passam do máximo, e cortam.
        let q = quebrar_em_linhas(&"z".repeat(80), 34, 4);
        assert_eq!(
            q.split('\n').map(str::len).collect::<Vec<_>>(),
            [34, 34, 12]
        );
        let muitas = "a b c d e f g h i j k l m n o p q r s t u v w x y z ".repeat(5);
        let q = quebrar_em_linhas(&muitas, 10, 4);
        assert_eq!(q.split('\n').count(), 4);
        assert!(q.split('\n').all(|l| l.chars().count() <= 10));
        assert_eq!(quebrar_em_linhas("", 34, 4), "");
        assert_eq!(quebrar_em_linhas("a\n\nb", 34, 4), "a\n\nb");
        // Os acentos contam como um caractere cada.
        let acentos = "ação ".repeat(10);
        assert!(
            quebrar_em_linhas(&acentos, 34, 4)
                .split('\n')
                .all(|l| l.chars().count() <= 34)
        );
    }
}
