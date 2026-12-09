//! As chaves de assinatura das identidades.
//!
//! # O que é
//!
//! Uma chave Ed25519 de uma **identidade durável** do Duke — `pessoa:<id>`,
//! `agente:<hex>`, `servico:<nome>` —, que o kernel cria com o gerador
//! dele e guarda: a privada nunca sai daqui. Nenhum comando a devolve, nem
//! a recebe: não há exportação nem importação. A chave não é da sessão,
//! nem do processo, nem da credencial: a pessoa que troca a senha continua
//! com as chaves dela, e a sessão que acaba não leva nenhuma. Pessoa e
//! agente seguem o mesmo caminho: o dono é a identidade que
//! [`crate::autorizacao::dono_duravel`] diz, e nada aqui pergunta qual dos
//! dois ela é.
//!
//! # O que o kernel sabe, e o que não sabe
//!
//! Sabe a chave, o dono, o algoritmo, o domínio registrado, o estado, o
//! resumo de 32 bytes e a assinatura. Não sabe para que a assinatura
//! serve: o que o resumo resume, a quem ela vai e que protocolo a pede são
//! do programa. O domínio é um nome do registro de domínios da imagem
//! (`/etc/duke/dominios`, ver `sigilo::chaves`), e quem assina diz o nome,
//! nunca os bytes.
//!
//! # O nome é do dono
//!
//! O recurso que o gate decide é `chave:<nome>`, e o nome se resolve no
//! espaço da identidade de quem pede — sempre. Não há parâmetro de dono:
//! saber o nome da chave de outro não dá nada, e pedir um nome que não é
//! seu responde o mesmo que pedir um que ninguém tem.
//!
//! # Lápide
//!
//! Destruída pelo dono (`key.destroy`), ou anulada — por `key.revoke`, com
//! prova, ou pela revogação do dono —, a chave perde a privada, que é
//! apagada da memória, e o nome fica marcado para sempre: não se cria outra
//! com ele, nem depois de o dono ser registrado de novo. A pública fica,
//! para a história e para a auditoria.
//!
//! # A assinatura
//!
//! Uma decisão do gate por assinatura; e no ponto de commit, com a ordem
//! das gravações na mão, tudo de novo: a autoridade e a contenção
//! (`autorizacao::reconfirmar`), a chave viva, o domínio dela e o papel que
//! o usa. Depois, o registro da execução vai para a auditoria e para o
//! journal — e só então a assinatura é feita e sai. Uma revogação, uma
//! destruição ou uma política nova gravam com a mesma ordem: ou a
//! assinatura as vê e é recusada, ou elas vêm depois dela inteira.
//!
//! # O journal, e o cofre do TPM
//!
//! A semente não vai para o disco. Na criação ela é selada no TPM — ver
//! `ancora::cofre` —, e o journal de estado guarda o objeto selado, num
//! registro de operação com a decisão que a autorizou, antes de a criação
//! responder; quando a chave morre, a lápide. O objeto selado só abre neste
//! TPM, e só enquanto o índice de geração do TPM tiver o valor a que ele
//! está preso: toda morte de chave sela as vivas de novo para a geração
//! seguinte e só então avança o índice — e o objeto da morta, em qualquer
//! cópia do disco, não abre mais. Sem a gravação, a criação se desfaz
//! inteira, e a destruição fica até o boot, como toda revogação que não
//! ficou gravada. No boot, a reposição devolve cada chave viva selada, e o
//! cofre a abre — com a mesma privada, conferida pela pública —; a base de
//! uma compactação leva as chaves da memória, a viva com o objeto selado e
//! a morta só com o que é público.
//!
//! A custódia continua do kernel: o TPM guarda a semente em repouso e a
//! devolve ao kernel no boot; quem assina é o kernel, e quem decide se uma
//! assinatura acontece é o gate. O TPM não autoriza nada.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use ancora::cofre::Selado;
use politica::Codigo;
use sigilo::chaves::{Dominio, Dominios, Privada, TAM_PUBLICA};

use crate::trava::Mutex;

// Onde está o registro de domínios: na configuração medida (R13-I4); os
// bytes vêm da instantânea do boot — ver [`crate::configuracao`].
// O caminho sai pelo `Arquivo::caminho` (R13-I4, o B5 (c) do lote 1).

/// O algoritmo de toda chave desta etapa.
pub const ALGORITMO: &str = "ed25519";

/// Quantas chaves vivas uma identidade tem, no máximo.
pub const MAIS_VIVAS_POR_DONO: usize = 8;

/// Quantas chaves vivas a tabela tem, somando os donos.
pub const MAIS_VIVAS: usize = 64;

/// Quantas entradas a tabela tem, vivas e lápides. A lápide não sai: com a
/// tabela cheia, nenhuma chave se cria — o nome de uma lápide esquecida
/// poderia voltar.
pub const MAIS_CHAVES: usize = 1024;

/// O estado de uma chave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Estado {
    /// Assina.
    Ativa,
    /// Destruída pelo dono: a privada foi apagada, e o nome não volta.
    Destruida,
    /// Anulada por um administrador, ou pela revogação do dono: a privada
    /// foi apagada, e o nome não volta.
    Anulada,
}

impl Estado {
    /// O nome, como as respostas e a auditoria o escrevem.
    pub const fn como_str(self) -> &'static str {
        match self {
            Estado::Ativa => "active",
            Estado::Destruida => "destroyed",
            Estado::Anulada => "annulled",
        }
    }

    /// O byte do journal.
    pub const fn codigo(self) -> u8 {
        match self {
            Estado::Ativa => 0,
            Estado::Destruida => 1,
            Estado::Anulada => 2,
        }
    }

    /// O estado de uma lápide, pelo byte do journal.
    pub const fn de_codigo(c: u8) -> Option<Estado> {
        match c {
            1 => Some(Estado::Destruida),
            2 => Some(Estado::Anulada),
            _ => None,
        }
    }
}

/// Onde a privada mora.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Custodia {
    /// Na memória do kernel.
    Kernel,
    /// No TPM. Nenhuma chave desta etapa é criada assim: o campo existe
    /// para a custódia não ser presumida.
    #[allow(dead_code)]
    Tpm,
}

impl Custodia {
    pub const fn como_str(self) -> &'static str {
        match self {
            Custodia::Kernel => "kernel",
            Custodia::Tpm => "tpm",
        }
    }
}

/// Uma chave na tabela.
struct Chave {
    dono: String,
    nome: String,
    dominio: String,
    custodia: Custodia,
    publica: [u8; TAM_PUBLICA],
    /// A privada, enquanto a chave vive. Num `Arc` para quem assina a usar
    /// fora da trava da tabela — e só com a ordem das gravações na mão,
    /// que a destruição e a anulação também tomam: ninguém a apaga no meio
    /// de uma assinatura, e ela é apagada quando a última referência sai.
    privada: Option<Arc<Privada>>,
    /// O objeto selado no TPM com a semente, enquanto a chave vive: o que o
    /// journal guarda dela. Sem ele, uma chave viva é do formato de antes do
    /// cofre, reposta de uma entrada antiga, e o boot a sela.
    selado: Option<Selado>,
    estado: Estado,
    criada_ms: u64,
}

/// O que se diz de uma chave: tudo, menos a privada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vista {
    pub nome: String,
    pub dominio: String,
    pub custodia: Custodia,
    pub estado: Estado,
    pub publica: [u8; TAM_PUBLICA],
    pub criada_ms: u64,
    /// Se a semente está selada no TPM.
    pub selada: bool,
}

impl Vista {
    /// A impressão da pública, em hexadecimal: o que a auditoria grava.
    pub fn impressao(&self) -> String {
        sigilo::hex_de(&sigilo::chaves::impressao(&self.publica))
    }
}

/// O que o journal guarda de uma chave: o que é público, o estado e, da
/// viva, o objeto selado. A privada só a persistência usa, e só para a
/// semente ir ao TPM — selada de novo quando outra chave morre (ver
/// `persistencia::selar_para_a_proxima`).
pub struct Gravavel {
    pub dono: String,
    pub nome: String,
    pub dominio: String,
    pub criada_ms: u64,
    pub publica: [u8; TAM_PUBLICA],
    pub estado: Estado,
    pub privada: Option<Arc<Privada>>,
    pub selado: Option<Selado>,
}

impl Chave {
    fn gravavel(&self) -> Gravavel {
        Gravavel {
            dono: self.dono.clone(),
            nome: self.nome.clone(),
            dominio: self.dominio.clone(),
            criada_ms: self.criada_ms,
            publica: self.publica,
            estado: self.estado,
            privada: self.privada.clone(),
            selado: self.selado.clone(),
        }
    }

    fn vista(&self) -> Vista {
        Vista {
            nome: self.nome.clone(),
            dominio: self.dominio.clone(),
            custodia: self.custodia,
            estado: self.estado,
            publica: self.publica,
            criada_ms: self.criada_ms,
            selada: self.selado.is_some(),
        }
    }
}

/// Por que uma operação de chave não aconteceu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Falha {
    /// O domínio não está no registro de domínios.
    DominioDesconhecido,
    /// O papel de quem pede não usa o domínio.
    DominioNaoUsado,
    /// A chave é de outro domínio.
    OutroDominio,
    /// A chave já existe, viva.
    JaExiste,
    /// O nome é de uma lápide: não volta.
    NomeDeLapide,
    /// Não há chave com esse nome para esse dono.
    Inexistente,
    /// A chave foi destruída ou anulada.
    Morta(Estado),
    /// O limite de chaves vivas — do dono ou da tabela —, ou a tabela
    /// cheia de lápides.
    Limite,
    /// Sem fonte de entropia: nenhuma chave nasce de semente fraca.
    SemEntropia,
    /// Quem pede não é uma identidade.
    SemDono,
    /// A chave está viva no journal e selada no TPM, e o cofre não a abriu
    /// neste boot: nada assina com ela.
    Fechada,
}

impl Falha {
    /// O código da resposta e da auditoria.
    pub const fn codigo(self) -> Codigo {
        match self {
            Falha::DominioNaoUsado => Codigo::DenyPolicy,
            Falha::JaExiste => Codigo::Conflict,
            Falha::Limite => Codigo::DenyQuota,
            Falha::SemEntropia | Falha::SemDono | Falha::Fechada => Codigo::Error,
            Falha::DominioDesconhecido
            | Falha::OutroDominio
            | Falha::NomeDeLapide
            | Falha::Inexistente
            | Falha::Morta(_) => Codigo::InvalidArgument,
        }
    }

    /// Uma frase, para a resposta e para a auditoria. A de uma chave que não
    /// existe é a mesma para todo nome: não diz se outro dono tem um igual.
    pub const fn motivo(self) -> &'static str {
        match self {
            Falha::DominioDesconhecido => "dominio fora do registro de dominios",
            Falha::DominioNaoUsado => "o papel nao usa o dominio",
            Falha::OutroDominio => "a chave e de outro dominio",
            Falha::JaExiste => "a chave ja existe",
            Falha::NomeDeLapide => "o nome foi de uma chave destruida ou anulada, e nao volta",
            Falha::Inexistente => "nao ha chave com esse nome para quem pede",
            Falha::Morta(Estado::Anulada) => "a chave foi anulada",
            Falha::Morta(_) => "a chave foi destruida",
            Falha::Limite => "o limite de chaves foi atingido",
            Falha::SemEntropia => "sem fonte de entropia: nenhuma chave nasce",
            Falha::SemDono => "quem pede nao e uma identidade",
            Falha::Fechada => "a chave esta selada no TPM e nao foi aberta neste boot",
        }
    }
}

struct Chaves {
    tabela: Vec<Chave>,
    /// O registro de domínios da imagem: todo, ou nenhum.
    dominios: Option<Dominios>,
}

static CHAVES: Mutex<Chaves> = Mutex::new(Chaves {
    tabela: Vec::new(),
    dominios: None,
});

fn com<R>(f: impl FnOnce(&mut Chaves) -> R) -> R {
    crate::arch::sem_interrupcoes(|| f(&mut CHAVES.lock()))
}

/// Lê o registro de domínios do disco. No boot, depois da raiz montada.
pub fn carregar() {
    let dominios = ler_dominios();
    com(|c| c.dominios = dominios);
}

/// O registro de domínios da imagem. Como o das fontes de hora, uma linha
/// errada recusa o registro inteiro: um domínio é a forma do que uma chave
/// assina, e um registro meio lido seria uma assinatura que ninguém
/// escreveu. Ausente ou recusado: nenhum domínio, e nenhuma assinatura.
fn ler_dominios() -> Option<Dominios> {
    let Ok(bytes) = crate::configuracao::bytes(crate::configuracao::Arquivo::Dominios) else {
        crate::log_info!(
            "chaves",
            "{} nao existe: nenhum dominio, nenhuma assinatura",
            crate::configuracao::Arquivo::Dominios.caminho()
        );
        return None;
    };
    let Ok(texto) = core::str::from_utf8(&bytes) else {
        crate::log_error!(
            "chaves",
            "{} nao e texto: nenhum dominio",
            crate::configuracao::Arquivo::Dominios.caminho()
        );
        return None;
    };
    match Dominios::ler(texto) {
        Ok(d) => {
            crate::log_info!("chaves", "{} dominios de assinatura", d.todos().len());
            Some(d)
        }
        Err(e) => {
            crate::log_error!(
                "chaves",
                "{}: {}; registro recusado inteiro, nenhum dominio",
                crate::configuracao::Arquivo::Dominios.caminho(),
                e
            );
            None
        }
    }
}

/// O domínio registrado com este nome.
pub fn dominio(nome: &str) -> Option<Dominio> {
    com(|c| c.dominios.as_ref().and_then(|d| d.dominio(nome)).cloned())
}

/// O nome está livre para `dono`, e cabe uma chave viva a mais — dele e da
/// tabela.
fn conferir_o_nome(c: &Chaves, dono: &str, nome: &str) -> Result<(), Falha> {
    if let Some(k) = c.tabela.iter().find(|k| k.dono == dono && k.nome == nome) {
        return Err(if k.estado == Estado::Ativa {
            Falha::JaExiste
        } else {
            Falha::NomeDeLapide
        });
    }
    let vivas = c.tabela.iter().filter(|k| k.estado == Estado::Ativa);
    let do_dono = vivas.clone().filter(|k| k.dono == dono).count();
    if c.tabela.len() >= MAIS_CHAVES
        || vivas.count() >= MAIS_VIVAS
        || do_dono >= MAIS_VIVAS_POR_DONO
    {
        return Err(Falha::Limite);
    }
    Ok(())
}

/// Cria uma chave de `dono`, com o nome `nome`, no domínio registrado
/// `dominio`. Se o papel de quem pede usa o domínio, quem chama já
/// perguntou; o registro, esta confere.
pub fn criar(dono: &str, nome: &str, dominio: &str) -> Result<Vista, Falha> {
    let registrado = com(|c| {
        c.dominios
            .as_ref()
            .is_some_and(|d| d.dominio(dominio).is_some())
    });
    if !registrado {
        return Err(Falha::DominioDesconhecido);
    }
    // Antes de gastar o gerador; e de novo junto com a inserção, que é o
    // que vale.
    com(|c| conferir_o_nome(c, dono, nome))?;
    let mut semente = crate::aleatorio::chave().map_err(|_| Falha::SemEntropia)?;
    let privada = Arc::new(Privada::de_semente(semente));
    sigilo::zeroize::Zeroize::zeroize(&mut semente);
    let publica = privada.publica();
    let criada_ms = crate::persistencia::agora_ms();
    com(|c| {
        conferir_o_nome(c, dono, nome)?;
        let chave = Chave {
            dono: String::from(dono),
            nome: String::from(nome),
            dominio: String::from(dominio),
            custodia: Custodia::Kernel,
            publica,
            privada: Some(privada),
            selado: None,
            estado: Estado::Ativa,
            criada_ms,
        };
        let vista = chave.vista();
        c.tabela.push(chave);
        Ok(vista)
    })
}

/// O que é público da chave `nome` de `dono` — viva ou lápide.
pub fn ler(dono: &str, nome: &str) -> Result<Vista, Falha> {
    com(|c| {
        c.tabela
            .iter()
            .find(|k| k.dono == dono && k.nome == nome)
            .map(Chave::vista)
            .ok_or(Falha::Inexistente)
    })
}

/// O que uma assinatura precisa, conferido agora: a chave viva `nome` de
/// `dono`, cujo domínio é `dominio`, com o domínio no registro.
///
/// A privada sai daqui só como a referência que quem assina usa e larga —
/// e só quem tem a ordem das gravações a pede: a destruição e a anulação
/// também a tomam, e não apagam a chave no meio da assinatura.
pub fn para_assinar(
    dono: &str,
    nome: &str,
    dominio: &str,
) -> Result<(Arc<Privada>, Vista, Dominio), Falha> {
    com(|c| {
        let k = c
            .tabela
            .iter()
            .find(|k| k.dono == dono && k.nome == nome)
            .ok_or(Falha::Inexistente)?;
        if k.estado != Estado::Ativa {
            return Err(Falha::Morta(k.estado));
        }
        if k.dominio != dominio {
            return Err(Falha::OutroDominio);
        }
        let d = c
            .dominios
            .as_ref()
            .and_then(|d| d.dominio(dominio))
            .cloned()
            .ok_or(Falha::DominioDesconhecido)?;
        let privada = k.privada.clone().ok_or(Falha::Fechada)?;
        Ok((privada, k.vista(), d))
    })
}

/// A chave `nome` de `dono`, como o journal a grava.
pub fn gravavel(dono: &str, nome: &str) -> Option<Gravavel> {
    com(|c| {
        c.tabela
            .iter()
            .find(|k| k.dono == dono && k.nome == nome)
            .map(Chave::gravavel)
    })
}

/// Todas as chaves, como o journal as grava — para a base de uma
/// compactação, na ordem da tabela.
pub fn gravaveis() -> Vec<Gravavel> {
    com(|c| c.tabela.iter().map(Chave::gravavel).collect())
}

/// O dono, o nome e o estado de cada chave: o que a foto de uma operação
/// administrativa guarda, para gravar as que ela matou.
pub fn estados() -> Vec<(String, String, Estado)> {
    com(|c| {
        c.tabela
            .iter()
            .map(|k| (k.dono.clone(), k.nome.clone(), k.estado))
            .collect()
    })
}

/// Desfaz a criação da chave viva `nome` de `dono`, que não chegou ao
/// journal: ela sai da tabela inteira — sem lápide: o nome não foi de
/// chave nenhuma —, e a privada é apagada quando a última referência sai.
pub fn desfazer_criacao(dono: &str, nome: &str) {
    let tirada = com(|c| {
        c.tabela
            .iter()
            .position(|k| k.dono == dono && k.nome == nome && k.estado == Estado::Ativa)
            .map(|i| c.tabela.remove(i))
    });
    drop(tirada);
}

/// Repõe uma chave viva do formato de antes do cofre, no boot — a semente
/// veio do journal, e o boot a sela. O par dono e nome não pode estar na
/// tabela — uma lápide não volta a viver, e duas criações do mesmo nome são
/// um journal que o kernel não escreveu —, a não ser que seja a mesma
/// chave, viva, com a mesma pública. A semente que veio é apagada aqui.
pub fn restaurar_viva(
    dono: &str,
    nome: &str,
    dominio: &str,
    criada_ms: u64,
    semente: [u8; 32],
) -> Result<(), &'static str> {
    let privada = Arc::new(Privada::de_semente(semente));
    let publica = privada.publica();
    com(|c| {
        if let Some(k) = c.tabela.iter().find(|k| k.dono == dono && k.nome == nome) {
            return if k.estado == Estado::Ativa && k.publica == publica {
                Ok(())
            } else {
                Err("uma chave criada de novo sobre um nome que ja tem chave")
            };
        }
        if c.tabela.len() >= MAIS_CHAVES {
            return Err("mais chaves no journal que a tabela comporta");
        }
        c.tabela.push(Chave {
            dono: String::from(dono),
            nome: String::from(nome),
            dominio: String::from(dominio),
            custodia: Custodia::Kernel,
            publica,
            privada: Some(privada),
            selado: None,
            estado: Estado::Ativa,
            criada_ms,
        });
        Ok(())
    })
}

/// Repõe uma chave viva selada, no boot: a entrada mais nova de uma chave
/// traz o objeto que vale — a da criação, a de uma morte de outra chave, a
/// da migração, a da base. Uma chave que não está entra viva e fechada, sem
/// privada, até o cofre a abrir; a viva com a mesma pública troca de objeto
/// selado, e fecha também: o objeto selado é a única origem da privada, e a
/// que uma entrada do formato de antes trouxe sai — o cofre a abre de novo,
/// ou a chave fica fechada. Uma lápide não volta a viver, e uma pública
/// diferente é outra chave com o mesmo nome: um journal que o kernel não
/// escreveu.
pub fn restaurar_selada(
    dono: &str,
    nome: &str,
    dominio: &str,
    criada_ms: u64,
    publica: [u8; TAM_PUBLICA],
    selado: Selado,
) -> Result<(), &'static str> {
    let antes = com(|c| {
        if let Some(k) = c
            .tabela
            .iter_mut()
            .find(|k| k.dono == dono && k.nome == nome)
        {
            if k.estado != Estado::Ativa || k.publica != publica {
                return Err("um selado de uma chave que nao e esta, viva");
            }
            k.selado = Some(selado);
            return Ok(k.privada.take());
        }
        if c.tabela.len() >= MAIS_CHAVES {
            return Err("mais chaves no journal que a tabela comporta");
        }
        c.tabela.push(Chave {
            dono: String::from(dono),
            nome: String::from(nome),
            dominio: String::from(dominio),
            custodia: Custodia::Kernel,
            publica,
            privada: None,
            selado: Some(selado),
            estado: Estado::Ativa,
            criada_ms,
        });
        Ok(None)
    })?;
    drop(antes);
    Ok(())
}

/// As chaves vivas seladas, para o cofre abrir no boot: o dono, o nome e o
/// objeto selado de cada uma.
pub fn seladas() -> Vec<(String, String, Selado)> {
    com(|c| {
        c.tabela
            .iter()
            .filter(|k| k.estado == Estado::Ativa)
            .filter_map(|k| Some((k.dono.clone(), k.nome.clone(), k.selado.clone()?)))
            .collect()
    })
}

/// A semente que o cofre abriu para a chave `nome` de `dono`: vira a
/// privada dela — se a pública que sai dela é a da chave. Outra pública é
/// um objeto que não é desta chave, e nada é posto no lugar.
pub fn abrir_selada(dono: &str, nome: &str, semente: &[u8; 32]) -> Result<(), &'static str> {
    let privada = Arc::new(Privada::de_semente(*semente));
    let publica = privada.publica();
    let antes = com(|c| {
        let k = c
            .tabela
            .iter_mut()
            .find(|k| k.dono == dono && k.nome == nome && k.estado == Estado::Ativa)
            .ok_or("a chave aberta nao esta viva na tabela")?;
        if k.publica != publica {
            return Err("a semente aberta pelo cofre nao e a da chave");
        }
        Ok(k.privada.replace(privada))
    })?;
    drop(antes);
    Ok(())
}

/// Guarda o objeto selado da chave viva `nome` de `dono`: o da criação, o
/// da geração seguinte quando outra chave morre, o da migração.
pub fn guardar_selado(dono: &str, nome: &str, selado: Selado) -> Result<(), &'static str> {
    com(|c| {
        let k = c
            .tabela
            .iter_mut()
            .find(|k| k.dono == dono && k.nome == nome && k.estado == Estado::Ativa)
            .ok_or("o selado de uma chave que nao esta viva")?;
        k.selado = Some(selado);
        Ok(())
    })
}

/// As chaves vivas do formato de antes do cofre — com a privada e sem
/// objeto selado —, como o journal as grava: o boot as sela.
pub fn antigas() -> Vec<Gravavel> {
    com(|c| {
        c.tabela
            .iter()
            .filter(|k| k.estado == Estado::Ativa && k.selado.is_none() && k.privada.is_some())
            .map(Chave::gravavel)
            .collect()
    })
}

/// Repõe uma lápide do journal, no boot: a chave viva com a mesma pública
/// morre; a já morta fica como está; a que não está entra como lápide. Uma
/// pública diferente é outra chave com o mesmo nome — um journal que o
/// kernel não escreveu.
pub fn restaurar_morta(
    dono: &str,
    nome: &str,
    estado: Estado,
    dominio: &str,
    criada_ms: u64,
    publica: [u8; TAM_PUBLICA],
) -> Result<(), &'static str> {
    if estado == Estado::Ativa {
        return Err("lapide de chave com o estado de viva");
    }
    let privada = com(|c| {
        if let Some(k) = c
            .tabela
            .iter_mut()
            .find(|k| k.dono == dono && k.nome == nome)
        {
            if k.publica != publica {
                return Err("a lapide de uma chave com outra publica");
            }
            if k.estado == Estado::Ativa {
                k.estado = estado;
                k.selado = None;
                return Ok(k.privada.take());
            }
            return Ok(None);
        }
        if c.tabela.len() >= MAIS_CHAVES {
            return Err("mais chaves no journal que a tabela comporta");
        }
        c.tabela.push(Chave {
            dono: String::from(dono),
            nome: String::from(nome),
            dominio: String::from(dominio),
            custodia: Custodia::Kernel,
            publica,
            privada: None,
            selado: None,
            estado,
            criada_ms,
        });
        Ok(None)
    })?;
    drop(privada);
    Ok(())
}

/// Mata a chave `nome` de `dono`: o estado passa a `como`, e a privada sai
/// da tabela — e é apagada aqui, fora da trava, quando a última referência
/// a ela sai.
fn matar(dono: &str, nome: &str, como: Estado) -> Result<Vista, Falha> {
    let (privada, vista) = com(|c| {
        let k = c
            .tabela
            .iter_mut()
            .find(|k| k.dono == dono && k.nome == nome)
            .ok_or(Falha::Inexistente)?;
        if k.estado != Estado::Ativa {
            return Err(Falha::Morta(k.estado));
        }
        k.estado = como;
        k.selado = None;
        Ok((k.privada.take(), k.vista()))
    })?;
    drop(privada);
    Ok(vista)
}

/// Destrói a chave `nome` de `dono`, a pedido dele.
pub fn destruir(dono: &str, nome: &str) -> Result<Vista, Falha> {
    matar(dono, nome, Estado::Destruida)
}

/// Anula a chave `nome` de `dono`: a operação administrativa, com prova.
pub fn anular(dono: &str, nome: &str) -> Result<Vista, Falha> {
    matar(dono, nome, Estado::Anulada)
}

/// A identidade `dono` foi revogada: as chaves vivas dela são anuladas,
/// com a lápide, e cada uma vai para a auditoria — em nome do kernel, que
/// é quem anula. Uma identidade registrada de novo com a mesma chave não
/// as recupera, e não cria outras com os mesmos nomes.
pub fn identidade_revogada(dono: &str) {
    crate::persistencia::em_ordem(|| {
        let (privadas, vistas): (Vec<_>, Vec<_>) = com(|c| {
            c.tabela
                .iter_mut()
                .filter(|k| k.dono == dono && k.estado == Estado::Ativa)
                .map(|k| {
                    k.estado = Estado::Anulada;
                    k.selado = None;
                    (k.privada.take(), k.vista())
                })
                .unzip()
        });
        drop(privadas);
        for v in vistas {
            crate::autorizacao::auditar_do_kernel(
                "key.annul",
                &alloc::format!("{dono} {}{}", politica::arquivo::PREFIXO_DE_CHAVE, v.nome),
                Codigo::Allow,
                &alloc::format!("anulada {ALGORITMO} {}: o dono foi revogado", v.impressao()),
            );
        }
    });
}

/// Só para a suíte: quantas chaves a tabela tem — as vivas, e todas.
#[cfg(feature = "modo-teste")]
pub fn contagem_de_teste() -> (usize, usize) {
    com(|c| {
        (
            c.tabela
                .iter()
                .filter(|k| k.estado == Estado::Ativa)
                .count(),
            c.tabela.len(),
        )
    })
}

/// Só para a suíte: as vivas seladas no cofre, e quantas delas o cofre
/// abriu neste boot — as que têm a privada em memória.
#[cfg(feature = "modo-teste")]
pub fn seladas_e_abertas_de_teste() -> (usize, usize) {
    com(|c| {
        let seladas = c
            .tabela
            .iter()
            .filter(|k| k.estado == Estado::Ativa && k.selado.is_some());
        (
            seladas.clone().count(),
            seladas.filter(|k| k.privada.is_some()).count(),
        )
    })
}

/// Só para a suíte: a tabela vazia, e o journal esquecido junto — por uma
/// compactação, cuja base sai da memória: a região nova não tem as chaves
/// esquecidas, e a velha não se repõe mais. Sem isso, a memória e o journal
/// divergiriam, e um caso que cria de novo um nome esquecido gravaria uma
/// história que o kernel nunca escreve — que a reposição recusa. O registro
/// de domínios fica.
#[cfg(feature = "modo-teste")]
pub fn esquecer_de_teste() {
    limpar_a_memoria_de_teste();
    if let Err(m) = crate::persistencia::compactar_de_teste() {
        crate::log_error!("chaves", "o journal nao esqueceu as chaves: {}", m);
    }
}

/// Só para a suíte: a tabela vazia, como num boot novo, antes de a suíte
/// repor o journal por cima — ver `testes::de_volta_a_imagem`.
#[cfg(feature = "modo-teste")]
pub fn limpar_a_memoria_de_teste() {
    let tabela = com(|c| core::mem::take(&mut c.tabela));
    drop(tabela);
}

/// Só para a suíte: a semente da chave `nome` de `dono`, viva — para o
/// caso conferir que a compactação não a leva depois de ela morrer.
#[cfg(feature = "modo-teste")]
pub fn semente_de_teste(dono: &str, nome: &str) -> Option<[u8; 32]> {
    gravavel(dono, nome)?.privada?.com_a_semente(|s| Some(*s))
}

/// Só para a suíte: o objeto selado da chave `nome` de `dono`, viva — o
/// que uma cópia do disco de agora teria dela.
#[cfg(feature = "modo-teste")]
pub fn selado_de_teste(dono: &str, nome: &str) -> Option<Selado> {
    gravavel(dono, nome)?.selado
}

/// Só para a suíte: as chaves vivas seladas fechadas — sem a privada, como
/// o boot as repõe antes de o cofre as abrir. Devolve quantas fechou.
#[cfg(feature = "modo-teste")]
pub fn fechar_as_vivas_de_teste() -> usize {
    let privadas: Vec<_> = com(|c| {
        c.tabela
            .iter_mut()
            .filter(|k| k.estado == Estado::Ativa && k.selado.is_some())
            .filter_map(|k| k.privada.take())
            .collect()
    });
    privadas.len()
}

/// Só para a suíte: troca o registro de domínios, e devolve o de antes.
#[cfg(feature = "modo-teste")]
pub fn trocar_dominios_de_teste(dominios: Option<Dominios>) -> Option<Dominios> {
    com(|c| core::mem::replace(&mut c.dominios, dominios))
}

/// Destrava a tabela, no caminho fatal.
///
/// # Safety
///
/// Só no caminho fatal, com os outros núcleos parados.
pub unsafe fn destravar() {
    unsafe {
        CHAVES.force_unlock();
    }
}
