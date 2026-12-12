//! A avaliação da cadeia de medições do boot (C-4 (g), I6.0): o que é um
//! **boot medido válido**, como conta pura — `no_std`, sem alocação, sem
//! pânico com bytes de fora —, e a previsão do PCR 4 e do PCR 7 de uma
//! plataforma aprovada (C-3 (p)).
//!
//! # A referência é o TPM
//!
//! O registro de eventos chega pela cópia que o iniciador faz, em memória que
//! todo código pré-boot escreve. Ele só vale se **reproduz**, no banco
//! SHA-256, os PCR 0–7 da leitura autenticada que quem chama passa em
//! [`avaliar`]: um iniciador que forja a cópia precisa de uma pré-imagem para
//! reproduzir os PCR, e um que esconde eventos quebra a reprodução. O leitor
//! é o de [`crate::registro_tcg`]; este módulo não lê byte nenhum por conta
//! própria, e reproduz pelo mesmo [`crate::registro_tcg::reproduzir`] da I3.
//!
//! # Só o resumo é ancorado
//!
//! O tipo, o dispositivo de uma imagem, o nome de uma partição e o
//! `Boot####` não entram no PCR: só o resumo entra. Por isso um evento só é
//! **conferido** — [`classificar`] — quando o tipo dele está no conjunto
//! abaixo **e** o resumo SHA-256 é o hash do dado na forma que a
//! especificação manda; todo o resto é **opaco**, qualquer que seja o
//! rótulo:
//!
//! | tipo | o resumo é |
//! |---|---|
//! | `EV_SEPARATOR` | `H(00000000)`; qualquer outro dado com o resumo certo é o separador de **erro** |
//! | `EV_EFI_ACTION` | `H(texto)` |
//! | `EV_S_CRTM_VERSION`, `EV_EFI_GPT_EVENT` | `H(dado)` |
//! | `EV_EFI_VARIABLE_DRIVER_CONFIG`, `EV_EFI_VARIABLE_AUTHORITY` | `H(UEFI_VARIABLE_DATA)`, a estrutura inteira: o GUID e o nome ficam presos ao resumo |
//! | `EV_EFI_VARIABLE_BOOT` | `H(dado da variável)`, como no EDK II, ou a estrutura inteira; a forma usada fica em [`Forma`] |
//!
//! O `EV_IPL` do PCR 8 (o `ev(M)`) é a conta da I3, no kernel: aqui só os
//! PCR 0–7 se avaliam, e os eventos dos outros PCR só entram na reprodução.
//!
//! # As regras
//!
//! - Todo PCR de 0 a 7 tem **exatamente um** separador conferido; o
//!   separador de erro é recusa.
//! - **O PCR 0 partiu da localidade 3 ou 4**: o registro começa — o primeiro
//!   evento depois do Spec ID — pelo `EV_NO_ACTION` `"StartupLocality\0"` com
//!   o valor 3 (a partida pelo ACM) ou 4 (o H-CRTM), uma vez só, e a
//!   reprodução do PCR 0 a partir de `00…0L` confere com a leitura. É o
//!   critério de `docs/PLATAFORMAS.md` (a R13-I4 §5): o PCR 0 só se reinicia
//!   no reset da plataforma, e as localidades 3 e 4 o chipset só dá ao ACM e
//!   ao microcódigo. A localidade 3 só pelo ACM é afirmação do fabricante,
//!   não verificada pelo Duke. Outro critério é a C-a, com o dono do projeto.
//! - **O PCR 4**: as ações `"Calling EFI Application from Boot Option"` e
//!   `"Returning from EFI Application from Boot Option"` conferidas, o
//!   separador, e **uma** imagem opaca depois dele — o iniciador. Zero
//!   imagens, duas ou mais, ou um opaco antes do separador, recusam. A
//!   imagem se conta pela conferência, e não pelo rótulo: um opaco rotulado
//!   `EV_EFI_ACTION` é uma imagem.
//! - **O PCR 7**: o `SecureBoot`, a `PK` e a `KEK` (GUID `EFI_GLOBAL_VARIABLE`),
//!   o `db` e o `dbx` (GUID `EFI_IMAGE_SECURITY_DATABASE`), cada um uma vez,
//!   como `EV_EFI_VARIABLE_DRIVER_CONFIG` conferido; as `AUTHORITY`
//!   conferidas; o separador. Todo opaco, a ação `"UEFI Debug Mode"`, uma
//!   variável fora da lista e qualquer outro evento recusam. O estado do
//!   Secure Boot vai para o relatório e **não decide**.
//! - Os PCR 1, 2, 3, 5 e 6 só pedem o separador e a reprodução. O PCR 2 é
//!   **o limite**: uma ROM ou um driver presentes no nascimento ficam selados
//!   junto.
//!
//! O banco alocado e não estendido (os PCR 0–7 do SHA-256 no valor inicial)
//! cai na reprodução: um registro que declara os eventos não reproduz o
//! valor inicial.
//!
//! # O que a avaliação devolve, e o que ela não prova
//!
//! [`Avaliacao`]: as falhas como lista fixa ([`Falha`], cada uma com o texto
//! dela), a localidade, o estado do Secure Boot, quantas imagens o PCR 4 tem,
//! e o resumo do PCR 4 ([`Resumo4`]) e do PCR 7 ([`Resumo7`]) — só de um PCR
//! que reproduziu e passou nas regras dele: um registro que mente não produz
//! previsão. Quem decide com ela é o kernel (a I6.1): na produção, toda falha
//! recusa o nascimento; na bancada, a avaliação é relatada e o mínimo decide.
//!
//! Ela não prova: o hipervisor hostil (um `swtpm` levado à localidade 3 e um
//! firmware que registra `StartupLocality 3` passam), o interpositor ativo
//! no barramento de um TPM discreto, o DMA sem IOMMU, a ROM ou o driver
//! presentes no nascimento, e a identidade injetada (a C-ORIGEM).
//!
//! # A previsão (C-3 (p))
//!
//! - [`prever_pcr4`]: a reprodução dos eventos do PCR 4 deste boot com o
//!   resumo da única imagem trocado pelo Authenticode do iniciador novo.
//! - [`prever_pcr7`]: a reprodução dos eventos do PCR 7 deste boot com o
//!   resumo do `DRIVER_CONFIG` de cada variável declarada trocado pelo da
//!   `UEFI_VARIABLE_DATA` nova, na forma que o próprio evento de agora usa
//!   ([`resumo_da_variavel`], por partes, sem alocação). As `AUTHORITY` ficam
//!   como estão; mudar o `SecureBoot`, ou uma variável sem evento, recusa.
//!
//! O hash entra por parâmetro, como em [`crate::registro_tcg::reproduzir`]: o
//! crate só tem o BLAKE2s, e nenhuma primitiva nova entra aqui. `resumir`
//! é o SHA-256 das partes concatenadas; `estender`, `H(PCR ‖ resumo)`.

use crate::registro_tcg::{EV_NO_ACTION, Erro, Evento, PCRS, reproduzir};

/// O separador que fecha a fase de um PCR.
pub const EV_SEPARATOR: u32 = 0x0000_0004;
/// A versão do código do S-CRTM.
pub const EV_S_CRTM_VERSION: u32 = 0x0000_0008;
/// Uma variável de configuração (no PCR 7, as do Secure Boot).
pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
/// Uma variável de boot (`BootOrder`, `Boot####`, no PCR 1).
pub const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
/// A imagem de uma aplicação EFI: o resumo é o Authenticode, opaco aqui.
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
/// A tabela de partições GPT (no PCR 5).
pub const EV_EFI_GPT_EVENT: u32 = 0x8000_0006;
/// Uma ação: o dado é o texto, e o resumo, o hash dele.
pub const EV_EFI_ACTION: u32 = 0x8000_0007;
/// A entrada do `db` que autorizou uma imagem.
pub const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00E0;

/// Quantos PCR a avaliação confere: os 0–7, os do firmware.
pub const PCRS_AVALIADOS: usize = 8;

/// O maior número de eventos do PCR 4 que o [`Resumo4`] guarda. O firmware
/// do QEMU põe três; um PCR 4 mais longo que isto é recusado.
pub const MAIOR_PCR4: usize = 16;

/// O maior número de eventos do PCR 7 que o [`Resumo7`] guarda: as cinco
/// variáveis, o separador e as `AUTHORITY`.
pub const MAIOR_PCR7: usize = 24;

/// Quantas falhas a [`Avaliacao`] guarda; as de depois marcam
/// [`Avaliacao::transbordou`].
pub const MAIOR_NUMERO_DE_FALHAS: usize = 40;

/// O dado do `EV_NO_ACTION` da localidade de partida, sem o byte do valor.
const LOCALIDADE_DE_PARTIDA: &[u8; 16] = b"StartupLocality\0";

/// As ações que o PCR 4 aceita.
const ACAO_CHAMANDO: &[u8] = b"Calling EFI Application from Boot Option";
const ACAO_VOLTANDO: &[u8] = b"Returning from EFI Application from Boot Option";
/// A ação do firmware de depuração, recusada no PCR 7.
const ACAO_DEPURACAO: &[u8] = b"UEFI Debug Mode";

/// O `EFI_GLOBAL_VARIABLE` (`8BE4DF61-93CA-11D2-AA0D-00E098032B8C`), na ordem
/// dos bytes do `EFI_GUID`.
pub const GUID_GLOBAL: [u8; 16] = [
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C,
];

/// O `EFI_IMAGE_SECURITY_DATABASE_GUID`
/// (`D719B2CB-3D3A-4596-A3BC-DAD00E67656F`), na ordem dos bytes do `EFI_GUID`.
pub const GUID_BASE_DE_SEGURANCA: [u8; 16] = [
    0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45, 0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F,
];

/// Um nome ASCII em UTF-16LE, sem o terminador: o `UnicodeName` da
/// `UEFI_VARIABLE_DATA`.
const fn utf16<const N: usize>(ascii: &[u8]) -> [u8; N] {
    let mut r = [0u8; N];
    let mut i = 0;
    while i < ascii.len() {
        r[2 * i] = ascii[i];
        i += 1;
    }
    r
}

const NOME_SECURE_BOOT: [u8; 20] = utf16(b"SecureBoot");
const NOME_PK: [u8; 4] = utf16(b"PK");
const NOME_KEK: [u8; 6] = utf16(b"KEK");
const NOME_DB: [u8; 4] = utf16(b"db");
const NOME_DBX: [u8; 6] = utf16(b"dbx");

/// Uma variável do PCR 7 que a avaliação aceita. A lista é \[B\], ampliável
/// por um vetor novo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Variavel {
    SecureBoot,
    Pk,
    Kek,
    Db,
    Dbx,
}

impl Variavel {
    /// Todas, na ordem em que o firmware as mede.
    pub const TODAS: [Variavel; 5] = [
        Variavel::SecureBoot,
        Variavel::Pk,
        Variavel::Kek,
        Variavel::Db,
        Variavel::Dbx,
    ];

    /// O GUID do fornecedor da variável.
    pub const fn guid(self) -> &'static [u8; 16] {
        match self {
            Variavel::SecureBoot | Variavel::Pk | Variavel::Kek => &GUID_GLOBAL,
            Variavel::Db | Variavel::Dbx => &GUID_BASE_DE_SEGURANCA,
        }
    }

    /// O nome, em UTF-16LE, sem o terminador.
    pub const fn nome_utf16(self) -> &'static [u8] {
        match self {
            Variavel::SecureBoot => &NOME_SECURE_BOOT,
            Variavel::Pk => &NOME_PK,
            Variavel::Kek => &NOME_KEK,
            Variavel::Db => &NOME_DB,
            Variavel::Dbx => &NOME_DBX,
        }
    }

    /// O nome, em ASCII, para o log.
    pub const fn nome(self) -> &'static str {
        match self {
            Variavel::SecureBoot => "SecureBoot",
            Variavel::Pk => "PK",
            Variavel::Kek => "KEK",
            Variavel::Db => "db",
            Variavel::Dbx => "dbx",
        }
    }

    /// A variável com este GUID e este nome, se é uma da lista.
    pub fn de(guid: &[u8; 16], nome_utf16: &[u8]) -> Option<Variavel> {
        Variavel::TODAS
            .into_iter()
            .find(|v| v.guid() == guid && v.nome_utf16() == nome_utf16)
    }

    const fn indice(self) -> usize {
        match self {
            Variavel::SecureBoot => 0,
            Variavel::Pk => 1,
            Variavel::Kek => 2,
            Variavel::Db => 3,
            Variavel::Dbx => 4,
        }
    }
}

/// Sobre o que o resumo de um evento de variável foi calculado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Forma {
    /// A `UEFI_VARIABLE_DATA` inteira: o GUID, os tamanhos, o nome e os dados.
    Estrutura,
    /// Só os dados da variável: o `EV_EFI_VARIABLE_BOOT` do EDK II.
    Dado,
}

/// Uma `UEFI_VARIABLE_DATA` lida de um dado de evento: o GUID, o nome em
/// UTF-16LE e os dados, emprestados.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DadoDeVariavel<'a> {
    pub guid: &'a [u8; 16],
    pub nome_utf16: &'a [u8],
    pub dado: &'a [u8],
}

/// Lê a `UEFI_VARIABLE_DATA`: o GUID, o `UnicodeNameLength` (em caracteres)
/// e o `VariableDataLength`, dois `u64`, o nome e os dados — e nada depois.
/// Todo tamanho é conferido sem estouro.
pub fn ler_variavel(dado: &[u8]) -> Option<DadoDeVariavel<'_>> {
    let guid: &[u8; 16] = dado.get(..16)?.try_into().ok()?;
    let n_nome = u64::from_le_bytes(dado.get(16..24)?.try_into().ok()?);
    let n_dado = u64::from_le_bytes(dado.get(24..32)?.try_into().ok()?);
    let bytes_do_nome = usize::try_from(n_nome).ok()?.checked_mul(2)?;
    let fim_do_nome = 32usize.checked_add(bytes_do_nome)?;
    let fim = fim_do_nome.checked_add(usize::try_from(n_dado).ok()?)?;
    if fim != dado.len() {
        return None;
    }
    Some(DadoDeVariavel {
        guid,
        nome_utf16: &dado[32..fim_do_nome],
        dado: &dado[fim_do_nome..fim],
    })
}

/// O resumo com que a variável `v`, com os dados `dado`, entra num evento
/// da forma `forma` — a `UEFI_VARIABLE_DATA` resumida por partes, sem
/// montá-la.
pub fn resumo_da_variavel(
    v: Variavel,
    dado: &[u8],
    forma: Forma,
    resumir: &mut impl FnMut(&[&[u8]]) -> [u8; 32],
) -> [u8; 32] {
    match forma {
        Forma::Estrutura => {
            let nome = v.nome_utf16();
            let n_nome = ((nome.len() / 2) as u64).to_le_bytes();
            let n_dado = (dado.len() as u64).to_le_bytes();
            resumir(&[v.guid(), &n_nome, &n_dado, nome, dado])
        }
        Forma::Dado => resumir(&[dado]),
    }
}

/// O que um evento é, pelo resumo: [`classificar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classe<'a> {
    /// O separador normal, `H(00000000)`.
    Separador,
    /// Um separador cujo resumo é o do dado, e o dado não é zero: o de erro.
    SeparadorDeErro,
    /// Uma ação, com o texto.
    Acao(&'a [u8]),
    /// Um evento de variável conferido, na forma em que o resumo foi feito.
    Variavel(DadoDeVariavel<'a>, Forma),
    /// O `EV_S_CRTM_VERSION` ou o `EV_EFI_GPT_EVENT`, conferidos.
    Conferido,
    /// Todo o resto: o resumo não se recalcula do dado, e o rótulo não vale.
    Opaco,
}

/// Classifica o evento medido `e` pelo resumo SHA-256 dele. Um evento sem o
/// SHA-256 é opaco.
pub fn classificar<'a>(
    e: &Evento<'a>,
    resumir: &mut impl FnMut(&[&[u8]]) -> [u8; 32],
) -> Classe<'a> {
    let Some(resumo) = e.sha256 else {
        return Classe::Opaco;
    };
    match e.tipo {
        EV_SEPARATOR => {
            if resumir(&[e.dado]) != *resumo {
                Classe::Opaco
            } else if e.dado == [0u8; 4] {
                Classe::Separador
            } else {
                Classe::SeparadorDeErro
            }
        }
        EV_EFI_ACTION if resumir(&[e.dado]) == *resumo => Classe::Acao(e.dado),
        EV_S_CRTM_VERSION | EV_EFI_GPT_EVENT if resumir(&[e.dado]) == *resumo => Classe::Conferido,
        EV_EFI_VARIABLE_DRIVER_CONFIG | EV_EFI_VARIABLE_AUTHORITY | EV_EFI_VARIABLE_BOOT => {
            let Some(v) = ler_variavel(e.dado) else {
                return Classe::Opaco;
            };
            if resumir(&[e.dado]) == *resumo {
                Classe::Variavel(v, Forma::Estrutura)
            } else if e.tipo == EV_EFI_VARIABLE_BOOT && resumir(&[v.dado]) == *resumo {
                Classe::Variavel(v, Forma::Dado)
            } else {
                Classe::Opaco
            }
        }
        _ => Classe::Opaco,
    }
}

/// Por que a avaliação recusa. O texto de cada uma é fixo — [`Falha::motivo`]
/// —, e o número do PCR, quando há, vem em [`Falha::pcr`]; o `Display` junta
/// os dois.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Falha {
    /// O leitor recusou o registro: nada mais se avalia.
    Ilegivel(Erro),
    /// O PCR reproduzido do registro não é o da leitura.
    NaoReproduz(u8),
    /// O PCR 0 partiu desta localidade, que não é a 3 nem a 4 (a 0 também
    /// sem o `StartupLocality`).
    Localidade(u8),
    /// O `StartupLocality` não é o primeiro evento depois do Spec ID.
    LocalidadeForaDoLugar,
    /// Mais de um `StartupLocality`.
    LocalidadeRepetida,
    /// O `StartupLocality` fora do PCR 0, ou com o tamanho errado.
    LocalidadeMalFormada,
    /// O PCR não tem o separador conferido.
    SemSeparador(u8),
    /// O PCR tem o separador de erro.
    SeparadorDeErro(u8),
    /// O PCR tem mais de um separador.
    SeparadoresDemais(u8),
    /// Um opaco antes do separador do PCR 4.
    OpacoAntesDoSeparadorNoPcr4,
    /// O PCR 4 não tem a imagem do iniciador.
    SemImagemNoPcr4,
    /// O PCR 4 tem mais de uma imagem.
    ImagensDemaisNoPcr4,
    /// Um evento conferido que o PCR 4 não aceita.
    NaoPermitidoNoPcr4,
    /// O PCR 4 passa de [`MAIOR_PCR4`] eventos.
    Pcr4Longo,
    /// Um opaco no PCR 7.
    OpacoNoPcr7,
    /// A ação `"UEFI Debug Mode"` no PCR 7: o firmware de depuração.
    ModoDeDepuracao,
    /// Uma variável de configuração fora da lista, no PCR 7.
    VariavelForaDaLista,
    /// A variável aparece mais de uma vez no PCR 7.
    VariavelRepetida(Variavel),
    /// A variável não aparece no PCR 7.
    VariavelAusente(Variavel),
    /// Um evento conferido que o PCR 7 não aceita.
    NaoPermitidoNoPcr7,
    /// O PCR 7 passa de [`MAIOR_PCR7`] eventos.
    Pcr7Longo,
    /// A imagem do PCR 4 não é o iniciador que a configuração declara.
    IniciadorNaoDeclarado,
}

impl Falha {
    /// O texto da falha, sem os números.
    pub const fn motivo(&self) -> &'static str {
        match self {
            Falha::Ilegivel(e) => e.motivo(),
            Falha::NaoReproduz(_) => "o registro nao reproduz um PCR da leitura autenticada",
            Falha::Localidade(0) => "o PCR 0 partiu da localidade 0",
            Falha::Localidade(1) => "o PCR 0 partiu da localidade 1",
            Falha::Localidade(2) => "o PCR 0 partiu da localidade 2",
            Falha::Localidade(_) => "o PCR 0 partiu de uma localidade que nao e 3 nem 4",
            Falha::LocalidadeForaDoLugar => {
                "o StartupLocality nao e o primeiro evento depois do Spec ID"
            }
            Falha::LocalidadeRepetida => "o registro tem mais de um StartupLocality",
            Falha::LocalidadeMalFormada => "o StartupLocality esta fora do PCR 0 ou mal formado",
            Falha::SemSeparador(_) => "um PCR de 0 a 7 nao tem o separador",
            Falha::SeparadorDeErro(_) => "um PCR de 0 a 7 tem o separador de erro",
            Falha::SeparadoresDemais(_) => "um PCR de 0 a 7 tem mais de um separador",
            Falha::OpacoAntesDoSeparadorNoPcr4 => "o PCR 4 tem um evento opaco antes do separador",
            Falha::SemImagemNoPcr4 => "o PCR 4 nao tem a imagem do iniciador",
            Falha::ImagensDemaisNoPcr4 => "o PCR 4 tem mais de uma imagem",
            Falha::NaoPermitidoNoPcr4 => "o PCR 4 tem um evento conferido que ele nao aceita",
            Falha::Pcr4Longo => "o PCR 4 tem eventos demais",
            Falha::OpacoNoPcr7 => "o PCR 7 tem um evento opaco",
            Falha::ModoDeDepuracao => "o PCR 7 diz que o firmware e o de depuracao",
            Falha::VariavelForaDaLista => "o PCR 7 tem uma variavel fora da lista",
            Falha::VariavelRepetida(_) => "o PCR 7 repete uma variavel",
            Falha::VariavelAusente(_) => "o PCR 7 nao tem uma variavel exigida",
            Falha::NaoPermitidoNoPcr7 => "o PCR 7 tem um evento conferido que ele nao aceita",
            Falha::Pcr7Longo => "o PCR 7 tem eventos demais",
            Falha::IniciadorNaoDeclarado => {
                "a imagem do PCR 4 nao e o iniciador que a configuracao declara"
            }
        }
    }

    /// O PCR de que a falha fala, quando ela é de um PCR só.
    pub const fn pcr(&self) -> Option<u8> {
        match self {
            Falha::NaoReproduz(p)
            | Falha::SemSeparador(p)
            | Falha::SeparadorDeErro(p)
            | Falha::SeparadoresDemais(p) => Some(*p),
            Falha::Localidade(_)
            | Falha::LocalidadeForaDoLugar
            | Falha::LocalidadeRepetida
            | Falha::LocalidadeMalFormada => Some(0),
            Falha::OpacoAntesDoSeparadorNoPcr4
            | Falha::SemImagemNoPcr4
            | Falha::ImagensDemaisNoPcr4
            | Falha::NaoPermitidoNoPcr4
            | Falha::Pcr4Longo
            | Falha::IniciadorNaoDeclarado => Some(4),
            Falha::OpacoNoPcr7
            | Falha::ModoDeDepuracao
            | Falha::VariavelForaDaLista
            | Falha::VariavelRepetida(_)
            | Falha::VariavelAusente(_)
            | Falha::NaoPermitidoNoPcr7
            | Falha::Pcr7Longo => Some(7),
            Falha::Ilegivel(_) => None,
        }
    }
}

/// A forma curta de uma [`Falha`] — `loc=0`, `pcr4=sem imagem`,
/// `pcr3=sem separador` —: a do detalhe da auditoria, que tem teto, onde
/// cabem vários critérios. O texto inteiro é o `Display` da falha.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Codigo(pub Falha);

impl Falha {
    /// A [`Codigo`] desta falha.
    pub const fn codigo(self) -> Codigo {
        Codigo(self)
    }
}

impl core::fmt::Display for Codigo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Falha::Ilegivel(_) => f.write_str("registro=ilegivel"),
            Falha::NaoReproduz(p) => write!(f, "pcr{p}=nao reproduz"),
            Falha::Localidade(l) => write!(f, "loc={l}"),
            Falha::LocalidadeForaDoLugar => f.write_str("loc=fora do lugar"),
            Falha::LocalidadeRepetida => f.write_str("loc=repetida"),
            Falha::LocalidadeMalFormada => f.write_str("loc=mal formada"),
            Falha::SemSeparador(p) => write!(f, "pcr{p}=sem separador"),
            Falha::SeparadorDeErro(p) => write!(f, "pcr{p}=separador de erro"),
            Falha::SeparadoresDemais(p) => write!(f, "pcr{p}=separadores"),
            Falha::OpacoAntesDoSeparadorNoPcr4 => f.write_str("pcr4=opaco antes"),
            Falha::SemImagemNoPcr4 => f.write_str("pcr4=sem imagem"),
            Falha::ImagensDemaisNoPcr4 => f.write_str("pcr4=imagens"),
            Falha::NaoPermitidoNoPcr4 => f.write_str("pcr4=nao permitido"),
            Falha::Pcr4Longo => f.write_str("pcr4=longo"),
            Falha::IniciadorNaoDeclarado => f.write_str("pcr4=nao declarado"),
            Falha::OpacoNoPcr7 => f.write_str("pcr7=opaco"),
            Falha::ModoDeDepuracao => f.write_str("pcr7=depuracao"),
            Falha::VariavelForaDaLista => f.write_str("pcr7=variavel fora"),
            Falha::VariavelRepetida(v) => write!(f, "pcr7={} repetida", v.nome()),
            Falha::VariavelAusente(v) => write!(f, "pcr7=sem {}", v.nome()),
            Falha::NaoPermitidoNoPcr7 => f.write_str("pcr7=nao permitido"),
            Falha::Pcr7Longo => f.write_str("pcr7=longo"),
        }
    }
}

impl core::fmt::Display for Falha {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Falha::NaoReproduz(p) => write!(f, "o registro nao reproduz o PCR {p}"),
            Falha::SemSeparador(p) => write!(f, "o PCR {p} nao tem o separador"),
            Falha::SeparadorDeErro(p) => write!(f, "o PCR {p} tem o separador de erro"),
            Falha::SeparadoresDemais(p) => write!(f, "o PCR {p} tem mais de um separador"),
            Falha::Localidade(l) => write!(f, "o PCR 0 partiu da localidade {l}"),
            Falha::VariavelRepetida(v) => write!(f, "o PCR 7 repete a variavel {}", v.nome()),
            Falha::VariavelAusente(v) => write!(f, "o PCR 7 nao tem a variavel {}", v.nome()),
            outra => f.write_str(outra.motivo()),
        }
    }
}

/// O estado do Secure Boot que o PCR 7 diz: o byte do `SecureBoot`
/// conferido. Só relatório: ele não decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EstadoDoSecureBoot {
    /// Sem o evento conferido do `SecureBoot`.
    Ausente,
    /// O dado vem vazio, como no OVMF sem chaves.
    Vazio,
    /// O byte 0.
    Desligado,
    /// O byte 1.
    Ligado,
    /// Outro tamanho, ou outro byte.
    Outro,
}

/// Os eventos do PCR 4 deste boot, em ordem, com a posição da única imagem:
/// o que [`prever_pcr4`] precisa. Só sai de um PCR 4 que reproduziu e passou
/// nas regras.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resumo4 {
    resumos: [[u8; 32]; MAIOR_PCR4],
    quantos: usize,
    imagem: usize,
}

impl Resumo4 {
    /// Os resumos SHA-256 do PCR 4, em ordem.
    pub fn resumos(&self) -> &[[u8; 32]] {
        &self.resumos[..self.quantos]
    }

    /// Onde, em [`Resumo4::resumos`], está a imagem.
    pub fn posicao_da_imagem(&self) -> usize {
        self.imagem
    }

    /// O resumo da imagem: o Authenticode do iniciador deste boot.
    pub fn imagem(&self) -> &[u8; 32] {
        &self.resumos[self.imagem]
    }
}

/// Um evento do PCR 7 deste boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evento7 {
    pub tipo: u32,
    pub resumo: [u8; 32],
    /// A variável e a forma do resumo, num `DRIVER_CONFIG` da lista.
    pub variavel: Option<(Variavel, Forma)>,
}

/// Os eventos do PCR 7 deste boot, em ordem: o que [`prever_pcr7`] precisa.
/// Só sai de um PCR 7 que reproduziu e passou nas regras.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resumo7 {
    eventos: [Evento7; MAIOR_PCR7],
    quantos: usize,
}

impl Resumo7 {
    /// Os eventos, em ordem.
    pub fn eventos(&self) -> &[Evento7] {
        &self.eventos[..self.quantos]
    }
}

const EVENTO7_VAZIO: Evento7 = Evento7 {
    tipo: 0,
    resumo: [0; 32],
    variavel: None,
};

/// O resultado de [`avaliar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Avaliacao {
    falhas: [Falha; MAIOR_NUMERO_DE_FALHAS],
    quantas: usize,
    transbordou: bool,
    localidade: Option<u8>,
    secure_boot: EstadoDoSecureBoot,
    imagens_no_pcr4: u32,
    eventos: u32,
    resumo4: Option<Resumo4>,
    resumo7: Option<Resumo7>,
}

impl Avaliacao {
    fn nova() -> Avaliacao {
        Avaliacao {
            falhas: [Falha::Pcr4Longo; MAIOR_NUMERO_DE_FALHAS],
            quantas: 0,
            transbordou: false,
            localidade: None,
            secure_boot: EstadoDoSecureBoot::Ausente,
            imagens_no_pcr4: 0,
            eventos: 0,
            resumo4: None,
            resumo7: None,
        }
    }

    fn falhar(&mut self, f: Falha) {
        if self.falhas().contains(&f) {
            return;
        }
        match self.falhas.get_mut(self.quantas) {
            Some(lugar) => {
                *lugar = f;
                self.quantas += 1;
            }
            None => self.transbordou = true,
        }
    }

    /// As falhas, numa ordem fixa: o leitor, a localidade, os separadores do
    /// PCR 0 ao 7, o PCR 4, o PCR 7, a reprodução do PCR 0 ao 7 — e, por
    /// último, o iniciador declarado, se [`Avaliacao::exigir_iniciador`]
    /// foi chamada. Sem repetição.
    pub fn falhas(&self) -> &[Falha] {
        &self.falhas[..self.quantas]
    }

    /// Mais falhas que [`MAIOR_NUMERO_DE_FALHAS`]: as de depois se perderam.
    pub fn transbordou(&self) -> bool {
        self.transbordou
    }

    /// O boot medido é válido: nenhuma falha.
    pub fn aprovada(&self) -> bool {
        self.quantas == 0 && !self.transbordou
    }

    /// O valor do `StartupLocality`, quando ele é o primeiro evento, único e
    /// bem formado. `None`: o PCR 0 partiu de zero, a localidade 0.
    pub fn localidade(&self) -> Option<u8> {
        self.localidade
    }

    /// O estado do Secure Boot que o PCR 7 diz.
    pub fn secure_boot(&self) -> EstadoDoSecureBoot {
        self.secure_boot
    }

    /// Quantas imagens — os opacos depois do separador — o PCR 4 tem.
    pub fn imagens_no_pcr4(&self) -> u32 {
        self.imagens_no_pcr4
    }

    /// Quantos eventos se leram, os `EV_NO_ACTION` incluídos.
    pub fn eventos(&self) -> u32 {
        self.eventos
    }

    /// O resumo do PCR 4, se ele reproduziu e passou nas regras.
    pub fn resumo4(&self) -> Option<&Resumo4> {
        self.resumo4.as_ref()
    }

    /// O resumo do PCR 7, se ele reproduziu e passou nas regras.
    pub fn resumo7(&self) -> Option<&Resumo7> {
        self.resumo7.as_ref()
    }

    /// Exige que a imagem do PCR 4 seja `declarado`, o Authenticode do
    /// iniciador que a configuração medida declara: sem o resumo do PCR 4, ou
    /// com outra imagem, acrescenta [`Falha::IniciadorNaoDeclarado`].
    pub fn exigir_iniciador(&mut self, declarado: &[u8; 32]) {
        if self.resumo4.as_ref().map(Resumo4::imagem) != Some(declarado) {
            self.falhar(Falha::IniciadorNaoDeclarado);
        }
    }
}

/// O que a avaliação anota enquanto o registro passa.
struct Estado {
    /// Quantos eventos já passaram, os `EV_NO_ACTION` incluídos.
    posicao: u32,
    localidade: Option<u8>,
    localidades_vistas: u32,
    localidade_fora_do_lugar: bool,
    localidade_mal_formada: bool,
    separadores: [u32; PCRS_AVALIADOS],
    separadores_de_erro: [u32; PCRS_AVALIADOS],
    // O PCR 4.
    resumo4: Resumo4,
    pcr4_longo: bool,
    opaco_antes_do_separador: bool,
    nao_permitido4: bool,
    imagens: u32,
    // O PCR 7.
    resumo7: Resumo7,
    pcr7_longo: bool,
    opaco7: bool,
    depuracao: bool,
    fora_da_lista: bool,
    nao_permitido7: bool,
    variaveis: [u32; 5],
    secure_boot: EstadoDoSecureBoot,
}

impl Estado {
    fn novo() -> Estado {
        Estado {
            posicao: 0,
            localidade: None,
            localidades_vistas: 0,
            localidade_fora_do_lugar: false,
            localidade_mal_formada: false,
            separadores: [0; PCRS_AVALIADOS],
            separadores_de_erro: [0; PCRS_AVALIADOS],
            resumo4: Resumo4 {
                resumos: [[0; 32]; MAIOR_PCR4],
                quantos: 0,
                imagem: 0,
            },
            pcr4_longo: false,
            opaco_antes_do_separador: false,
            nao_permitido4: false,
            imagens: 0,
            resumo7: Resumo7 {
                eventos: [EVENTO7_VAZIO; MAIOR_PCR7],
                quantos: 0,
            },
            pcr7_longo: false,
            opaco7: false,
            depuracao: false,
            fora_da_lista: false,
            nao_permitido7: false,
            variaveis: [0; 5],
            secure_boot: EstadoDoSecureBoot::Ausente,
        }
    }

    fn ver(&mut self, e: &Evento<'_>, resumir: &mut impl FnMut(&[&[u8]]) -> [u8; 32]) {
        let posicao = self.posicao;
        self.posicao = self.posicao.saturating_add(1);
        if e.tipo == EV_NO_ACTION {
            if e.dado.starts_with(LOCALIDADE_DE_PARTIDA) {
                self.localidades_vistas += 1;
                if posicao != 0 {
                    self.localidade_fora_do_lugar = true;
                } else if e.pcr != 0 || e.dado.len() != LOCALIDADE_DE_PARTIDA.len() + 1 {
                    self.localidade_mal_formada = true;
                } else {
                    self.localidade = Some(e.dado[LOCALIDADE_DE_PARTIDA.len()]);
                }
            }
            return;
        }
        let Some(resumo) = e.sha256 else {
            // O `reproduzir` recusa o evento medido sem o SHA-256.
            return;
        };
        let pcr = e.pcr as usize;
        if pcr >= PCRS_AVALIADOS {
            return;
        }
        let classe = classificar(e, resumir);
        match classe {
            Classe::Separador => self.separadores[pcr] += 1,
            Classe::SeparadorDeErro => self.separadores_de_erro[pcr] += 1,
            _ => {}
        }
        if pcr == 4 {
            self.ver_no_pcr4(classe, resumo);
        } else if pcr == 7 {
            self.ver_no_pcr7(e.tipo, classe, resumo);
        }
    }

    fn ver_no_pcr4(&mut self, classe: Classe<'_>, resumo: &[u8; 32]) {
        let r = &mut self.resumo4;
        let Some(lugar) = r.resumos.get_mut(r.quantos) else {
            self.pcr4_longo = true;
            return;
        };
        *lugar = *resumo;
        let aqui = r.quantos;
        r.quantos += 1;
        let ja_separou = self.separadores[4] + self.separadores_de_erro[4] > 0;
        match classe {
            Classe::Separador | Classe::SeparadorDeErro => {}
            Classe::Acao(t) if t == ACAO_CHAMANDO || t == ACAO_VOLTANDO => {}
            Classe::Opaco => {
                if !ja_separou {
                    self.opaco_antes_do_separador = true;
                } else {
                    self.imagens += 1;
                    r.imagem = aqui;
                }
            }
            _ => self.nao_permitido4 = true,
        }
    }

    fn ver_no_pcr7(&mut self, tipo: u32, classe: Classe<'_>, resumo: &[u8; 32]) {
        let r = &mut self.resumo7;
        let Some(lugar) = r.eventos.get_mut(r.quantos) else {
            self.pcr7_longo = true;
            return;
        };
        let mut variavel = None;
        match classe {
            Classe::Separador | Classe::SeparadorDeErro => {}
            Classe::Opaco => self.opaco7 = true,
            Classe::Acao(t) if t == ACAO_DEPURACAO => self.depuracao = true,
            Classe::Variavel(v, forma) if tipo == EV_EFI_VARIABLE_DRIVER_CONFIG => {
                match Variavel::de(v.guid, v.nome_utf16) {
                    Some(qual) => {
                        self.variaveis[qual.indice()] += 1;
                        variavel = Some((qual, forma));
                        if qual == Variavel::SecureBoot {
                            self.secure_boot = match v.dado {
                                [] => EstadoDoSecureBoot::Vazio,
                                [0] => EstadoDoSecureBoot::Desligado,
                                [1] => EstadoDoSecureBoot::Ligado,
                                _ => EstadoDoSecureBoot::Outro,
                            };
                        }
                    }
                    None => self.fora_da_lista = true,
                }
            }
            Classe::Variavel(_, _) if tipo == EV_EFI_VARIABLE_AUTHORITY => {}
            _ => self.nao_permitido7 = true,
        }
        *lugar = Evento7 {
            tipo,
            resumo: *resumo,
            variavel,
        };
        r.quantos += 1;
    }
}

/// Avalia a cadeia de medições: `eventos` é o registro inteiro — o de
/// [`crate::registro_tcg::ler`], seguido, no kernel, dos eventos da junção
/// ([`crate::registro_tcg::juntar`]) —, e `lidos` são os PCR 0–7 do banco
/// SHA-256 da leitura autenticada. `resumir` é o SHA-256 das partes
/// concatenadas, e `estender`, `H(PCR ‖ resumo)`.
///
/// Nunca entra em pânico: um registro que o leitor recusa dá
/// [`Falha::Ilegivel`], e só ela.
pub fn avaliar<'a>(
    eventos: impl Iterator<Item = Result<Evento<'a>, Erro>>,
    lidos: &[[u8; 32]; PCRS_AVALIADOS],
    mut resumir: impl FnMut(&[&[u8]]) -> [u8; 32],
    estender: impl FnMut(&[u8; 32], &[u8; 32]) -> [u8; 32],
) -> Avaliacao {
    let mut a = Avaliacao::nova();
    let mut estado = Estado::novo();
    let mut pcrs = [[0u8; 32]; PCRS];
    let lidos_do_registro = reproduzir(
        eventos.inspect(|e| {
            if let Ok(e) = e {
                estado.ver(e, &mut resumir);
            }
        }),
        &mut pcrs,
        estender,
        |_| {},
    );
    a.eventos = estado.posicao;
    if let Err(e) = lidos_do_registro {
        a.falhar(Falha::Ilegivel(e));
        return a;
    }

    // A localidade de partida.
    let s = &estado;
    if s.localidades_vistas > 1 {
        a.falhar(Falha::LocalidadeRepetida);
    }
    if s.localidade_fora_do_lugar {
        a.falhar(Falha::LocalidadeForaDoLugar);
    }
    if s.localidade_mal_formada {
        a.falhar(Falha::LocalidadeMalFormada);
    }
    let localidade_bem_formada =
        s.localidades_vistas <= 1 && !s.localidade_fora_do_lugar && !s.localidade_mal_formada;
    if localidade_bem_formada {
        a.localidade = s.localidade;
        let l = s.localidade.unwrap_or(0);
        if l != 3 && l != 4 {
            a.falhar(Falha::Localidade(l));
        }
    }

    // Um separador normal em cada PCR de 0 a 7.
    for pcr in 0..PCRS_AVALIADOS {
        let p = pcr as u8;
        if s.separadores_de_erro[pcr] > 0 {
            a.falhar(Falha::SeparadorDeErro(p));
        } else if s.separadores[pcr] == 0 {
            a.falhar(Falha::SemSeparador(p));
        } else if s.separadores[pcr] > 1 {
            a.falhar(Falha::SeparadoresDemais(p));
        }
    }

    // O PCR 4.
    a.imagens_no_pcr4 = s.imagens;
    if s.pcr4_longo {
        a.falhar(Falha::Pcr4Longo);
    }
    if s.opaco_antes_do_separador {
        a.falhar(Falha::OpacoAntesDoSeparadorNoPcr4);
    }
    if s.nao_permitido4 {
        a.falhar(Falha::NaoPermitidoNoPcr4);
    }
    match s.imagens {
        0 => a.falhar(Falha::SemImagemNoPcr4),
        1 => {}
        _ => a.falhar(Falha::ImagensDemaisNoPcr4),
    }

    // O PCR 7.
    a.secure_boot = s.secure_boot;
    if s.pcr7_longo {
        a.falhar(Falha::Pcr7Longo);
    }
    if s.opaco7 {
        a.falhar(Falha::OpacoNoPcr7);
    }
    if s.depuracao {
        a.falhar(Falha::ModoDeDepuracao);
    }
    if s.fora_da_lista {
        a.falhar(Falha::VariavelForaDaLista);
    }
    if s.nao_permitido7 {
        a.falhar(Falha::NaoPermitidoNoPcr7);
    }
    for v in Variavel::TODAS {
        match s.variaveis[v.indice()] {
            0 => a.falhar(Falha::VariavelAusente(v)),
            1 => {}
            _ => a.falhar(Falha::VariavelRepetida(v)),
        }
    }

    // A reprodução.
    for (pcr, lido) in lidos.iter().enumerate() {
        if pcrs[pcr] != *lido {
            a.falhar(Falha::NaoReproduz(pcr as u8));
        }
    }

    // Os resumos para a previsão: só de um PCR que reproduziu e passou nas
    // regras dele.
    let pcr_sem_falha = |a: &Avaliacao, pcr: u8| !a.falhas().iter().any(|f| f.pcr() == Some(pcr));
    if !a.transbordou && pcr_sem_falha(&a, 4) {
        a.resumo4 = Some(s.resumo4);
    }
    if !a.transbordou && pcr_sem_falha(&a, 7) {
        a.resumo7 = Some(s.resumo7);
    }
    a
}

/// O PCR 4 que o iniciador de Authenticode `imagem` daria, no lugar do deste
/// boot: os eventos do PCR 4 de `r`, com o resumo da imagem trocado.
pub fn prever_pcr4(
    r: &Resumo4,
    imagem: &[u8; 32],
    mut estender: impl FnMut(&[u8; 32], &[u8; 32]) -> [u8; 32],
) -> [u8; 32] {
    let mut pcr = [0u8; 32];
    for (i, resumo) in r.resumos().iter().enumerate() {
        let resumo = if i == r.imagem { imagem } else { resumo };
        pcr = estender(&pcr, resumo);
    }
    pcr
}

/// Por que a previsão do PCR 7 recusa.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErroDaPrevisao {
    /// Mudar o `SecureBoot` muda as autoridades, que não se preveem (a C-c).
    SecureBoot,
    /// A variável não tem evento no registro deste boot.
    SemEvento(Variavel),
    /// A variável aparece duas vezes nas novas.
    Repetida(Variavel),
}

impl ErroDaPrevisao {
    /// O texto, para o log e o `configure`.
    pub const fn motivo(&self) -> &'static str {
        match self {
            ErroDaPrevisao::SecureBoot => "mudar o SecureBoot fica fora da previsao",
            ErroDaPrevisao::SemEvento(_) => "a variavel nao tem evento no registro deste boot",
            ErroDaPrevisao::Repetida(_) => "a variavel aparece duas vezes",
        }
    }
}

/// O PCR 7 que as variáveis `novas` dariam, no lugar das deste boot: os
/// eventos do PCR 7 de `r`, com o resumo do `DRIVER_CONFIG` de cada variável
/// de `novas` trocado pelo da `UEFI_VARIABLE_DATA` com os bytes novos, na
/// forma que o evento de agora usa. As `AUTHORITY` e as variáveis que não
/// estão em `novas` ficam como estão.
pub fn prever_pcr7(
    r: &Resumo7,
    novas: &[(Variavel, &[u8])],
    mut resumir: impl FnMut(&[&[u8]]) -> [u8; 32],
    mut estender: impl FnMut(&[u8; 32], &[u8; 32]) -> [u8; 32],
) -> Result<[u8; 32], ErroDaPrevisao> {
    for (i, (v, _)) in novas.iter().enumerate() {
        if *v == Variavel::SecureBoot {
            return Err(ErroDaPrevisao::SecureBoot);
        }
        if novas[..i].iter().any(|(outra, _)| outra == v) {
            return Err(ErroDaPrevisao::Repetida(*v));
        }
        if !r
            .eventos()
            .iter()
            .any(|e| matches!(e.variavel, Some((qual, _)) if qual == *v))
        {
            return Err(ErroDaPrevisao::SemEvento(*v));
        }
    }
    let mut pcr = [0u8; 32];
    for e in r.eventos() {
        let nova = e.variavel.and_then(|(qual, forma)| {
            novas
                .iter()
                .find(|(v, _)| *v == qual)
                .map(|(_, bytes)| resumo_da_variavel(qual, bytes, forma, &mut resumir))
        });
        pcr = estender(&pcr, nova.as_ref().unwrap_or(&e.resumo));
    }
    Ok(pcr)
}

#[cfg(test)]
mod testes {
    extern crate std;
    use std::format;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::registro_tcg::{ALG_SHA256, juntar, ler};
    use sha2::{Digest, Sha256};

    fn h(partes: &[&[u8]]) -> [u8; 32] {
        let mut s = Sha256::new();
        for p in partes {
            s.update(p);
        }
        s.finalize().into()
    }

    fn estender(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        h(&[a, b])
    }

    // ------------------------------------------------------------------
    // Os registros sintéticos.

    /// Um evento a escrever: o resumo SHA-256 é o que o teste manda.
    #[derive(Clone, Debug)]
    struct Ev {
        pcr: u32,
        tipo: u32,
        resumo: [u8; 32],
        dado: Vec<u8>,
    }

    /// Um evento conferido: o resumo é o do dado.
    fn conf(pcr: u32, tipo: u32, dado: &[u8]) -> Ev {
        Ev {
            pcr,
            tipo,
            resumo: h(&[dado]),
            dado: dado.to_vec(),
        }
    }

    /// Um evento opaco: o resumo não é o do dado.
    fn opaco(pcr: u32, tipo: u32, dado: &[u8], semente: &[u8]) -> Ev {
        Ev {
            pcr,
            tipo,
            resumo: h(&[b"opaco", semente]),
            dado: dado.to_vec(),
        }
    }

    fn no_action(pcr: u32, dado: &[u8]) -> Ev {
        Ev {
            pcr,
            tipo: EV_NO_ACTION,
            resumo: [0; 32],
            dado: dado.to_vec(),
        }
    }

    fn localidade(l: u8) -> Ev {
        let mut d = LOCALIDADE_DE_PARTIDA.to_vec();
        d.push(l);
        no_action(0, &d)
    }

    /// A `UEFI_VARIABLE_DATA`, montada inteira (a conta do módulo é por
    /// partes: as duas têm de dar o mesmo).
    fn estrutura(guid: &[u8; 16], nome: &str, dado: &[u8]) -> Vec<u8> {
        let mut d = guid.to_vec();
        d.extend_from_slice(&(nome.len() as u64).to_le_bytes());
        d.extend_from_slice(&(dado.len() as u64).to_le_bytes());
        for c in nome.bytes() {
            d.extend_from_slice(&[c, 0]);
        }
        d.extend_from_slice(dado);
        d
    }

    /// Um evento de variável com o resumo na forma pedida.
    fn var(pcr: u32, tipo: u32, guid: &[u8; 16], nome: &str, dado: &[u8], forma: Forma) -> Ev {
        let e = estrutura(guid, nome, dado);
        let resumo = match forma {
            Forma::Estrutura => h(&[&e]),
            Forma::Dado => h(&[dado]),
        };
        Ev {
            pcr,
            tipo,
            resumo,
            dado: e,
        }
    }

    fn config(v: Variavel, dado: &[u8]) -> Ev {
        var(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            v.guid(),
            v.nome(),
            dado,
            Forma::Estrutura,
        )
    }

    fn separador(pcr: u32) -> Ev {
        conf(pcr, EV_SEPARATOR, &[0; 4])
    }

    /// A imagem do iniciador: o resumo é o Authenticode, opaco.
    fn imagem(semente: &[u8]) -> Ev {
        opaco(
            4,
            EV_EFI_BOOT_SERVICES_APPLICATION,
            b"UEFI_IMAGE_LOAD_EVENT e o caminho",
            semente,
        )
    }

    /// Um boot válido, no molde do OVMF, com a partida em `l` (ou sem o
    /// `StartupLocality`) e o `dbx` dado.
    fn boot(l: Option<u8>, dbx: &[u8]) -> Vec<Ev> {
        let mut v = Vec::new();
        if let Some(l) = l {
            v.push(localidade(l));
            if l == 4 {
                v.push(opaco(0, 0x8000_0010, b"HCRTM", b"medicao do hardware"));
            }
        }
        v.push(conf(0, EV_S_CRTM_VERSION, b"2\x000\x002\x004\x00\x00\x00"));
        v.push(opaco(0, 0x8000_0008, b"blob do firmware", b"fv"));
        v.push(config(Variavel::SecureBoot, &[]));
        v.push(config(Variavel::Pk, &[]));
        v.push(config(Variavel::Kek, &[]));
        v.push(config(Variavel::Db, &[]));
        v.push(config(Variavel::Dbx, dbx));
        v.push(separador(7));
        v.push(opaco(1, 0x0A, b"ACPI DATA", b"acpi"));
        v.push(opaco(2, 0x8000_0004, b"a ROM da placa", b"rom"));
        v.push(var(
            1,
            EV_EFI_VARIABLE_BOOT,
            &GUID_GLOBAL,
            "BootOrder",
            &[1, 0, 0, 0],
            Forma::Dado,
        ));
        v.push(conf(4, EV_EFI_ACTION, ACAO_CHAMANDO));
        for p in 0..7 {
            v.push(separador(p));
        }
        v.push(conf(5, EV_EFI_GPT_EVENT, b"EFI PART e as particoes"));
        v.push(imagem(b"iniciador"));
        v.push(conf(8, 0x0D, b"Duke ev(M)"));
        v.push(conf(5, EV_EFI_ACTION, b"Exit Boot Services Invocation"));
        v
    }

    /// O Spec ID com o SHA-1 e o SHA-256, e o primeiro evento.
    fn primeiro() -> Vec<u8> {
        let mut d = b"Spec ID Event03\0".to_vec();
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&[0, 2, 0, 2]);
        d.extend_from_slice(&2u32.to_le_bytes());
        d.extend_from_slice(&0x0004u16.to_le_bytes());
        d.extend_from_slice(&20u16.to_le_bytes());
        d.extend_from_slice(&ALG_SHA256.to_le_bytes());
        d.extend_from_slice(&32u16.to_le_bytes());
        d.push(0);
        let mut r = Vec::new();
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        r.extend_from_slice(&[0; 20]);
        r.extend_from_slice(&(d.len() as u32).to_le_bytes());
        r.extend_from_slice(&d);
        r
    }

    fn evento_em_bytes(e: &Ev) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&e.pcr.to_le_bytes());
        r.extend_from_slice(&e.tipo.to_le_bytes());
        r.extend_from_slice(&2u32.to_le_bytes());
        r.extend_from_slice(&0x0004u16.to_le_bytes());
        r.extend_from_slice(&[0x11; 20]);
        r.extend_from_slice(&ALG_SHA256.to_le_bytes());
        r.extend_from_slice(&e.resumo);
        r.extend_from_slice(&(e.dado.len() as u32).to_le_bytes());
        r.extend_from_slice(&e.dado);
        r
    }

    fn em_bytes(evs: &[Ev]) -> Vec<u8> {
        let mut r = primeiro();
        for e in evs {
            r.extend(evento_em_bytes(e));
        }
        r
    }

    /// Os PCR 0–7 que um TPM que partiu da localidade `l` daria com estes
    /// eventos: a conta do teste, sem o `reproduzir` do módulo.
    fn tpm(evs: &[Ev], l: u8) -> [[u8; 32]; 8] {
        let mut p = [[0u8; 32]; 8];
        p[0][31] = l;
        for e in evs {
            if e.tipo != EV_NO_ACTION && (e.pcr as usize) < 8 {
                p[e.pcr as usize] = estender(&p[e.pcr as usize], &e.resumo);
            }
        }
        p
    }

    fn avaliar_bytes(r: &[u8], lidos: &[[u8; 32]; 8]) -> Avaliacao {
        match ler(r) {
            Ok(eventos) => avaliar(eventos, lidos, h, estender),
            Err(e) => {
                let mut a = Avaliacao::nova();
                a.falhar(Falha::Ilegivel(e));
                a
            }
        }
    }

    /// Avalia `evs` contra o TPM honesto que partiu de `l`.
    fn avaliar_com(evs: &[Ev], l: u8) -> Avaliacao {
        avaliar_bytes(&em_bytes(evs), &tpm(evs, l))
    }

    /// Avalia `evs` contra o TPM honesto da localidade que o primeiro
    /// evento declara.
    fn avaliar_evs(evs: &[Ev]) -> Avaliacao {
        let l = match evs.first() {
            Some(e) if e.tipo == EV_NO_ACTION && e.dado.len() == 17 && e.pcr == 0 => e.dado[16],
            _ => 0,
        };
        avaliar_com(evs, l)
    }

    /// Onde está o `DRIVER_CONFIG` da variável `v`, no PCR 7.
    fn onde_a_variavel(evs: &[Ev], v: Variavel) -> usize {
        evs.iter()
            .position(|e| {
                e.pcr == 7
                    && e.tipo == EV_EFI_VARIABLE_DRIVER_CONFIG
                    && ler_variavel(&e.dado).is_some_and(|d| d.nome_utf16 == v.nome_utf16())
            })
            .unwrap()
    }

    fn onde(evs: &[Ev], pcr: u32, tipo: u32) -> usize {
        evs.iter()
            .position(|e| e.pcr == pcr && e.tipo == tipo)
            .unwrap()
    }

    // ------------------------------------------------------------------
    // Os registros reais.

    /// Os registros do firmware do QEMU, tirados da serial de `cargo xtask
    /// medicao rodar` (o relatório do iniciador: os pedaços do registro em
    /// hexadecimal, com o CRC-32, e a resposta do `TPM2_PCR_Read` do banco
    /// SHA-256, PCR 0–7), com o `swtpm` 0.7.3 e o QEMU 8.2.2 do Ubuntu 24.04:
    ///
    /// - `ovmf-2024.02-x86_64-depuracao` e `-release`: o OVMF 2024.02
    ///   (`2024.02-2ubuntu0.10`, a `EV_S_CRTM_VERSION`), os cenários `base`
    ///   e `outro-iniciador` da I0 (03/12/2026): o mesmo firmware, o
    ///   iniciador de depuração e o de release (263 168 e 91 136 bytes);
    /// - `aavmf-2024.02-secboot-aarch64-depuracao`: o AAVMF 2024.02 `secboot`
    ///   (04/12/2026), o cenário `base`;
    /// - `aavmf-2024.02-secboot-aarch64-release`: o mesmo firmware, o cenário
    ///   `outro-iniciador` (11/12/2026, `cargo xtask medicao rodar --arch
    ///   aarch64 --cenarios base,outro-iniciador --vezes 1`): o iniciador de
    ///   release (78 848 bytes), de outra rodada e de outro commit que o de
    ///   depuração acima;
    /// - `aavmf-2025.11-secboot-aarch64-depuracao`: o AAVMF 2025.11
    ///   (`2025.11-3ubuntu7.4`) `secboot`, o cenário `intel-com-rom`
    ///   (04/12/2026), o mesmo iniciador;
    /// - `aavmf-2024.02-no-secboot-aarch64-depuracao`: o AAVMF 2024.02
    ///   `no-secboot`, o cenário `base` da I0, que não mede a imagem;
    /// - `ovmf-2024.02-x86_64-dbx-a` e `-dbx-b`, e
    ///   `aavmf-2024.02-secboot-aarch64-dbx-a` e `-dbx-b`: os cenários `base`
    ///   e `dbx` de uma rodada só (12/12/2026, `cargo xtask medicao rodar
    ///   --arch <a> --cenarios base,dbx --vezes 2`, a I6.4): o mesmo firmware
    ///   e o mesmo iniciador de depuração, com o `dbx` vazio das variáveis
    ///   da bancada (`-a`) e com a lista [`dbx_da_medicao`] (`-b`) — no ARM
    ///   gravada pelo `SetVariable` do programa EFI de bancada, no modo de
    ///   configuração; no x86, cujo OVMF não tem o Secure Boot, posta na
    ///   loja de variáveis (`xtask/src/bancada_efi.rs`).
    ///
    /// O `.registro` são os bytes do registro; o `.pcr`, os PCR 0–7 lidos,
    /// um por linha, em hexadecimal.
    fn real(nome: &str) -> (&'static [u8], [[u8; 32]; 8]) {
        let (registro, pcr): (&[u8], &str) = match nome {
            "ovmf-depuracao" => (
                include_bytes!("../tests/registros/ovmf-2024.02-x86_64-depuracao.registro"),
                include_str!("../tests/registros/ovmf-2024.02-x86_64-depuracao.pcr"),
            ),
            "ovmf-release" => (
                include_bytes!("../tests/registros/ovmf-2024.02-x86_64-release.registro"),
                include_str!("../tests/registros/ovmf-2024.02-x86_64-release.pcr"),
            ),
            "aavmf-2024-secboot" => (
                include_bytes!(
                    "../tests/registros/aavmf-2024.02-secboot-aarch64-depuracao.registro"
                ),
                include_str!("../tests/registros/aavmf-2024.02-secboot-aarch64-depuracao.pcr"),
            ),
            "aavmf-2024-secboot-release" => (
                include_bytes!("../tests/registros/aavmf-2024.02-secboot-aarch64-release.registro"),
                include_str!("../tests/registros/aavmf-2024.02-secboot-aarch64-release.pcr"),
            ),
            "aavmf-2025-secboot" => (
                include_bytes!(
                    "../tests/registros/aavmf-2025.11-secboot-aarch64-depuracao.registro"
                ),
                include_str!("../tests/registros/aavmf-2025.11-secboot-aarch64-depuracao.pcr"),
            ),
            "ovmf-dbx-a" => (
                include_bytes!("../tests/registros/ovmf-2024.02-x86_64-dbx-a.registro"),
                include_str!("../tests/registros/ovmf-2024.02-x86_64-dbx-a.pcr"),
            ),
            "ovmf-dbx-b" => (
                include_bytes!("../tests/registros/ovmf-2024.02-x86_64-dbx-b.registro"),
                include_str!("../tests/registros/ovmf-2024.02-x86_64-dbx-b.pcr"),
            ),
            "aavmf-dbx-a" => (
                include_bytes!("../tests/registros/aavmf-2024.02-secboot-aarch64-dbx-a.registro"),
                include_str!("../tests/registros/aavmf-2024.02-secboot-aarch64-dbx-a.pcr"),
            ),
            "aavmf-dbx-b" => (
                include_bytes!("../tests/registros/aavmf-2024.02-secboot-aarch64-dbx-b.registro"),
                include_str!("../tests/registros/aavmf-2024.02-secboot-aarch64-dbx-b.pcr"),
            ),
            "aavmf-2024-no-secboot" => (
                include_bytes!(
                    "../tests/registros/aavmf-2024.02-no-secboot-aarch64-depuracao.registro"
                ),
                include_str!("../tests/registros/aavmf-2024.02-no-secboot-aarch64-depuracao.pcr"),
            ),
            _ => panic!("registro desconhecido: {nome}"),
        };
        let mut lidos = [[0u8; 32]; 8];
        let linhas: Vec<&str> = pcr.lines().collect();
        assert_eq!(linhas.len(), 8);
        for (i, l) in linhas.iter().enumerate() {
            for j in 0..32 {
                lidos[i][j] = u8::from_str_radix(&l[2 * j..2 * j + 2], 16).unwrap();
            }
        }
        (registro, lidos)
    }

    const QUE_MEDEM_A_IMAGEM: [&str; 5] = [
        "ovmf-depuracao",
        "ovmf-release",
        "aavmf-2024-secboot",
        "aavmf-2024-secboot-release",
        "aavmf-2025-secboot",
    ];

    // ------------------------------------------------------------------
    // Os registros reais: a estrutura vale, e a localidade é a 0.

    #[test]
    fn os_registros_reais_tem_a_estrutura_valida_e_partem_da_localidade_0() {
        for nome in QUE_MEDEM_A_IMAGEM {
            let (r, lidos) = real(nome);
            let a = avaliar_bytes(r, &lidos);
            assert_eq!(a.falhas(), &[Falha::Localidade(0)], "{nome}");
            assert_eq!(a.localidade(), None, "{nome}");
            assert_eq!(a.imagens_no_pcr4(), 1, "{nome}");
            assert!(!a.aprovada(), "{nome}");
            let r4 = a.resumo4().expect(nome);
            let r7 = a.resumo7().expect(nome);
            // A previsão sem troca é o PCR de agora.
            assert_eq!(prever_pcr4(r4, r4.imagem(), estender), lidos[4], "{nome}");
            assert_eq!(prever_pcr7(r7, &[], h, estender), Ok(lidos[7]), "{nome}");
            // As variáveis vazias de agora, declaradas de novo, dão o mesmo.
            let iguais = [
                (Variavel::Pk, &[][..]),
                (Variavel::Kek, &[][..]),
                (Variavel::Db, &[][..]),
                (Variavel::Dbx, &[][..]),
            ];
            assert_eq!(
                prever_pcr7(r7, &iguais, h, estender),
                Ok(lidos[7]),
                "{nome}"
            );
            // Um dbx novo muda o PCR 7.
            let outro = prever_pcr7(r7, &[(Variavel::Dbx, &[1, 2, 3][..])], h, estender);
            assert_ne!(outro, Ok(lidos[7]), "{nome}");
            // A falha diz o texto do desenho (§1.8).
            assert_eq!(
                format!("{}", a.falhas()[0]),
                "o PCR 0 partiu da localidade 0"
            );
        }
        // O OVMF mede o SecureBoot vazio; o AAVMF `secboot`, o byte 0.
        let (r, l) = real("ovmf-depuracao");
        assert_eq!(
            avaliar_bytes(r, &l).secure_boot(),
            EstadoDoSecureBoot::Vazio
        );
        let (r, l) = real("aavmf-2024-secboot");
        assert_eq!(
            avaliar_bytes(r, &l).secure_boot(),
            EstadoDoSecureBoot::Desligado
        );
    }

    #[test]
    fn o_aavmf_sem_secboot_nao_tem_a_imagem_no_pcr_4() {
        let (r, lidos) = real("aavmf-2024-no-secboot");
        let a = avaliar_bytes(r, &lidos);
        assert_eq!(a.falhas(), &[Falha::Localidade(0), Falha::SemImagemNoPcr4]);
        assert_eq!(a.imagens_no_pcr4(), 0);
        assert!(a.resumo4().is_none());
        assert!(a.resumo7().is_some());
        assert_eq!(
            format!("{}", a.falhas()[1]),
            "o PCR 4 nao tem a imagem do iniciador"
        );
    }

    #[test]
    fn a_previsao_cruzada_da_depuracao_para_o_release_confere_com_a_medicao() {
        let (rd, ld) = real("ovmf-depuracao");
        let (rr, lr) = real("ovmf-release");
        let d = avaliar_bytes(rd, &ld);
        let r = avaliar_bytes(rr, &lr);
        let (d4, r4) = (d.resumo4().unwrap(), r.resumo4().unwrap());
        // Dois iniciadores, dois PCR 4.
        assert_ne!(ld[4], lr[4]);
        assert_ne!(d4.imagem(), r4.imagem());
        // O registro de depuração com o Authenticode do release prevê o PCR
        // 4 medido no boot do release, e o inverso.
        assert_eq!(prever_pcr4(d4, r4.imagem(), estender), lr[4]);
        assert_eq!(prever_pcr4(r4, d4.imagem(), estender), ld[4]);
        // Os outros PCR não mudam com o iniciador.
        for p in [0, 2, 7] {
            assert_eq!(ld[p], lr[p], "PCR {p}");
        }
        // No ARM, o mesmo iniciador em dois firmwares: o mesmo PCR 4.
        let (a1, l1) = real("aavmf-2024-secboot");
        let (a2, l2) = real("aavmf-2025-secboot");
        let x = avaliar_bytes(a1, &l1);
        let y = avaliar_bytes(a2, &l2);
        assert_eq!(l1[4], l2[4]);
        assert_eq!(
            prever_pcr4(
                x.resumo4().unwrap(),
                y.resumo4().unwrap().imagem(),
                estender
            ),
            l2[4]
        );
        assert_ne!(l1[0], l2[0]);
        // E o release do ARM, de outra rodada: o registro de depuração com o
        // Authenticode do release prevê o PCR 4 medido, e o inverso.
        let (a3, l3) = real("aavmf-2024-secboot-release");
        let z = avaliar_bytes(a3, &l3);
        let (x4, z4) = (x.resumo4().unwrap(), z.resumo4().unwrap());
        assert_ne!(l1[4], l3[4]);
        assert_eq!(prever_pcr4(x4, z4.imagem(), estender), l3[4]);
        assert_eq!(prever_pcr4(z4, x4.imagem(), estender), l1[4]);
        assert_eq!(l1[7], l3[7]);
    }

    /// O `dbx` dos registros `-dbx-b`: uma `EFI_SIGNATURE_LIST` de resumos
    /// SHA-256 (`EFI_CERT_SHA256_GUID`), o dono `duke-bancada-dbx` e o
    /// SHA-256 de cada semente do cenário `dbx` da medição
    /// (`xtask/src/medicao.rs`, `DBX_DA_MEDICAO`) — montada aqui de novo,
    /// sem o `xtask`.
    fn dbx_da_medicao() -> Vec<u8> {
        let sementes: [&[u8]; 2] = [b"duke: o dbx da medicao, 1", b"duke: o dbx da medicao, 2"];
        let mut v = Vec::new();
        v.extend_from_slice(&[
            0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93,
            0x43, 0x28,
        ]);
        v.extend_from_slice(&(28u32 + 48 * 2).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&48u32.to_le_bytes());
        for semente in sementes {
            v.extend_from_slice(b"duke-bancada-dbx");
            v.extend_from_slice(&h(&[semente]));
        }
        v
    }

    /// A previsão cruzada do PCR 7 com dois registros reais de cada firmware
    /// (o desenho da I6, §3.6): o registro com o `dbx` vazio e a lista nova
    /// declarada prevê o PCR 7 medido no boot com ela, e o inverso; os
    /// outros PCR não mudam com o `dbx`. O `dbx` do registro `-b` é, byte a
    /// byte, a lista declarada, na forma da estrutura inteira. E o que a
    /// previsão não pode fazer: a forma do dado, o GUID global, e o `db` no
    /// lugar do `dbx` dariam outro PCR 7. (As autoridades que ficam como
    /// estão: `a_previsao_do_pcr_7_troca_as_variaveis_declaradas`; estes
    /// registros, no modo de configuração, não as têm.)
    #[test]
    fn a_previsao_cruzada_do_dbx_confere_com_a_medicao() {
        let dbx = dbx_da_medicao();
        for (a, b) in [("ovmf-dbx-a", "ovmf-dbx-b"), ("aavmf-dbx-a", "aavmf-dbx-b")] {
            let (ra, la) = real(a);
            let (rb, lb) = real(b);
            let (x, y) = (avaliar_bytes(ra, &la), avaliar_bytes(rb, &lb));
            assert_eq!(x.falhas(), &[Falha::Localidade(0)], "{a}");
            assert_eq!(y.falhas(), &[Falha::Localidade(0)], "{b}");
            let (xa, yb) = (x.resumo7().unwrap(), y.resumo7().unwrap());
            // O dbx muda o PCR 7, e só ele.
            assert_ne!(la[7], lb[7], "{a}");
            for p in [0, 1, 2, 3, 4, 5, 6] {
                assert_eq!(la[p], lb[p], "{a}: PCR {p}");
            }
            // O evento do dbx no registro -b: a lista declarada, a estrutura.
            let evento = ler(rb)
                .unwrap()
                .filter_map(Result::ok)
                .find(|e| {
                    e.pcr == 7
                        && e.tipo == EV_EFI_VARIABLE_DRIVER_CONFIG
                        && ler_variavel(e.dado)
                            .is_some_and(|v| v.nome_utf16 == Variavel::Dbx.nome_utf16())
                })
                .unwrap();
            assert_eq!(ler_variavel(evento.dado).unwrap().dado, &dbx[..], "{b}");
            assert!(
                yb.eventos()
                    .iter()
                    .any(|e| e.variavel == Some((Variavel::Dbx, Forma::Estrutura))),
                "{b}"
            );
            // A previsão cruzada, nos dois sentidos.
            assert_eq!(
                prever_pcr7(xa, &[(Variavel::Dbx, &dbx)], h, estender),
                Ok(lb[7]),
                "{a}"
            );
            assert_eq!(
                prever_pcr7(yb, &[(Variavel::Dbx, &[])], h, estender),
                Ok(la[7]),
                "{b}"
            );
            assert_eq!(prever_pcr7(yb, &[], h, estender), Ok(lb[7]), "{b}");
            // O que não daria o PCR 7 medido: a forma do dado no lugar da
            // estrutura; o GUID global no lugar do da base de segurança; e
            // o dbx no lugar do db.
            let mut pcr_dado = [0u8; 32];
            let mut pcr_guid = [0u8; 32];
            for e in xa.eventos() {
                let (r_dado, r_guid) = match e.variavel {
                    Some((Variavel::Dbx, _)) => {
                        let nome = Variavel::Dbx.nome_utf16();
                        let n_nome = ((nome.len() / 2) as u64).to_le_bytes();
                        let n_dado = (dbx.len() as u64).to_le_bytes();
                        (h(&[&dbx]), h(&[&GUID_GLOBAL, &n_nome, &n_dado, nome, &dbx]))
                    }
                    _ => (e.resumo, e.resumo),
                };
                pcr_dado = estender(&pcr_dado, &r_dado);
                pcr_guid = estender(&pcr_guid, &r_guid);
            }
            assert_ne!(pcr_dado, lb[7], "{a}: a forma do dado");
            assert_ne!(pcr_guid, lb[7], "{a}: o GUID global");
            assert_ne!(
                prever_pcr7(xa, &[(Variavel::Db, &dbx)], h, estender),
                Ok(lb[7]),
                "{a}: o db no lugar do dbx"
            );
        }
    }

    #[test]
    fn o_registro_real_contra_outro_tpm_nao_reproduz() {
        let (rd, _) = real("ovmf-depuracao");
        let (_, lr) = real("ovmf-release");
        let a = avaliar_bytes(rd, &lr);
        assert_eq!(a.falhas()[0], Falha::Localidade(0));
        assert!(a.falhas().contains(&Falha::NaoReproduz(4)));
        assert!(a.resumo4().is_none());
        // E o registro de um firmware contra os PCR do outro.
        let (_, l2) = real("aavmf-2025-secboot");
        let (a1, _) = real("aavmf-2024-secboot");
        let a = avaliar_bytes(a1, &l2);
        assert!(a.falhas().contains(&Falha::NaoReproduz(0)));
        assert!(!a.falhas().contains(&Falha::NaoReproduz(4)));
    }

    // ------------------------------------------------------------------
    // A localidade.

    #[test]
    fn a_partida_na_localidade_3_passa() {
        let evs = boot(Some(3), &[]);
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[]);
        assert!(a.aprovada());
        assert_eq!(a.localidade(), Some(3));
        assert_eq!(a.imagens_no_pcr4(), 1);
        assert_eq!(a.secure_boot(), EstadoDoSecureBoot::Vazio);
        assert_eq!(a.eventos() as usize, evs.len());
        let r4 = a.resumo4().unwrap();
        assert_eq!(r4.resumos().len(), 3);
        assert_eq!(r4.posicao_da_imagem(), 2);
        assert_eq!(*r4.imagem(), h(&[b"opaco", b"iniciador"]));
        assert_eq!(a.resumo7().unwrap().eventos().len(), 6);
    }

    #[test]
    fn a_partida_na_localidade_4_com_o_hcrtm_passa() {
        let a = avaliar_evs(&boot(Some(4), &[]));
        assert_eq!(a.falhas(), &[]);
        assert_eq!(a.localidade(), Some(4));
    }

    #[test]
    fn a_partida_nas_localidades_0_1_e_2_recusa() {
        for l in [0u8, 1, 2, 5, 255] {
            let a = avaliar_evs(&boot(Some(l), &[]));
            assert_eq!(a.falhas(), &[Falha::Localidade(l)], "localidade {l}");
            assert_eq!(a.localidade(), Some(l));
            assert_eq!(
                format!("{}", a.falhas()[0]),
                format!("o PCR 0 partiu da localidade {l}")
            );
            // A estrutura vale: os resumos saem, para a bancada.
            assert!(a.resumo4().is_some() && a.resumo7().is_some());
        }
        assert_eq!(
            Falha::Localidade(5).motivo(),
            "o PCR 0 partiu de uma localidade que nao e 3 nem 4"
        );
        // Sem o `StartupLocality`, a partida é a 0.
        let a = avaliar_evs(&boot(None, &[]));
        assert_eq!(a.falhas(), &[Falha::Localidade(0)]);
        assert_eq!(a.localidade(), None);
    }

    #[test]
    fn o_registro_que_mente_a_localidade_nao_reproduz_o_pcr_0() {
        // O registro diz 3; o TPM partiu da 0 (o reset pelo S3 feito pelo
        // software, CVE-2018-6622).
        let evs = boot(Some(3), &[]);
        let a = avaliar_com(&evs, 0);
        assert_eq!(a.falhas(), &[Falha::NaoReproduz(0)]);
        // O registro diz 0 (sem o evento); o TPM partiu da 3.
        let evs = boot(None, &[]);
        let a = avaliar_com(&evs, 3);
        assert_eq!(a.falhas(), &[Falha::Localidade(0), Falha::NaoReproduz(0)]);
    }

    #[test]
    fn o_startup_locality_fora_do_primeiro_lugar_recusa() {
        // Depois de um evento do PCR 1 e antes de qualquer extensão do PCR
        // 0: o leitor o aplica, o PCR 0 reproduz a partir de 3, e só a
        // posição recusa.
        let mut evs = boot(None, &[]);
        evs.insert(0, opaco(1, 0x0A, b"ACPI DATA", b"antes"));
        evs.insert(1, localidade(3));
        let a = avaliar_com(&evs, 3);
        assert_eq!(a.falhas(), &[Falha::LocalidadeForaDoLugar]);
        assert_eq!(a.localidade(), None);
        // Depois de uma extensão do PCR 0, o leitor não o aplica: a
        // reprodução também recusa, contra o TPM da 3.
        let mut evs = boot(None, &[]);
        evs.insert(3, localidade(3));
        let a = avaliar_com(&evs, 3);
        assert_eq!(
            a.falhas(),
            &[Falha::LocalidadeForaDoLugar, Falha::NaoReproduz(0)]
        );
    }

    #[test]
    fn o_startup_locality_repetido_ou_mal_formado_recusa() {
        let mut evs = boot(Some(3), &[]);
        evs.insert(1, localidade(3));
        let a = avaliar_com(&evs, 3);
        assert_eq!(
            a.falhas(),
            &[Falha::LocalidadeRepetida, Falha::LocalidadeForaDoLugar]
        );
        assert_eq!(a.localidade(), None);
        // No PCR 1: o leitor não o aplica, e a partida é a 0.
        let mut evs = boot(None, &[]);
        let mut l = localidade(3);
        l.pcr = 1;
        evs.insert(0, l);
        assert_eq!(
            avaliar_com(&evs, 0).falhas(),
            &[Falha::LocalidadeMalFormada]
        );
        // Com um byte a mais.
        let mut evs = boot(None, &[]);
        let mut l = localidade(3);
        l.dado.push(0);
        evs.insert(0, l);
        assert_eq!(
            avaliar_com(&evs, 0).falhas(),
            &[Falha::LocalidadeMalFormada]
        );
        // Sem o byte do valor.
        let mut evs = boot(None, &[]);
        evs.insert(0, no_action(0, LOCALIDADE_DE_PARTIDA));
        assert_eq!(
            avaliar_com(&evs, 0).falhas(),
            &[Falha::LocalidadeMalFormada]
        );
        // Outro EV_NO_ACTION em qualquer lugar não conta.
        let mut evs = boot(Some(3), &[]);
        evs.insert(4, no_action(0, b"SP800-155 Event\0"));
        assert_eq!(avaliar_evs(&evs).falhas(), &[]);
    }

    // ------------------------------------------------------------------
    // Os separadores.

    #[test]
    fn o_separador_ausente_em_cada_pcr_recusa() {
        for p in 0..8u32 {
            let mut evs = boot(Some(3), &[]);
            evs.remove(onde(&evs, p, EV_SEPARATOR));
            let a = avaliar_evs(&evs);
            let esperado: Vec<Falha> = match p {
                // A imagem fica sem o separador antes dela.
                4 => vec![
                    Falha::SemSeparador(4),
                    Falha::OpacoAntesDoSeparadorNoPcr4,
                    Falha::SemImagemNoPcr4,
                ],
                _ => vec![Falha::SemSeparador(p as u8)],
            };
            assert_eq!(a.falhas(), &esperado[..], "PCR {p}");
            assert_eq!(
                format!("{}", a.falhas()[0]),
                format!("o PCR {p} nao tem o separador")
            );
        }
    }

    #[test]
    fn o_separador_de_erro_em_cada_pcr_recusa() {
        for dado in [[0xFFu8; 4], [1, 0, 0, 0]] {
            for p in 0..8u32 {
                let mut evs = boot(Some(3), &[]);
                let i = onde(&evs, p, EV_SEPARATOR);
                evs[i] = conf(p, EV_SEPARATOR, &dado);
                let a = avaliar_evs(&evs);
                assert_eq!(a.falhas(), &[Falha::SeparadorDeErro(p as u8)], "PCR {p}");
                assert!(a.resumo4().is_some() == (p != 4));
                assert!(a.resumo7().is_some() == (p != 7));
            }
        }
    }

    #[test]
    fn dois_separadores_no_mesmo_pcr_recusam() {
        for p in 0..8u32 {
            let mut evs = boot(Some(3), &[]);
            let i = onde(&evs, p, EV_SEPARATOR);
            evs.insert(i + 1, separador(p));
            let a = avaliar_evs(&evs);
            assert_eq!(a.falhas(), &[Falha::SeparadoresDemais(p as u8)], "PCR {p}");
        }
    }

    #[test]
    fn o_separador_opaco_nao_e_separador() {
        // O rótulo de separador com o resumo de outra coisa.
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 3, EV_SEPARATOR);
        evs[i] = opaco(3, EV_SEPARATOR, &[0; 4], b"outro");
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::SemSeparador(3)]);
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 7, EV_SEPARATOR);
        evs[i] = opaco(7, EV_SEPARATOR, &[0; 4], b"outro");
        assert_eq!(
            avaliar_evs(&evs).falhas(),
            &[Falha::SemSeparador(7), Falha::OpacoNoPcr7]
        );
    }

    // ------------------------------------------------------------------
    // O PCR 4.

    #[test]
    fn duas_imagens_ou_nenhuma_no_pcr_4_recusam() {
        let mut evs = boot(Some(3), &[]);
        evs.push(imagem(b"um programa que encadeia o iniciador"));
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[Falha::ImagensDemaisNoPcr4]);
        assert_eq!(a.imagens_no_pcr4(), 2);
        assert!(a.resumo4().is_none());
        let mut evs = boot(Some(3), &[]);
        evs.remove(onde(&evs, 4, EV_EFI_BOOT_SERVICES_APPLICATION));
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[Falha::SemImagemNoPcr4]);
        assert_eq!(a.imagens_no_pcr4(), 0);
        assert!(a.resumo4().is_none());
    }

    #[test]
    fn o_opaco_antes_do_separador_do_pcr_4_recusa() {
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 4, EV_SEPARATOR);
        evs.insert(i, imagem(b"antes"));
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[Falha::OpacoAntesDoSeparadorNoPcr4]);
        assert_eq!(a.imagens_no_pcr4(), 1);
        assert!(a.resumo4().is_none());
    }

    #[test]
    fn o_opaco_rotulado_acao_conta_como_imagem() {
        // A ação com o resumo de outra coisa, depois do separador, junto da
        // imagem: duas imagens.
        let mut evs = boot(Some(3), &[]);
        evs.push(opaco(4, EV_EFI_ACTION, ACAO_VOLTANDO, b"outro programa"));
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::ImagensDemaisNoPcr4]);
        // Antes do separador: um opaco antes dele.
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 4, EV_EFI_ACTION);
        evs[i] = opaco(4, EV_EFI_ACTION, ACAO_CHAMANDO, b"outro programa");
        assert_eq!(
            avaliar_evs(&evs).falhas(),
            &[Falha::OpacoAntesDoSeparadorNoPcr4]
        );
        // A imagem rotulada como ação: é a única imagem, e passa — o rótulo
        // não conta, nem para recusar nem para aceitar.
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 4, EV_EFI_BOOT_SERVICES_APPLICATION);
        evs[i].tipo = EV_EFI_ACTION;
        evs[i].dado = ACAO_CHAMANDO.to_vec();
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[]);
        assert_eq!(a.imagens_no_pcr4(), 1);
    }

    #[test]
    fn o_pcr_4_aceita_a_volta_e_recusa_outro_conferido() {
        let mut evs = boot(Some(3), &[]);
        evs.push(conf(4, EV_EFI_ACTION, ACAO_VOLTANDO));
        assert_eq!(avaliar_evs(&evs).falhas(), &[]);
        for estranho in [
            conf(4, EV_EFI_ACTION, b"Outra acao"),
            conf(4, EV_S_CRTM_VERSION, b"v"),
            var(
                4,
                EV_EFI_VARIABLE_BOOT,
                &GUID_GLOBAL,
                "Boot0001",
                b"x",
                Forma::Dado,
            ),
        ] {
            let mut evs = boot(Some(3), &[]);
            evs.push(estranho);
            assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::NaoPermitidoNoPcr4]);
        }
    }

    #[test]
    fn o_pcr_4_longo_demais_recusa() {
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 4, EV_EFI_ACTION);
        for _ in 0..MAIOR_PCR4 {
            evs.insert(i, conf(4, EV_EFI_ACTION, ACAO_CHAMANDO));
        }
        let a = avaliar_evs(&evs);
        assert!(a.falhas().contains(&Falha::Pcr4Longo), "{:?}", a.falhas());
        assert!(a.resumo4().is_none());
        // No limite, passa.
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 4, EV_EFI_ACTION);
        for _ in 0..MAIOR_PCR4 - 3 {
            evs.insert(i, conf(4, EV_EFI_ACTION, ACAO_CHAMANDO));
        }
        assert_eq!(avaliar_evs(&evs).falhas(), &[]);
    }

    #[test]
    fn o_iniciador_declarado_se_confere() {
        let evs = boot(Some(3), &[]);
        let mut a = avaliar_evs(&evs);
        a.exigir_iniciador(&h(&[b"opaco", b"iniciador"]));
        assert!(a.aprovada());
        a.exigir_iniciador(&h(&[b"opaco", b"outro"]));
        assert_eq!(a.falhas(), &[Falha::IniciadorNaoDeclarado]);
        // Sem o resumo do PCR 4, nada se confere: recusa.
        let (r, l) = real("aavmf-2024-no-secboot");
        let mut a = avaliar_bytes(r, &l);
        a.exigir_iniciador(&[0; 32]);
        assert!(a.falhas().contains(&Falha::IniciadorNaoDeclarado));
    }

    // ------------------------------------------------------------------
    // O PCR 7.

    #[test]
    fn o_opaco_e_a_depuracao_no_pcr_7_recusam() {
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 7, EV_SEPARATOR);
        evs.insert(i, opaco(7, EV_EFI_ACTION, b"qualquer", b"x"));
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[Falha::OpacoNoPcr7]);
        assert!(a.resumo7().is_none());
        let mut evs = boot(Some(3), &[]);
        evs.insert(i, conf(7, EV_EFI_ACTION, ACAO_DEPURACAO));
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::ModoDeDepuracao]);
        // A depuração opaca é opaca.
        let mut evs = boot(Some(3), &[]);
        evs.insert(i, opaco(7, EV_EFI_ACTION, ACAO_DEPURACAO, b"x"));
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::OpacoNoPcr7]);
        // Outro conferido.
        let mut evs = boot(Some(3), &[]);
        evs.insert(i, conf(7, EV_EFI_ACTION, b"Outra acao"));
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::NaoPermitidoNoPcr7]);
        let mut evs = boot(Some(3), &[]);
        evs.insert(i, conf(7, EV_EFI_GPT_EVENT, b"gpt"));
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::NaoPermitidoNoPcr7]);
    }

    #[test]
    fn a_variavel_com_o_resumo_errado_e_opaca() {
        let mut evs = boot(Some(3), &[]);
        let i = onde_a_variavel(&evs, Variavel::Dbx);
        evs[i].resumo = h(&[b"outro dbx"]);
        let a = avaliar_evs(&evs);
        assert_eq!(
            a.falhas(),
            &[Falha::OpacoNoPcr7, Falha::VariavelAusente(Variavel::Dbx)]
        );
        // O `DRIVER_CONFIG` resumido só pelo dado não prende o nome: opaco.
        let mut evs = boot(Some(3), &[]);
        evs[i] = var(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            &GUID_BASE_DE_SEGURANCA,
            "dbx",
            b"bytes",
            Forma::Dado,
        );
        assert_eq!(
            avaliar_evs(&evs).falhas(),
            &[Falha::OpacoNoPcr7, Falha::VariavelAusente(Variavel::Dbx)]
        );
        // A estrutura com um tamanho que mente: opaca.
        let mut evs = boot(Some(3), &[]);
        evs[i].dado[24] = 9;
        evs[i].resumo = h(&[&evs[i].dado]);
        assert_eq!(
            avaliar_evs(&evs).falhas(),
            &[Falha::OpacoNoPcr7, Falha::VariavelAusente(Variavel::Dbx)]
        );
    }

    #[test]
    fn a_variavel_fora_da_lista_repetida_ou_ausente_recusa() {
        // O `dbt`, fora da lista.
        let mut evs = boot(Some(3), &[]);
        let i = onde(&evs, 7, EV_SEPARATOR);
        evs.insert(
            i,
            var(
                7,
                EV_EFI_VARIABLE_DRIVER_CONFIG,
                &GUID_BASE_DE_SEGURANCA,
                "dbt",
                &[],
                Forma::Estrutura,
            ),
        );
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::VariavelForaDaLista]);
        // A PK com o GUID do `db`: fora da lista, e a PK falta.
        let mut evs = boot(Some(3), &[]);
        let j = onde_a_variavel(&evs, Variavel::Pk);
        evs[j] = var(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            &GUID_BASE_DE_SEGURANCA,
            "PK",
            &[],
            Forma::Estrutura,
        );
        assert_eq!(
            avaliar_evs(&evs).falhas(),
            &[
                Falha::VariavelForaDaLista,
                Falha::VariavelAusente(Variavel::Pk)
            ]
        );
        // O db duas vezes.
        let mut evs = boot(Some(3), &[]);
        evs.insert(i, config(Variavel::Db, b"outro"));
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[Falha::VariavelRepetida(Variavel::Db)]);
        assert_eq!(format!("{}", a.falhas()[0]), "o PCR 7 repete a variavel db");
        // Cada uma ausente.
        for v in Variavel::TODAS {
            let mut evs = boot(Some(3), &[]);
            evs.retain(|e| {
                !(e.pcr == 7
                    && e.tipo == EV_EFI_VARIABLE_DRIVER_CONFIG
                    && ler_variavel(&e.dado).is_some_and(|d| d.nome_utf16 == v.nome_utf16()))
            });
            let a = avaliar_evs(&evs);
            assert_eq!(a.falhas(), &[Falha::VariavelAusente(v)], "{v:?}");
            if v == Variavel::SecureBoot {
                assert_eq!(a.secure_boot(), EstadoDoSecureBoot::Ausente);
            }
        }
    }

    #[test]
    fn as_autoridades_conferidas_passam_e_as_opacas_nao() {
        let mut evs = boot(Some(3), &[]);
        let autoridade = var(
            7,
            EV_EFI_VARIABLE_AUTHORITY,
            &GUID_BASE_DE_SEGURANCA,
            "db",
            b"EFI_SIGNATURE_DATA de um certificado",
            Forma::Estrutura,
        );
        evs.push(autoridade.clone());
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[]);
        let r7 = a.resumo7().unwrap();
        assert_eq!(r7.eventos().last().unwrap().variavel, None);
        let mut evs = boot(Some(3), &[]);
        let mut opaca = autoridade;
        opaca.resumo = h(&[b"outra"]);
        evs.push(opaca);
        assert_eq!(avaliar_evs(&evs).falhas(), &[Falha::OpacoNoPcr7]);
    }

    #[test]
    fn o_estado_do_secure_boot_so_se_relata() {
        for (dado, estado) in [
            (&[][..], EstadoDoSecureBoot::Vazio),
            (&[0][..], EstadoDoSecureBoot::Desligado),
            (&[1][..], EstadoDoSecureBoot::Ligado),
            (&[2][..], EstadoDoSecureBoot::Outro),
            (&[1, 0][..], EstadoDoSecureBoot::Outro),
        ] {
            let mut evs = boot(Some(3), &[]);
            let i = onde_a_variavel(&evs, Variavel::SecureBoot);
            evs[i] = config(Variavel::SecureBoot, dado);
            let a = avaliar_evs(&evs);
            assert_eq!(a.secure_boot(), estado);
            assert_eq!(a.falhas(), &[], "{estado:?}");
        }
    }

    #[test]
    fn o_pcr_7_longo_demais_recusa() {
        let mut evs = boot(Some(3), &[]);
        let autoridade = var(
            7,
            EV_EFI_VARIABLE_AUTHORITY,
            &GUID_BASE_DE_SEGURANCA,
            "db",
            b"cert",
            Forma::Estrutura,
        );
        for _ in 0..MAIOR_PCR7 - 6 {
            evs.push(autoridade.clone());
        }
        assert_eq!(avaliar_evs(&evs).falhas(), &[]);
        evs.push(autoridade);
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[Falha::Pcr7Longo]);
        assert!(a.resumo7().is_none());
    }

    // ------------------------------------------------------------------
    // O banco, as formas, a leitura.

    #[test]
    fn o_banco_alocado_e_nao_estendido_nao_reproduz() {
        let evs = boot(Some(3), &[]);
        let mut iniciais = [[0u8; 32]; 8];
        iniciais[0][31] = 3;
        let a = avaliar_bytes(&em_bytes(&evs), &iniciais);
        let esperado: Vec<Falha> = (0..8).map(Falha::NaoReproduz).collect();
        assert_eq!(a.falhas(), &esperado[..]);
        assert!(a.resumo4().is_none() && a.resumo7().is_none());
        assert_eq!(
            format!("{}", a.falhas()[5]),
            "o registro nao reproduz o PCR 5"
        );
    }

    #[test]
    fn as_duas_formas_do_variable_boot_se_conferem() {
        let mut resumir = h;
        for (forma, esperada) in [
            (Forma::Dado, Forma::Dado),
            (Forma::Estrutura, Forma::Estrutura),
        ] {
            let ev = var(
                1,
                EV_EFI_VARIABLE_BOOT,
                &GUID_GLOBAL,
                "Boot0001",
                b"o dado da variavel",
                forma,
            );
            let e = Evento {
                deslocamento: 0,
                pcr: ev.pcr,
                tipo: ev.tipo,
                sha256: Some(&ev.resumo),
                dado: &ev.dado,
            };
            match classificar(&e, &mut resumir) {
                Classe::Variavel(v, f) => {
                    assert_eq!(f, esperada);
                    assert_eq!(v.dado, b"o dado da variavel");
                    assert_eq!(v.guid, &GUID_GLOBAL);
                }
                outra => panic!("{outra:?}"),
            }
            // O resumo por partes é o da estrutura montada.
            if forma == Forma::Estrutura {
                assert_eq!(
                    resumo_da_variavel(Variavel::Pk, b"abc", Forma::Estrutura, &mut resumir),
                    h(&[&estrutura(&GUID_GLOBAL, "PK", b"abc")])
                );
            }
        }
        // Nenhuma das duas: opaca.
        let mut ev = var(
            1,
            EV_EFI_VARIABLE_BOOT,
            &GUID_GLOBAL,
            "Boot0001",
            b"d",
            Forma::Dado,
        );
        ev.resumo = h(&[b"outro"]);
        let e = Evento {
            deslocamento: 0,
            pcr: 1,
            tipo: ev.tipo,
            sha256: Some(&ev.resumo),
            dado: &ev.dado,
        };
        assert_eq!(classificar(&e, &mut resumir), Classe::Opaco);
        // O DRIVER_CONFIG só na estrutura.
        let ev = var(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            &GUID_GLOBAL,
            "PK",
            b"d",
            Forma::Dado,
        );
        let e = Evento {
            deslocamento: 0,
            pcr: 7,
            tipo: ev.tipo,
            sha256: Some(&ev.resumo),
            dado: &ev.dado,
        };
        assert_eq!(classificar(&e, &mut resumir), Classe::Opaco);
        // As duas formas no PCR 1 de um boot passam.
        let mut evs = boot(Some(3), &[]);
        evs.push(var(
            1,
            EV_EFI_VARIABLE_BOOT,
            &GUID_GLOBAL,
            "Boot0002",
            b"x",
            Forma::Estrutura,
        ));
        assert_eq!(avaliar_evs(&evs).falhas(), &[]);
        // E os registros reais: o `BootOrder` e os `Boot####` do EDK II
        // estão na forma do dado.
        let (r, _) = real("ovmf-depuracao");
        let mut formas = Vec::new();
        for e in ler(r).unwrap() {
            let e = e.unwrap();
            if e.tipo == EV_EFI_VARIABLE_BOOT
                && let Classe::Variavel(_, f) = classificar(&e, &mut resumir)
            {
                formas.push(f);
            }
        }
        assert_eq!(formas, vec![Forma::Dado; 4]);
    }

    #[test]
    fn a_classificacao_pelo_resumo() {
        let mut resumir = h;
        let casos: Vec<(Ev, Classe<'static>)> = vec![
            (separador(0), Classe::Separador),
            (conf(0, EV_SEPARATOR, &[0xFF; 4]), Classe::SeparadorDeErro),
            (opaco(0, EV_SEPARATOR, &[0; 4], b"x"), Classe::Opaco),
            (conf(0, EV_EFI_ACTION, b"texto"), Classe::Acao(b"texto")),
            (opaco(0, EV_EFI_ACTION, b"texto", b"x"), Classe::Opaco),
            (conf(0, EV_S_CRTM_VERSION, b"v"), Classe::Conferido),
            (conf(5, EV_EFI_GPT_EVENT, b"gpt"), Classe::Conferido),
            (opaco(5, EV_EFI_GPT_EVENT, b"gpt", b"x"), Classe::Opaco),
            (
                conf(4, EV_EFI_BOOT_SERVICES_APPLICATION, b"img"),
                Classe::Opaco,
            ),
            (conf(0, 0x8000_0008, b"blob"), Classe::Opaco),
            (
                conf(7, EV_EFI_VARIABLE_DRIVER_CONFIG, b"curto"),
                Classe::Opaco,
            ),
        ];
        for (ev, esperada) in casos {
            let e = Evento {
                deslocamento: 0,
                pcr: ev.pcr,
                tipo: ev.tipo,
                sha256: Some(&ev.resumo),
                dado: &ev.dado,
            };
            assert_eq!(classificar(&e, &mut resumir), esperada, "{ev:?}");
        }
        // Sem o SHA-256: opaco.
        let e = Evento {
            deslocamento: 0,
            pcr: 0,
            tipo: EV_SEPARATOR,
            sha256: None,
            dado: &[0; 4],
        };
        assert_eq!(classificar(&e, &mut resumir), Classe::Opaco);
    }

    #[test]
    fn ler_variavel_recusa_o_tamanho_que_mente() {
        let boa = estrutura(&GUID_GLOBAL, "PK", b"abc");
        let v = ler_variavel(&boa).unwrap();
        assert_eq!(v.nome_utf16, Variavel::Pk.nome_utf16());
        assert_eq!(v.dado, b"abc");
        for corte in 0..boa.len() {
            assert!(ler_variavel(&boa[..corte]).is_none(), "corte {corte}");
        }
        let mut mais = boa.clone();
        mais.push(0);
        assert!(ler_variavel(&mais).is_none());
        for (em, valor) in [
            (16, u64::MAX),
            (24, u64::MAX),
            (16, u64::MAX / 2 + 1),
            (24, 1 << 40),
        ] {
            let mut m = boa.clone();
            m[em..em + 8].copy_from_slice(&valor.to_le_bytes());
            assert!(ler_variavel(&m).is_none(), "{em} {valor}");
        }
    }

    #[test]
    fn o_registro_ilegivel_da_so_a_falha_do_leitor() {
        // Um evento medido sem o SHA-256: o `reproduzir` recusa no meio.
        let mut r = em_bytes(&boot(Some(3), &[]));
        let corte = r.len() - 3;
        r.truncate(corte);
        let a = avaliar_bytes(&r, &tpm(&boot(Some(3), &[]), 3));
        assert_eq!(a.falhas().len(), 1);
        assert!(matches!(
            a.falhas()[0],
            Falha::Ilegivel(Erro::Truncado { .. })
        ));
        assert!(a.resumo4().is_none() && a.resumo7().is_none());
        assert_eq!(a.falhas()[0].pcr(), None);
        // O registro vazio de eventos: nada é medido.
        let a = avaliar_bytes(&primeiro(), &[[0; 32]; 8]);
        assert!(a.falhas().contains(&Falha::Localidade(0)));
        assert!(a.falhas().contains(&Falha::SemImagemNoPcr4));
        assert_eq!(a.eventos(), 0);
    }

    #[test]
    fn a_juncao_dos_finais_entra_na_avaliacao() {
        // O registro copiado, e os eventos do `ExitBootServices` que só a
        // tabela viva tem — a cadeia que o kernel passa.
        let evs = boot(Some(3), &[]);
        let r = em_bytes(&evs);
        let ebs = conf(5, EV_EFI_ACTION, b"Exit Boot Services Returned");
        let tabela = |eventos: &[&Ev]| {
            let mut t = 1u64.to_le_bytes().to_vec();
            t.extend_from_slice(&(eventos.len() as u64).to_le_bytes());
            for e in eventos {
                t.extend(evento_em_bytes(e));
            }
            t
        };
        let copia = tabela(&[]);
        let viva = tabela(&[&ebs]);
        let mut todos = evs.clone();
        todos.push(ebs.clone());
        let lidos = tpm(&todos, 3);
        let leitura = ler(&r).unwrap();
        let spec = *leitura.spec();
        let a = avaliar(
            leitura.chain(juntar(&copia, &viva, &spec).unwrap()),
            &lidos,
            h,
            estender,
        );
        assert_eq!(a.falhas(), &[]);
        // Sem a junção, o PCR 5 não fecha.
        let a = avaliar(ler(&r).unwrap(), &lidos, h, estender);
        assert_eq!(a.falhas(), &[Falha::NaoReproduz(5)]);
    }

    // ------------------------------------------------------------------
    // A previsão.

    #[test]
    fn a_previsao_do_pcr_4_troca_so_a_imagem() {
        let evs = boot(Some(3), &[]);
        let a = avaliar_evs(&evs);
        let r4 = a.resumo4().unwrap();
        let mut outro = evs.clone();
        let i = onde(&outro, 4, EV_EFI_BOOT_SERVICES_APPLICATION);
        outro[i] = imagem(b"o iniciador novo");
        assert_eq!(
            prever_pcr4(r4, &h(&[b"opaco", b"o iniciador novo"]), estender),
            tpm(&outro, 3)[4]
        );
        // Com a volta depois da imagem, a posição é a da imagem.
        let mut evs = boot(Some(3), &[]);
        evs.push(conf(4, EV_EFI_ACTION, ACAO_VOLTANDO));
        let a = avaliar_evs(&evs);
        let r4 = a.resumo4().unwrap();
        assert_eq!(r4.posicao_da_imagem(), 2);
        let mut outro = evs.clone();
        let i = onde(&outro, 4, EV_EFI_BOOT_SERVICES_APPLICATION);
        outro[i] = imagem(b"novo");
        assert_eq!(
            prever_pcr4(r4, &h(&[b"opaco", b"novo"]), estender),
            tpm(&outro, 3)[4]
        );
    }

    #[test]
    fn a_previsao_do_pcr_7_troca_as_variaveis_declaradas() {
        let evs = boot(Some(3), b"o dbx de agora");
        let a = avaliar_evs(&evs);
        assert_eq!(a.falhas(), &[]);
        let r7 = a.resumo7().unwrap();
        // O dbx novo.
        let novo = boot(Some(3), b"o dbx novo, maior");
        assert_eq!(
            prever_pcr7(r7, &[(Variavel::Dbx, b"o dbx novo, maior")], h, estender),
            Ok(tpm(&novo, 3)[7])
        );
        // O db e o dbx juntos, em qualquer ordem.
        let mut ambos = boot(Some(3), b"dbx2");
        let i = onde_a_variavel(&ambos, Variavel::Db);
        ambos[i] = config(Variavel::Db, b"db2");
        assert_eq!(
            prever_pcr7(
                r7,
                &[(Variavel::Dbx, b"dbx2"), (Variavel::Db, b"db2")],
                h,
                estender
            ),
            Ok(tpm(&ambos, 3)[7])
        );
        // A autoridade fica como está.
        let mut com_autoridade = boot(Some(3), b"o dbx de agora");
        let autoridade = var(
            7,
            EV_EFI_VARIABLE_AUTHORITY,
            &GUID_BASE_DE_SEGURANCA,
            "db",
            b"cert",
            Forma::Estrutura,
        );
        com_autoridade.push(autoridade.clone());
        let a = avaliar_evs(&com_autoridade);
        let mut previsto = boot(Some(3), b"dbx3");
        previsto.push(autoridade);
        assert_eq!(
            prever_pcr7(
                a.resumo7().unwrap(),
                &[(Variavel::Dbx, b"dbx3")],
                h,
                estender
            ),
            Ok(tpm(&previsto, 3)[7])
        );
    }

    #[test]
    fn a_previsao_do_pcr_7_usa_a_forma_do_evento() {
        // Um resumo de PCR 7 com o dbx na forma do dado (o kernel o monta só
        // de um registro conferido; aqui, à mão, para a conta da forma).
        let evs = boot(Some(3), b"x");
        let a = avaliar_evs(&evs);
        let mut r7 = *a.resumo7().unwrap();
        let i = r7
            .eventos()
            .iter()
            .position(|e| matches!(e.variavel, Some((Variavel::Dbx, _))))
            .unwrap();
        r7.eventos[i].variavel = Some((Variavel::Dbx, Forma::Dado));
        r7.eventos[i].resumo = h(&[b"x"]);
        let mut na_forma_do_dado = boot(Some(3), b"y");
        let j = onde_a_variavel(&na_forma_do_dado, Variavel::Dbx);
        na_forma_do_dado[j].resumo = h(&[b"y"]);
        assert_eq!(
            prever_pcr7(&r7, &[(Variavel::Dbx, b"y")], h, estender),
            Ok(tpm(&na_forma_do_dado, 3)[7])
        );
    }

    #[test]
    fn a_previsao_do_pcr_7_recusa_o_secure_boot_a_repetida_e_a_sem_evento() {
        let a = avaliar_evs(&boot(Some(3), &[]));
        let r7 = a.resumo7().unwrap();
        assert_eq!(
            prever_pcr7(r7, &[(Variavel::SecureBoot, &[1])], h, estender),
            Err(ErroDaPrevisao::SecureBoot)
        );
        assert_eq!(
            prever_pcr7(
                r7,
                &[(Variavel::Db, b"a"), (Variavel::Db, b"b")],
                h,
                estender
            ),
            Err(ErroDaPrevisao::Repetida(Variavel::Db))
        );
        // Um resumo sem o evento do dbx.
        let mut sem_dbx = *r7;
        let i = sem_dbx
            .eventos()
            .iter()
            .position(|e| matches!(e.variavel, Some((Variavel::Dbx, _))))
            .unwrap();
        sem_dbx.eventos[i].variavel = None;
        assert_eq!(
            prever_pcr7(&sem_dbx, &[(Variavel::Dbx, b"a")], h, estender),
            Err(ErroDaPrevisao::SemEvento(Variavel::Dbx))
        );
        for e in [
            ErroDaPrevisao::SecureBoot,
            ErroDaPrevisao::Repetida(Variavel::Db),
            ErroDaPrevisao::SemEvento(Variavel::Dbx),
        ] {
            assert!(e.motivo().is_ascii());
        }
    }

    // ------------------------------------------------------------------
    // Os textos e a lista.

    #[test]
    fn os_textos_sao_ascii_e_a_lista_nao_repete_nem_estoura() {
        let todas = [
            Falha::Ilegivel(Erro::Vazio),
            Falha::NaoReproduz(1),
            Falha::Localidade(0),
            Falha::Localidade(9),
            Falha::LocalidadeForaDoLugar,
            Falha::LocalidadeRepetida,
            Falha::LocalidadeMalFormada,
            Falha::SemSeparador(2),
            Falha::SeparadorDeErro(3),
            Falha::SeparadoresDemais(4),
            Falha::OpacoAntesDoSeparadorNoPcr4,
            Falha::SemImagemNoPcr4,
            Falha::ImagensDemaisNoPcr4,
            Falha::NaoPermitidoNoPcr4,
            Falha::Pcr4Longo,
            Falha::OpacoNoPcr7,
            Falha::ModoDeDepuracao,
            Falha::VariavelForaDaLista,
            Falha::VariavelRepetida(Variavel::Kek),
            Falha::VariavelAusente(Variavel::SecureBoot),
            Falha::NaoPermitidoNoPcr7,
            Falha::Pcr7Longo,
            Falha::IniciadorNaoDeclarado,
        ];
        let mut codigos = Vec::new();
        for f in todas {
            let s: String = format!("{f}");
            assert!(
                s.is_ascii() && f.motivo().is_ascii() && !s.is_empty(),
                "{f:?}"
            );
            // A forma curta: ASCII, sem o separador da lista, curta, e uma
            // por falha.
            let c = format!("{}", f.codigo());
            assert!(
                c.is_ascii() && !c.contains(';') && c.contains('=') && c.len() <= 24,
                "{f:?}: {c}"
            );
            assert!(!codigos.contains(&c), "{c}");
            codigos.push(c);
        }
        assert_eq!(format!("{}", Falha::Localidade(0).codigo()), "loc=0");
        assert_eq!(
            format!("{}", Falha::SemSeparador(3).codigo()),
            "pcr3=sem separador"
        );
        let mut a = Avaliacao::nova();
        a.falhar(Falha::Pcr4Longo);
        a.falhar(Falha::Pcr4Longo);
        assert_eq!(a.falhas(), &[Falha::Pcr4Longo]);
        for p in 0..=255u8 {
            a.falhar(Falha::NaoReproduz(p));
        }
        assert_eq!(a.falhas().len(), MAIOR_NUMERO_DE_FALHAS);
        assert!(a.transbordou() && !a.aprovada());
    }

    // ------------------------------------------------------------------
    // Sem pânico.

    /// Nenhum registro estragado ao acaso faz a avaliação entrar em pânico:
    /// 20 000 registros, reais e sintéticos, com bytes trocados e cortes, e
    /// a previsão sobre o que sobrar dela.
    #[test]
    fn vinte_mil_registros_estragados_nao_fazem_a_avaliacao_entrar_em_panico() {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut sorteio = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let (real_x86, lidos_x86) = real("ovmf-depuracao");
        let (real_arm, lidos_arm) = real("aavmf-2025-secboot");
        let sintetico = boot(Some(3), b"dbx");
        let bases: [(Vec<u8>, [[u8; 32]; 8]); 3] = [
            (real_x86.to_vec(), lidos_x86),
            (real_arm.to_vec(), lidos_arm),
            (em_bytes(&sintetico), tpm(&sintetico, 3)),
        ];
        let mut aprovadas = 0u32;
        let mut com_resumo = 0u32;
        for i in 0..20_000usize {
            let (base, lidos) = &bases[i % bases.len()];
            let mut r = base.clone();
            for _ in 0..(sorteio() % 6 + 1) {
                let j = (sorteio() as usize) % r.len();
                r[j] = sorteio() as u8;
            }
            let corte = if sorteio() % 4 == 0 {
                (sorteio() as usize) % (r.len() + 1)
            } else {
                r.len()
            };
            let a = avaliar_bytes(&r[..corte], lidos);
            if a.aprovada() {
                aprovadas += 1;
            }
            if let Some(r4) = a.resumo4() {
                com_resumo += 1;
                let _ = prever_pcr4(r4, &[0xAB; 32], estender);
            }
            if let Some(r7) = a.resumo7() {
                let _ = prever_pcr7(r7, &[(Variavel::Dbx, &r[..corte.min(40)])], h, estender);
            }
            for f in a.falhas() {
                let _ = format!("{f}");
            }
        }
        // Nenhum registro real estragado passa: eles partem da localidade 0.
        assert!(aprovadas < 20_000);
        assert!(
            com_resumo > 0,
            "algum registro estragado so nos dados ainda reproduz"
        );
    }
}
