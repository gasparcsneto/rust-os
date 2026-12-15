//! A bancada da atualização A/B — ver `docs/ATUALIZACAO.md`.
//!
//! # A máquina
//!
//! A de produção da bancada de persistência — o mesmo disco de testes, o
//! mesmo TPM entre os boots, o corte de energia com `SIGKILL` —, mas
//! sempre pelo firmware, nas duas arquiteturas: o OVMF no x86, o AAVMF no
//! ARM, o iniciador da ESP, o controle de boot, o slot. É o caminho que a
//! atualização muda, e um kernel posto pelo `-kernel` não passa por ele.
//!
//! # As imagens
//!
//! O kernel é o do slot A — o que `cargo xtask build` pôs lá —, em
//! manifestos diferentes:
//!
//! - a versão nova, `bancada-2`, de geração 2, com um pacote de um arquivo
//!   só, `/versao/marca`: a máquina que bootou a nova o lê, a que bootou a
//!   velha não;
//! - a mesma assinada por uma chave que o registro da máquina não tem;
//! - uma de geração 1, que não sobe acima do piso;
//! - uma cujo kernel não é ELF, publicada e assinada assim — a instalação
//!   a aceita, e é o iniciador que a recusa no boot.
//!
//! # As quedas
//!
//! Os cenários de queda rodam sobre o kernel com a feature `quedas` — ver
//! `kernel/src/quedas.rs` —, no slot A e nas imagens: o plano no fim da
//! partição de estado diz onde a energia cai, e a bancada corta.

use std::path::PathBuf;
use std::time::Instant;

use atualizacao::Slot;
use atualizacao::cabecalho::{self, KERNEL_EM};
use atualizacao::controle::{Controle, Falha, TENTATIVAS};
use protocolo::json::Json;

use super::disco_hostil::{Corte, DiscoHostil, Faixa, Sentido};
use super::partes;
use super::persistencia::{self as p, Ligada};
use super::{
    AgenteNaPorta, Ambiente, Arquitetura, Artefato, Duration, ExitCode, Path, build_com, chaves,
    disco, disco_de_testes, producao, slots, zerar_o_estado,
};

/// A versão nova da bancada, e a geração dela.
const VERSAO_NOVA: &str = "bancada-2";
const GERACAO_NOVA: u64 = 2;

/// O arquivo do pacote da versão nova — montado em `/versao`, por cima de
/// uma raiz que não tem nada ali.
const MARCA: &str = "versao/marca";

/// A porta do agente `sistema` da bancada: o que escreve no slot inativo.
const PORTA_DO_SISTEMA: u8 = 4;

/// A porta de um agente `operador`: sem `system.update`.
const PORTA_DO_OPERADOR: u8 = 1;

/// Os pontos de queda da atualização, com os números de
/// `kernel/src/quedas.rs`; os do journal são os da bancada de
/// persistência.
mod ponto {
    pub use super::p::ponto::{
        ANTES_DA_ESCRITA, DEPOIS_DA_DESCARGA, DEPOIS_DA_ESCRITA, DEPOIS_DO_CONTADOR,
    };
    pub const CONTROLE_GRAVADO: u8 = 24;
    pub const ANTES_DA_CONFIRMACAO: u8 = 25;
    pub const NO_MEIO_DA_ENCENACAO: u8 = 26;
}

/// A bandeira 5 do plano: no ponto da confirmação, o pânico em vez de
/// congelar.
const PANICO_NA_CONFIRMACAO: u8 = 32;

/// A bandeira 6 do plano: com a 5, um núcleo secundário com a trava dos
/// dormentes na mão quando a parada o pega — a NMI no x86; no ARM,
/// mascarado, ele não ouve a SGI —, ver `kernel/src/quedas.rs`,
/// `armar_o_segurador`.
const SEGURAR_OS_DORMENTES: u8 = 64;

/// A bandeira 7 do plano: com a 6, a trava das tabelas de páginas no lugar
/// da dos dormentes — a que o reinício do x86 toma, pela ACPI.
const A_TRAVA_DA_PAGINACAO: u8 = 128;

/// Os tipos de registro do journal que as quedas contam.
const OPERACAO: u16 = diario::estado::tipo::OPERACAO;
const ATUALIZACAO: u16 = diario::estado::tipo::ATUALIZACAO;

/// O teto da espera por um boot que atende: a atualização atravessa
/// vários — três tentativas que entram em pânico, e a volta — antes de um
/// atender, e o ARM, emulado, demora mais em cada um.
///
/// É o teto, e não a espera: a bancada espera pelo andamento da máquina, e
/// desiste antes dele quando ela fica
/// [`super::persistencia::JANELA_SEM_ANDAR`] sem andar —
/// ver [`Ligada::subir_esperando`]. Na CI 413, o firmware parado depois do
/// reinício só reprovou nos 300 segundos.
fn espera(arch: Arquitetura) -> Duration {
    match arch {
        Arquitetura::X86_64 => Duration::from_secs(300),
        Arquitetura::Aarch64 => Duration::from_secs(900),
    }
}

/// As imagens dos slots que a bancada escreve.
struct Imagens {
    nova: slots::Imagem,
    estranha: slots::Imagem,
    velha: slots::Imagem,
    quebrada: slots::Imagem,
    /// A nova, num manifesto que lê só um formato de estado que a máquina
    /// não grava.
    outro_formato: slots::Imagem,
    /// A nova, num manifesto da outra arquitetura.
    outra_arquitetura: slots::Imagem,
}

fn imagem(
    arch: Arquitetura,
    kernel: &[u8],
    pacote: &[u8],
    versao: &str,
    geracao: u64,
    privada: &[u8; 32],
) -> Result<slots::Imagem, String> {
    imagem_de_formato(
        arch,
        kernel,
        pacote,
        versao,
        geracao,
        privada,
        slots::FORMATO_DO_ESTADO,
    )
}

fn imagem_de_formato(
    arch: Arquitetura,
    kernel: &[u8],
    pacote: &[u8],
    versao: &str,
    geracao: u64,
    privada: &[u8; 32],
    formato: u32,
) -> Result<slots::Imagem, String> {
    slots::imagem(
        &slots::Pedido {
            arch,
            kernel,
            pacote,
            versao,
            geracao,
            estado: (formato, formato),
        },
        privada,
    )
}

/// As imagens, do kernel que está no slot A do disco de testes.
fn imagens(arch: Arquitetura) -> Result<Imagens, String> {
    let disco = disco_de_testes()?;
    let kernel = slots::kernel_da_imagem(&slots::imagem_do_slot(&disco, Slot::A)?)?;
    let c = chaves::Chaves::garantir()?;
    let pacote = atualizacao::pacote::montar(&[(MARCA, VERSAO_NOVA.as_bytes())])
        .map_err(|m| format!("o pacote da versao nova: {m}"))?;
    let vazio = slots::pacote_vazio();
    let quebrado = b"um kernel que nao e ELF, publicado e assinado assim por engano\n".repeat(1024);
    Ok(Imagens {
        nova: imagem(
            arch,
            &kernel,
            &pacote,
            VERSAO_NOVA,
            GERACAO_NOVA,
            &c.atualizacao,
        )?,
        estranha: imagem(
            arch,
            &kernel,
            &pacote,
            "bancada-de-fora",
            GERACAO_NOVA,
            &c.atualizacao_estranha,
        )?,
        velha: imagem(arch, &kernel, &vazio, "bancada-velha", 1, &c.atualizacao)?,
        quebrada: imagem(
            arch,
            &quebrado,
            &vazio,
            "bancada-quebrada",
            3,
            &c.atualizacao,
        )?,
        outro_formato: imagem_de_formato(
            arch,
            &kernel,
            &pacote,
            "bancada-outro-formato",
            GERACAO_NOVA,
            &c.atualizacao,
            slots::FORMATO_DO_ESTADO + 1,
        )?,
        outra_arquitetura: imagem(
            match arch {
                Arquitetura::X86_64 => Arquitetura::Aarch64,
                Arquitetura::Aarch64 => Arquitetura::X86_64,
            },
            &kernel,
            &pacote,
            "bancada-outra-arquitetura",
            GERACAO_NOVA,
            &c.atualizacao,
        )?,
    })
}

/// O que cada cenário recebe.
struct Bancada {
    arch: Arquitetura,
    /// O disco de testes, pelo firmware.
    firmware: Artefato,
    /// O kernel do ARM pelo `-kernel`, fora de um slot; `None` no x86.
    sem_slot: Option<Artefato>,
    imagens: Imagens,
}

impl Bancada {
    fn disco(&self) -> Result<PathBuf, String> {
        disco_de_testes()
    }

    /// Liga a máquina pelo firmware, com o TPM.
    fn subir(&self) -> Result<Ligada, String> {
        self.subir_com(Ambiente::ligar(self.arch, None)?)
    }

    fn subir_com(&self, ambiente: Ambiente) -> Result<Ligada, String> {
        Ligada::subir_esperando(self.arch, &self.firmware, ambiente, espera(self.arch))
    }
}

/// Um cenário: um nome que se lê como afirmação, e a função que a confere.
struct Cenario {
    nome: &'static str,
    rodar: fn(&Bancada) -> Result<String, String>,
}

/// Os cenários sobre o kernel de produção, na ordem em que rodam. Cada um
/// começa com o estado zerado: o journal, o TPM, o armazém, o slot A como
/// o build o deixou, o B vazio e o controle apontando para o A.
const CENARIOS: &[Cenario] = &[
    Cenario {
        nome: "o primeiro boot pelo firmware: o slot A conferido, a linha de base no journal, e o controle igual a ela",
        rodar: o_primeiro_boot,
    },
    Cenario {
        nome: "a versao nova escrita, instalada por quorum, tentada e confirmada; a identidade, as credenciais, a senha trocada, o armazem e a auditoria continuam",
        rodar: a_atualizacao_inteira,
    },
    Cenario {
        nome: "a versao velha nao volta: o controle forjado para ela e a velha reescrita e armada sao recusados, e a maquina volta para a nova",
        rodar: a_versao_velha_nao_volta,
    },
    Cenario {
        nome: "a versao nova que o iniciador nao carrega - o kernel estragado depois da instalacao, ou que nao e ELF - volta para a velha no mesmo boot",
        rodar: a_versao_nova_que_nao_carrega,
    },
    Cenario {
        nome: "a instalacao recusa a chave de fora, a geracao que nao sobe, o formato de estado e a arquitetura incompativeis, o manifesto trocado, a assinatura adulterada, o slot estragado, o quorum incompleto e quem nao tem a permissao; nada muda",
        rodar: as_recusas_da_instalacao,
    },
    Cenario {
        nome: "a versao cancelada nao boota, nem com o controle armado de novo a mao",
        rodar: a_versao_cancelada_nao_boota,
    },
    Cenario {
        nome: "as duas copias do controle estragadas: o iniciador sintetiza pelos slots, e o kernel regrava o controle pelo journal",
        rodar: as_duas_copias_estragadas,
    },
    Cenario {
        nome: "sem o TPM, ou com outro, a tentativa nao se confirma e volta; com o TPM de volta, a velha desfaz pelo journal",
        rodar: sem_o_tpm_na_tentativa,
    },
    Cenario {
        nome: "o disco que falha no slot inativo: a escrita e a instalacao sem o disco nao armam nada, a carga sem ele volta para a velha, e com o disco de volta a versao nova se instala",
        rodar: o_disco_que_falha,
    },
    Cenario {
        nome: "duas instalacoes ao mesmo tempo armam uma so, e a escrita que disputa o slot com a instalacao nao o troca depois de armado",
        rodar: a_concorrencia,
    },
    Cenario {
        nome: "a imagem de producao se atualiza pelo operador: publicada, escrita pelo agente dele, instalada pelo quorum dele, com a identidade nascida no primeiro boot",
        rodar: a_producao_se_atualiza,
    },
    Cenario {
        nome: "o kernel fora de um slot nao tem autoridade quando o journal ja tem a atualizacao",
        rodar: o_kernel_fora_de_um_slot,
    },
    Cenario {
        nome: "a configuracao nova pelo quorum na imagem de producao: a politica de exemplo encenada, o encenado trocado recusado, a raiz escrita pela ferramenta, o boot sob a C_c abre, a confirmacao, e a raiz de antes nao abre mais",
        rodar: a_configuracao_nova_pelo_quorum,
    },
    Cenario {
        nome: "a atualizacao conjunta pelo quorum: a versao e a configuracao num pedido so, com os quatro pares; os quatro boots (M_a|M_c) x (C_a|C_c) abrem; a versao confirmada e depois a configuracao, e so a final abre; o configure que tira a chave de M_a recusado",
        rodar: a_atualizacao_conjunta,
    },
    Cenario {
        nome: "a troca do iniciador prevista (C-3 (p) do PCR 4): o configure com o plataforma/iniciador novo, o .efi novo e a raiz nova abrem; a volta antes de confirmar abre; a confirmacao; depois dela o iniciador de antes nao abre",
        rodar: a_troca_do_iniciador_prevista,
    },
    Cenario {
        nome: "a troca do iniciador a meio caminho: a raiz nova sem a ESP e a ESP nova sem a raiz nao abrem; o iniciador nao aprovado nao abre nada; o de antes abre",
        rodar: a_troca_do_iniciador_a_meio_caminho,
    },
    Cenario {
        nome: "a troca do iniciador cancelada: o iniciador aprovado e a raiz nova nao abrem mais, e o de antes abre",
        rodar: a_troca_do_iniciador_cancelada,
    },
    Cenario {
        nome: "a troca do iniciador cancelada num boot sob ela (A4 (c)): depois, a raiz de antes com o iniciador novo nao abre, nem a raiz e o iniciador novos; a raiz e o iniciador de antes abrem",
        rodar: a_troca_do_iniciador_cancelada_sob_ela,
    },
    Cenario {
        nome: "a troca do iniciador com um Driver#### antes (so no x86): o PCR 2 muda e nada abre; sem ele, a troca prevista abre",
        rodar: a_troca_do_iniciador_com_um_driver_antes,
    },
    Cenario {
        nome: "o dbx previsto (C-3 (p) do PCR 7): o configure com o plataforma/variaveis/dbx novo; a raiz e as variaveis novas abrem; a volta antes de confirmar abre; a confirmacao; depois dela as variaveis de antes nao abrem",
        rodar: o_dbx_previsto,
    },
    Cenario {
        nome: "o dbx trocado sem o configure nao abre nada, e o de antes abre; ligar o SecureBoot, a variavel desconhecida e o arquivo estranho recusados no configure; a meio caminho nada abre",
        rodar: o_dbx_sem_o_configure_e_as_recusas,
    },
    Cenario {
        nome: "o dbx cancelado num boot sob ele (A4 (c), C-CANCEL7): recusa sem escrever nada; sob a C_a, com as variaveis de antes, passa; depois, a raiz e as variaveis novas nao abrem, e as de antes abrem",
        rodar: o_dbx_cancelado_sob_ele,
    },
    Cenario {
        nome: "o iniciador e o dbx trocados juntos num configure so: so os dois novos abrem, e se confirmam; depois os de antes nao abrem",
        rodar: o_iniciador_e_o_dbx_juntos,
    },
];

/// Os cenários que precisam do kernel com os pontos de queda.
///
/// A ordem conta para as partes da CI (`DUKE_PARTE`, o índice `i % n`, os de
/// queda depois dos normais). Ela saiu da duração de cada cenário na CI 637:
/// com o ARM em quatro partes, os três mais longos — o `dbx` previsto, a
/// troca do iniciador e a imagem de produção com a identidade, com a energia
/// caindo, de 32 a 43 minutos cada — caem em partes diferentes, e as somas
/// dos cenários dão 80, 77, 81 e 79 minutos; no x86, em duas, 82 e 79. Em
/// três, o ARM dava 108, 96 e 113. Um cenário novo vai ao fim; se ele for
/// longo, confira a soma de cada parte pelas durações (`(<n> s)`) do log da
/// CI.
const CENARIOS_DE_QUEDA: &[Cenario] = &[
    Cenario {
        nome: "a queda no meio da escrita da versao nova: o slot pela metade nao se instala, e a escrita de novo instala",
        rodar: a_queda_no_meio_da_escrita,
    },
    Cenario {
        nome: "o panico na tentativa com um nucleo parado segurando a trava da paginacao: o reinicio nao para nela, e a velha volta",
        rodar: o_panico_com_a_paginacao_presa,
    },
    Cenario {
        nome: "a queda em cada fronteira da instalacao: armada exatamente quando o registro esta no disco, e o controle segue o journal",
        rodar: as_quedas_na_instalacao,
    },
    Cenario {
        nome: "a queda em cada fronteira do desfazimento: a velha termina ativa, sem a candidata",
        rodar: as_quedas_no_desfazimento,
    },
    Cenario {
        nome: "a versao nova que entra em panico na tentativa: o iniciador conta tres, e a velha volta e desfaz",
        rodar: o_panico_na_tentativa,
    },
    Cenario {
        nome: "o panico na tentativa com um nucleo parado segurando a trava do relogio: o relato sai inteiro, a maquina reinicia, e a velha volta",
        rodar: o_panico_com_a_trava_presa,
    },
    Cenario {
        nome: "a queda em cada fronteira da confirmacao: a maquina termina na versao nova, confirmada uma vez",
        rodar: as_quedas_na_confirmacao,
    },
    Cenario {
        nome: "a imagem de producao cuja versao nova entra em panico na tentativa volta para a velha com a identidade nascida no primeiro boot",
        rodar: a_producao_desfeita_com_a_identidade,
    },
    Cenario {
        nome: "o dbx previsto com a energia caindo: no configure (G1-G2) e em cada passo da confirmacao (A1-A6); o dbx termina previsto e confirmado, e as variaveis de antes nao abrem",
        rodar: o_dbx_com_a_energia_caindo,
    },
    Cenario {
        nome: "o cancelamento da C_c cortado entre o A1 e o A4 com a raiz em C_c: o boot seguinte completa o avanco e para com o C_a a escrever, sem laco; outro boot em C_c nao abre; C_a abre",
        rodar: o_cancelamento_da_configuracao_no_corte,
    },
    Cenario {
        nome: "a confirmacao na ultima tentativa com a energia caindo em cada passo do avanco: a maquina termina na versao 2 com a identidade, e nao fica na 1 sem ela",
        rodar: a_confirmacao_na_ultima_tentativa,
    },
    Cenario {
        nome: "a revogacao no corte: o cancelamento cortado antes do avanco, e o boot na versao cancelada completa o avanco sem abrir as sementes e volta para a ativa, sem laco; a copia da area de antes nao abre",
        rodar: a_revogacao_no_corte,
    },
    Cenario {
        nome: "a copia da area de antes da confirmacao, na versao superada: o S1 velho abre e da so P, e nenhum S2 abre",
        rodar: a_copia_na_versao_superada,
    },
    Cenario {
        nome: "a troca do iniciador com a energia caindo: no configure (G1-G2) e em cada passo da confirmacao (A1-A6); a troca termina prevista e confirmada, e o iniciador de antes nao abre",
        rodar: a_troca_do_iniciador_com_a_energia_caindo,
    },
    Cenario {
        nome: "a volta da tentativa da atualizacao conjunta com a raiz nova: a versao 2 em panico nas tentativas volta para a 1 sob a C_c, com a identidade; a configuracao se confirma, e a C_a nao abre mais",
        rodar: a_volta_da_conjunta_com_a_raiz_nova,
    },
    Cenario {
        nome: "a imagem de producao com a identidade e a energia caindo em cada passo da instalacao (G1-G3) e da confirmacao (A1-A6): a maquina termina na versao 2, com a mesma identidade",
        rodar: a_producao_com_a_energia_caindo,
    },
];

/// `cargo xtask atualizacao`: roda os cenários e diz quais passaram.
///
/// Os de queda vêm por último, sobre outra compilação do kernel — a de
/// produção mais os pontos de queda —, que substitui a primeira no slot A.
/// `DUKE_CENARIOS` filtra pelo nome, e `DUKE_PARTE=k/n` roda só a parte `k`
/// de `n` — os cenários de índice `i` em todos (os de [`CENARIOS`], depois
/// os de queda) com `i % n == k - 1` —, como na bancada de persistência; a
/// compilação com os pontos de queda só acontece se a parte tem algum
/// deles.
pub(crate) fn atualizacao(arch: Arquitetura, release: bool) -> Result<ExitCode, String> {
    // A parte desta rodada, lida antes de compilar: uma parte mal escrita
    // para aqui, e não vira "nenhum cenário" nem "todos" em silêncio.
    let parte = partes::pedida()?;
    let _ = p::SERIAL_DA_BANCADA
        .set(super::raiz_do_estado().join(format!("atualizacao-{}.serial", arch.nome())));
    // O filtro pelo nome e a parte: o índice de um cenário é a posição dele
    // em todos, os de `CENARIOS`, depois os de `CENARIOS_DE_QUEDA` — ver
    // [`partes::da_rodada`].
    let filtro = std::env::var("DUKE_CENARIOS").ok();
    let (normais, de_queda) = partes::da_rodada(
        CENARIOS,
        CENARIOS_DE_QUEDA,
        |c| c.nome,
        parte,
        filtro.as_deref(),
    );
    let total = normais.len() + de_queda.len();
    match parte {
        None => println!(
            "[xtask] atualizacao: {total} cenarios, cada um sobre um estado zerado, pelo firmware ({})",
            arch.nome()
        ),
        Some(pt) => println!(
            "[xtask] atualizacao: a parte {} de {} — {total} dos {} cenarios, cada um sobre um estado zerado, pelo firmware ({})",
            pt.k(),
            pt.n(),
            CENARIOS.len() + CENARIOS_DE_QUEDA.len(),
            arch.nome()
        ),
    }
    let mut falhas = 0;
    let mut rodar = |cenarios: &[&Cenario], b: &Bancada| -> Result<(), String> {
        for cenario in cenarios {
            zerar_o_estado(arch)?;
            p::esquecer_a_recusa_de_revogacao();
            if let (None, Some(serial)) =
                (std::env::var_os("DUKE_BANCADA_LOG"), p::serial_do_cenario())
            {
                let _ = std::fs::write(serial, b"");
            }
            super::incidente::no_cenario("atualizacao", cenario.nome);
            let inicio = Instant::now();
            match (cenario.rodar)(b) {
                Ok(detalhe) => println!(
                    "  [atualizacao] ok  {} ({} s): {detalhe}",
                    cenario.nome,
                    inicio.elapsed().as_secs()
                ),
                Err(motivo) => {
                    falhas += 1;
                    println!("  [atualizacao] FALHOU  {}: {motivo}", cenario.nome);
                    p::mostrar_o_fim_da_serial();
                }
            }
        }
        Ok(())
    };
    // Cada compilação só quando a rodada tem algum cenário dela.
    if !normais.is_empty() {
        // A compilação das imagens de bancada: a identidade nasce no primeiro
        // boot, e a de produção não nasce até a (g) (R13-I4, §5).
        rodar(
            &normais,
            &bancada(
                arch,
                release,
                &[super::producao::FEATURE_DA_IMAGEM_DE_BANCADA],
            )?,
        )?;
    }
    if !de_queda.is_empty() {
        rodar(&de_queda, &bancada(arch, release, &[p::FEATURE_DE_QUEDAS])?)?;
    }
    // O disco fica zerado para quem vier depois, como todo comando o deixa.
    zerar_o_estado(arch)?;
    p::relatar_a_maior_parada("atualizacao");
    if falhas > 0 {
        println!("\n[xtask] atualizacao: {falhas} cenario(s) falharam");
        return Ok(ExitCode::FAILURE);
    }
    println!("\n[xtask] atualizacao: todos os cenarios passaram");
    Ok(ExitCode::SUCCESS)
}

/// Compila o kernel com `features`, que vai para o slot A do disco de
/// testes, e monta as imagens a partir dele.
fn bancada(arch: Arquitetura, release: bool, features: &[&str]) -> Result<Bancada, String> {
    let sem_slot = match build_com(arch, release, features)? {
        Artefato::Binario(img) => Some(Artefato::Binario(img)),
        Artefato::Disco(_) => None,
    };
    Ok(Bancada {
        arch,
        firmware: Artefato::Disco(disco_de_testes()?),
        sem_slot,
        imagens: imagens(arch)?,
    })
}

// ---------------------------------------------------------------------------
// O que a máquina diz
// ---------------------------------------------------------------------------

/// O valor de `result.<caminho>` de uma resposta, em texto: a string, o
/// número, o booleano; `None` para um objeto, um `null` ou a falta.
fn valor(r: &str, caminho: &[&str]) -> Option<String> {
    let mut j = Json(r.as_bytes()).member("result")?;
    for c in caminho {
        j = j.member(c)?;
    }
    j.as_str()
        .map(str::to_string)
        .or_else(|| j.as_u64().map(|n| n.to_string()))
        .or_else(|| j.as_bool().map(|b| b.to_string()))
}

/// Se `result.<caminho>` existe e não é `null`.
fn presente(r: &str, caminho: &[&str]) -> bool {
    let mut j = match Json(r.as_bytes()).member("result") {
        Some(j) => j,
        None => return false,
    };
    for c in caminho {
        match j.member(c) {
            Some(v) => j = v,
            None => return false,
        }
    }
    !j.is_null()
}

/// O `update.status`, lido: o boot, o journal e o controle.
struct Situacao {
    bruto: String,
    reconciliacao: String,
    autoridade: String,
    /// O boot: o slot, o modo, a geração e a versão da imagem conferida.
    slot: String,
    modo: String,
    conferida: bool,
    geracao: u64,
    versao: String,
    /// O journal: o piso, a ativa e a candidata, se há.
    piso: u64,
    ativo: String,
    geracao_ativa: u64,
    candidato: Option<(String, u64)>,
    /// O controle que vale: o bom, a tentativa, as restantes, a falha.
    bom: String,
    tentativa: Option<String>,
    restantes: u64,
    falha: Option<String>,
    sintetizado: bool,
    sequencia: u64,
    gravavel: bool,
}

impl Situacao {
    fn de(r: String) -> Situacao {
        let texto = |c: &[&str]| valor(&r, c).unwrap_or_default();
        let numero = |c: &[&str]| valor(&r, c).and_then(|v| v.parse().ok()).unwrap_or(0);
        Situacao {
            reconciliacao: texto(&["reconciliation"]),
            autoridade: texto(&["authority"]),
            slot: texto(&["booted", "slot"]),
            modo: texto(&["booted", "mode"]),
            conferida: texto(&["booted", "verified"]) == "true",
            geracao: numero(&["booted", "generation"]),
            versao: texto(&["booted", "version"]),
            piso: numero(&["journal", "floor"]),
            ativo: texto(&["journal", "active", "slot"]),
            geracao_ativa: numero(&["journal", "active", "generation"]),
            candidato: presente(&r, &["journal", "candidate"]).then(|| {
                (
                    texto(&["journal", "candidate", "slot"]),
                    numero(&["journal", "candidate", "generation"]),
                )
            }),
            bom: texto(&["control", "good"]),
            tentativa: valor(&r, &["control", "trial"]),
            restantes: numero(&["control", "remaining"]),
            falha: valor(&r, &["control", "failure"]),
            sintetizado: texto(&["control", "synthesized"]) == "true",
            sequencia: numero(&["control", "sequence"]),
            gravavel: texto(&["inactive_writable"]) == "true",
            bruto: r,
        }
    }

    /// Uma linha, para os detalhes e as falhas.
    fn resumo(&self) -> String {
        format!(
            "boot {}/{} g{} ({}); journal piso {} ativa {} g{} candidata {:?}; controle bom {} tentativa {:?} restam {} falha {:?}; {} / {}",
            self.slot,
            self.modo,
            self.geracao,
            self.versao,
            self.piso,
            self.ativo,
            self.geracao_ativa,
            self.candidato,
            self.bom,
            self.tentativa,
            self.restantes,
            self.falha,
            self.reconciliacao,
            self.autoridade
        )
    }

    /// `Ok` se `condicao` vale; senão, o que se esperava e o que veio.
    fn exigir(&self, o_que: &str, condicao: bool) -> Result<(), String> {
        if condicao {
            Ok(())
        } else {
            Err(format!("{o_que}: {}\n  {}", self.resumo(), self.bruto))
        }
    }

    /// A máquina na versão `geracao`, ativa e confirmada no slot `slot`,
    /// sem candidata, e o controle dizendo só ela.
    fn na_versao(&self, o_que: &str, slot: &str, geracao: u64) -> Result<(), String> {
        self.exigir(
            o_que,
            self.slot == slot
                && self.conferida
                && self.geracao == geracao
                && self.autoridade == "granted"
                && self.piso == geracao
                && self.ativo == slot
                && self.geracao_ativa == geracao
                && self.candidato.is_none()
                && self.bom == slot
                && self.tentativa.is_none()
                && !self.sintetizado,
        )
    }
}

fn situacao(m: &mut Ligada) -> Result<Situacao, String> {
    let r = m.pedir("update.status", "{}")?;
    if valor(&r, &["slots"]).as_deref() != Some("true") {
        return Err(format!("o update.status nao diz os slots\n  {r}"));
    }
    Ok(Situacao::de(r))
}

/// Um registro da auditoria: o código, o recurso e o detalhe.
struct Registro {
    codigo: String,
    recurso: String,
    detalhe: String,
}

/// Os registros de `metodo` em toda a auditoria que a máquina guarda: as
/// páginas do `audit.tail` desde o começo. Só a cauda não basta — o boot
/// seguinte a uma recusa registra o bastante, das leituras do tecido de
/// segurança às tentativas de conexão do canal, para empurrar o registro
/// dela para fora dos últimos 128.
fn na_auditoria(m: &mut Ligada, metodo: &str) -> Result<Vec<Registro>, String> {
    na_auditoria_por(|c, p| m.pedir(c, p), metodo)
}

/// [`na_auditoria`] por quem pede: a serial, ou um agente — a serial da
/// imagem de produção é `observador`, sem `audit.read`.
fn na_auditoria_por(
    mut pedir: impl FnMut(&str, &str) -> Result<String, String>,
    metodo: &str,
) -> Result<Vec<Registro>, String> {
    let mut v = Vec::new();
    let mut depois = 0u64;
    loop {
        let r = pedir(
            "audit.tail",
            &format!(r#"{{"count":128,"after":{depois}}}"#),
        )?;
        let registros = Json(r.as_bytes())
            .member("result")
            .and_then(|j| j.member("records"))
            .ok_or_else(|| format!("o audit.tail nao trouxe registros\n  {r}"))?;
        let mut i = 0;
        while let Some(e) = registros.item(i) {
            i += 1;
            let campo = |n: &str| {
                e.member(n)
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            if let Some(seq) = e.member("seq").and_then(|x| x.as_u64()) {
                depois = depois.max(seq);
            }
            if campo("method") == metodo {
                v.push(Registro {
                    codigo: campo("code"),
                    recurso: campo("resource"),
                    detalhe: campo("detail"),
                });
            }
        }
        if i < 128 {
            return Ok(v);
        }
    }
}

/// Um registro de `metodo` com o código `codigo` e `trecho` no detalhe.
fn auditado(m: &mut Ligada, metodo: &str, codigo: &str, trecho: &str) -> Result<(), String> {
    auditado_por(|c, p| m.pedir(c, p), metodo, codigo, trecho)
}

/// [`auditado`] por quem pede — ver [`na_auditoria_por`].
fn auditado_por(
    pedir: impl FnMut(&str, &str) -> Result<String, String>,
    metodo: &str,
    codigo: &str,
    trecho: &str,
) -> Result<(), String> {
    let registros = na_auditoria_por(pedir, metodo)?;
    if registros
        .iter()
        .any(|r| r.codigo == codigo && r.detalhe.contains(trecho))
    {
        return Ok(());
    }
    Err(format!(
        "a auditoria nao tem {metodo} {codigo} com `{trecho}`: {:?}",
        registros
            .iter()
            .map(|r| format!("{} {}: {}", r.codigo, r.recurso, r.detalhe))
            .collect::<Vec<_>>()
    ))
}

/// Pede o reinício pelo comando, e espera o boot seguinte atender.
fn reiniciar(m: &mut Ligada, arch: Arquitetura) -> Result<(), String> {
    let antes = p::persistencia_de(m)?.boots;
    let r = m.pedir("system.reboot", "{}")?;
    if !r.contains(r#""state":"rebooting""#) {
        return Err(format!("o reinicio nao foi aceito\n  {r}"));
    }
    m.esperar_o_boot_ate(antes, espera(arch)).map(|_| ())
}

// ---------------------------------------------------------------------------
// O que a bancada pede
// ---------------------------------------------------------------------------

/// Escreve a imagem inteira no slot inativo pelo agente `sistema`, como o
/// operador faria — ver `producao::encenar`.
fn encenar(arch: Arquitetura, bytes: &[u8]) -> Result<(), String> {
    let mut agente = AgenteNaPorta::conectar(arch, PORTA_DO_SISTEMA)?;
    producao::encenar(&mut agente, bytes).map(|_| ())
}

/// Escreve `depois` no slot inativo sabendo que ele já tem `antes`: só os
/// pedaços que diferem — as imagens da bancada têm o mesmo kernel, e
/// mudam no cabeçalho e no pacote. Pelo canal do agente, uma imagem
/// inteira leva perto de um minuto. Um `antes` errado não faz nada passar:
/// a instalação confere o slot inteiro, e o que não bate é recusado.
fn encenar_sobre(arch: Arquitetura, antes: &[u8], depois: &[u8]) -> Result<(), String> {
    let mut agente = AgenteNaPorta::conectar(arch, PORTA_DO_SISTEMA)?;
    encenar_sobre_por(&mut agente, antes, depois)
}

/// [`encenar_sobre`] por uma conexão que já está aberta.
fn encenar_sobre_por(
    agente: &mut AgenteNaPorta,
    antes: &[u8],
    depois: &[u8],
) -> Result<(), String> {
    let pedaco = producao::PEDACO_DA_ENCENACAO;
    for (i, novo) in depois.chunks(pedaco).enumerate() {
        let de = i * pedaco;
        if antes.get(de..de + novo.len()) == Some(novo) {
            continue;
        }
        let r = agente.pedir_com_anexo("update.stage", &format!(r#"{{"offset":{de}}}"#), novo)?;
        if !r.contains(r#""written":"#) {
            return Err(format!("o update.stage parou no byte {de}\n  {r}"));
        }
    }
    Ok(())
}

/// O que o slot B tem depois de [`zerar_o_estado`], se antes tinha
/// `imagem`: ela, com o cabeçalho apagado.
fn sem_cabecalho(imagem: &[u8]) -> Vec<u8> {
    let mut v = imagem.to_vec();
    v[..cabecalho::TAM_CABECALHO].fill(0);
    v
}

/// Escreve `imagem` no slot inativo no caso `i` de um laço que zera o
/// estado entre os casos: inteira no primeiro; nos outros, o slot B ainda
/// tem a do caso anterior sem o cabeçalho — ver [`sem_cabecalho`].
fn encenar_no_caso(arch: Arquitetura, i: usize, imagem: &[u8]) -> Result<(), String> {
    if i == 0 {
        encenar(arch, imagem)
    } else {
        encenar_sobre(arch, &sem_cabecalho(imagem), imagem)
    }
}

/// Um `update.stage` cru, de `bytes` a partir de `de`: a resposta.
fn encenar_em(arch: Arquitetura, porta: u8, de: u64, bytes: &[u8]) -> Result<String, String> {
    let mut agente = AgenteNaPorta::conectar(arch, porta)?;
    encenar_em_por(&mut agente, de, bytes)
}

/// [`encenar_em`] por uma conexão que já está aberta.
fn encenar_em_por(agente: &mut AgenteNaPorta, de: u64, bytes: &[u8]) -> Result<String, String> {
    agente.pedir_com_anexo("update.stage", &format!(r#"{{"offset":{de}}}"#), bytes)
}

fn parametros(acao: &str, resumo: &[u8; 32]) -> String {
    format!(
        r#"{{"action":"{acao}","manifest":"{}"}}"#,
        sigilo::hex(resumo)
    )
}

/// O `system.update` pela serial, assinado pelas credenciais `quem`.
fn quorum(
    m: &mut Ligada,
    arch: Arquitetura,
    acao: &str,
    resumo: &[u8; 32],
    quem: &[usize],
) -> Result<String, String> {
    let c = chaves::Chaves::garantir()?;
    m.quorum(arch, &c, "system.update", &parametros(acao, resumo), quem)
}

/// A instalação de `resumo` por duas credenciais, que tem de valer.
fn instalar(m: &mut Ligada, arch: Arquitetura, resumo: &[u8; 32]) -> Result<(), String> {
    let r = quorum(m, arch, "install", resumo, &[0, 1])?;
    if !p::executou(&r) || !r.contains(r#""control_written":true"#) {
        return Err(format!("a instalacao nao valeu\n  {r}"));
    }
    Ok(())
}

/// A desistência de `resumo` por duas credenciais, que tem de valer.
fn cancelar(m: &mut Ligada, arch: Arquitetura, resumo: &[u8; 32]) -> Result<(), String> {
    let r = quorum(m, arch, "cancel", resumo, &[1, 2])?;
    if !p::executou(&r) {
        return Err(format!("a desistencia nao valeu\n  {r}"));
    }
    Ok(())
}

/// `r` é uma recusa, com `trecho` no motivo.
fn recusado(o_que: &str, r: &str, trecho: &str) -> Result<(), String> {
    if p::executou(r) || r.contains(r#""written":"#) || !r.contains(trecho) {
        return Err(format!("{o_que}: nao foi recusado com `{trecho}`\n  {r}"));
    }
    Ok(())
}

/// A atualização inteira para `nova`: escrita, instalada, o reinício, a
/// tentativa e a confirmação — e a máquina nela.
fn atualizar(
    m: &mut Ligada,
    b: &Bancada,
    nova: &slots::Imagem,
    geracao: u64,
) -> Result<(), String> {
    encenar(b.arch, &nova.bytes)?;
    instalar(m, b.arch, &nova.resumo)?;
    reiniciar(m, b.arch)?;
    let s = situacao(m)?;
    let slot = s.ativo.clone();
    s.na_versao("depois da atualizacao", &slot, geracao)?;
    s.exigir(
        "a versao nova confirmada na tentativa",
        s.modo == "tentativa" && s.reconciliacao == "confirmar no fim do boot",
    )
}

// ---------------------------------------------------------------------------
// O disco, com a máquina desligada
// ---------------------------------------------------------------------------

/// Reescreve o controle que vale, mudado por `mudar`, com a sequência
/// adiante: o que alguém com o disco na mão pode fazer — o controle não
/// tem segredo, e quem decide é o kernel.
fn forjar(disco: &Path, mudar: impl FnOnce(&mut Controle)) -> Result<(), String> {
    let (i, mut c) =
        slots::controle_valido(disco)?.ok_or("o disco nao tem controle valido para forjar")?;
    mudar(&mut c);
    c.sequencia += 10;
    slots::escrever_copia(disco, 1 - i, &c)
}

/// O resumo do manifesto que está no slot `s` do disco.
fn manifesto_no_slot(disco: &Path, s: Slot) -> Result<[u8; 32], String> {
    let cab = slots::ler_em(disco, disco::slot_em(s) * 512, cabecalho::TAM_CABECALHO)?;
    let c = cabecalho::ler(&cab).map_err(|m| format!("o slot {}: {m}", s.nome()))?;
    Ok(atualizacao::manifesto::resumo_do_manifesto(c.manifesto))
}

/// Troca um byte no meio do kernel do slot `s`: o resumo não confere mais.
fn estragar_o_kernel(disco: &Path, s: Slot) -> Result<(), String> {
    let em = disco::slot_em(s) * 512 + KERNEL_EM + 1_000_000;
    let mut b = slots::ler_em(disco, em, 1)?;
    b[0] ^= 0x5A;
    slots::escrever_em(disco, em, &b)
}

/// O slot `s` inteiro em zeros.
fn zerar_o_slot(disco: &Path, s: Slot) -> Result<(), String> {
    let zeros = vec![0u8; 1 << 20];
    let inicio = disco::slot_em(s) * 512;
    let fim = inicio + disco::SLOT_SETORES * 512;
    let mut em = inicio;
    while em < fim {
        let n = ((fim - em) as usize).min(zeros.len());
        slots::escrever_em(disco, em, &zeros[..n])?;
        em += n as u64;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Os cenários
// ---------------------------------------------------------------------------

/// O primeiro boot sobre o estado zerado: o slot A, conferido; a linha de
/// base no journal — o piso é a geração dele —; o controle, que o `xtask`
/// gravou igual, não muda. O segundo boot só segue.
fn o_primeiro_boot(b: &Bancada) -> Result<String, String> {
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("o primeiro boot", "a", 1)?;
        s.exigir(
            "a linha de base no primeiro boot, com o B gravavel",
            s.modo == "normal" && s.reconciliacao == "linha de base" && s.gravavel,
        )?;
        auditado(&mut m, "system.update.baseline", "ALLOW", "linha de base")?;
        Ok::<_, String>(s.sequencia)
    })();
    m.cortar_a_energia()?;
    let sequencia = r?;
    let mut m = b.subir()?;
    let s = situacao(&mut m);
    m.cortar_a_energia()?;
    let s = s?;
    s.na_versao("o segundo boot", "a", 1)?;
    s.exigir(
        "o segundo boot segue, sem gravar o controle",
        s.reconciliacao == "seguir" && s.sequencia == sequencia,
    )?;
    Ok(format!(
        "slot a, geracao 1, piso 1, controle na sequencia {sequencia}; o segundo boot segue"
    ))
}

/// A atualização de ponta a ponta, e o estado da máquina de antes dela,
/// inteiro depois: um agente registrado, um arquivo no armazém, a cadeia
/// da auditoria, a geração administrativa.
fn a_atualizacao_inteira(b: &Bancada) -> Result<String, String> {
    let c = chaves::Chaves::garantir()?;
    // O ritmo da digitação, dos dois boots em que a pessoa digita: o de
    // antes da versão nova, e o dela — ver `digitacao`.
    let ritmo = super::digitacao::ritmo_novo();
    let mut m = b.subir()?;
    let r = (|| -> Result<String, String> {
        let r = p::administrar(
            &mut m,
            &c.administrador,
            "agent.register",
            &p::registro_de_agente(&[0xB1; 32], "antes-da-versao", "observador"),
        )?;
        if !p::executou(&r) {
            return Err(format!("o registro de antes nao valeu\n  {r}"));
        }
        for (metodo, params) in [
            ("fs.mkdir", r#"{"path":"/armazem/sistema"}"#),
            (
                "fs.write",
                r#"{"path":"/armazem/sistema/atualizacao.txt","content":"de antes da versao nova","expect_version":0}"#,
            ),
        ] {
            let r = m.pedir(metodo, params)?;
            if !r.contains(r#""ok":true"#) {
                return Err(format!("{metodo} no armazem\n  {r}"));
            }
        }
        // A pessoa troca a própria senha antes da versão nova: a troca vai
        // ao journal, que fica fora dos slots. O teclado é o monitor do
        // emulador, que atende uma conexão de cada vez, e o reinício não
        // troca de emulador: esta fecha aqui, ou a de depois da versão nova
        // fica na fila, e nenhuma tecla chega.
        let (_, _, senha) = c.pessoa_dev();
        {
            let mut t = super::senha::teclado(b.arch, &ritmo, "atualizacao")?;
            super::senha::terminal_atendendo(&mut m, &mut t)?;
            let login = super::senha::entrar(&mut m, &mut t, chaves::NOME_DA_PESSOA_DEV, &senha)?;
            if login != "ALLOW" {
                return Err(format!("a pessoa de desenvolvimento nao entrou: {login}"));
            }
            let troca = super::senha::trocar(&mut m, &mut t, &senha, super::senha::SENHA_NOVA)?;
            if troca.codigo != "ALLOW" || !troca.duravel {
                return Err(format!("a troca da senha antes da versao nova: {troca:?}"));
            }
        }
        let antes = p::persistencia_de(&mut m)?;

        encenar(b.arch, &b.imagens.nova.bytes)?;
        let s = situacao(&mut m)?;
        s.exigir(
            "escrita, ainda nao armada",
            s.candidato.is_none() && s.tentativa.is_none() && s.gravavel,
        )?;
        instalar(&mut m, b.arch, &b.imagens.nova.resumo)?;
        let s = situacao(&mut m)?;
        s.exigir(
            "instalada: a candidata no journal e a tentativa no controle",
            s.candidato == Some(("b".into(), GERACAO_NOVA))
                && s.bom == "a"
                && s.tentativa.as_deref() == Some("b")
                && s.restantes == u64::from(TENTATIVAS)
                && s.slot == "a",
        )?;
        auditado(&mut m, "system.update", "ALLOW", "instalar")?;

        reiniciar(&mut m, b.arch)?;
        let s = situacao(&mut m)?;
        s.na_versao("a versao nova", "b", GERACAO_NOVA)?;
        s.exigir(
            "a versao nova bootou numa tentativa e se confirmou",
            s.modo == "tentativa"
                && s.reconciliacao == "confirmar no fim do boot"
                && s.versao == VERSAO_NOVA
                && s.gravavel,
        )?;
        auditado(&mut m, "system.update.attempt", "ALLOW", "tentativa")?;
        auditado(&mut m, "system.update.confirm", "ALLOW", "confirmada")?;
        let marca = m.pedir("fs.read", r#"{"path":"/versao/marca"}"#)?;
        if !marca.contains(VERSAO_NOVA) {
            return Err(format!("o pacote da versao nova nao montou\n  {marca}"));
        }

        // O estado de antes, inteiro.
        let registro = m.pedir("agent.registry", "{}")?;
        if !registro.contains("antes-da-versao") {
            return Err(format!(
                "o agente registrado antes sumiu na atualizacao\n  {registro}"
            ));
        }
        let arquivo = m.pedir("fs.read", r#"{"path":"/armazem/sistema/atualizacao.txt"}"#)?;
        if !arquivo.contains("de antes da versao nova") {
            return Err(format!("o armazem perdeu o arquivo de antes\n  {arquivo}"));
        }
        // A senha trocada antes: a versão nova a repôs do journal — a
        // antiga não entra, a nova entra.
        let mut t = super::senha::teclado(b.arch, &ritmo, "atualizacao")?;
        super::senha::terminal_atendendo(&mut m, &mut t)?;
        if super::senha::entra_com(
            &mut m,
            &mut t,
            chaves::NOME_DA_PESSOA_DEV,
            &senha,
            super::senha::SENHA_NOVA,
        )? {
            return Err("na versao nova, a senha de antes da troca entra".into());
        }
        p::auditoria_verifica(&mut m)?;
        let depois = p::persistencia_de(&mut m)?;
        if depois.estado != "available"
            || depois.ek != antes.ek
            || depois.geracao <= antes.geracao
            || depois.boots <= antes.boots
        {
            return Err(format!(
                "a persistencia depois da atualizacao: {} ({}), EK {} e nao {}, geracao {} depois de {}",
                depois.estado, depois.motivo, depois.ek, antes.ek, depois.geracao, antes.geracao
            ));
        }

        // E o boot seguinte, normal.
        reiniciar(&mut m, b.arch)?;
        let s = situacao(&mut m)?;
        s.na_versao("o boot depois da confirmacao", "b", GERACAO_NOVA)?;
        s.exigir(
            "o boot seguinte segue na nova",
            s.modo == "normal" && s.reconciliacao == "seguir",
        )?;
        Ok(format!(
            "slot a g1 -> slot b g{GERACAO_NOVA} ({VERSAO_NOVA}), piso {}; o agente, o armazem, a senha trocada e a cadeia continuam; geracao administrativa {} -> {}",
            s.piso, antes.geracao, depois.geracao
        ))
    })();
    m.cortar_a_energia()?;
    r
}

/// Depois da atualização, a velha — o slot A — não boota com autoridade:
/// nem com o controle forjado dizendo que ela é a boa, nem reescrita no
/// slot e armada como tentativa. Nos dois, o kernel dela se recusa, regrava
/// o controle pelo journal, e a máquina volta sozinha para a nova.
fn a_versao_velha_nao_volta(b: &Bancada) -> Result<String, String> {
    let disco = b.disco()?;
    let mut m = b.subir()?;
    let r = atualizar(&mut m, b, &b.imagens.nova, GERACAO_NOVA);
    m.cortar_a_energia()?;
    r?;

    let velha_no_a = manifesto_no_slot(&disco, Slot::A)?;
    forjar(&disco, |c| {
        c.bom = Slot::A;
        c.tentativa = None;
        c.restantes = 0;
        c.manifestos[0] = velha_no_a;
    })?;
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("depois do controle forjado para a velha", "b", GERACAO_NOVA)?;
        auditado(
            &mut m,
            "system.update.refuse",
            "DENY_POLICY",
            "a imagem e anterior ao piso",
        )
    })();
    m.cortar_a_energia()?;
    r?;

    slots::escrever_no_slot(&disco, Slot::A, &b.imagens.velha.bytes)?;
    let velha = b.imagens.velha.resumo;
    forjar(&disco, |c| {
        c.tentativa = Some(Slot::A);
        c.restantes = TENTATIVAS;
        c.falha = Falha::Nenhuma;
        c.manifestos[0] = velha;
    })?;
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("depois da velha armada a mao", "b", GERACAO_NOVA)?;
        let recusas = na_auditoria(&mut m, "system.update.refuse")?
            .into_iter()
            .filter(|r| r.detalhe.contains("anterior ao piso"))
            .count();
        if recusas < 2 {
            return Err(format!(
                "as duas voltas da velha nao estao na auditoria: {recusas}"
            ));
        }
        Ok(())
    })();
    m.cortar_a_energia()?;
    r?;
    Ok("o controle forjado e a velha armada a mao: recusadas abaixo do piso, e a maquina de volta na nova".into())
}

/// A versão nova que não carrega volta no mesmo boot: o iniciador marca a
/// recusa no controle e boota a velha, desfeita, que tira a candidata do
/// journal. O kernel estragado no disco depois da instalação, e um que não
/// é ELF — assinado, de resumos certos, e aceito pela instalação.
fn a_versao_nova_que_nao_carrega(b: &Bancada) -> Result<String, String> {
    let disco = b.disco()?;
    let mut m = b.subir()?;
    let r = (|| {
        encenar(b.arch, &b.imagens.nova.bytes)?;
        instalar(&mut m, b.arch, &b.imagens.nova.resumo)
    })();
    m.cortar_a_energia()?;
    r?;
    estragar_o_kernel(&disco, Slot::B)?;
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("depois do kernel estragado", "a", 1)?;
        s.exigir(
            "a velha, desfeita",
            s.modo == "desfeita" && s.reconciliacao == "desfazer",
        )?;
        auditado(
            &mut m,
            "system.update.rollback",
            "ALLOW",
            Falha::CargaRecusada.motivo(),
        )?;

        encenar(b.arch, &b.imagens.quebrada.bytes)?;
        instalar(&mut m, b.arch, &b.imagens.quebrada.resumo)?;
        reiniciar(&mut m, b.arch)?;
        let s = situacao(&mut m)?;
        s.na_versao("depois do kernel que nao e ELF", "a", 1)?;
        s.exigir(
            "a velha, desfeita de novo",
            s.modo == "desfeita" && s.reconciliacao == "desfazer",
        )?;
        let desfeitas = na_auditoria(&mut m, "system.update.rollback")?
            .into_iter()
            .filter(|r| r.detalhe.contains(Falha::CargaRecusada.motivo()))
            .count();
        if desfeitas < 2 {
            return Err(format!(
                "os dois desfazimentos nao estao na auditoria: {desfeitas}"
            ));
        }
        Ok(())
    })();
    m.cortar_a_energia()?;
    r?;
    Ok("o kernel estragado e o que nao e ELF: o iniciador recusou a carga, e a velha desfez as duas no mesmo boot".into())
}

/// Cada recusa da instalação, numa máquina só, e nenhuma muda o journal ou
/// o controle. Depois, a instalação certa vale, a escrita com ela armada é
/// recusada, a desistência com o manifesto errado também, e a certa vale.
fn as_recusas_da_instalacao(b: &Bancada) -> Result<String, String> {
    let c = chaves::Chaves::garantir()?;
    let mut m = b.subir()?;
    let r = (|| -> Result<String, String> {
        let antes = situacao(&mut m)?;
        let arch = b.arch;
        let im = &b.imagens;
        let mut recusas = Vec::new();
        // Uma conexão só pela porta do sistema, para todas as escritas: a
        // política limita os apertos de mão a dez por porta a cada dez
        // segundos (`apertos 10 10000`), e o cenário escreve no slot uma
        // dúzia de vezes no mesmo boot. Com uma conexão por escrita, um
        // emulador mais rápido punha onze apertos na mesma janela, e o
        // décimo primeiro era recusado — como deve.
        let mut sistema = AgenteNaPorta::conectar(arch, PORTA_DO_SISTEMA)?;

        producao::encenar(&mut sistema, &im.estranha.bytes)?;
        let r = quorum(&mut m, arch, "install", &im.estranha.resumo, &[0, 1])?;
        recusado("a chave de fora", &r, "nao esta no registro de atualizacao")?;
        recusas.push("chave de fora");

        encenar_sobre_por(&mut sistema, &im.estranha.bytes, &im.velha.bytes)?;
        let r = quorum(&mut m, arch, "install", &im.velha.resumo, &[0, 1])?;
        recusado("a geracao que nao sobe", &r, "nao e maior que a da ativa")?;
        recusas.push("geracao");

        encenar_sobre_por(&mut sistema, &im.velha.bytes, &im.outro_formato.bytes)?;
        let r = quorum(&mut m, arch, "install", &im.outro_formato.resumo, &[0, 1])?;
        recusado(
            "o formato de estado incompativel",
            &r,
            "nao le o formato de estado",
        )?;
        recusas.push("formato de estado");

        encenar_sobre_por(
            &mut sistema,
            &im.outro_formato.bytes,
            &im.outra_arquitetura.bytes,
        )?;
        let r = quorum(
            &mut m,
            arch,
            "install",
            &im.outra_arquitetura.resumo,
            &[0, 1],
        )?;
        recusado("a outra arquitetura", &r, "a imagem e de outra arquitetura")?;
        recusas.push("outra arquitetura");

        encenar_sobre_por(&mut sistema, &im.outra_arquitetura.bytes, &im.nova.bytes)?;
        let r = quorum(&mut m, arch, "install", &im.estranha.resumo, &[0, 1])?;
        recusado("o manifesto trocado", &r, "nao e o que se esperava")?;
        recusas.push("manifesto trocado");

        // A assinatura adulterada, com a chave do registro e o manifesto
        // certo: um byte dela trocado no cabeçalho.
        let mut adulterada = im.nova.bytes[..512].to_vec();
        adulterada[16] ^= 0x01;
        let r = encenar_em_por(&mut sistema, 0, &adulterada)?;
        if !r.contains(r#""written":"#) {
            return Err(format!("a assinatura adulterada nao foi escrita\n  {r}"));
        }
        let r = quorum(&mut m, arch, "install", &im.nova.resumo, &[0, 1])?;
        recusado(
            "a assinatura adulterada",
            &r,
            "a assinatura do manifesto nao confere",
        )?;
        recusas.push("assinatura adulterada");
        encenar_em_por(&mut sistema, 0, &im.nova.bytes[..512])?;

        // O kernel estragado no slot: um pedaço de zeros no meio dele.
        let zeros = vec![0u8; producao::PEDACO_DA_ENCENACAO];
        let r = encenar_em_por(&mut sistema, KERNEL_EM + (1 << 20), &zeros)?;
        if !r.contains(r#""written":"#) {
            return Err(format!(
                "os zeros no meio do kernel nao foram escritos\n  {r}"
            ));
        }
        let r = quorum(&mut m, arch, "install", &im.nova.resumo, &[0, 1])?;
        recusado(
            "o kernel estragado",
            &r,
            "o kernel do slot nao bate com o manifesto",
        )?;
        recusas.push("kernel estragado");
        let mut estragado = im.nova.bytes.clone();
        let k = (KERNEL_EM + (1 << 20)) as usize;
        let fim = (k + zeros.len()).min(estragado.len());
        estragado[k..fim].copy_from_slice(&zeros[..fim - k]);

        // O pacote estragado.
        encenar_sobre_por(&mut sistema, &estragado, &im.nova.bytes)?;
        let kernel = slots::kernel_da_imagem(&im.nova.bytes)?;
        let pacote_em = cabecalho::pacote_em(kernel.len() as u64);
        let r = encenar_em_por(&mut sistema, pacote_em, &zeros[..512])?;
        if !r.contains(r#""written":"#) {
            return Err(format!("os zeros no pacote nao foram escritos\n  {r}"));
        }
        let r = quorum(&mut m, arch, "install", &im.nova.resumo, &[0, 1])?;
        recusado("o pacote estragado", &r, "o pacote")?;
        recusas.push("pacote estragado");

        let r = encenar_em_por(
            &mut sistema,
            pacote_em,
            &im.nova.bytes[pacote_em as usize..pacote_em as usize + 512],
        )?;
        if !r.contains(r#""written":"#) {
            return Err(format!("o pacote de volta nao foi escrito\n  {r}"));
        }
        let r = quorum(&mut m, arch, "install", &im.nova.resumo, &[0])?;
        recusado("o quorum incompleto", &r, "quorum incompleto")?;
        recusas.push("quorum incompleto");

        let r = p::administrar(
            &mut m,
            &c.administrador,
            "system.update",
            &parametros("install", &im.nova.resumo),
        )?;
        recusado(
            "a credencial sozinha",
            &r,
            "operacao administrativa desconhecida",
        )?;
        recusas.push("credencial sozinha");

        let r = encenar_em(arch, PORTA_DO_OPERADOR, 0, &zeros[..512])?;
        recusado("a escrita do operador", &r, "DENY")?;
        recusas.push("operador escrevendo");

        let depois = situacao(&mut m)?;
        depois.exigir(
            "nada mudou com as recusas",
            depois.candidato.is_none()
                && depois.tentativa.is_none()
                && depois.sequencia == antes.sequencia
                && depois.piso == antes.piso,
        )?;
        for metodo in ["system.update", "update.stage"] {
            let negadas = na_auditoria(&mut m, metodo)?
                .into_iter()
                .filter(|r| r.codigo != "ALLOW")
                .count();
            if negadas == 0 {
                return Err(format!("nenhuma recusa de {metodo} na auditoria"));
            }
        }

        // A certa vale; com ela armada, a escrita e a desistência errada são
        // recusadas; a desistência certa vale.
        instalar(&mut m, arch, &im.nova.resumo)?;
        let r = encenar_em_por(&mut sistema, 0, &zeros[..512])?;
        recusado(
            "a escrita com a versao armada",
            &r,
            "ha uma versao nova armada",
        )?;
        let r = quorum(&mut m, arch, "cancel", &im.estranha.resumo, &[1, 2])?;
        recusado("a desistencia de outra", &r, "o manifest nao confere")?;
        cancelar(&mut m, arch, &im.nova.resumo)?;
        let s = situacao(&mut m)?;
        s.exigir(
            "a desistencia tirou a candidata e a tentativa",
            s.candidato.is_none() && s.tentativa.is_none() && s.bom == "a",
        )?;
        auditado(&mut m, "system.update", "ALLOW", "cancelar")?;
        Ok(format!(
            "{} recusas sem mudar nada ({}); a instalacao e a desistencia certas valem",
            recusas.len(),
            recusas.join(", ")
        ))
    })();
    m.cortar_a_energia()?;
    r
}

/// A versão cancelada, com o controle armado de novo à mão — como se a
/// gravação do controle da desistência tivesse se perdido —, boota na
/// tentativa e se recusa: o journal não a tem. A máquina volta para a
/// velha sozinha.
fn a_versao_cancelada_nao_boota(b: &Bancada) -> Result<String, String> {
    let disco = b.disco()?;
    let mut m = b.subir()?;
    let r = (|| {
        encenar(b.arch, &b.imagens.nova.bytes)?;
        instalar(&mut m, b.arch, &b.imagens.nova.resumo)?;
        cancelar(&mut m, b.arch, &b.imagens.nova.resumo)
    })();
    m.cortar_a_energia()?;
    r?;
    let nova = b.imagens.nova.resumo;
    forjar(&disco, |c| {
        c.tentativa = Some(Slot::B);
        c.restantes = TENTATIVAS;
        c.falha = Falha::Nenhuma;
        c.manifestos[1] = nova;
    })?;
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("depois da cancelada armada a mao", "a", 1)?;
        auditado(
            &mut m,
            "system.update.refuse",
            "DENY_POLICY",
            "nem a versao nova armada",
        )
    })();
    m.cortar_a_energia()?;
    r?;
    Ok("a cancelada bootou na tentativa, recusou a si mesma, e a velha seguiu".into())
}

/// As duas cópias do controle estragadas — com um slot só, e com os dois
/// depois de uma atualização —: o iniciador sintetiza um controle pelos
/// cabeçalhos dos slots, e o kernel o regrava pelo journal. A máquina
/// termina na ativa do journal, com o controle íntegro.
fn as_duas_copias_estragadas(b: &Bancada) -> Result<String, String> {
    let disco = b.disco()?;
    let m = b.subir()?;
    m.cortar_a_energia()?;
    slots::estragar_copia(&disco, 0)?;
    slots::estragar_copia(&disco, 1)?;
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("com um slot so", "a", 1)?;
        atualizar(&mut m, b, &b.imagens.nova, GERACAO_NOVA)
    })();
    m.cortar_a_energia()?;
    r?;
    slots::estragar_copia(&disco, 0)?;
    slots::estragar_copia(&disco, 1)?;
    let mut m = b.subir()?;
    let r = situacao(&mut m);
    m.cortar_a_energia()?;
    let s = r?;
    s.na_versao("com os dois slots", "b", GERACAO_NOVA)?;
    Ok(format!(
        "com um slot, o A; com os dois, o B, a ativa do journal ({})",
        s.reconciliacao
    ))
}

/// A tentativa sem o TPM — ou diante de outro —: a versão nova não abre a
/// persistência, recusa a si mesma, e o iniciador volta para a velha, que
/// também não tem o journal. Com o TPM de volta, a velha desfaz a
/// candidata pelo journal.
fn sem_o_tpm_na_tentativa(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let mut feitos = Vec::new();
    for (i, (caso, trocar)) in [("sem TPM", false), ("com outro TPM", true)]
        .into_iter()
        .enumerate()
    {
        if trocar {
            zerar_o_estado(arch)?;
        }
        let mut m = b.subir()?;
        let r = (|| {
            encenar_no_caso(arch, i, &b.imagens.nova.bytes)?;
            instalar(&mut m, arch, &b.imagens.nova.resumo)
        })();
        m.cortar_a_energia()?;
        r?;
        let estado = super::diretorio_do_tpm(arch).join("estado");
        let guardado = super::diretorio_do_tpm(arch).join("guardado");
        let ambiente = if trocar {
            p::copiar_diretorio(&estado, &guardado)?;
            let _ = std::fs::remove_dir_all(&estado);
            std::fs::create_dir_all(&estado).map_err(|e| e.to_string())?;
            Ambiente::ligar(arch, None)?
        } else {
            Ambiente::sem_tpm(None)
        };
        let mut m = b.subir_com(ambiente)?;
        let r = situacao(&mut m);
        m.cortar_a_energia()?;
        let s = r?;
        s.exigir(
            &format!("{caso}: a velha, desfeita, sem persistencia"),
            s.slot == "a"
                && s.modo == "desfeita"
                && s.reconciliacao == "sem persistencia"
                && s.tentativa.as_deref() == Some("b")
                && s.restantes == 0
                && s.falha.as_deref() == Some(Falha::ValidacaoRecusada.motivo()),
        )?;
        if trocar {
            p::copiar_diretorio(&guardado, &estado)?;
            let _ = std::fs::remove_dir_all(&guardado);
        }
        let mut m = b.subir()?;
        let r = (|| {
            let s = situacao(&mut m)?;
            s.na_versao(&format!("{caso}: com o TPM de volta"), "a", 1)?;
            s.exigir("desfeita pelo journal", s.reconciliacao == "desfazer")?;
            auditado(
                &mut m,
                "system.update.rollback",
                "ALLOW",
                Falha::ValidacaoRecusada.motivo(),
            )
        })();
        m.cortar_a_energia()?;
        r?;
        feitos.push(caso);
    }
    Ok(format!(
        "{}: a tentativa acabou sem confirmar, e a velha desfez com o TPM de volta",
        feitos.join(" e ")
    ))
}

/// O disco que falha no slot inativo — o erro de mídia do disco hostil,
/// ver [`super::disco_hostil`] —, em cada passo da atualização: a escrita
/// que o disco recusa não arma nada; a instalação que não consegue ler o
/// slot é recusada; e a versão nova instalada que o iniciador não consegue
/// ler volta para a velha no mesmo boot, que a desfaz. Em todo passo, a
/// ativa segue com a autoridade. Com o disco de volta, a mesma versão se
/// instala, boota e se confirma.
fn o_disco_que_falha(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let hostil = DiscoHostil::servir(
        &b.disco()?,
        &p::socket_do_disco_hostil(arch),
        Corte::PerdeTudo,
    )?;
    let slot_b = Faixa {
        primeiro: disco::SLOT_B_EM,
        quantos: disco::SLOT_SETORES,
    };
    let nova = &b.imagens.nova;
    let ambiente = || Ambiente::ligar(arch, None).map(|a| a.com_disco_hostil(hostil.socket()));
    let mut m = b.subir_com(ambiente()?)?;
    let r = (|| -> Result<(), String> {
        hostil.erro_em(Some((slot_b, Sentido::Escrita)));
        let r = encenar_em(
            arch,
            PORTA_DO_SISTEMA,
            0,
            &nova.bytes[..producao::PEDACO_DA_ENCENACAO],
        );
        hostil.erro_em(None);
        recusado(
            "a escrita que o disco recusa",
            &r?,
            "o dispositivo recusou a escrita",
        )?;
        situacao(&mut m)?.na_versao("depois da escrita recusada", "a", 1)?;

        encenar(arch, &nova.bytes)?;
        hostil.erro_em(Some((slot_b, Sentido::Leitura)));
        let r = quorum(&mut m, arch, "install", &nova.resumo, &[0, 1]);
        hostil.erro_em(None);
        recusado(
            "a instalacao que nao le o slot",
            &r?,
            "o dispositivo recusou a leitura",
        )?;
        situacao(&mut m)?.na_versao("depois da instalacao sem o disco", "a", 1)?;

        instalar(&mut m, arch, &nova.resumo)?;
        hostil.erro_em(Some((slot_b, Sentido::Leitura)));
        let r = reiniciar(&mut m, arch);
        hostil.erro_em(None);
        r?;
        let s = situacao(&mut m)?;
        s.na_versao("depois da carga sem o disco", "a", 1)?;
        s.exigir(
            "a velha, desfeita",
            s.modo == "desfeita" && s.reconciliacao == "desfazer",
        )?;
        auditado(
            &mut m,
            "system.update.rollback",
            "ALLOW",
            Falha::CargaRecusada.motivo(),
        )?;

        instalar(&mut m, arch, &nova.resumo)?;
        reiniciar(&mut m, arch)?;
        situacao(&mut m)?.na_versao("com o disco de volta", "b", GERACAO_NOVA)
    })();
    m.cortar_a_energia()?;
    r?;
    let contas = hostil.contas();
    Ok(format!(
        "a escrita e a instalacao recusadas pelo disco, a carga sem ele desfeita, e a versao nova confirmada com ele de volta ({contas:?})"
    ))
}

/// Duas instalações ao mesmo tempo — pela serial e pela porta do agente
/// `sistema`, cada uma com o seu desafio e o seu quórum —: uma vale, a
/// outra é recusada. Depois, uma escrita da imagem de fora disputa o slot
/// com uma instalação da nova: o que vale é coerente — ou a escrita veio
/// antes e a instalação é recusada, ou a instalação armou e a escrita não
/// passou por cima. A máquina termina na nova, que boota e se confirma: um
/// slot trocado depois de armado seria recusado pelo iniciador.
fn a_concorrencia(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let c = chaves::Chaves::garantir()?;
    let mut m = b.subir()?;
    let r = (|| -> Result<String, String> {
        encenar(arch, &b.imagens.nova.bytes)?;
        let params = parametros("install", &b.imagens.nova.resumo);
        let desafio = m.pedir("admin.challenge", r#"{"for":"system.update"}"#)?;
        let pela_serial = super::assinar_quorum_da_bancada(
            arch,
            &c,
            &desafio,
            0,
            "system.update",
            &params,
            &[0, 1],
        )?;
        let mut porta = AgenteNaPorta::conectar(arch, PORTA_DO_SISTEMA)?;
        let sessao = porta.pedir("agent.session", "{}")?;
        let sessao: u8 = super::campo_simples(&sessao, "session")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| format!("a sessao da porta nao diz o numero\n  {sessao}"))?;
        let desafio = porta.pedir("admin.challenge", r#"{"for":"system.update"}"#)?;
        let pela_porta = super::assinar_quorum_da_bancada(
            arch,
            &c,
            &desafio,
            sessao,
            "system.update",
            &params,
            &[1, 2],
        )?;
        let id = m.mandar("admin.execute", &pela_serial)?;
        let fio = std::thread::spawn(move || porta.pedir("admin.execute", &pela_porta));
        let r_serial = loop {
            let (i, r) = m.proxima_resposta()?;
            if i == id {
                break r;
            }
        };
        let r_porta = fio
            .join()
            .map_err(|_| "o fio da porta caiu".to_string())??;
        let valeram = [&r_serial, &r_porta]
            .iter()
            .filter(|r| p::executou(r))
            .count();
        if valeram != 1 {
            return Err(format!(
                "{valeram} das duas instalacoes valeram\n  serial: {r_serial}\n  porta: {r_porta}"
            ));
        }
        let s = situacao(&mut m)?;
        s.exigir(
            "uma candidata so",
            s.candidato == Some(("b".into(), GERACAO_NOVA)) && s.tentativa.as_deref() == Some("b"),
        )?;
        cancelar(&mut m, arch, &b.imagens.nova.resumo)?;

        // A escrita da de fora disputa o slot com a instalação da nova.
        let estranha = b.imagens.estranha.bytes.clone();
        let fio = std::thread::spawn(move || encenar(arch, &estranha));
        std::thread::sleep(Duration::from_millis(300));
        let r = quorum(&mut m, arch, "install", &b.imagens.nova.resumo, &[0, 2])?;
        let escrita = fio
            .join()
            .map_err(|_| "o fio da escrita caiu".to_string())?;
        let armou = p::executou(&r);
        if !armou {
            // A escrita veio antes, ou no meio: o slot não é mais a nova.
            encenar(arch, &b.imagens.nova.bytes)?;
            instalar(&mut m, arch, &b.imagens.nova.resumo)?;
        }
        reiniciar(&mut m, arch)?;
        let s = situacao(&mut m)?;
        s.na_versao("depois da disputa", "b", GERACAO_NOVA)?;
        Ok(format!(
            "uma de duas instalacoes valeu; na disputa com a escrita, a instalacao {} e a escrita {}; a nova bootou e se confirmou",
            if armou { "armou" } else { "foi recusada" },
            match escrita {
                Ok(()) => "terminou".to_string(),
                Err(e) => format!("parou ({})", e.lines().next().unwrap_or("")),
            }
        ))
    })();
    m.cortar_a_energia()?;
    r
}

/// Uma máquina de produção desta bancada: o material de um operador — a
/// política de exemplo, o agente `sistema` dele, três administradores e a
/// chave de atualização —, a imagem dele no slot A com o kernel desta
/// compilação — a versão 1 —, e a versão 2 assinada pela mesma chave.
/// Nenhuma chave do Duke: a identidade nasce no primeiro boot.
struct Producao {
    dir: PathBuf,
    disco: PathBuf,
    /// Os arquivos da raiz, como o `provisionar` a monta: a configuração
    /// nova troca o `/etc/duke` deles e regrava a raiz (a I5.2).
    arquivos: Vec<(String, Vec<u8>)>,
    sistema: [u8; 32],
    administradores: Vec<PathBuf>,
    v2: slots::Imagem,
}

impl Producao {
    fn montar(b: &Bancada, nome: &str) -> Result<Producao, String> {
        Producao::montar_com(b, nome, false)
    }

    /// A imagem de [`Producao::montar`]; com `plataforma`, a raiz leva a
    /// plataforma aprovada, `/etc/duke/plataforma/iniciador` com o
    /// Authenticode do iniciador que vai para a ESP, como o `provisionar`.
    fn montar_com(b: &Bancada, nome: &str, plataforma: bool) -> Result<Producao, String> {
        let arch = b.arch;
        let dir = super::raiz_do_estado().join(format!("operador-{nome}-{}", arch.nome()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let escrever = |nome: &str, conteudo: &str| {
            std::fs::write(dir.join(nome), conteudo).map_err(|e| format!("{nome}: {e}"))
        };
        let exemplo = super::raiz_do_projeto().join("docs/exemplos/producao/politica");
        escrever(
            "politica",
            &std::fs::read_to_string(&exemplo)
                .map_err(|e| format!("{}: {e}", exemplo.display()))?,
        )?;
        escrever("nome", &format!("bancada-{nome}\n"))?;
        let (sistema, linha_do_sistema, _) =
            producao::chave_nova("agente", "sistema-1", Some("sistema"))?;
        escrever("agentes", &linha_do_sistema)?;
        let mut administradores = String::new();
        let mut arquivos_dos_administradores = Vec::new();
        for nome in ["adm-a", "adm-b", "adm-c"] {
            let (privada, linha, _) =
                producao::chave_nova("administrador", nome, Some("administrador"))?;
            administradores.push_str(&linha);
            let arquivo = dir.join(format!("{nome}.chave"));
            std::fs::write(&arquivo, privada).map_err(|e| format!("{nome}: {e}"))?;
            arquivos_dos_administradores.push(arquivo);
        }
        escrever("administradores", &administradores)?;
        let (publicador, linha_do_publicador, _) =
            producao::chave_nova("atualizacao", "publicador-1", None)?;
        escrever("atualizacao", &linha_do_publicador)?;
        let op = producao::ler_o_operador(&dir)?;
        let politica = producao::conferir(&op)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&super::aleatorios()?[..16]);
        let mut arquivos = producao::arquivos_da_raiz(&op, &politica, id)?;
        if plataforma {
            let efi = super::build_do_iniciador(arch, false)?;
            let (arquivo, _) = super::plataforma::arquivo_do_iniciador(&efi)?;
            arquivos.push((super::plataforma::CAMINHO_NA_RAIZ.to_string(), arquivo));
        }
        let privada = producao::chave_de_atualizacao_de_texto(&publicador)?;
        let kernel = slots::kernel_da_imagem(&slots::imagem_do_slot(&b.disco()?, Slot::A)?)?;
        let pacote = producao::pacote_do_produto(arch)?;
        let v1 = imagem(arch, &kernel, &pacote, "producao-1", 1, &privada)?;
        let v2 = imagem(arch, &kernel, &pacote, "producao-2", 2, &privada)?;
        slots::conferir_imagem(&v2.bytes, &op.atualizacao, arch)?;
        let disco = super::raiz_do_estado().join(format!("producao-{nome}-{}.img", arch.nome()));
        producao::montar_o_disco(arch, false, &disco, &arquivos, &v1.bytes)?;
        Ok(Producao {
            dir,
            disco,
            arquivos,
            sistema: producao::chave_de_agente_de_texto(&sistema)?,
            administradores: arquivos_dos_administradores,
            v2,
        })
    }

    fn subir(&self, arch: Arquitetura) -> Result<Ligada, String> {
        Ligada::subir_esperando(
            arch,
            &Artefato::Disco(self.disco.clone()),
            Ambiente::ligar(arch, None)?.com_disco(self.disco.clone()),
            espera(arch),
        )
    }

    /// O caminho do operador até a versão 2: o primeiro boot, com a
    /// identidade nascida e mostrada; a versão 2 escrita pelo agente dele,
    /// que fixa a pública mostrada, com o `encenar` do `operar`; instalada
    /// pelo quórum dos administradores dele; e o reinício pelo agente.
    /// Devolve a pública e os boots de antes do reinício.
    fn instalar_a_versao_2(
        &self,
        arch: Arquitetura,
        m: &mut Ligada,
    ) -> Result<([u8; 32], u64), String> {
        let (publica, mut agente) = self.escrever_a_versao_2(arch, m)?;
        self.pelo_quorum(&mut agente, "install")?;
        let antes = p::persistencia_de(m)?.boots;
        let r = agente.pedir("system.reboot", "{}")?;
        if !r.contains(r#""state":"rebooting""#) {
            return Err(format!("o agente do operador nao reiniciou\n  {r}"));
        }
        Ok((publica, antes))
    }

    /// O primeiro boot, com a identidade nascida e mostrada, e a versão 2
    /// escrita pelo agente do operador, que fixa a pública mostrada.
    /// Devolve a pública e o agente.
    fn escrever_a_versao_2(
        &self,
        arch: Arquitetura,
        m: &mut Ligada,
    ) -> Result<([u8; 32], AgenteNaPorta), String> {
        let s = situacao(m)?;
        s.na_versao("a imagem de producao", "a", 1)?;
        s.exigir("a versao publicada", s.versao == "producao-1")?;
        let publica = p::identidade_com_origem(m, "born")?;
        let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &self.sistema, &publica)?;
        producao::encenar(&mut agente, &self.v2.bytes)?;
        Ok((publica, agente))
    }

    /// `system.update` com a `acao` da versão 2, pelo quórum dos
    /// administradores do operador.
    fn pelo_quorum(&self, agente: &mut AgenteNaPorta, acao: &str) -> Result<(), String> {
        let r = super::quorum_pelo_operador(
            agente,
            "system.update",
            &parametros(acao, &self.v2.resumo),
            &self.administradores[..2],
        )?;
        if !p::executou(&r) {
            return Err(format!("o quorum do operador nao fez `{acao}`\n  {r}"));
        }
        Ok(())
    }

    /// A versão 2 instalada e a energia cortada, sem o reinício: a máquina
    /// nova, a identidade nascida, a versão escrita e o quórum. Devolve a
    /// pública.
    fn instalada_sem_reiniciar(&self, arch: Arquitetura) -> Result<[u8; 32], String> {
        let mut m = self.subir(arch)?;
        let r = self
            .escrever_a_versao_2(arch, &mut m)
            .and_then(|(publica, mut agente)| {
                self.pelo_quorum(&mut agente, "install")?;
                Ok(publica)
            });
        m.cortar_a_energia()?;
        r
    }

    /// As duas cópias da área do selo, cruas, como estão no disco.
    fn area_crua(&self) -> Result<Vec<u8>, String> {
        let estado = super::ler_o_estado(&self.disco)?;
        let a = inicio_da_area();
        Ok(estado[a..a + 2 * TAM_COPIA].to_vec())
    }

    /// As duas cópias da área do selo de volta a `cru`.
    fn gravar_a_area_crua(&self, cru: &[u8]) -> Result<(), String> {
        let mut estado = super::ler_o_estado(&self.disco)?;
        let a = inicio_da_area();
        estado[a..a + 2 * TAM_COPIA].copy_from_slice(cru);
        super::escrever_no_estado(&self.disco, &estado)
    }

    /// A máquina na versão `geracao` do slot `slot`, com a identidade
    /// `publica` aberta do selo e a persistência disponível.
    fn conferir(
        &self,
        m: &mut Ligada,
        o_que: &str,
        slot: &str,
        geracao: u64,
        publica: &[u8; 32],
    ) -> Result<(), String> {
        situacao(m)?.na_versao(o_que, slot, geracao)?;
        if p::identidade_com_origem(m, "sealed")? != *publica {
            return Err(format!("{o_que}: abriu outra identidade que a nascida"));
        }
        let estado = p::persistencia_de(m)?;
        if estado.estado != "available" {
            return Err(format!(
                "{o_que}: a persistencia {} ({})",
                estado.estado, estado.motivo
            ));
        }
        Ok(())
    }

    /// O `/etc/duke` da raiz montada — sem as exceções da medida —, num
    /// diretório `nome` do operador: o ponto de partida da configuração
    /// nova, e a de antes para escrever de volta.
    fn etc_duke_em(&self, nome: &str) -> Result<PathBuf, String> {
        let destino = self.dir.join(nome);
        let _ = std::fs::remove_dir_all(&destino);
        std::fs::create_dir_all(&destino).map_err(|e| format!("{}: {e}", destino.display()))?;
        for (caminho, bytes) in &self.arquivos {
            let Some(relativo) = caminho.strip_prefix("etc/duke/") else {
                continue;
            };
            if atualizacao::configuracao::e_excecao(relativo.as_bytes()) {
                continue;
            }
            super::escrever_na_arvore(&destino, relativo, bytes)?;
        }
        Ok(destino)
    }

    /// O operador escreve a raiz, com a máquina desligada: a árvore dela
    /// com o `/etc/duke` trocado pelo de `novo` pela ferramenta
    /// (`configuracao::escrever`, que confere o `c` aprovado antes e
    /// depois), e a partição de dados regravada.
    fn escrever_a_raiz(&self, novo: &Path, c: &[u8; 32]) -> Result<(), String> {
        let arvore = self.dir.join("arvore-da-raiz");
        let _ = std::fs::remove_dir_all(&arvore);
        std::fs::create_dir_all(&arvore).map_err(|e| format!("{}: {e}", arvore.display()))?;
        for (caminho, bytes) in &self.arquivos {
            super::escrever_na_arvore(&arvore, caminho, bytes)?;
        }
        super::configuracao::escrever(novo, &arvore, c)?;
        let r = super::regravar_a_raiz(&self.disco, &arvore);
        let _ = std::fs::remove_dir_all(&arvore);
        r
    }

    /// `system.update` com a `acao` da configuração nova de `C` = `c`, pelo
    /// quórum dos administradores do operador: a resposta.
    fn quorum_da_configuracao(
        &self,
        agente: &mut AgenteNaPorta,
        acao: &str,
        c: &[u8; 32],
    ) -> Result<String, String> {
        super::quorum_pelo_operador(
            agente,
            "system.update",
            &format!(
                r#"{{"action":"{acao}","configuration":"{}"}}"#,
                sigilo::hex(c)
            ),
            &self.administradores[..2],
        )
    }

    fn apagar(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_file(&self.disco);
    }
}

/// Um arquivo da configuração nova encenado pelo agente: a resposta tem de
/// dizer que encenou.
fn encenar_um(agente: &mut AgenteNaPorta, caminho: &str, bytes: &[u8]) -> Result<(), String> {
    let r = agente.pedir_com_anexo(
        "configuration.stage",
        &format!(r#"{{"path":"{caminho}"}}"#),
        bytes,
    )?;
    if !r.contains(r#""staged""#) {
        return Err(format!("o configuration.stage recusou {caminho}\n  {r}"));
    }
    Ok(())
}

/// A raiz com a configuração de `o_que` não abre a identidade: nenhum selo
/// confere — o S2 dela morreu no avanço.
fn nao_abre(pr: &Producao, arch: Arquitetura, o_que: &str) -> Result<(), String> {
    let mut m = pr.subir(arch)?;
    let r = nao_abre_nesta(&mut m, o_que);
    m.cortar_a_energia()?;
    r
}

/// Na máquina de pé `m`, nenhum selo da identidade abriu: [`nao_abre`].
fn nao_abre_nesta(m: &mut Ligada, o_que: &str) -> Result<(), String> {
    let vista = p::identidade_vista(m)?;
    // A medição saiu do conjunto vivo no avanço: nem o S1 dela confere (a
    // versão ou a configuração não são as aprovadas), ou o S2 morreu.
    let recusas = [
        "nenhum selo da identidade confere",
        "a versao ou a configuracao nao sao as aprovadas para este selo",
    ];
    if vista.origem != "none" || !vista.erro.as_deref().is_some_and(|e| recusas.contains(&e)) {
        return Err(format!(
            "{o_que} abriu, ou recusou por outro motivo: {} ({:?})",
            vista.origem, vista.erro
        ));
    }
    Ok(())
}

/// A configuração nova pelo quórum na imagem de produção com a identidade
/// nascida (R13-I4, I5.2; o desenho, §3.2): a política de exemplo inteira
/// encenada pelo agente do operador, com uma linha a mais — e o registro
/// de pessoas, segredo já tomado, não encenado: o `C_c` do kernel, pelo
/// resumo guardado, é o que o `xtask` calcula dos arquivos (A7) —; o
/// encenado trocado depois da aprovação é recusado (A6); o `configure`
/// arma a `C_c`; a raiz escrita pela ferramenta do operador; o boot sob a
/// `C_c` abre a identidade do selo; a confirmação pelo quórum; e então a
/// raiz de antes não abre mais nada, e a nova abre.
fn a_configuracao_nova_pelo_quorum(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "configuracao")?;
    let r = (|| -> Result<String, String> {
        let velho = pr.etc_duke_em("configuracao-velha")?;
        let c_a = super::configuracao::c_do_diretorio(&velho)?;
        let novo = pr.etc_duke_em("configuracao-nova")?;
        let mut politica =
            std::fs::read(novo.join("politica")).map_err(|e| format!("a politica: {e}"))?;
        politica.extend_from_slice(b"# a configuracao nova da bancada\n");
        std::fs::write(novo.join("politica"), &politica).map_err(|e| format!("{e}"))?;
        let c_c = super::configuracao::c_do_diretorio(&novo)?;
        let mut m = pr.subir(arch)?;
        let armada = (|| -> Result<[u8; 32], String> {
            let publica = p::identidade_com_origem(&mut m, "born")?;
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
            // O encenado trocado depois da aprovação: outro `C` (A6).
            let mut outra = politica.clone();
            outra.extend_from_slice(b"# outra linha, depois da aprovacao\n");
            encenar_um(&mut agente, "politica", &outra)?;
            let r = pr.quorum_da_configuracao(&mut agente, "configure", &c_c)?;
            if p::executou(&r) || !r.contains("o C assinado nao e o do encenado") {
                return Err(format!(
                    "o encenado trocado depois da aprovacao foi aceito (A6)\n  {r}"
                ));
            }
            encenar_um(&mut agente, "politica", &politica)?;
            let r = pr.quorum_da_configuracao(&mut agente, "configure", &c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "o configure com o C que o xtask calcula dos arquivos, sem o registro de pessoas, nao executou (A7)\n  {r}"
                ));
            }
            Ok(publica)
        })();
        m.cortar_a_energia()?;
        let publica = armada?;
        pr.escrever_a_raiz(&novo, &c_c)?;
        // O boot sob a `C_c`: a identidade abre do selo; a confirmação.
        let mut m = pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            pr.conferir(&mut m, "o boot sob a configuracao nova", "a", 1, &publica)?;
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
            let r = pr.quorum_da_configuracao(&mut agente, "confirm-configuration", &c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "a confirmacao da configuracao nova nao executou\n  {r}"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        // A raiz de antes não abre mais nada; a nova abre.
        pr.escrever_a_raiz(&velho, &c_a)?;
        nao_abre(&pr, arch, "a raiz de antes da confirmacao")?;
        pr.escrever_a_raiz(&novo, &c_c)?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "a configuracao confirmada", "a", 1, &publica);
        m.cortar_a_energia()?;
        r?;
        Ok(format!(
            "C_a {} -> C_c {} pelo quorum do operador, com a politica de exemplo inteira encenada; a raiz de antes nao abre; identidade {}",
            &sigilo::hex(&c_a)[..8],
            &sigilo::hex(&c_c)[..8],
            &sigilo::hex(&publica)[..8]
        ))
    })();
    pr.apagar();
    r
}

/// O cancelamento da `C_c` cortado entre o A1 e o A4 com a raiz em `C_c`
/// (o desenho da R13-I4, §6, I5.2; A4 (b)): a configuração nova encenada
/// pela ferramenta do operador e armada pelo quórum, a raiz escrita, e no
/// boot sob ela o `cancel` cai entre o registro e a área. O boot seguinte,
/// com a raiz ainda em `C_c`, completa o avanço e **para** — sem laço —,
/// dizendo o `C_a` a escrever; outro boot em `C_c` não abre nada; com a raiz
/// de volta em `C_a`, a máquina abre, e a auditoria diz o boot fora.
fn o_cancelamento_da_configuracao_no_corte(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "configuracao-corte")?;
    let r = (|| -> Result<String, String> {
        let velho = pr.etc_duke_em("configuracao-velha")?;
        let c_a = super::configuracao::c_do_diretorio(&velho)?;
        let novo = pr.etc_duke_em("configuracao-nova")?;
        let mut agentes = std::fs::read_to_string(novo.join("agentes"))
            .map_err(|e| format!("os agentes: {e}"))?;
        let (_, linha, _) = producao::chave_nova("agente", "bancada-c", Some("observador"))?;
        agentes.push_str(&linha);
        std::fs::write(novo.join("agentes"), agentes).map_err(|e| format!("{e}"))?;
        let mut m = pr.subir(arch)?;
        let armada = (|| -> Result<([u8; 32], [u8; 32]), String> {
            let publica = p::identidade_com_origem(&mut m, "born")?;
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
            let (c_c, _) = super::configuracao::encenar(&mut agente, &novo)?;
            let r = pr.quorum_da_configuracao(&mut agente, "configure", &c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "o configure pela ferramenta do operador nao executou\n  {r}"
                ));
            }
            Ok((publica, c_c))
        })();
        m.cortar_a_energia()?;
        let (publica, c_c) = armada?;
        pr.escrever_a_raiz(&novo, &c_c)?;
        // No boot sob a `C_c`, o cancelamento cai entre o A1 e o A4: nem o
        // controle (o A3) nem a área (o A2).
        p::plano(
            &pr.disco,
            p::Plano {
                ponto: p::ponto::AREA_ANTES_DO_CONTROLE,
                tipo: OPERACAO,
                gravacao: 1,
                ..p::Plano::default()
            },
        )?;
        let m = pr.subir(arch)?;
        let cancelar = {
            let (sistema, administradores) = (pr.sistema, pr.administradores.clone());
            std::thread::spawn(move || {
                AgenteNaPorta::conectar_com_publica(arch, 1, &sistema, &publica).and_then(
                    |mut a| {
                        super::quorum_pelo_operador(
                            &mut a,
                            "system.update",
                            &format!(
                                r#"{{"action":"cancel","configuration":"{}"}}"#,
                                sigilo::hex(&c_c)
                            ),
                            &administradores[..2],
                        )
                    },
                )
            })
        };
        let caiu = m.esperar_a_queda();
        let _ = cancelar.join();
        p::sem_plano(&pr.disco)?;
        if caiu? != p::ponto::AREA_ANTES_DO_CONTROLE {
            return Err("o cancelamento da configuracao nao caiu entre o A1 e o A4".into());
        }
        // O boot seguinte, com a raiz ainda em `C_c`: completa o avanço e
        // para, com o `C_a` a escrever.
        let mut m = pr.subir(arch)?;
        let info = m.pedir("system.info", "{}");
        let segunda = m.pedir("system.info", "{}");
        m.cortar_a_energia()?;
        let info = info?;
        let escrever = format!(r#""write_configuration":"{}""#, sigilo::hex(&c_a));
        if !info.contains(r#""outside_live_set":true"#) || !info.contains(&escrever) {
            return Err(format!(
                "o boot sob a configuracao cancelada nao ficou fora com o C_a a escrever\n  {info}"
            ));
        }
        if !segunda?.contains(&escrever) {
            return Err("o boot fora na dimensao da configuracao nao ficou parado".into());
        }
        // Outro boot em `C_c`: nada abre.
        nao_abre(&pr, arch, "a configuracao cancelada")?;
        // A raiz de volta em `C_a`: a máquina abre, e a auditoria diz.
        pr.escrever_a_raiz(&velho, &c_a)?;
        let mut m = pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            pr.conferir(&mut m, "a configuracao de antes escrita", "a", 1, &publica)?;
            let mut a = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
            auditado_por(
                |c, p| a.pedir(c, p),
                "system.identity",
                "ALLOW",
                "fora do conjunto vivo",
            )
        })();
        m.cortar_a_energia()?;
        r?;
        Ok(format!(
            "o cancelamento de C_c {} cortado; o boot seguinte completou e parou dizendo C_a {}; C_c nao abre mais; C_a abre",
            &sigilo::hex(&c_c)[..8],
            &sigilo::hex(&c_a)[..8]
        ))
    })();
    pr.apagar();
    r
}

/// A máquina no slot `slot`, conferida, com a autoridade e a identidade
/// `publica` aberta do selo e a persistência disponível — com a versão ou a
/// configuração nova ainda armadas, que [`Producao::conferir`] não aceita.
fn abre_armada(m: &mut Ligada, o_que: &str, slot: &str, publica: &[u8; 32]) -> Result<(), String> {
    let s = situacao(m)?;
    s.exigir(
        o_que,
        s.slot == slot && s.conferida && s.autoridade == "granted",
    )?;
    if p::identidade_com_origem(m, "sealed")? != *publica {
        return Err(format!("{o_que}: abriu outra identidade que a nascida"));
    }
    let estado = p::persistencia_de(m)?;
    if estado.estado != "available" {
        return Err(format!(
            "{o_que}: a persistencia {} ({})",
            estado.estado, estado.motivo
        ));
    }
    Ok(())
}

/// O que o pedido conjunto armou: a identidade nascida, os dois `M` e os
/// dois `C`, e o `/etc/duke` de antes e o novo.
struct Conjunta {
    publica: [u8; 32],
    c_a: [u8; 32],
    c_c: [u8; 32],
    velho: PathBuf,
    novo: PathBuf,
}

/// O primeiro boot da imagem de produção `(M_a, C_a)`, com a identidade
/// nascida: a versão 2 escrita pelo agente do operador; um `configure` que
/// tira do registro de atualização a chave que assinou `M_a`, recusado
/// (A9); a configuração nova — a política de exemplo com uma linha a mais
/// — encenada pela ferramenta do operador; e o pedido conjunto
/// `install`+`configuration` pelo quórum, com os quatro pares
/// `(M_a|M_c) × (C_a|C_c)` enumerados (o desenho da R13-I4, §3.4, A9). A
/// energia cortada sem reiniciar: o controle aponta para a tentativa.
fn armar_a_conjunta(pr: &Producao, arch: Arquitetura) -> Result<Conjunta, String> {
    let m_a = manifesto_no_slot(&pr.disco, Slot::A)?;
    let m_c = pr.v2.resumo;
    let velho = pr.etc_duke_em("conjunta-velha")?;
    let c_a = super::configuracao::c_do_diretorio(&velho)?;
    let novo = pr.etc_duke_em("conjunta-nova")?;
    let mut politica =
        std::fs::read(novo.join("politica")).map_err(|e| format!("a politica: {e}"))?;
    politica.extend_from_slice(b"# a configuracao nova da atualizacao conjunta\n");
    std::fs::write(novo.join("politica"), &politica).map_err(|e| format!("{e}"))?;
    let c_c = super::configuracao::c_do_diretorio(&novo)?;
    let sem_a_chave = pr.etc_duke_em("conjunta-sem-a-chave")?;
    let (_, linha, _) = producao::chave_nova("atualizacao", "publicador-2", None)?;
    std::fs::write(sem_a_chave.join("atualizacao"), linha).map_err(|e| format!("{e}"))?;
    let mut m = pr.subir(arch)?;
    let r = (|| -> Result<[u8; 32], String> {
        let (publica, mut agente) = pr.escrever_a_versao_2(arch, &mut m)?;
        // O `configure` que tira a chave de `M_a`: recusado (A9).
        let (c_x, _) = super::configuracao::encenar(&mut agente, &sem_a_chave)?;
        let r = pr.quorum_da_configuracao(&mut agente, "configure", &c_x)?;
        if p::executou(&r) || !r.contains("que assinou uma versao do conjunto vivo") {
            return Err(format!(
                "o configure que tira a chave de M_a do registro de atualizacao nao foi recusado (A9)\n  {r}"
            ));
        }
        let (encenado, _) = super::configuracao::encenar(&mut agente, &novo)?;
        if encenado != c_c {
            return Err("o C encenado pela ferramenta nao e o do diretorio novo".into());
        }
        let par =
            |m: &[u8; 32], c: &[u8; 32]| format!(r#""{}:{}""#, sigilo::hex(m), sigilo::hex(c));
        let pares = [
            par(&m_a, &c_a),
            par(&m_a, &c_c),
            par(&m_c, &c_a),
            par(&m_c, &c_c),
        ];
        let r = super::quorum_pelo_operador(
            &mut agente,
            "system.update",
            &format!(
                r#"{{"action":"install","manifest":"{}","configuration":"{}","pairs":[{}]}}"#,
                sigilo::hex(&m_c),
                sigilo::hex(&c_c),
                pares.join(",")
            ),
            &pr.administradores[..2],
        )?;
        if !p::executou(&r) {
            return Err(format!(
                "o pedido conjunto install+configuration com os quatro pares nao executou\n  {r}"
            ));
        }
        Ok(publica)
    })();
    m.cortar_a_energia()?;
    Ok(Conjunta {
        publica: r?,
        c_a,
        c_c,
        velho,
        novo,
    })
}

/// O controle de boot sem a tentativa, como quem tem o disco o deixa: o
/// boot seguinte é a versão ativa, e a reconciliação o aponta de volta
/// para a tentativa pelo journal.
fn sem_a_tentativa(disco: &Path) -> Result<(), String> {
    forjar(disco, |c| {
        c.tentativa = None;
        c.restantes = 0;
    })
}

/// A atualização conjunta (o desenho da R13-I4, §3.4 e o plano da §7; a
/// I-5 da revisão adversarial do lote da troca), na imagem de produção com
/// a identidade nascida: o pedido conjunto pelo quórum, com os quatro
/// pares — e antes dele o `configure` que tira a chave de `M_a`, recusado
/// —; os quatro boots `(M_a|M_c) × (C_a|C_c)` abrem a identidade do selo —
/// os dois de `M_a` com o controle sem a tentativa, e os de `M_c` pela
/// tentativa, que confirma a versão —; a configuração confirmada pelo
/// quórum no boot `(M_c, C_c)`; e então só a final abre: a raiz de antes
/// não abre mais nada.
fn a_atualizacao_conjunta(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "conjunta")?;
    let r = (|| -> Result<String, String> {
        let a = armar_a_conjunta(&pr, arch)?;
        let publica = a.publica;
        // `(M_a, C_a)` e `(M_a, C_c)`, com a versão e a configuração armadas.
        for (dir, c, o_que) in [
            (&a.velho, &a.c_a, "(M_a, C_a) com a conjunta armada"),
            (&a.novo, &a.c_c, "(M_a, C_c) com a conjunta armada"),
        ] {
            pr.escrever_a_raiz(dir, c)?;
            sem_a_tentativa(&pr.disco)?;
            let mut m = pr.subir(arch)?;
            let r = abre_armada(&mut m, o_que, "a", &publica);
            m.cortar_a_energia()?;
            r?;
        }
        // `(M_c, C_a)`: a tentativa abre e confirma a versão; a configuração
        // continua armada.
        pr.escrever_a_raiz(&a.velho, &a.c_a)?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "(M_c, C_a): a versao confirmada", "b", 2, &publica);
        m.cortar_a_energia()?;
        r?;
        // `(M_c, C_c)`: abre, e a configuração se confirma pelo quórum.
        pr.escrever_a_raiz(&a.novo, &a.c_c)?;
        let mut m = pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            pr.conferir(&mut m, "(M_c, C_c) antes da confirmacao", "b", 2, &publica)?;
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
            let r = pr.quorum_da_configuracao(&mut agente, "confirm-configuration", &a.c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "a confirmacao da configuracao no boot (M_c, C_c) nao executou\n  {r}"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        // Só a final abre: a raiz de antes não abre mais nada.
        pr.escrever_a_raiz(&a.velho, &a.c_a)?;
        nao_abre(&pr, arch, "(M_c, C_a) depois das duas confirmacoes")?;
        pr.escrever_a_raiz(&a.novo, &a.c_c)?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "(M_c, C_c) confirmada", "b", 2, &publica);
        m.cortar_a_energia()?;
        r?;
        Ok(format!(
            "producao-1 -> producao-2 e C_a {} -> C_c {} num pedido so, com os quatro pares; os quatro boots abriram; so (M_c, C_c) abre depois; o configure sem a chave de M_a recusado; identidade {}",
            &sigilo::hex(&a.c_a)[..8],
            &sigilo::hex(&a.c_c)[..8],
            &sigilo::hex(&publica)[..8]
        ))
    })();
    pr.apagar();
    r
}

/// A volta da tentativa da atualização conjunta com a raiz nova (o plano da
/// R13-I4, §7; a I-5 da revisão adversarial do lote da troca): o pedido
/// conjunto armado, a raiz escrita na `C_c`, e a versão 2 em pânico antes
/// de se confirmar em toda tentativa. O iniciador conta três, e a versão 1
/// volta e desfaz **sob a `C_c`** — `(M_a, C_c)`, do conjunto vivo —, com a
/// identidade nascida; a configuração continua armada e se confirma pelo
/// quórum nesse boot. Depois, a raiz de antes não abre mais, e a nova abre
/// na versão 1.
fn a_volta_da_conjunta_com_a_raiz_nova(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "conjunta-volta")?;
    let r = (|| -> Result<String, String> {
        let a = armar_a_conjunta(&pr, arch)?;
        let publica = a.publica;
        pr.escrever_a_raiz(&a.novo, &a.c_c)?;
        p::plano(
            &pr.disco,
            p::Plano {
                ponto: ponto::ANTES_DA_CONFIRMACAO,
                bandeiras: PANICO_NA_CONFIRMACAO,
                ..p::Plano::default()
            },
        )?;
        let mut m = pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            let s = situacao(&mut m)?;
            s.na_versao("a volta da conjunta sob a C_c", "a", 1)?;
            s.exigir(
                "a velha, desfeita",
                s.modo == "desfeita" && s.reconciliacao == "desfazer",
            )?;
            if p::identidade_com_origem(&mut m, "sealed")? != publica {
                return Err("a versao 1 de volta sob a C_c abriu outra identidade".into());
            }
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
            let r = pr.quorum_da_configuracao(&mut agente, "confirm-configuration", &a.c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "a confirmacao da configuracao depois da volta da versao nao executou\n  {r}"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        p::sem_plano(&pr.disco)?;
        pr.escrever_a_raiz(&a.velho, &a.c_a)?;
        nao_abre(
            &pr,
            arch,
            "(M_a, C_a) depois da confirmacao da configuracao",
        )?;
        pr.escrever_a_raiz(&a.novo, &a.c_c)?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "(M_a, C_c) confirmada", "a", 1, &publica);
        m.cortar_a_energia()?;
        r?;
        Ok(format!(
            "a conjunta armada, a raiz em C_c {}; a versao 2 em panico nas {TENTATIVAS} tentativas voltou para a 1 sob a C_c, com a identidade {}; a configuracao confirmada; C_a {} nao abre",
            &sigilo::hex(&a.c_c)[..8],
            &sigilo::hex(&publica)[..8],
            &sigilo::hex(&a.c_a)[..8]
        ))
    })();
    pr.apagar();
    r
}

// ---------------------------------------------------------------------------
// A troca do iniciador prevista (R13-I6, I6.3: a C-3 (p) do PCR 4)
// ---------------------------------------------------------------------------

/// Um `.efi` do iniciador, fora da árvore de build, e o Authenticode dele.
#[derive(Clone)]
struct Efi {
    caminho: PathBuf,
    authenticode: [u8; 32],
}

/// Uma ligação nova do iniciador de depuração, copiada para `destino`: o
/// mesmo código, ligado de novo — o ligador grava no PE a hora da ligação e
/// um identificador novo do PDB, e cada ligação dá outro Authenticode, sem
/// nada artificial. O Authenticode não é nenhum de `outros`.
fn outra_ligacao(arch: Arquitetura, destino: &Path, outros: &[[u8; 32]]) -> Result<Efi, String> {
    let fonte = super::raiz_do_projeto().join("iniciador/src/main.rs");
    for _ in 0..3 {
        // A hora da ligação tem segundos: duas no mesmo segundo podem
        // repetir o cabeçalho, e o identificador do PDB ainda as separa.
        std::thread::sleep(Duration::from_millis(1100));
        std::fs::File::options()
            .append(true)
            .open(&fonte)
            .and_then(|f| f.set_modified(std::time::SystemTime::now()))
            .map_err(|e| format!("{}: {e}", fonte.display()))?;
        let efi = super::build_do_iniciador(arch, false)?;
        std::fs::copy(&efi, destino).map_err(|e| format!("{}: {e}", destino.display()))?;
        let (_, authenticode) = super::plataforma::arquivo_do_iniciador(destino)?;
        if !outros.contains(&authenticode) {
            return Ok(Efi {
                caminho: destino.to_path_buf(),
                authenticode,
            });
        }
    }
    Err("tres ligacoes do iniciador deram um Authenticode repetido".into())
}

/// Onde as ligações do iniciador dos cenários da troca ficam: fora do
/// diretório de cada máquina, que o cenário apaga.
fn dir_das_ligacoes(arch: Arquitetura) -> Result<PathBuf, String> {
    let d = super::raiz_do_estado().join(format!("troca-do-iniciador-{}", arch.nome()));
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    Ok(d)
}

/// A máquina da troca do iniciador: a imagem com a plataforma aprovada, a
/// raiz de antes (`velho`, a `C_a`, com o iniciador `a`) e a nova (`novo`,
/// a `C_c`, com o `plataforma/iniciador` de `b`), e uma ligação que o
/// quórum não aprovou (`x`), quando o cenário a pede.
struct Troca {
    pr: Producao,
    velho: PathBuf,
    c_a: [u8; 32],
    novo: PathBuf,
    c_c: [u8; 32],
    a: Efi,
    b: Efi,
    x: Option<Efi>,
    /// As variáveis do firmware com o `dbx` da `C_c`, quando ela o declara
    /// (a C-3 (p) do PCR 7, a I6.4): o que o operador escreve pelo setup do
    /// firmware, fora do Duke.
    vars: Option<PathBuf>,
    /// O que a `C_c` muda na plataforma.
    muda: Muda,
}

/// O que a configuração nova da troca muda na plataforma: o iniciador (o
/// PCR 4, a I6.3), o `dbx` (o PCR 7, a I6.4), ou os dois.
#[derive(Clone, Copy)]
struct Muda {
    iniciador: bool,
    dbx: bool,
}

/// O `dbx` que a `C_c` da troca declara: uma lista de resumos que o firmware
/// aceita no modo de configuração.
fn dbx_da_troca() -> Vec<u8> {
    super::bancada_efi::lista_de_resumos(&[b"duke: o dbx da troca"])
}

/// As variáveis do firmware desta máquina com o [`dbx_da_troca`]: uma vez
/// por execução da bancada — no ARM, um boot do programa EFI de bancada —,
/// ao lado das ligações do iniciador.
fn variaveis_com_o_dbx_da_troca(arch: Arquitetura) -> Result<PathBuf, String> {
    static FEITAS: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
    let mut feitas = FEITAS.lock().map_err(|_| "a trava das variaveis do dbx")?;
    if let Some(v) = feitas.as_ref().filter(|v| v.exists()) {
        return Ok(v.clone());
    }
    let dir = dir_das_ligacoes(arch)?;
    let destino = dir.join("vars-com-o-dbx.fd");
    let (codigo, modelo) = super::achar_o_firmware(arch)?;
    let feito = super::bancada_efi::variaveis_com_o_dbx(
        arch,
        &codigo,
        &modelo,
        &dbx_da_troca(),
        &destino,
        &dir.join("bancada-efi"),
    )?;
    println!("[atualizacao] as variaveis com o dbx novo: {feito}");
    *feitas = Some(destino.clone());
    Ok(destino)
}

impl Troca {
    /// A máquina, com o `a` da montagem — a última ligação — e, de
    /// `reusar`, o `b` de uma máquina anterior do mesmo cenário (que não é a
    /// última ligação); sem ele, o `b` e o `x` ligados agora.
    fn montar(b: &Bancada, nome: &str, reusar: Option<&Efi>) -> Result<Troca, String> {
        Troca::montar_com(
            b,
            nome,
            reusar,
            Muda {
                iniciador: true,
                dbx: false,
            },
        )
    }

    /// A máquina de [`Troca::montar`], com a `C_c` que muda o que `muda`
    /// diz: sem o iniciador, o `b` é o `a` e não há ligação nova; com o
    /// `dbx`, a raiz nova declara `plataforma/variaveis/dbx` com o
    /// [`dbx_da_troca`], e as variáveis do firmware com ele ficam prontas.
    fn montar_com(
        b: &Bancada,
        nome: &str,
        reusar: Option<&Efi>,
        muda: Muda,
    ) -> Result<Troca, String> {
        let pr = Producao::montar_com(b, nome, true)?;
        #[allow(clippy::type_complexity)]
        let partes =
            (|| -> Result<(PathBuf, [u8; 32], PathBuf, [u8; 32], Efi, Efi, Option<Efi>), String> {
                let velho = pr.etc_duke_em("plataforma-velha")?;
                let c_a = super::configuracao::c_do_diretorio(&velho)?;
                let declarado = std::fs::read(velho.join(super::plataforma::CAMINHO_NO_ETC_DUKE))
                    .map_err(|e| format!("o iniciador declarado: {e}"))?;
                // O `.efi` que a montagem pôs na ESP: o declarado da `C_a`.
                let a_efi = pr.dir.join("iniciador-a.efi");
                std::fs::copy(super::build_do_iniciador(b.arch, false)?, &a_efi)
                    .map_err(|e| format!("{}: {e}", a_efi.display()))?;
                let (arquivo_a, authenticode) = super::plataforma::arquivo_do_iniciador(&a_efi)?;
                if arquivo_a != declarado {
                    return Err("o iniciador da ESP nao e o declarado da raiz".into());
                }
                let a = Efi {
                    caminho: a_efi,
                    authenticode,
                };
                let (b_, x) = match reusar {
                    _ if !muda.iniciador => (a.clone(), None),
                    Some(e) if e.authenticode != a.authenticode => (e.clone(), None),
                    Some(_) => return Err("o iniciador reusado e o da montagem".into()),
                    None => {
                        let ligacoes = dir_das_ligacoes(b.arch)?;
                        let b_ = outra_ligacao(b.arch, &ligacoes.join("b.efi"), &[a.authenticode])?;
                        let x = outra_ligacao(
                            b.arch,
                            &ligacoes.join("x.efi"),
                            &[a.authenticode, b_.authenticode],
                        )?;
                        (b_, Some(x))
                    }
                };
                // A `C_c`: a raiz de antes com o `plataforma/iniciador` de `b`,
                // como o `plataforma calcular --saida` o grava.
                let novo = pr.etc_duke_em("plataforma-nova")?;
                std::fs::write(
                    novo.join(super::plataforma::CAMINHO_NO_ETC_DUKE),
                    super::plataforma::texto_do_arquivo(&b_.authenticode),
                )
                .map_err(|e| format!("o iniciador novo: {e}"))?;
                if muda.dbx {
                    super::escrever_na_arvore(&novo, "plataforma/variaveis/dbx", &dbx_da_troca())?;
                }
                let c_c = super::configuracao::c_do_diretorio(&novo)?;
                Ok((velho, c_a, novo, c_c, a, b_, x))
            })();
        let vars = match partes {
            Ok(_) if muda.dbx => variaveis_com_o_dbx_da_troca(b.arch).map(Some),
            _ => Ok(None),
        };
        match (partes, vars) {
            (Ok((velho, c_a, novo, c_c, a, b, x)), Ok(vars)) => Ok(Troca {
                pr,
                velho,
                c_a,
                novo,
                c_c,
                a,
                b,
                x,
                vars,
                muda,
            }),
            (Err(e), _) | (_, Err(e)) => {
                pr.apagar();
                Err(e)
            }
        }
    }

    /// O primeiro boot: a identidade nasce, e o operador encena a `C_c`
    /// pela ferramenta e a arma pelo quórum. Devolve a pública.
    fn nascer_e_configurar(&self, arch: Arquitetura) -> Result<[u8; 32], String> {
        let mut m = self.pr.subir(arch)?;
        let r = (|| -> Result<[u8; 32], String> {
            let publica = p::identidade_com_origem(&mut m, "born")?;
            let mut agente =
                AgenteNaPorta::conectar_com_publica(arch, 1, &self.pr.sistema, &publica)?;
            let (c_c, caminhos) = super::configuracao::encenar(&mut agente, &self.novo)?;
            // O `encenar` do operador leva também o registro de pessoas, um
            // segredo cujo resumo a máquina não mostra.
            let tem = |caminho: &str| caminhos.iter().any(|c| c == caminho);
            if c_c != self.c_c
                || (self.muda.iniciador && !tem(super::plataforma::CAMINHO_NO_ETC_DUKE))
                || (self.muda.dbx && !tem("plataforma/variaveis/dbx"))
            {
                return Err(format!(
                    "o encenado da troca nao tem o que ela muda, ou da outro C: {caminhos:?}"
                ));
            }
            let r = self
                .pr
                .quorum_da_configuracao(&mut agente, "configure", &self.c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "o configure da troca do iniciador nao executou\n  {r}"
                ));
            }
            Ok(publica)
        })();
        m.cortar_a_energia()?;
        r
    }

    /// A raiz `raiz` (a velha ou a nova) e o `.efi` `efi` na ESP, pelas
    /// ferramentas do operador, com a máquina desligada.
    fn escrever(&self, nova: bool, efi: &Efi) -> Result<(), String> {
        if nova {
            self.pr.escrever_a_raiz(&self.novo, &self.c_c)?;
        } else {
            self.pr.escrever_a_raiz(&self.velho, &self.c_a)?;
        }
        super::plataforma::escrever_o_iniciador(&self.pr.disco, &efi.caminho, &efi.authenticode)
    }

    /// Com a raiz e o `.efi`, a identidade `publica` abre do selo.
    fn abre(
        &self,
        arch: Arquitetura,
        nova: bool,
        efi: &Efi,
        o_que: &str,
        publica: &[u8; 32],
    ) -> Result<(), String> {
        self.escrever(nova, efi)?;
        let mut m = self.pr.subir(arch)?;
        let r = self.pr.conferir(&mut m, o_que, "a", 1, publica);
        m.cortar_a_energia()?;
        r
    }

    /// Com a raiz e o `.efi`, nada abre.
    fn nao_abre(
        &self,
        arch: Arquitetura,
        nova: bool,
        efi: &Efi,
        o_que: &str,
    ) -> Result<(), String> {
        self.escrever(nova, efi)?;
        nao_abre(&self.pr, arch, o_que)
    }

    /// A máquina, com as variáveis do firmware com o `dbx` novo
    /// (`dbx_novo`) ou com as de fábrica, as de antes.
    fn subir_com(&self, arch: Arquitetura, dbx_novo: bool) -> Result<Ligada, String> {
        if !dbx_novo {
            return self.pr.subir(arch);
        }
        let vars = self
            .vars
            .clone()
            .ok_or("a maquina da troca nao tem as variaveis com o dbx novo")?;
        let (codigo, _) = super::achar_o_firmware(arch)?;
        Ligada::subir_esperando(
            arch,
            &Artefato::Disco(self.pr.disco.clone()),
            Ambiente::ligar(arch, None)?
                .com_disco(self.pr.disco.clone())
                .com_firmware(codigo, vars),
            espera(arch),
        )
    }

    /// Com a raiz, o `.efi` e as variáveis, a identidade `publica` abre.
    fn abre_com(
        &self,
        arch: Arquitetura,
        nova: bool,
        efi: &Efi,
        dbx_novo: bool,
        o_que: &str,
        publica: &[u8; 32],
    ) -> Result<(), String> {
        self.escrever(nova, efi)?;
        let mut m = self.subir_com(arch, dbx_novo)?;
        let r = self.pr.conferir(&mut m, o_que, "a", 1, publica);
        m.cortar_a_energia()?;
        r
    }

    /// Com a raiz, o `.efi` e as variáveis, nada abre.
    fn nao_abre_com(
        &self,
        arch: Arquitetura,
        nova: bool,
        efi: &Efi,
        dbx_novo: bool,
        o_que: &str,
    ) -> Result<(), String> {
        self.escrever(nova, efi)?;
        let mut m = self.subir_com(arch, dbx_novo)?;
        let r = nao_abre_nesta(&mut m, o_que);
        m.cortar_a_energia()?;
        r
    }

    /// O quórum de `acao` sobre a `C_c`, com a máquina de pé.
    fn quorum(&self, arch: Arquitetura, publica: &[u8; 32], acao: &str) -> Result<String, String> {
        let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &self.pr.sistema, publica)?;
        self.pr.quorum_da_configuracao(&mut agente, acao, &self.c_c)
    }
}

/// A troca do iniciador prevista (o desenho da I6, §3.4): o operador
/// calcula o Authenticode do `.efi` novo — outra ligação do iniciador —,
/// encena o `plataforma/iniciador` novo e o arma pelo quórum; escreve a raiz
/// e a ESP pelas ferramentas; sob a `C_c` e o iniciador novo a identidade
/// abre; a volta antes de confirmar — a raiz e o `.efi` de antes — abre a
/// `C_a`, selada com o PCR 4 de antes também pelo passo R do boot sob a
/// `C_c`; de novo sob a nova, a confirmação; e então o iniciador de antes
/// não abre mais, nem com a raiz de antes, nem com a nova.
fn a_troca_do_iniciador_prevista(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar(b, "troca-prevista", None)?;
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        t.abre(
            arch,
            true,
            &t.b,
            "a troca prevista: a raiz e o iniciador novos",
            &publica,
        )?;
        t.abre(
            arch,
            false,
            &t.a,
            "a volta antes de confirmar: a raiz e o iniciador de antes",
            &publica,
        )?;
        t.escrever(true, &t.b)?;
        let mut m = t.pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            t.pr.conferir(&mut m, "de novo sob a troca", "a", 1, &publica)?;
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &t.pr.sistema, &publica)?;
            let r =
                t.pr.quorum_da_configuracao(&mut agente, "confirm-configuration", &t.c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "a confirmacao da troca do iniciador nao executou\n  {r}"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        t.nao_abre(
            arch,
            false,
            &t.a,
            "a raiz e o iniciador de antes, depois da confirmacao",
        )?;
        t.nao_abre(
            arch,
            true,
            &t.a,
            "o iniciador de antes com a raiz nova, depois da confirmacao",
        )?;
        t.abre(arch, true, &t.b, "a troca confirmada", &publica)?;
        Ok(format!(
            "iniciador {} -> {} pela C_c {}; a volta abriu antes da confirmacao, e o de antes nao abre depois",
            &sigilo::hex(&t.a.authenticode)[..8],
            &sigilo::hex(&t.b.authenticode)[..8],
            &sigilo::hex(&t.c_c)[..8]
        ))
    })();
    t.pr.apagar();
    r
}

/// A troca a meio caminho (o desenho da I6, §3.4): com a `C_c` armada, a
/// raiz nova com a ESP de antes — o PCR 4 não é o previsto da `C_c`, e o
/// PCR 8 não é o da `C_a` — não abre; a ESP nova com a raiz de antes, o
/// mesmo; a raiz nova com um iniciador que o quórum não aprovou — outra
/// ligação — não abre nada; e a raiz e o iniciador de antes abrem.
fn a_troca_do_iniciador_a_meio_caminho(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar(b, "troca-meio", None)?;
    let Some(x) = t.x.clone() else {
        t.pr.apagar();
        return Err("a maquina da troca sem o iniciador nao aprovado".into());
    };
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        t.nao_abre(arch, true, &t.a, "a raiz nova sem a ESP nova")?;
        t.nao_abre(arch, false, &t.b, "a ESP nova sem a raiz nova")?;
        t.nao_abre(arch, true, &x, "a raiz nova com o iniciador nao aprovado")?;
        t.nao_abre(
            arch,
            false,
            &x,
            "a raiz de antes com o iniciador nao aprovado",
        )?;
        t.abre(arch, false, &t.a, "a raiz e o iniciador de antes", &publica)?;
        Ok(format!(
            "a meio caminho nada abre; o nao aprovado {} nao abre; o de antes {} abre",
            &sigilo::hex(&x.authenticode)[..8],
            &sigilo::hex(&t.a.authenticode)[..8]
        ))
    })();
    t.pr.apagar();
    r
}

/// A troca cancelada: armada, e cancelada pelo quórum num boot sob a `C_a`
/// — o conjunto vivo encolhe, e o avanço revoga a `C_c` —; a raiz e o
/// iniciador aprovados não abrem mais, e os de antes abrem.
fn a_troca_do_iniciador_cancelada(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar(b, "troca-cancelada", None)?;
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        // O boot ainda sob a `C_a`: o cancelamento.
        let mut m = t.pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            t.pr.conferir(&mut m, "a maquina com a troca armada", "a", 1, &publica)?;
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &t.pr.sistema, &publica)?;
            let r = t.pr.quorum_da_configuracao(&mut agente, "cancel", &t.c_c)?;
            if !p::executou(&r) {
                return Err(format!(
                    "o cancel da troca do iniciador nao executou\n  {r}"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        t.nao_abre(arch, true, &t.b, "a troca cancelada")?;
        t.abre(
            arch,
            false,
            &t.a,
            "a raiz e o iniciador de antes, depois do cancelamento",
            &publica,
        )?;
        Ok(format!(
            "a C_c {} cancelada nao abre; a C_a {} abre",
            &sigilo::hex(&t.c_c)[..8],
            &sigilo::hex(&t.c_a)[..8]
        ))
    })();
    t.pr.apagar();
    r
}

/// A troca do iniciador cancelada num boot sob ela (A4 (c); o adversário da
/// I6.3): a raiz e o iniciador novos cancelam a própria troca. O avanço sela
/// a `C_a` com o PCR 4 que o journal guarda para ela — o do iniciador de
/// antes —, e não com o deste boot: depois, a raiz de antes com o iniciador
/// novo não abre, nem a raiz e o iniciador novos, e a raiz e o iniciador de
/// antes abrem. A máquina reinicia ao fim do avanço (A4 (c)), e a resposta
/// do `cancel` pode não chegar: o que decide são os boots seguintes.
fn a_troca_do_iniciador_cancelada_sob_ela(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar(b, "troca-cancelada-sob-ela", None)?;
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        t.escrever(true, &t.b)?;
        let mut m = t.pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            t.pr.conferir(&mut m, "sob a troca armada", "a", 1, &publica)?;
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &t.pr.sistema, &publica)?;
            match t.pr.quorum_da_configuracao(&mut agente, "cancel", &t.c_c) {
                Ok(r) if !p::executou(&r) => Err(format!(
                    "o cancel da troca num boot sob ela nao executou\n  {r}"
                )),
                _ => Ok(()),
            }
        })();
        m.cortar_a_energia()?;
        r?;
        t.nao_abre(
            arch,
            false,
            &t.b,
            "a raiz de antes com o iniciador novo, depois do cancel sob a troca",
        )?;
        t.nao_abre(
            arch,
            true,
            &t.b,
            "a raiz e o iniciador novos, depois do cancel sob eles",
        )?;
        t.abre(
            arch,
            false,
            &t.a,
            "a raiz e o iniciador de antes, depois do cancel sob a troca",
            &publica,
        )?;
        Ok(format!(
            "o iniciador {} cancelou a propria troca; a C_a {} so abre com o de antes {}",
            &sigilo::hex(&t.b.authenticode)[..8],
            &sigilo::hex(&t.c_a)[..8],
            &sigilo::hex(&t.a.authenticode)[..8]
        ))
    })();
    t.pr.apagar();
    r
}

/// O `um_driver_antes` da I0 na troca do iniciador (só no x86: o AAVMF não
/// mede drivers): com a troca armada, um `Driver0000` benigno carregado
/// antes do iniciador muda o PCR 2, que nenhuma previsão toca — nem a raiz
/// e o iniciador novos, nem os de antes abrem com ele; sem ele, a troca
/// prevista abre.
fn a_troca_do_iniciador_com_um_driver_antes(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    if arch != Arquitetura::X86_64 {
        return Ok("so no x86: o AAVMF nao mede os drivers no PCR 2".into());
    }
    let t = Troca::montar(b, "troca-driver", None)?;
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        let (codigo, modelo) = super::achar_o_firmware(arch)?;
        let vars = t.pr.dir.join("vars-com-o-driver.fd");
        super::medicao::variaveis_com_o_driver(arch, &t.pr.disco, &modelo, &vars)?;
        let com_o_driver = |nova: bool, efi: &Efi, o_que: &str| -> Result<(), String> {
            t.escrever(nova, efi)?;
            let mut m = Ligada::subir_esperando(
                arch,
                &Artefato::Disco(t.pr.disco.clone()),
                Ambiente::ligar(arch, None)?
                    .com_disco(t.pr.disco.clone())
                    .com_firmware(codigo.clone(), vars.clone()),
                espera(arch),
            )?;
            let vista = p::identidade_vista(&mut m);
            m.cortar_a_energia()?;
            let vista = vista?;
            if vista.origem != "none" {
                return Err(format!(
                    "{o_que}: abriu com o driver antes ({})",
                    vista.origem
                ));
            }
            Ok(())
        };
        com_o_driver(true, &t.b, "a troca prevista com o driver")?;
        com_o_driver(false, &t.a, "a raiz e o iniciador de antes com o driver")?;
        t.abre(arch, true, &t.b, "a troca prevista sem o driver", &publica)?;
        Ok("o Driver0000 muda o PCR 2 e nada abre; sem ele, a troca prevista abre".into())
    })();
    t.pr.apagar();
    r
}

/// A troca do iniciador com a energia caindo (a C-3 (p) do PCR 4, com a
/// bancada de quedas da R13-I4): no `configure` da troca, entre o registro
/// (G1) e a área (G2) e no meio dela — o boot seguinte, sob a `C_a`, refaz a
/// área pelo passo R com a plataforma do journal, e então tanto a `C_a` com
/// o iniciador de antes quanto a `C_c` com o novo abrem —; e na confirmação,
/// num boot sob a `C_c`, em cada passo do avanço — entre o A3 e o A2, no
/// meio do A2, antes do avanço do índice (A4), antes da confirmação (A5),
/// antes da limpeza (A6) e no meio dela —: a máquina termina com a troca
/// confirmada, a identidade aberta sob a `C_c` e o iniciador novo, e o de
/// antes não abre mais.
fn a_troca_do_iniciador_com_a_energia_caindo(b: &Bancada) -> Result<String, String> {
    use p::ponto::{AREA_ANTES_DA_LIMPEZA, AREA_DA_PROXIMA_NA_COPIA_0, AREA_DA_PROXIMA_SELADA};
    use p::ponto::{AREA_LIMPA_NA_COPIA_0, GERACAO_AVANCADA, GERACAO_PENDENTE};
    const SELAGEM: u16 = diario::estado::tipo::SELAGEM;
    let arch = b.arch;
    let no_configure: [(u8, &str); 2] = [
        (AREA_DA_PROXIMA_SELADA, "entre G1 e G2"),
        (AREA_DA_PROXIMA_NA_COPIA_0, "no meio do G2"),
    ];
    let na_confirmacao: [(u8, u16, &str); 6] = [
        (AREA_DA_PROXIMA_SELADA, OPERACAO, "entre A3 e A2"),
        (AREA_DA_PROXIMA_NA_COPIA_0, OPERACAO, "no meio do A2"),
        (GERACAO_PENDENTE, OPERACAO, "entre A2 e A4"),
        (GERACAO_AVANCADA, OPERACAO, "entre A4 e A5"),
        (AREA_ANTES_DA_LIMPEZA, SELAGEM, "entre A5 e A6"),
        (AREA_LIMPA_NA_COPIA_0, SELAGEM, "no meio do A6"),
    ];
    // O quórum de `acao` sobre a `C_c` por um agente do operador, num fio:
    // a máquina cai no meio dele.
    let pelo_quorum = |t: &Troca, publica: [u8; 32], acao: &'static str, encenar: bool| {
        let (sistema, administradores, novo, c_c) = (
            t.pr.sistema,
            t.pr.administradores.clone(),
            t.novo.clone(),
            t.c_c,
        );
        std::thread::spawn(move || {
            let mut a = AgenteNaPorta::conectar_com_publica(arch, 1, &sistema, &publica)?;
            if encenar {
                super::configuracao::encenar(&mut a, &novo)?;
            }
            super::quorum_pelo_operador(
                &mut a,
                "system.update",
                &format!(
                    r#"{{"action":"{acao}","configuration":"{}"}}"#,
                    sigilo::hex(&c_c)
                ),
                &administradores[..2],
            )
        })
    };
    let mut reusado: Option<Efi> = None;
    let mut feitos = Vec::new();
    for (ponto, caso) in no_configure {
        zerar_o_estado(arch)?;
        let t = Troca::montar(b, "troca-corte-g", reusado.as_ref())?;
        reusado = Some(t.b.clone());
        let r = (|| -> Result<(), String> {
            let mut m = t.pr.subir(arch)?;
            let publica = p::identidade_com_origem(&mut m, "born");
            m.cortar_a_energia()?;
            let publica = publica?;
            p::plano(
                &t.pr.disco,
                p::Plano {
                    ponto,
                    tipo: OPERACAO,
                    gravacao: 1,
                    ..p::Plano::default()
                },
            )?;
            let m = t.pr.subir(arch)?;
            let fio = pelo_quorum(&t, publica, "configure", true);
            let caiu = m.esperar_a_queda();
            let _ = fio.join();
            p::sem_plano(&t.pr.disco)?;
            match caiu? {
                c if c == ponto => {}
                outro => return Err(format!("caiu no ponto {outro}, e nao no {ponto}")),
            }
            t.abre(
                arch,
                false,
                &t.a,
                "a C_a e o iniciador de antes depois da queda",
                &publica,
            )?;
            t.abre(
                arch,
                true,
                &t.b,
                "a troca prevista depois da queda",
                &publica,
            )
        })();
        t.pr.apagar();
        r.map_err(|e| format!("o configure, {caso}: {e}"))?;
        feitos.push(caso);
    }
    for (ponto, tipo, caso) in na_confirmacao {
        zerar_o_estado(arch)?;
        let t = Troca::montar(b, "troca-corte-a", reusado.as_ref())?;
        let r = (|| -> Result<(), String> {
            let publica = t.nascer_e_configurar(arch)?;
            t.escrever(true, &t.b)?;
            p::plano(
                &t.pr.disco,
                p::Plano {
                    ponto,
                    tipo,
                    gravacao: 1,
                    ..p::Plano::default()
                },
            )?;
            let m = t.pr.subir(arch)?;
            let fio = pelo_quorum(&t, publica, "confirm-configuration", false);
            let caiu = m.esperar_a_queda();
            let _ = fio.join();
            p::sem_plano(&t.pr.disco)?;
            match caiu? {
                c if c == ponto => {}
                outro => return Err(format!("caiu no ponto {outro}, e nao no {ponto}")),
            }
            for volta in ["no boot seguinte", "em mais um boot"] {
                let mut m = t.pr.subir(arch)?;
                let r = t.pr.conferir(&mut m, volta, "a", 1, &publica);
                m.cortar_a_energia()?;
                r?;
            }
            t.nao_abre(
                arch,
                false,
                &t.a,
                "a C_a e o iniciador de antes depois da confirmacao",
            )
        })();
        t.pr.apagar();
        r.map_err(|e| format!("a confirmacao, {caso}: {e}"))?;
        feitos.push(caso);
    }
    Ok(format!(
        "{} quedas ({}): a troca do iniciador termina prevista e confirmada, e o de antes nao abre",
        feitos.len(),
        feitos.join("; ")
    ))
}

// ---------------------------------------------------------------------------
// O `dbx` previsto (R13-I6, I6.4: a C-3 (p) do PCR 7)
// ---------------------------------------------------------------------------

/// A confirmação da troca num boot sob a raiz nova, o `.efi` `efi` e as
/// variáveis com o `dbx` novo: a identidade abre, e o quórum confirma.
fn confirmar_a_troca(
    t: &Troca,
    arch: Arquitetura,
    efi: &Efi,
    publica: &[u8; 32],
) -> Result<(), String> {
    t.escrever(true, efi)?;
    let mut m = t.subir_com(arch, true)?;
    let r = (|| -> Result<(), String> {
        t.pr.conferir(&mut m, "sob a troca, para confirmar", "a", 1, publica)?;
        let r = t.quorum(arch, publica, "confirm-configuration")?;
        if !p::executou(&r) {
            return Err(format!("a confirmacao da troca nao executou\n  {r}"));
        }
        Ok(())
    })();
    m.cortar_a_energia()?;
    r
}

/// O `dbx` previsto (o desenho da I6, §3.4 e §3.6): o operador declara o
/// `dbx` novo em `plataforma/variaveis/dbx`, o arma pelo quórum, escreve a
/// raiz e muda as variáveis pelo firmware — aqui, o programa EFI de
/// bancada —; sob a `C_c` e o `dbx` novo a identidade abre; a volta antes
/// de confirmar — a raiz e as variáveis de antes — abre a `C_a`, selada com
/// o PCR 7 de antes também pelo passo R do boot sob a `C_c`; de novo sob a
/// nova, a confirmação; e então as variáveis de antes não abrem mais, nem
/// com a raiz de antes, nem com a nova.
fn o_dbx_previsto(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar_com(
        b,
        "dbx-previsto",
        None,
        Muda {
            iniciador: false,
            dbx: true,
        },
    )?;
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        t.abre_com(
            arch,
            true,
            &t.a,
            true,
            "o dbx previsto: a raiz e as variaveis novas",
            &publica,
        )?;
        t.abre_com(
            arch,
            false,
            &t.a,
            false,
            "a volta antes de confirmar: a raiz e as variaveis de antes",
            &publica,
        )?;
        confirmar_a_troca(&t, arch, &t.a, &publica)?;
        t.nao_abre_com(
            arch,
            false,
            &t.a,
            false,
            "a raiz e as variaveis de antes, depois da confirmacao",
        )?;
        t.nao_abre_com(
            arch,
            true,
            &t.a,
            false,
            "as variaveis de antes com a raiz nova, depois da confirmacao",
        )?;
        t.abre_com(arch, true, &t.a, true, "o dbx confirmado", &publica)?;
        Ok(format!(
            "o dbx de {} bytes pela C_c {}; a volta abriu antes da confirmacao, e as variaveis de antes nao abrem depois",
            dbx_da_troca().len(),
            &sigilo::hex(&t.c_c)[..8]
        ))
    })();
    t.pr.apagar();
    r
}

/// O `configure` da plataforma recusado pelo quórum com `trecho` — o
/// encenado é `caminho` com `bytes` —, num boot de pé.
fn configure_recusado(
    t: &Troca,
    arch: Arquitetura,
    publica: &[u8; 32],
    caminho: &str,
    bytes: &[u8],
    trecho: &str,
) -> Result<(), String> {
    let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &t.pr.sistema, publica)?;
    let r = agente.pedir("configuration.stage", r#"{"clear":true}"#)?;
    if !r.contains("descartado") {
        return Err(format!("o configuration.stage nao descartou\n  {r}"));
    }
    encenar_um(&mut agente, caminho, bytes)?;
    // A conferência recusa antes de comparar o `C`: o assinado aqui é o da
    // `C_c` da máquina, que não é o do encenado.
    let r =
        t.pr.quorum_da_configuracao(&mut agente, "configure", &t.c_c)?;
    if p::executou(&r) || !r.contains(trecho) {
        return Err(format!(
            "o configure de {caminho} nao recusou com `{trecho}`\n  {r}"
        ));
    }
    let r = agente.pedir("configuration.stage", r#"{"clear":true}"#)?;
    if !r.contains("descartado") {
        return Err(format!("o configuration.stage nao descartou\n  {r}"));
    }
    Ok(())
}

/// O `dbx` trocado fora do quórum, e as recusas do `configure`: sem o
/// `configure`, o `dbx` novo não abre nada, e o de antes abre; ligar o
/// `SecureBoot` (o `plataforma/variaveis/SecureBoot` com o byte 1), uma
/// variável fora de `PK`, `KEK`, `db` e `dbx`, e um arquivo estranho em
/// `plataforma/` são recusados no `configure`, antes de gravar; e com a
/// troca armada, a meio caminho — a raiz nova com as variáveis de antes, as
/// variáveis novas com a raiz de antes — nada abre, e as de antes abrem. A
/// variável sem evento no registro deste boot não se monta no QEMU — os
/// dois firmwares medem as quatro, e a regra pura exige as quatro —: ela é
/// da suíte (`variaveis previstas: ...`).
fn o_dbx_sem_o_configure_e_as_recusas(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar_com(
        b,
        "dbx-recusas",
        None,
        Muda {
            iniciador: false,
            dbx: true,
        },
    )?;
    let r = (|| -> Result<String, String> {
        let mut m = t.pr.subir(arch)?;
        let publica = p::identidade_com_origem(&mut m, "born");
        m.cortar_a_energia()?;
        let publica = publica?;
        t.nao_abre_com(arch, false, &t.a, true, "o dbx novo sem o configure")?;
        let mut m = t.subir_com(arch, false)?;
        let r = (|| -> Result<(), String> {
            t.pr.conferir(&mut m, "as variaveis de antes", "a", 1, &publica)?;
            for (caminho, bytes, trecho) in [
                (
                    "plataforma/variaveis/SecureBoot",
                    &[1u8][..],
                    "mudar o SecureBoot fica fora da previsao",
                ),
                (
                    "plataforma/variaveis/dbt",
                    &dbx_da_troca()[..],
                    "uma variavel desconhecida",
                ),
                (
                    "plataforma/outro",
                    b"x\n",
                    "um arquivo estranho em plataforma/",
                ),
            ] {
                configure_recusado(&t, arch, &publica, caminho, bytes, trecho)?;
            }
            // E a troca de verdade, armada.
            let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &t.pr.sistema, &publica)?;
            let (c_c, _) = super::configuracao::encenar(&mut agente, &t.novo)?;
            if c_c != t.c_c {
                return Err("o encenado do dbx da outro C".into());
            }
            let r =
                t.pr.quorum_da_configuracao(&mut agente, "configure", &t.c_c)?;
            if !p::executou(&r) {
                return Err(format!("o configure do dbx nao executou\n  {r}"));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        t.nao_abre_com(
            arch,
            true,
            &t.a,
            false,
            "a raiz nova com as variaveis de antes",
        )?;
        t.nao_abre_com(
            arch,
            false,
            &t.a,
            true,
            "as variaveis novas com a raiz de antes",
        )?;
        t.abre_com(
            arch,
            false,
            &t.a,
            false,
            "a raiz e as variaveis de antes",
            &publica,
        )?;
        Ok("o dbx sem o configure nao abre; o SecureBoot, a desconhecida e o estranho recusados; a meio caminho nada abre; o de antes abre".into())
    })();
    t.pr.apagar();
    r
}

/// O `dbx` cancelado num boot sob ele (o A4 (c) do adversário da I6.3, no
/// PCR 7; a C-CANCEL7, aprovada pelo dono em 14/12/2026): a raiz e as
/// variáveis novas **não** cancelam a própria troca — o avanço deixaria viva
/// só a `C_a`, selada para as variáveis de antes, que o kernel não grava. O
/// `cancel` recusa, com o motivo e as saídas, sem escrever nada: a máquina
/// continua de pé, e a `C_c` abre de novo. Com as variáveis e a raiz de
/// antes de volta, o `cancel` sob a `C_a` passa; depois dele, a raiz e as
/// variáveis novas não abrem, e as de antes abrem.
fn o_dbx_cancelado_sob_ele(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar_com(
        b,
        "dbx-cancelado",
        None,
        Muda {
            iniciador: false,
            dbx: true,
        },
    )?;
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        t.escrever(true, &t.a)?;
        let mut m = t.subir_com(arch, true)?;
        let r = (|| -> Result<(), String> {
            t.pr.conferir(&mut m, "sob o dbx armado", "a", 1, &publica)?;
            let r = t.quorum(arch, &publica, "cancel")?;
            if p::executou(&r) || !r.contains("muda o PCR 7") {
                return Err(format!(
                    "o cancel do dbx num boot sob ele nao recusou com o motivo da C-CANCEL7\n  {r}"
                ));
            }
            // Nada mudou: a máquina continua de pé, com a identidade.
            t.pr.conferir(
                &mut m,
                "depois do cancel recusado sob o dbx",
                "a",
                1,
                &publica,
            )
        })();
        m.cortar_a_energia()?;
        r?;
        // A recusa não escreveu nada: a raiz e as variáveis novas abrem de
        // novo, e as de antes também — a `C_c` continua armada.
        t.abre_com(
            arch,
            true,
            &t.a,
            true,
            "a raiz e as variaveis novas, depois do cancel recusado",
            &publica,
        )?;
        // As de antes de volta, e o `cancel` sob a `C_a`.
        t.escrever(false, &t.a)?;
        let mut m = t.subir_com(arch, false)?;
        let r = (|| -> Result<(), String> {
            t.pr.conferir(
                &mut m,
                "sob a C_a, com as variaveis de antes",
                "a",
                1,
                &publica,
            )?;
            let r = t.quorum(arch, &publica, "cancel")?;
            if !p::executou(&r) {
                return Err(format!(
                    "o cancel do dbx num boot sob a C_a nao executou\n  {r}"
                ));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        t.nao_abre_com(
            arch,
            true,
            &t.a,
            true,
            "a raiz e as variaveis novas, depois do cancel sob a C_a",
        )?;
        t.abre_com(
            arch,
            false,
            &t.a,
            false,
            "a raiz e as variaveis de antes, depois do cancel",
            &publica,
        )?;
        Ok(format!(
            "o cancel sob o dbx novo recusou sem escrever nada; sob a C_a {} passou, e so as variaveis de antes abrem",
            &sigilo::hex(&t.c_a)[..8]
        ))
    })();
    t.pr.apagar();
    r
}

/// O iniciador e o `dbx` trocados juntos, num `configure` só (o desenho,
/// §3.2: o PCR 4 e o PCR 7 se preveem cada um pelos eventos dele): com os
/// dois novos a identidade abre e se confirma; com só o iniciador novo, ou
/// só o `dbx` novo, nada abre; depois da confirmação, os de antes não
/// abrem, e os novos abrem.
fn o_iniciador_e_o_dbx_juntos(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let t = Troca::montar_com(
        b,
        "iniciador-e-dbx",
        None,
        Muda {
            iniciador: true,
            dbx: true,
        },
    )?;
    let r = (|| -> Result<String, String> {
        let publica = t.nascer_e_configurar(arch)?;
        t.nao_abre_com(
            arch,
            true,
            &t.b,
            false,
            "a raiz e o iniciador novos com as variaveis de antes",
        )?;
        t.nao_abre_com(
            arch,
            true,
            &t.a,
            true,
            "a raiz e as variaveis novas com o iniciador de antes",
        )?;
        confirmar_a_troca(&t, arch, &t.b, &publica)?;
        t.nao_abre_com(
            arch,
            false,
            &t.a,
            false,
            "a raiz, o iniciador e as variaveis de antes, depois da confirmacao",
        )?;
        t.abre_com(
            arch,
            true,
            &t.b,
            true,
            "o iniciador e o dbx confirmados",
            &publica,
        )?;
        Ok(format!(
            "o iniciador {} -> {} e o dbx novo pela C_c {}, num configure so; so os dois juntos abrem",
            &sigilo::hex(&t.a.authenticode)[..8],
            &sigilo::hex(&t.b.authenticode)[..8],
            &sigilo::hex(&t.c_c)[..8]
        ))
    })();
    t.pr.apagar();
    r
}

/// O `dbx` previsto com a energia caindo, nos pontos da troca do iniciador
/// ([`a_troca_do_iniciador_com_a_energia_caindo`]): no `configure` (entre o
/// G1 e o G2, e no meio do G2) — o boot seguinte, sob a `C_a`, refaz a área pelo passo R com a plataforma do journal, e então
/// tanto a `C_a` com as variáveis de antes quanto a `C_c` com as novas
/// abrem —; e na confirmação, num boot sob a `C_c` e o `dbx` novo, em cada
/// passo do avanço (A3-A2, A2, A2-A4, A4-A5, A5-A6, A6): a máquina termina
/// com o `dbx` confirmado, e as variáveis de antes não abrem mais.
fn o_dbx_com_a_energia_caindo(b: &Bancada) -> Result<String, String> {
    use p::ponto::{AREA_ANTES_DA_LIMPEZA, AREA_DA_PROXIMA_NA_COPIA_0, AREA_DA_PROXIMA_SELADA};
    use p::ponto::{AREA_LIMPA_NA_COPIA_0, GERACAO_AVANCADA, GERACAO_PENDENTE};
    const SELAGEM: u16 = diario::estado::tipo::SELAGEM;
    let arch = b.arch;
    let muda = Muda {
        iniciador: false,
        dbx: true,
    };
    let no_configure: [(u8, &str); 2] = [
        (AREA_DA_PROXIMA_SELADA, "entre G1 e G2"),
        (AREA_DA_PROXIMA_NA_COPIA_0, "no meio do G2"),
    ];
    let na_confirmacao: [(u8, u16, &str); 6] = [
        (AREA_DA_PROXIMA_SELADA, OPERACAO, "entre A3 e A2"),
        (AREA_DA_PROXIMA_NA_COPIA_0, OPERACAO, "no meio do A2"),
        (GERACAO_PENDENTE, OPERACAO, "entre A2 e A4"),
        (GERACAO_AVANCADA, OPERACAO, "entre A4 e A5"),
        (AREA_ANTES_DA_LIMPEZA, SELAGEM, "entre A5 e A6"),
        (AREA_LIMPA_NA_COPIA_0, SELAGEM, "no meio do A6"),
    ];
    // O quórum de `acao` sobre a `C_c` por um agente do operador, num fio:
    // a máquina cai no meio dele.
    let pelo_quorum = |t: &Troca, publica: [u8; 32], acao: &'static str, encenar: bool| {
        let (sistema, administradores, novo, c_c) = (
            t.pr.sistema,
            t.pr.administradores.clone(),
            t.novo.clone(),
            t.c_c,
        );
        std::thread::spawn(move || {
            let mut a = AgenteNaPorta::conectar_com_publica(arch, 1, &sistema, &publica)?;
            if encenar {
                super::configuracao::encenar(&mut a, &novo)?;
            }
            super::quorum_pelo_operador(
                &mut a,
                "system.update",
                &format!(
                    r#"{{"action":"{acao}","configuration":"{}"}}"#,
                    sigilo::hex(&c_c)
                ),
                &administradores[..2],
            )
        })
    };
    let mut feitos = Vec::new();
    for (ponto, caso) in no_configure {
        zerar_o_estado(arch)?;
        let t = Troca::montar_com(b, "dbx-corte-g", None, muda)?;
        let r = (|| -> Result<(), String> {
            let mut m = t.pr.subir(arch)?;
            let publica = p::identidade_com_origem(&mut m, "born");
            m.cortar_a_energia()?;
            let publica = publica?;
            p::plano(
                &t.pr.disco,
                p::Plano {
                    ponto,
                    tipo: OPERACAO,
                    gravacao: 1,
                    ..p::Plano::default()
                },
            )?;
            let m = t.pr.subir(arch)?;
            let fio = pelo_quorum(&t, publica, "configure", true);
            let caiu = m.esperar_a_queda();
            let _ = fio.join();
            p::sem_plano(&t.pr.disco)?;
            match caiu? {
                c if c == ponto => {}
                outro => return Err(format!("caiu no ponto {outro}, e nao no {ponto}")),
            }
            t.abre_com(
                arch,
                false,
                &t.a,
                false,
                "a C_a e as variaveis de antes depois da queda",
                &publica,
            )?;
            t.abre_com(
                arch,
                true,
                &t.a,
                true,
                "o dbx previsto depois da queda",
                &publica,
            )
        })();
        t.pr.apagar();
        r.map_err(|e| format!("o configure, {caso}: {e}"))?;
        feitos.push(caso);
    }
    for (ponto, tipo, caso) in na_confirmacao {
        zerar_o_estado(arch)?;
        let t = Troca::montar_com(b, "dbx-corte-a", None, muda)?;
        let r = (|| -> Result<(), String> {
            let publica = t.nascer_e_configurar(arch)?;
            t.escrever(true, &t.a)?;
            p::plano(
                &t.pr.disco,
                p::Plano {
                    ponto,
                    tipo,
                    gravacao: 1,
                    ..p::Plano::default()
                },
            )?;
            let m = t.subir_com(arch, true)?;
            let fio = pelo_quorum(&t, publica, "confirm-configuration", false);
            let caiu = m.esperar_a_queda();
            let _ = fio.join();
            p::sem_plano(&t.pr.disco)?;
            match caiu? {
                c if c == ponto => {}
                outro => return Err(format!("caiu no ponto {outro}, e nao no {ponto}")),
            }
            for volta in ["no boot seguinte", "em mais um boot"] {
                let mut m = t.subir_com(arch, true)?;
                let r = t.pr.conferir(&mut m, volta, "a", 1, &publica);
                m.cortar_a_energia()?;
                r?;
            }
            t.nao_abre_com(
                arch,
                false,
                &t.a,
                false,
                "a C_a e as variaveis de antes depois da confirmacao",
            )
        })();
        t.pr.apagar();
        r.map_err(|e| format!("a confirmacao, {caso}: {e}"))?;
        feitos.push(caso);
    }
    Ok(format!(
        "{} quedas ({}): o dbx termina previsto e confirmado, e as variaveis de antes nao abrem",
        feitos.len(),
        feitos.join("; ")
    ))
}

/// O byte do começo da área do selo na partição de estado.
fn inicio_da_area() -> usize {
    (disco::ESTADO_SETORES - diario::RESERVA_NO_FIM) as usize * 512
}

/// O tamanho de uma cópia da área do selo.
const TAM_COPIA: usize = ancora::area::TAM_COPIA;

/// O caminho do operador numa imagem de produção: a chave de atualização
/// dele, a imagem publicada no slot A pelo `provisionar`, a identidade do
/// Duke nascida no primeiro boot e fixada pelo agente, a versão 2 escrita
/// pelo agente `sistema` dele com o `encenar` do `operar`, instalada pelo
/// quórum dos administradores dele, e o reinício pelo agente. A versão 2
/// boota, se confirma com a mesma identidade — aberta do selo —, e traz os
/// programas do produto no pacote.
fn a_producao_se_atualiza(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "atualizacao")?;
    let mut m = pr.subir(arch)?;
    let r = (|| -> Result<String, String> {
        let (publica, antes) = pr.instalar_a_versao_2(arch, &mut m)?;
        m.esperar_o_boot_ate(antes, espera(arch))?;
        let s = situacao(&mut m)?;
        s.na_versao("a imagem de producao, atualizada", "b", 2)?;
        s.exigir("a versao 2 confirmada", s.versao == "producao-2")?;
        if p::identidade_com_origem(&mut m, "sealed")? != publica {
            return Err("a versao 2 abriu outra identidade que a nascida na 1".into());
        }
        let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
        let programas = agente.pedir(
            "fs.list",
            &format!(r#"{{"path":"/programas/{}"}}"#, arch.nome()),
        )?;
        for programa in producao::PROGRAMAS_DO_PRODUTO {
            if !programas.contains(&format!(r#""{programa}""#)) {
                return Err(format!(
                    "o programa `{programa}` nao veio no pacote da versao 2\n  {programas}"
                ));
            }
        }
        Ok(format!(
            "producao-1 -> producao-2 pelo agente e pelo quorum do operador, com a identidade nascida na 1 aberta do selo na 2; {} programas do produto no pacote",
            producao::PROGRAMAS_DO_PRODUTO.len()
        ))
    })();
    m.cortar_a_energia()?;
    pr.apagar();
    r
}

/// A imagem de produção cuja versão 2 entra em pânico antes de se
/// confirmar, em toda tentativa: o iniciador conta três, a versão 1 volta e
/// desfaz — e a identidade nascida no primeiro boot é a mesma nas
/// tentativas e na volta. O agente que a fixou entra de novo.
fn a_producao_desfeita_com_a_identidade(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "desfeita")?;
    let mut m = pr.subir(arch)?;
    let r = pr.instalar_a_versao_2(arch, &mut m);
    m.cortar_a_energia()?;
    let (publica, boots) = r?;
    p::plano(
        &pr.disco,
        p::Plano {
            ponto: ponto::ANTES_DA_CONFIRMACAO,
            bandeiras: PANICO_NA_CONFIRMACAO,
            ..p::Plano::default()
        },
    )?;
    let mut m = pr.subir(arch)?;
    let r = (|| -> Result<u64, String> {
        let s = situacao(&mut m)?;
        s.na_versao("depois dos panicos", "a", 1)?;
        s.exigir(
            "a velha, desfeita",
            s.modo == "desfeita" && s.reconciliacao == "desfazer",
        )?;
        if p::identidade_com_origem(&mut m, "sealed")? != publica {
            return Err("a versao 1 de volta abriu outra identidade".into());
        }
        let depois = p::persistencia_de(&mut m)?.boots;
        if depois < boots + u64::from(TENTATIVAS) + 1 {
            return Err(format!(
                "de {boots} a {depois} boots: as {TENTATIVAS} tentativas nao foram todas"
            ));
        }
        let mut agente = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
        let sessao = agente.pedir("agent.session", "{}")?;
        if !sessao.contains(r#""agent":"sistema-1""#) {
            return Err(format!(
                "o agente do operador nao entrou de volta\n  {sessao}"
            ));
        }
        Ok(depois - boots)
    })();
    m.cortar_a_energia()?;
    pr.apagar();
    let boots = r?;
    Ok(format!(
        "{boots} boots: {TENTATIVAS} tentativas da versao 2 em panico e a volta da 1, desfeita, com a identidade {} nascida no primeiro boot",
        &sigilo::hex(&publica)[..8]
    ))
}

/// A (b1) da versão com a identidade (R13-I4, I5.1; o desenho, §3.3 e
/// §3.5): a imagem de produção, com a identidade nascida no primeiro boot,
/// e a energia caindo em cada passo — na instalação, entre o registro (G1)
/// e a área (G2), no meio dela e antes do controle (G3); na confirmação,
/// entre o registro (A1) e a área (A2), no meio dela, antes do controle
/// (A3), antes do avanço do índice (A4), antes da confirmação (A5) e antes
/// da limpeza (A6). Em todos, a máquina termina na versão 2, confirmada,
/// com a identidade nascida aberta do selo e a persistência disponível.
fn a_producao_com_a_energia_caindo(b: &Bancada) -> Result<String, String> {
    use p::ponto::{AREA_ANTES_DA_LIMPEZA, GERACAO_AVANCADA, GERACAO_PENDENTE};
    use p::ponto::{AREA_ANTES_DO_CONTROLE, AREA_DA_PROXIMA_NA_COPIA_0, AREA_DA_PROXIMA_SELADA};
    const SELAGEM: u16 = diario::estado::tipo::SELAGEM;
    let arch = b.arch;
    // A instalação: o ponto, e o nome.
    let na_instalacao: [(u8, &str); 3] = [
        (AREA_DA_PROXIMA_SELADA, "entre G1 e G2"),
        (AREA_DA_PROXIMA_NA_COPIA_0, "no meio do G2"),
        (AREA_ANTES_DO_CONTROLE, "entre G2 e G3"),
    ];
    // A confirmação: o ponto, o tipo do registro que ele conta, e o nome. O
    // controle (A3) vem antes da área (A2) — o adversário da I5.1.
    let na_confirmacao: [(u8, u16, &str); 6] = [
        (AREA_ANTES_DO_CONTROLE, ATUALIZACAO, "entre A1 e A3"),
        (AREA_DA_PROXIMA_SELADA, ATUALIZACAO, "entre A3 e A2"),
        (AREA_DA_PROXIMA_NA_COPIA_0, ATUALIZACAO, "no meio do A2"),
        (GERACAO_PENDENTE, ATUALIZACAO, "entre A2 e A4"),
        (GERACAO_AVANCADA, ATUALIZACAO, "entre A4 e A5"),
        (AREA_ANTES_DA_LIMPEZA, SELAGEM, "entre A5 e A6"),
    ];
    let mut feitos = Vec::new();
    for (i, (ponto, caso)) in na_instalacao.into_iter().enumerate() {
        // Uma máquina nova a cada queda: o TPM e o disco de testes zerados.
        if i > 0 {
            zerar_o_estado(arch)?;
        }
        let pr = Producao::montar(b, "corte-g")?;
        let r = (|| -> Result<(), String> {
            // O primeiro boot e a versão 2 escrita; a energia cortada.
            let mut m = pr.subir(arch)?;
            let escrita = pr.escrever_a_versao_2(arch, &mut m).map(|(p, _)| p);
            m.cortar_a_energia()?;
            let publica = escrita?;
            // O quórum instala, e a energia cai no passo.
            p::plano(
                &pr.disco,
                p::Plano {
                    ponto,
                    tipo: OPERACAO,
                    gravacao: 1,
                    ..p::Plano::default()
                },
            )?;
            let m = pr.subir(arch)?;
            let instalar = {
                let (sistema, administradores, resumo) =
                    (pr.sistema, pr.administradores.clone(), pr.v2.resumo);
                std::thread::spawn(move || {
                    AgenteNaPorta::conectar_com_publica(arch, 1, &sistema, &publica).and_then(
                        |mut a| {
                            super::quorum_pelo_operador(
                                &mut a,
                                "system.update",
                                &parametros("install", &resumo),
                                &administradores[..2],
                            )
                        },
                    )
                })
            };
            let caiu = m.esperar_a_queda();
            let _ = instalar.join();
            p::sem_plano(&pr.disco)?;
            match caiu? {
                c if c == ponto => {}
                outro => return Err(format!("caiu no ponto {outro}, e nao no {ponto}")),
            }
            // A versão 1 sobe: o passo R refaz a área com a candidata, e a
            // reconciliação completa o controle. O reinício leva à 2.
            let mut m = pr.subir(arch)?;
            let r = (|| {
                let s = situacao(&mut m)?;
                s.exigir(
                    "a candidata armada depois da queda",
                    s.slot == "a"
                        && s.candidato == Some(("b".into(), 2))
                        && s.tentativa.as_deref() == Some("b"),
                )?;
                if p::identidade_com_origem(&mut m, "sealed")? != publica {
                    return Err("a versao 1 abriu outra identidade".to_string());
                }
                // O reinício pelo agente do operador: a serial da produção
                // não tem `system.reboot`.
                let antes = p::persistencia_de(&mut m)?.boots;
                let r = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)
                    .and_then(|mut a| a.pedir("system.reboot", "{}"))?;
                if !r.contains(r#""state":"rebooting""#) {
                    return Err(format!("o agente do operador nao reiniciou\n  {r}"));
                }
                m.esperar_o_boot_ate(antes, espera(arch))?;
                pr.conferir(&mut m, "a versao 2 depois da queda", "b", 2, &publica)
            })();
            m.cortar_a_energia()?;
            r
        })();
        pr.apagar();
        r.map_err(|e| format!("a instalacao, {caso}: {e}"))?;
        feitos.push(caso);
    }
    for (ponto, tipo, caso) in na_confirmacao {
        zerar_o_estado(arch)?;
        let pr = Producao::montar(b, "corte-a")?;
        let r = (|| -> Result<(), String> {
            let publica = pr.instalada_sem_reiniciar(arch)?;
            // A tentativa da 2 se confirma, e a energia cai no passo.
            p::plano(
                &pr.disco,
                p::Plano {
                    ponto,
                    tipo,
                    gravacao: 1,
                    ..p::Plano::default()
                },
            )?;
            let caiu = p::subir_ate_cair_com(
                arch,
                &Artefato::Disco(pr.disco.clone()),
                Ambiente::ligar(arch, None)?.com_disco(pr.disco.clone()),
                espera(arch),
            );
            p::sem_plano(&pr.disco)?;
            match caiu? {
                c if c == ponto => {}
                outro => return Err(format!("caiu no ponto {outro}, e nao no {ponto}")),
            }
            let mut m = pr.subir(arch)?;
            let r = pr.conferir(&mut m, "a versao 2 depois da queda", "b", 2, &publica);
            m.cortar_a_energia()?;
            r
        })();
        pr.apagar();
        r.map_err(|e| format!("a confirmacao, {caso}: {e}"))?;
        feitos.push(caso);
    }
    Ok(format!(
        "{} quedas ({}): a versao 2 confirmada em todas, com a identidade nascida na 1",
        feitos.len(),
        feitos.join("; ")
    ))
}

/// A confirmação na última tentativa (o adversário da I5.1): duas
/// tentativas da versão 2 caíram antes de se confirmar — o controle com uma
/// só —, e a terceira se confirma com a energia caindo num passo do avanço.
/// Depois da queda o iniciador não tenta mais a 2: boota o slot bom do
/// controle. Com a área do A2 só com a 2 e o controle ainda dizendo a 1, a 1
/// não abriria a identidade, e nada regravaria o controle: a máquina ficaria
/// na 1, sem identidade, a cada boot. Em cada ponto, ela tem de terminar na
/// versão 2, com a identidade nascida.
fn a_confirmacao_na_ultima_tentativa(b: &Bancada) -> Result<String, String> {
    use p::ponto::{AREA_ANTES_DO_CONTROLE, AREA_DA_PROXIMA_NA_COPIA_0, GERACAO_PENDENTE};
    let arch = b.arch;
    let pontos: [(u8, &str); 3] = [
        (AREA_ANTES_DO_CONTROLE, "o ponto 49"),
        (AREA_DA_PROXIMA_NA_COPIA_0, "no meio da area"),
        (GERACAO_PENDENTE, "antes do avanco do indice"),
    ];
    let mut feitos = Vec::new();
    for (i, (ponto, caso)) in pontos.into_iter().enumerate() {
        if i > 0 {
            zerar_o_estado(arch)?;
        }
        let pr = Producao::montar(b, "ultima")?;
        let r = (|| -> Result<(), String> {
            let publica = pr.instalada_sem_reiniciar(arch)?;
            // As duas primeiras tentativas caíram antes de se confirmar.
            forjar(&pr.disco, |c| c.restantes = 1)?;
            p::plano(
                &pr.disco,
                p::Plano {
                    ponto,
                    tipo: ATUALIZACAO,
                    gravacao: 1,
                    ..p::Plano::default()
                },
            )?;
            let caiu = p::subir_ate_cair_com(
                arch,
                &Artefato::Disco(pr.disco.clone()),
                Ambiente::ligar(arch, None)?.com_disco(pr.disco.clone()),
                espera(arch),
            );
            p::sem_plano(&pr.disco)?;
            match caiu? {
                c if c == ponto => {}
                outro => return Err(format!("caiu no ponto {outro}, e nao no {ponto}")),
            }
            // O boot seguinte, e mais um: a máquina na 2, com a identidade.
            let mut erros = Vec::new();
            for boot in 1..=2 {
                let mut m = pr.subir(arch)?;
                let r = pr
                    .conferir(&mut m, "depois da queda na ultima tentativa", "b", 2, &publica)
                    .map_err(|e| {
                        let vista = p::identidade_vista(&mut m)
                            .map(|v| format!("{} ({:?})", v.origem, v.erro))
                            .unwrap_or_else(|e| e);
                        let persistencia = p::persistencia_de(&mut m)
                            .map(|e| format!("{} ({})", e.estado, e.motivo))
                            .unwrap_or_else(|e| e);
                        format!(
                            "boot {boot}: {e}\n  a identidade: {vista}\n  a persistencia: {persistencia}"
                        )
                    });
                m.cortar_a_energia()?;
                match r {
                    Ok(()) if erros.is_empty() => return Ok(()),
                    Ok(()) => break,
                    Err(e) => erros.push(e),
                }
            }
            Err(erros.join("\n"))
        })();
        pr.apagar();
        r.map_err(|e| format!("a confirmacao na ultima tentativa, {caso}: {e}"))?;
        feitos.push(caso);
    }
    Ok(format!(
        "{} quedas na ultima tentativa ({}): a versao 2 confirmada em todas, com a identidade",
        feitos.len(),
        feitos.join("; ")
    ))
}

/// A revogação no corte (R13-I4, A4 (b); o desenho, §2.4 e §6): a versão 2
/// instalada — a área selada para ela —, e o cancelamento pelo quórum
/// cortado entre o registro (A1) e a área (A2): o controle ainda aponta
/// para a tentativa da 2. O boot seguinte é o dela: a identidade abre pelo
/// S2 de `k`, o passo R completa o avanço sem abrir as sementes — a área do
/// conjunto vivo, o controle dizendo o journal, o índice —, a auditoria
/// diz, e a máquina reinicia na 1, sem laço. O controle forjado de novo
/// para a 2 não abre mais nada, e volta para a 1; a cópia da área de antes,
/// com o S2 de `k`, não abre.
fn a_revogacao_no_corte(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "revogacao")?;
    let r = (|| -> Result<String, String> {
        // O primeiro boot e a versão 2 escrita; a energia cortada.
        let mut m = pr.subir(arch)?;
        let escrita = pr.escrever_a_versao_2(arch, &mut m).map(|(p, _)| p);
        m.cortar_a_energia()?;
        let publica = escrita?;
        // No boot seguinte, na 1: a instalação (a operação 1) e o
        // cancelamento (a 2), cortado entre o A1 e o A3 — o controle ainda
        // na tentativa da 2, e a área com o S2 de `k` dela. O ponto 49 vale
        // também no G2 da instalação, que é da operação 1: não cai ali.
        p::plano(
            &pr.disco,
            p::Plano {
                ponto: p::ponto::AREA_ANTES_DO_CONTROLE,
                tipo: OPERACAO,
                gravacao: 2,
                ..p::Plano::default()
            },
        )?;
        let m = pr.subir(arch)?;
        let instalada = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)
            .and_then(|mut a| pr.pelo_quorum(&mut a, "install"));
        if let Err(e) = instalada {
            m.cortar_a_energia()?;
            p::sem_plano(&pr.disco)?;
            return Err(e);
        }
        let cancelar = {
            let (sistema, administradores, resumo) =
                (pr.sistema, pr.administradores.clone(), pr.v2.resumo);
            std::thread::spawn(move || {
                AgenteNaPorta::conectar_com_publica(arch, 1, &sistema, &publica).and_then(
                    |mut a| {
                        super::quorum_pelo_operador(
                            &mut a,
                            "system.update",
                            &parametros("cancel", &resumo),
                            &administradores[..2],
                        )
                    },
                )
            })
        };
        let caiu = m.esperar_a_queda();
        let _ = cancelar.join();
        p::sem_plano(&pr.disco)?;
        if caiu? != p::ponto::AREA_ANTES_DO_CONTROLE {
            return Err("o cancelamento nao caiu entre o A1 e o A3".into());
        }
        // A área da instalação, com o S2 de `k` da 1 e da 2: a cópia de
        // antes, guardada por quem tem o disco.
        let velha = pr.area_crua()?;
        let k_tentativa = slots::controle_valido(&pr.disco)?
            .map(|(_, c)| c.tentativa)
            .ok_or("o disco nao tem controle")?;
        if k_tentativa != Some(Slot::B) {
            return Err("depois do corte, o controle nao apontava mais para a versao 2".into());
        }
        // O boot da 2, fora do conjunto vivo: completa e reinicia na 1.
        let mut m = pr.subir(arch)?;
        let r = (|| -> Result<(), String> {
            pr.conferir(&mut m, "a ativa depois do boot fora", "a", 1, &publica)?;
            // A auditoria do passo R foi no registro do boot fora (o A5); a
            // serial da produção não a lê, e o agente do operador lê.
            let mut a = AgenteNaPorta::conectar_com_publica(arch, 1, &pr.sistema, &publica)?;
            auditado_por(
                |c, p| a.pedir(c, p),
                "system.identity",
                "ALLOW",
                "fora do conjunto vivo",
            )?;
            auditado_por(
                |c, p| a.pedir(c, p),
                "system.identity",
                "ALLOW",
                "o avanco da geracao completado neste boot",
            )
        })();
        m.cortar_a_energia()?;
        r?;
        // Sem laço: o controle forjado de novo para a 2 não abre nada, e a
        // tentativa acaba na 1.
        forjar(&pr.disco, |c| {
            c.tentativa = Some(Slot::B);
            c.restantes = 1;
            c.falha = Falha::Nenhuma;
            c.manifestos[Slot::B.indice()] = pr.v2.resumo;
        })?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "a ativa depois da 2 forjada", "a", 1, &publica);
        m.cortar_a_energia()?;
        r?;
        // A cópia da área de antes do cancelamento: o S2 de `k` morreu.
        let boa = pr.area_crua()?;
        pr.gravar_a_area_crua(&velha)?;
        let mut m = pr.subir(arch)?;
        let vista = p::identidade_vista(&mut m);
        m.cortar_a_energia()?;
        let vista = vista?;
        if vista.origem != "none"
            || vista.erro.as_deref() != Some("nenhum selo da identidade confere")
        {
            return Err(format!(
                "a copia da area de antes do cancelamento abriu, ou recusou por outro motivo: {} ({:?})",
                vista.origem, vista.erro
            ));
        }
        pr.gravar_a_area_crua(&boa)?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "a ativa com a area de volta", "a", 1, &publica);
        m.cortar_a_energia()?;
        r?;
        Ok(format!(
            "o boot da 2 completou o avanco sem as sementes e reiniciou na 1; a 2 forjada de novo voltou para a 1; a copia de antes recusou; identidade {}",
            &sigilo::hex(&publica)[..8]
        ))
    })();
    pr.apagar();
    r
}

/// A versão superada (R13-I4; o desenho, §3.3 e §8.2): a cópia da área
/// guardada antes da confirmação — com o S1 e o S2 de `k` da 1 e da 2 —
/// posta de volta depois dela, e o controle forjado para a 1. O S1 da 1
/// abre (dá só `P`, que não abre nada), e nenhum S2: o índice já está em
/// `k+1`. Com a área de volta e o controle na 2, a máquina segue.
fn a_copia_na_versao_superada(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let pr = Producao::montar(b, "superada")?;
    let r = (|| -> Result<String, String> {
        let publica = pr.instalada_sem_reiniciar(arch)?;
        let velha = pr.area_crua()?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "a versao 2 confirmada", "b", 2, &publica);
        m.cortar_a_energia()?;
        r?;
        let boa = pr.area_crua()?;
        let controle = slots::controle_valido(&pr.disco)?
            .map(|(_, c)| c)
            .ok_or("o disco nao tem controle")?;
        // A versão superada, com a cópia de antes.
        pr.gravar_a_area_crua(&velha)?;
        let v1 = manifesto_no_slot(&pr.disco, Slot::A)?;
        forjar(&pr.disco, |c| {
            c.bom = Slot::A;
            c.tentativa = None;
            c.restantes = 0;
            c.falha = Falha::Nenhuma;
            c.manifestos = controle.manifestos;
            c.manifestos[Slot::A.indice()] = v1;
        })?;
        let mut m = pr.subir(arch)?;
        let vista = p::identidade_vista(&mut m);
        m.cortar_a_energia()?;
        let vista = vista?;
        if vista.origem != "none"
            || vista.erro.as_deref() != Some("nenhum selo da identidade confere")
        {
            return Err(format!(
                "a copia de antes da confirmacao, na versao superada, nao recusou pelo S2: {} ({:?})",
                vista.origem, vista.erro
            ));
        }
        // De volta: a área de agora e o controle na 2.
        pr.gravar_a_area_crua(&boa)?;
        forjar(&pr.disco, |c| {
            *c = Controle {
                sequencia: c.sequencia,
                ..controle
            }
        })?;
        let mut m = pr.subir(arch)?;
        let r = pr.conferir(&mut m, "a versao 2 de volta", "b", 2, &publica);
        m.cortar_a_energia()?;
        r?;
        Ok(format!(
            "na 1 com a copia de antes: o S1 abriu e nenhum S2 (nenhum selo da identidade confere); a 2 de volta com a identidade {}",
            &sigilo::hex(&publica)[..8]
        ))
    })();
    pr.apagar();
    r
}

/// No ARM, o kernel posto pelo `-kernel` não vem de um slot: com o journal
/// já com o estado da atualização, ele não tem autoridade — um kernel que
/// contornasse o iniciador contornaria o piso.
fn o_kernel_fora_de_um_slot(b: &Bancada) -> Result<String, String> {
    let Some(sem_slot) = &b.sem_slot else {
        return Ok("o x86 so boota pelo firmware: nada a conferir".into());
    };
    let c = chaves::Chaves::garantir()?;
    let m = b.subir()?;
    m.cortar_a_energia()?;
    let mut m = Ligada::subir_esperando(
        b.arch,
        sem_slot,
        Ambiente::ligar(b.arch, None)?,
        espera(b.arch),
    )?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.exigir(
            "fora de um slot",
            s.reconciliacao == "recusar" && s.autoridade == "refused" && s.slot.is_empty(),
        )?;
        let r = p::administrar(
            &mut m,
            &c.administrador,
            "agent.register",
            &p::registro_de_agente(&[0xB2; 32], "fora-do-slot", "observador"),
        )?;
        recusado("o registro fora de um slot", &r, "nao veio de um slot")
    })();
    m.cortar_a_energia()?;
    r?;
    Ok("recusado: o kernel nao veio de um slot".into())
}

// ---------------------------------------------------------------------------
// As quedas
// ---------------------------------------------------------------------------

/// Uma queda: o ponto, o tipo de registro e a gravação dele que o plano
/// conta, se a escrita sem descarga se perde, se o registro vale depois, e
/// o nome.
type Queda = (u8, u16, u32, bool, bool, &'static str);

/// Liga com o plano, escreve e instala até cair; corta, apaga o plano e
/// sobe de novo.
fn as_quedas_na_instalacao(b: &Bancada) -> Result<String, String> {
    const CASOS: [Queda; 6] = [
        (
            ponto::ANTES_DA_ESCRITA,
            OPERACAO,
            1,
            false,
            false,
            "antes da escrita do registro",
        ),
        (
            ponto::DEPOIS_DA_ESCRITA,
            OPERACAO,
            1,
            false,
            true,
            "depois da escrita, que chegou ao disco",
        ),
        (
            ponto::DEPOIS_DA_ESCRITA,
            OPERACAO,
            1,
            true,
            false,
            "depois da escrita, que se perdeu",
        ),
        (
            ponto::DEPOIS_DA_DESCARGA,
            OPERACAO,
            1,
            false,
            true,
            "depois da descarga, antes do contador",
        ),
        (
            ponto::DEPOIS_DO_CONTADOR,
            OPERACAO,
            1,
            false,
            true,
            "depois do contador, antes do controle",
        ),
        (
            ponto::CONTROLE_GRAVADO,
            0,
            1,
            false,
            true,
            "depois do controle, antes da resposta",
        ),
    ];
    let arch = b.arch;
    let disco = b.disco()?;
    let c = chaves::Chaves::garantir()?;
    let mut feitos = Vec::new();
    for (i, (ponto, tipo, gravacao, perder, vale, nome)) in CASOS.into_iter().enumerate() {
        if i > 0 {
            zerar_o_estado(arch)?;
        }
        p::plano(
            &disco,
            p::Plano {
                ponto,
                tipo,
                gravacao,
                ..p::Plano::default()
            },
        )?;
        let mut m = b.subir()?;
        let preparo = (|| {
            encenar_no_caso(arch, i, &b.imagens.nova.bytes)?;
            let desafio = m.pedir("admin.challenge", r#"{"for":"system.update"}"#)?;
            super::assinar_quorum_da_bancada(
                arch,
                &c,
                &desafio,
                0,
                "system.update",
                &parametros("install", &b.imagens.nova.resumo),
                &[0, 1],
            )
        })();
        let pedido = match preparo {
            Ok(p) => p,
            Err(e) => {
                m.cortar_a_energia()?;
                return Err(format!("{nome}: {e}"));
            }
        };
        let caiu = m.pedir_ate_cair("admin.execute", &pedido)?;
        if caiu != ponto {
            return Err(format!("{nome}: caiu no ponto {caiu}, e nao no {ponto}"));
        }
        if perder {
            p::perder_o_ultimo_registro(&disco, None)?;
        }
        p::sem_plano(&disco)?;
        let mut m = b.subir()?;
        let r = (|| {
            let s = situacao(&mut m)?;
            if ponto == ponto::CONTROLE_GRAVADO {
                // O controle já dizia a tentativa quando a energia caiu: o
                // boot seguinte é ela, e ela se confirma.
                s.exigir(&format!("{nome}: a tentativa"), s.modo == "tentativa")?;
                s.na_versao(
                    &format!("{nome}: a tentativa, confirmada"),
                    "b",
                    GERACAO_NOVA,
                )
            } else if vale {
                s.exigir(
                    &format!("{nome}: armada, e o controle armado pelo journal"),
                    s.slot == "a"
                        && s.candidato == Some(("b".into(), GERACAO_NOVA))
                        && s.tentativa.as_deref() == Some("b")
                        && s.restantes == u64::from(TENTATIVAS)
                        && s.autoridade == "granted",
                )?;
                reiniciar(&mut m, arch)?;
                situacao(&mut m)?.na_versao(&format!("{nome}: depois"), "b", GERACAO_NOVA)
            } else {
                s.na_versao(&format!("{nome}: nada armado"), "a", 1)?;
                instalar(&mut m, arch, &b.imagens.nova.resumo)
            }
        })();
        m.cortar_a_energia()?;
        r?;
        feitos.push(format!("{nome}: {}", if vale { "armada" } else { "nada" }));
    }
    Ok(feitos.join("; "))
}

/// Instala, corta; liga com o plano na tentativa até cair; apaga o plano e
/// sobe: a máquina termina na nova, ativa e confirmada.
fn as_quedas_na_confirmacao(b: &Bancada) -> Result<String, String> {
    const CASOS: [Queda; 6] = [
        (
            ponto::ANTES_DA_CONFIRMACAO,
            0,
            0,
            false,
            false,
            "conferida, antes da confirmacao",
        ),
        (
            ponto::ANTES_DA_ESCRITA,
            ATUALIZACAO,
            1,
            false,
            false,
            "antes da escrita da confirmacao",
        ),
        (
            ponto::DEPOIS_DA_ESCRITA,
            ATUALIZACAO,
            1,
            true,
            false,
            "a escrita da confirmacao perdida",
        ),
        (
            ponto::DEPOIS_DA_DESCARGA,
            ATUALIZACAO,
            1,
            false,
            true,
            "depois da descarga da confirmacao",
        ),
        (
            ponto::DEPOIS_DO_CONTADOR,
            ATUALIZACAO,
            1,
            false,
            true,
            "depois do contador, antes do controle",
        ),
        (
            ponto::CONTROLE_GRAVADO,
            0,
            1,
            false,
            true,
            "depois do controle, antes dos canais",
        ),
    ];
    let arch = b.arch;
    let disco = b.disco()?;
    let mut feitos = Vec::new();
    for (i, (ponto, tipo, gravacao, perder, vale, nome)) in CASOS.into_iter().enumerate() {
        if i > 0 {
            zerar_o_estado(arch)?;
        }
        let mut m = b.subir()?;
        let r = (|| {
            encenar_no_caso(arch, i, &b.imagens.nova.bytes)?;
            instalar(&mut m, arch, &b.imagens.nova.resumo)
        })();
        m.cortar_a_energia()?;
        r.map_err(|e| format!("{nome}: {e}"))?;
        p::plano(
            &disco,
            p::Plano {
                ponto,
                tipo,
                gravacao,
                ..p::Plano::default()
            },
        )?;
        let caiu = p::subir_ate_cair_em(arch, &b.firmware, espera(arch))?;
        if caiu != ponto {
            return Err(format!("{nome}: caiu no ponto {caiu}, e nao no {ponto}"));
        }
        if perder {
            p::perder_o_ultimo_registro(&disco, None)?;
        }
        p::sem_plano(&disco)?;
        let mut m = b.subir()?;
        let r = (|| {
            let s = situacao(&mut m)?;
            s.na_versao(&format!("{nome}: depois"), "b", GERACAO_NOVA)?;
            let esperada = if vale {
                "seguir"
            } else {
                "confirmar no fim do boot"
            };
            s.exigir(
                &format!(
                    "{nome}: a confirmacao {}",
                    if vale { "ja valia" } else { "de novo" }
                ),
                s.reconciliacao == esperada,
            )?;
            let confirmacoes = na_auditoria(&mut m, "system.update.confirm")?.len();
            if confirmacoes != 1 {
                return Err(format!("{nome}: {confirmacoes} confirmacoes na auditoria"));
            }
            Ok(())
        })();
        m.cortar_a_energia()?;
        r?;
        feitos.push(format!(
            "{nome}: {}",
            if vale {
                "ja confirmada"
            } else {
                "confirmada de novo"
            }
        ));
    }
    Ok(feitos.join("; "))
}

/// A energia cai no terceiro pedaço da escrita da versão nova, num slot que
/// começou em zeros: a instalação da metade é recusada, e a escrita
/// inteira, de novo, instala e boota.
fn a_queda_no_meio_da_escrita(b: &Bancada) -> Result<String, String> {
    let arch = b.arch;
    let disco = b.disco()?;
    zerar_o_slot(&disco, Slot::B)?;
    p::plano(
        &disco,
        p::Plano {
            ponto: ponto::NO_MEIO_DA_ENCENACAO,
            gravacao: 3,
            ..p::Plano::default()
        },
    )?;
    let m = b.subir()?;
    let bytes = b.imagens.nova.bytes.clone();
    let fio = std::thread::spawn(move || encenar(arch, &bytes));
    let caiu = m.esperar_a_queda()?;
    let escrita = fio
        .join()
        .map_err(|_| "o fio da escrita caiu".to_string())?;
    if caiu != ponto::NO_MEIO_DA_ENCENACAO || escrita.is_ok() {
        return Err(format!(
            "caiu no ponto {caiu}, e a escrita {}",
            if escrita.is_ok() { "terminou" } else { "parou" }
        ));
    }
    p::sem_plano(&disco)?;
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("depois da queda", "a", 1)?;
        let r = quorum(&mut m, arch, "install", &b.imagens.nova.resumo, &[0, 1])?;
        recusado("a metade da versao nova", &r, "nao bate com o manifesto")?;
        atualizar(&mut m, b, &b.imagens.nova, GERACAO_NOVA)
    })();
    m.cortar_a_energia()?;
    r?;
    Ok("tres pedacos escritos: a metade recusada, e a escrita inteira instalou e bootou".into())
}

/// A versão que o iniciador recusa — o kernel que não é ELF —, com o plano
/// no boot da velha, desfeita: a queda no registro do desfazimento ou no
/// controle depois dele. A máquina termina na velha, sem a candidata.
fn as_quedas_no_desfazimento(b: &Bancada) -> Result<String, String> {
    const CASOS: [Queda; 3] = [
        (
            ponto::ANTES_DA_ESCRITA,
            ATUALIZACAO,
            1,
            false,
            false,
            "antes da escrita do desfazimento",
        ),
        (
            ponto::DEPOIS_DO_CONTADOR,
            ATUALIZACAO,
            1,
            false,
            true,
            "depois do contador do desfazimento",
        ),
        (
            ponto::CONTROLE_GRAVADO,
            0,
            1,
            false,
            true,
            "depois do controle do desfazimento",
        ),
    ];
    let arch = b.arch;
    let disco = b.disco()?;
    let mut feitos = Vec::new();
    for (i, (ponto, tipo, gravacao, _, vale, nome)) in CASOS.into_iter().enumerate() {
        if i > 0 {
            zerar_o_estado(arch)?;
        }
        let mut m = b.subir()?;
        let r = (|| {
            encenar_no_caso(arch, i, &b.imagens.quebrada.bytes)?;
            instalar(&mut m, arch, &b.imagens.quebrada.resumo)
        })();
        m.cortar_a_energia()?;
        r.map_err(|e| format!("{nome}: {e}"))?;
        p::plano(
            &disco,
            p::Plano {
                ponto,
                tipo,
                gravacao,
                ..p::Plano::default()
            },
        )?;
        let caiu = p::subir_ate_cair_em(arch, &b.firmware, espera(arch))?;
        if caiu != ponto {
            return Err(format!("{nome}: caiu no ponto {caiu}, e nao no {ponto}"));
        }
        p::sem_plano(&disco)?;
        let mut m = b.subir()?;
        let r = (|| {
            let s = situacao(&mut m)?;
            s.na_versao(&format!("{nome}: depois"), "a", 1)?;
            let esperada = if vale { "seguir" } else { "desfazer" };
            s.exigir(
                &format!(
                    "{nome}: o desfazimento {}",
                    if vale { "ja valia" } else { "de novo" }
                ),
                s.reconciliacao == esperada,
            )
        })();
        m.cortar_a_energia()?;
        r?;
        feitos.push(format!(
            "{nome}: {}",
            if vale {
                "ja desfeita"
            } else {
                "desfeita de novo"
            }
        ));
    }
    Ok(feitos.join("; "))
}

/// A versão nova entra em pânico antes de se confirmar, em toda tentativa:
/// o pânico numa tentativa reinicia a máquina, o iniciador conta, e depois
/// da terceira boota a velha, desfeita, que tira a candidata do journal.
fn o_panico_na_tentativa(b: &Bancada) -> Result<String, String> {
    panico_nas_tentativas(b, PANICO_NA_CONFIRMACAO)
}

/// O pânico de [`o_panico_na_tentativa`], com um núcleo secundário com a
/// trava dos dormentes na mão — a que o tique do núcleo dos dispositivos
/// toma — quando a parada o pega: no x86, a NMI o para no meio da seção
/// crítica dela — o travamento da CI 492, sem depender de a NMI cair ali
/// por acaso —; no ARM, mascarado, ele não ouve a SGI de parada e fica com
/// ela (a bandeira 6 do plano, ver [`SEGURAR_OS_DORMENTES`]). O pânico
/// relata inteiro e reinicia em cada tentativa — no x86, a serial tem, de
/// cada uma, o segurador armado, o cartaz e o reinício —, e a velha volta
/// como no outro cenário. Um pânico que toma a trava presa não reinicia: a
/// máquina para depois da primeira linha do relato, e a bancada desiste
/// dela na janela sem andar.
fn o_panico_com_a_trava_presa(b: &Bancada) -> Result<String, String> {
    panico_com_o_segurador(b, SEGURAR_OS_DORMENTES, "dos dormentes")
}

/// O pânico de [`o_panico_com_a_trava_presa`], com o núcleo parado
/// segurando a trava das tabelas de páginas (a bandeira 7, ver
/// [`A_TRAVA_DA_PAGINACAO`]): o relato não a toma, mas o reinício do x86
/// toma — a ACPI acha o registrador de reinício traduzindo endereços pela
/// tabela de páginas. Um reinício que a toma para depois do "reiniciando",
/// e a bancada desiste da máquina na janela sem andar. No ARM o reinício é
/// pela PSCI, sem a tabela de páginas: não se aplica.
fn o_panico_com_a_paginacao_presa(b: &Bancada) -> Result<String, String> {
    if b.arch == Arquitetura::Aarch64 {
        return Ok(
            "nao se aplica ao ARM: o reinicio, pela PSCI, nao passa pela tabela de paginas"
                .to_string(),
        );
    }
    panico_com_o_segurador(
        b,
        SEGURAR_OS_DORMENTES | A_TRAVA_DA_PAGINACAO,
        "da paginacao",
    )
}

/// O pânico em toda tentativa com o segurador da `trava`, pelas
/// `bandeiras` dele — ver [`o_panico_com_a_trava_presa`].
fn panico_com_o_segurador(b: &Bancada, bandeiras: u8, trava: &str) -> Result<String, String> {
    let detalhe = panico_nas_tentativas(b, PANICO_NA_CONFIRMACAO | bandeiras)?;
    // No ARM, a serial do cenário são amostras do canal — o que a máquina
    // escreve quando a bancada não está conectada se perde —, e o que vale
    // são os boots: as três tentativas, cada uma reiniciada pelo próprio
    // pânico, e a volta. No x86, a COM1 vai inteira para o arquivo.
    if b.arch == Arquitetura::Aarch64 {
        return Ok(format!(
            "{detalhe}; cada tentativa reiniciada pelo proprio panico (no ARM, a serial do cenario sao amostras do canal)"
        ));
    }
    let serial = p::serial_do_cenario()
        .and_then(|c| std::fs::read(c).ok())
        .map(|b| p::sem_controles(&b))
        .ok_or("o cenario nao tem a serial")?;
    // Linhas inteiras: a falha fatal registra o mesmo "reiniciando", mas
    // pelo log, com o número e o módulo na frente.
    let contar = |texto: &str| serial.lines().filter(|l| l.trim() == texto).count();
    let armados = serial
        .matches(&format!("segura a trava {trava}: o panico vem agora"))
        .count();
    let (cartazes, reinicios) = (
        contar("!!! PANICO NO KERNEL !!!"),
        contar("tentativa da versao nova: reiniciando"),
    );
    let tentativas = usize::from(TENTATIVAS);
    if armados < tentativas || cartazes < tentativas || reinicios < tentativas {
        return Err(format!(
            "em {tentativas} tentativas, a serial tem {armados} segurador(es) armado(s), {cartazes} cartaz(es) do panico e {reinicios} reinicio(s)"
        ));
    }
    Ok(format!(
        "{detalhe}; em cada tentativa, o nucleo 1 parado com a trava {trava}, o relato inteiro e o reinicio"
    ))
}

/// A versão nova em pânico em toda tentativa, com as `bandeiras` do plano.
fn panico_nas_tentativas(b: &Bancada, bandeiras: u8) -> Result<String, String> {
    let arch = b.arch;
    let disco = b.disco()?;
    let mut m = b.subir()?;
    let r = (|| {
        encenar(arch, &b.imagens.nova.bytes)?;
        instalar(&mut m, arch, &b.imagens.nova.resumo)?;
        p::persistencia_de(&mut m).map(|p| p.boots)
    })();
    m.cortar_a_energia()?;
    let boots = r?;
    p::plano(
        &disco,
        p::Plano {
            ponto: ponto::ANTES_DA_CONFIRMACAO,
            bandeiras,
            ..p::Plano::default()
        },
    )?;
    let mut m = b.subir()?;
    let r = (|| {
        let s = situacao(&mut m)?;
        s.na_versao("depois dos panicos", "a", 1)?;
        s.exigir(
            "a velha, desfeita",
            s.modo == "desfeita" && s.reconciliacao == "desfazer",
        )?;
        auditado(
            &mut m,
            "system.update.rollback",
            "ALLOW",
            Falha::Nenhuma.motivo(),
        )?;
        let depois = p::persistencia_de(&mut m)?.boots;
        // As três tentativas abriram o journal antes de cair: cada uma é um
        // boot, e a volta, outro.
        if depois < boots + u64::from(TENTATIVAS) + 1 {
            return Err(format!(
                "de {boots} a {depois} boots: as {TENTATIVAS} tentativas nao foram todas"
            ));
        }
        Ok(depois - boots)
    })();
    m.cortar_a_energia()?;
    p::sem_plano(&disco)?;
    let boots = r?;
    Ok(format!(
        "{boots} boots depois da instalacao: {TENTATIVAS} tentativas em panico e a volta, desfeita"
    ))
}

#[cfg(test)]
mod testes {
    use super::*;
    use protocolo::partes::Parte;

    /// A bancada em partes: cada cenário — os de queda incluídos — em
    /// exatamente uma parte, com o índice dos de queda depois dos outros; e,
    /// nas duas metades que a CI roda no x86 (`DUKE_PARTE=k/2`, ver
    /// `.github/workflows/ci.yml`), cenários das duas compilações — as duas
    /// compilam o kernel com os pontos de queda.
    #[test]
    fn as_partes_levam_cada_cenario_uma_vez() {
        let mut todos: Vec<&str> = CENARIOS
            .iter()
            .chain(CENARIOS_DE_QUEDA)
            .map(|c| c.nome)
            .collect();
        todos.sort_unstable();
        for n in 1..=5 {
            let mut vistos: Vec<&str> = Vec::new();
            for k in 1..=n {
                let (normais, de_queda) = partes::da_rodada(
                    CENARIOS,
                    CENARIOS_DE_QUEDA,
                    |c| c.nome,
                    Parte::nova(k, n),
                    None,
                );
                assert!(
                    de_queda
                        .iter()
                        .all(|c| CENARIOS_DE_QUEDA.iter().any(|q| q.nome == c.nome)),
                    "um cenário normal na lista dos de queda"
                );
                vistos.extend(normais.iter().chain(&de_queda).map(|c| c.nome));
            }
            vistos.sort_unstable();
            assert_eq!(vistos, todos, "{n} partes");
        }
        for k in 1..=2 {
            let (normais, de_queda) = partes::da_rodada(
                CENARIOS,
                CENARIOS_DE_QUEDA,
                |c| c.nome,
                Parte::nova(k, 2),
                None,
            );
            assert!(
                !normais.is_empty() && !de_queda.is_empty(),
                "a parte {k} de 2"
            );
        }
    }
}
