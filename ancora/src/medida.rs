//! As políticas medidas: os blocos com que um objeto selado se prende ao
//! que o boot mediu nos PCR do TPM (R13-BOOT, I1).
//!
//! # O que há aqui, e o que não há
//!
//! Os blocos, e só eles:
//!
//! - o `TPM2_PCR_Extend` — [`Ancora::estender_pcr`] —, o `TPM2_PCR_Event`,
//!   que estende todo banco alocado — [`Ancora::registrar_evento_pcr`] — e a
//!   leitura **autenticada** dos PCR — [`Ancora::ler_pcrs`];
//! - a política, calculada em software como função pura —
//!   [`Medicao::politica`] — e provada numa sessão de política — [`provar`];
//! - selar e abrir um segredo preso a ela — [`Ancora::selar_medido`],
//!   [`Ancora::abrir_medido`] — e conferir um selo novo pelo nome, sem
//!   abri-lo — [`Ancora::conferir_selo_medido`].
//!
//! Nada aqui decide **quais** PCR se medem, **quando** se sela ou se fecha,
//! nem o que fazer com um selo que não abre: a seleção é um parâmetro
//! ([`Selecao`]). A forma dos selos de produção — os dois estágios da C-2
//! (b') — mora em [`crate::estagios`], que usa os passos daqui e o mesmo
//! caminho do TPM (`selar_pela_politica`, `carregar_pela_politica`). Os
//! selos que o kernel usa hoje — o cofre, preso ao índice de geração, e a
//! identidade, sem política — não mudam até a I4.3. Do kernel, só o fecho e
//! a conferência do registro de eventos (a I3) chamam este módulo: o evento
//! e a leitura autenticada; selar e abrir pela política, só a suíte, com um
//! segredo descartável.
//!
//! # A política
//!
//! Dois passos, nesta ordem, a partir do resumo zerado (parte 3, 23.7 e
//! 23.11):
//!
//! ```text
//! d₁ = H(0…0 ‖ TPM_CC_PolicyPCR ‖ seleção ‖ H(PCRᵢ ‖ … ‖ PCRⱼ))
//! d₂ = H(d₁  ‖ TPM_CC_PolicyCommandCode ‖ TPM_CC_Unseal)
//! ```
//!
//! O primeiro prende o objeto aos valores dos PCR da seleção, no banco
//! SHA-256, em ordem crescente. O segundo restringe a sessão ao
//! `TPM2_Unseal`. Para o modelo do selado — dados, sem chave, com
//! `fixedParent` e `adminWithPolicy`, ver [`crate::cofre::objeto::DO_SELADO`]
//! — ele é defesa em profundidade, e não a única barreira: medido no
//! `swtpm`, o TPM já recusa o papel ADMIN (o `TPM2_ObjectChangeAuth`) a uma
//! sessão sem o `PolicyCommandCode` do próprio comando, e o
//! `TPM2_PolicySecret` a uma sessão que não prova a senha do objeto. O passo
//! faz a política dizer "só o `Unseal`" por si, sem depender dessas regras
//! nem dos atributos do objeto.
//!
//! A mesma lista de passos ([`PASSOS`]) faz a conta e manda os comandos:
//! a conta e o TPM não têm como divergir na ordem. O que pode divergir — a
//! seleção marshalada, o banco, o resumo dos valores — é conferido contra o
//! `swtpm` numa sessão de teste (`tests/medida.rs`) e contra bytes
//! calculados fora deste pacote (os casos de unidade).
//!
//! # A leitura autenticada
//!
//! O `TPM2_PCR_Read` não tem entidade a autorizar, e sem sessão a resposta
//! vem crua: quem está no barramento a troca. Aqui ele vai com a sessão
//! salgada da âncora como **sessão de auditoria** (o atributo `audit`): o TPM
//! devolve a resposta com o HMAC da sessão, e a resposta adulterada, forjada
//! ou repetida é recusada como toda resposta da âncora.
//!
//! A alternativa — um `PolicyPCR` com o resumo vazio numa sessão de teste e
//! o `PolicyGetDigest` — não foi usada: ela devolve um resumo, e não os
//! valores; só responde "é esta medição?" para uma medição já conhecida; e a
//! resposta do `PolicyGetDigest` também precisaria da sessão de auditoria
//! para ser autenticada. A leitura devolve os valores, que o registro de
//! eventos e o diagnóstico precisam, pelo mesmo caminho conferido.
//!
//! A leitura é de **uma** resposta: o TPM devolve até oito resumos por
//! `TPM2_PCR_Read`, e uma seleção que ele não leia inteira é recusada, em
//! vez de lida em partes — entre duas leituras os PCR podem mudar.
//!
//! # O barramento
//!
//! O `TPM2_PCR_Extend` vai pela sessão salgada, com a senha vazia do PCR, e
//! a leitura autenticada do PCR o confere: a resposta autenticada do extend
//! diz que o TPM aceitou o comando — um interposto não finge um fecho que
//! não houve —, e a leitura, que o banco SHA-256 daquele PCR está alocado.
//! Sem ela, um banco não alocado o TPM pula em silêncio e responde sucesso.
//! O `PolicyPCR` e o `PolicyCommandCode` vão
//! sem sessão: quem os troca no caminho só faz a sessão de política não
//! satisfazer a política do objeto, e o `TPM2_Unseal` ser recusado. O
//! segredo volta do `TPM2_Unseal` cifrado pela sessão de política, salgada,
//! e a resposta é autenticada pelo HMAC dela — como no cofre.

use zeroize::Zeroize;

use crate::cofre::{
    Cofre, MAIOR_PRIVADO, Semente, nome_do_publico, publico_do_selado, selado_da_resposta,
};
use crate::cripto::{self, TAM};
use crate::{
    Ancora, Entidade, Erro, Leitor, MAIOR_QUADRO, Pedido, Quadro, SEM_SESSOES, SESSAO_POLITICA,
    SHA256, Sorteio, Tpm, abrir_sessao_do_tipo, codigo, comando, esquecer, pela_sessao, trocar,
};

/// Quantos PCR um TPM do perfil do PC tem: 24, de 0 a 23.
pub const PCRS: u32 = 24;

/// O tamanho da máscara de PCR na seleção: três bytes, um bit por PCR.
const BYTES_DA_MASCARA: u8 = 3;

/// O banco em que se mede e se lê: o SHA-256. Um só, fixo — a política e a
/// leitura não escolhem banco.
const BANCO: u16 = SHA256;

/// O maior `TPM2B_EVENT` que a especificação aceita: 1024 bytes (parte 2,
/// 10.4.7).
pub const MAIOR_EVENTO: usize = 1024;

/// O maior evento que cabe num quadro da âncora pela sessão salgada — o
/// limite que vale de fato, abaixo do da especificação: o quadro tem
/// [`MAIOR_QUADRO`] bytes, e o evento divide-o com o cabeçalho (10), o PCR
/// (4), a área de autorização (4 + 4 + 2 + 32 + 1 + 2 + 32) e o tamanho do
/// `TPM2B` (2).
pub const MAIOR_EVENTO_NO_QUADRO: usize =
    MAIOR_QUADRO - 10 - 4 - (4 + 4 + 2 + TAM + 1 + 2 + TAM) - 2;

/// Os algoritmos de hash que um `TPM2_PCR_Event` pode devolver, cada um com
/// o tamanho do resumo dele (parte 2, 6.3 e 10.3.1; o registro de
/// algoritmos da TCG). A resposta traz um resumo por algoritmo que o TPM
/// **implementa** — na referência da TCG, `count = HASH_COUNT` —, e não por
/// banco alocado: um algoritmo na lista não quer dizer banco, e o SHA-256
/// nela não prova o banco SHA-256 alocado (isso, a leitura autenticada
/// depois prova).
///
/// Um algoritmo fora desta tabela não tem tamanho conhecido, e a lista não
/// se lê depois dele: a resposta é recusada. A falha é fechada — o TPM já
/// estendeu o PCR, e o fecho fica `failed` (o recuo e o fim estendem de
/// novo, e recusam de novo); nenhum selo preso ao PCR de antes abre. Um TPM
/// com um algoritmo novo pede uma linha aqui.
const BANCOS_CONHECIDOS: [(u16, usize); 8] = [
    (0x0004, 20), // SHA-1
    (SHA256, TAM),
    (0x000C, 48), // SHA-384
    (0x000D, 64), // SHA-512
    (0x0012, 32), // SM3-256
    (0x0027, 32), // SHA3-256
    (0x0028, 48), // SHA3-384
    (0x0029, 64), // SHA3-512
];

/// Os PCR que a localidade 0 reinicia (`TPM2_PCR_Reset`): o 16, o de
/// depuração, e o 23, o da aplicação, em que a suíte simula boots (parte 2
/// da especificação, a tabela dos atributos dos PCR da plataforma de PC).
pub const PCRS_REINICIAVEIS: [u32; 2] = [16, 23];

/// Se a seleção de um selo medido pode ter os [`PCRS_REINICIAVEIS`]: só na
/// compilação de teste (`de_teste`). Fora dela, um selo preso ao 16 ou ao
/// 23 abriria depois de um reinício — a garantia da A14 (R13-I4) no código,
/// e não só no texto que o `cargo xtask invariantes` lê (o B5 (b) do
/// adversário do lote 1).
fn selecao_aceita(selecao: Selecao, de_teste: bool) -> bool {
    de_teste || !PCRS_REINICIAVEIS.iter().any(|p| selecao.contem(*p))
}

/// [`selecao_aceita`] com a feature desta compilação: a `modo-teste`.
pub(crate) fn conferir_a_selecao(selecao: Selecao) -> Result<(), Erro> {
    if selecao_aceita(selecao, cfg!(feature = "modo-teste")) {
        Ok(())
    } else {
        Err(Erro::SelecaoReiniciavel)
    }
}

/// Um conjunto de PCR do banco SHA-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selecao(u32);

impl Selecao {
    /// A seleção dos PCR `pcrs`, em qualquer ordem. `None` se vazia ou com
    /// um PCR que não existe.
    pub fn nova(pcrs: &[u32]) -> Option<Selecao> {
        let mut bits = 0u32;
        for &p in pcrs {
            if p >= PCRS {
                return None;
            }
            bits |= 1 << p;
        }
        (bits != 0).then_some(Selecao(bits))
    }

    /// Se o PCR `pcr` está na seleção.
    pub fn contem(&self, pcr: u32) -> bool {
        pcr < PCRS && self.0 & (1 << pcr) != 0
    }

    /// Quantos PCR há na seleção.
    pub fn quantos(&self) -> usize {
        self.0.count_ones() as usize
    }

    /// Os PCR da seleção, em ordem crescente — a ordem da especificação,
    /// no resumo dos valores e na resposta do `TPM2_PCR_Read`.
    pub fn pcrs(&self) -> impl Iterator<Item = u32> + '_ {
        (0..PCRS).filter(|&p| self.contem(p))
    }

    /// A seleção como o TPM a lê: um `TPML_PCR_SELECTION` com uma entrada —
    /// o banco, o tamanho da máscara e a máscara, o PCR `n` no bit `n % 8`
    /// do byte `n / 8`.
    pub fn bytes(&self) -> [u8; 4 + 2 + 1 + BYTES_DA_MASCARA as usize] {
        let m = self.0.to_le_bytes();
        let mut b = [0u8; 10];
        b[..4].copy_from_slice(&1u32.to_be_bytes());
        b[4..6].copy_from_slice(&BANCO.to_be_bytes());
        b[6] = BYTES_DA_MASCARA;
        b[7..].copy_from_slice(&m[..3]);
        b
    }
}

/// Os valores esperados — ou lidos — dos PCR de uma seleção.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Medicao {
    selecao: Selecao,
    /// Indexados pelo número do PCR; os de fora da seleção ficam zerados e
    /// não entram em nada.
    valores: [[u8; TAM]; PCRS as usize],
}

impl Medicao {
    /// A medição com os `valores` da `selecao`, em ordem crescente de PCR.
    /// `None` se o número de valores não é o da seleção.
    pub fn nova(selecao: Selecao, valores: &[[u8; TAM]]) -> Option<Medicao> {
        if valores.len() != selecao.quantos() {
            return None;
        }
        let mut m = Medicao {
            selecao,
            valores: [[0; TAM]; PCRS as usize],
        };
        for (p, v) in selecao.pcrs().zip(valores) {
            m.valores[p as usize] = *v;
        }
        Some(m)
    }

    /// A seleção.
    pub fn selecao(&self) -> Selecao {
        self.selecao
    }

    /// O valor do PCR `pcr`, se ele está na seleção.
    pub fn valor(&self, pcr: u32) -> Option<&[u8; TAM]> {
        self.selecao
            .contem(pcr)
            .then(|| &self.valores[pcr as usize])
    }

    /// Troca o valor esperado do PCR `pcr` — o de uma medição futura, por
    /// exemplo. `false`, sem mudar nada, se ele não está na seleção.
    pub fn definir(&mut self, pcr: u32, valor: &[u8; TAM]) -> bool {
        if !self.selecao.contem(pcr) {
            return false;
        }
        self.valores[pcr as usize] = *valor;
        true
    }

    /// O `pcrDigest` do `TPM2_PolicyPCR`: o SHA-256 dos valores da
    /// seleção, concatenados em ordem crescente de PCR.
    pub fn resumo(&self) -> [u8; TAM] {
        let mut concatenados = [0u8; PCRS as usize * TAM];
        let mut n = 0;
        for p in self.selecao.pcrs() {
            concatenados[n..n + TAM].copy_from_slice(&self.valores[p as usize]);
            n += TAM;
        }
        cripto::resumo(&[&concatenados[..n]])
    }

    /// A política de um objeto preso a esta medição, calculada em software:
    /// os [`PASSOS`] a partir do resumo zerado. É a `authPolicy` com que
    /// [`Ancora::selar_medido`] cria o objeto, e o que uma sessão em que
    /// [`provar`] passou tem de ter.
    pub fn politica(&self) -> [u8; TAM] {
        let mut d = [0u8; TAM];
        for passo in PASSOS {
            d = match passo {
                Passo::Pcr => passo_pcr(&d, self),
                Passo::SoUnseal => passo_so_unseal(&d),
            };
        }
        d
    }
}

/// O resumo de política depois do `TPM2_PolicyPCR` desta `medicao` sobre
/// `d` (parte 3, 23.7): `H(d ‖ TPM_CC_PolicyPCR ‖ seleção ‖ H(valores))`.
pub(crate) fn passo_pcr(d: &[u8; TAM], medicao: &Medicao) -> [u8; TAM] {
    cripto::resumo(&[
        d,
        &comando::POLICY_PCR.to_be_bytes(),
        &medicao.selecao.bytes(),
        &medicao.resumo(),
    ])
}

/// O resumo de política depois do `TPM2_PolicyCommandCode(TPM_CC_Unseal)`
/// sobre `d` (parte 3, 23.11).
pub(crate) fn passo_so_unseal(d: &[u8; TAM]) -> [u8; TAM] {
    cripto::resumo(&[
        d,
        &comando::POLICY_COMMAND_CODE.to_be_bytes(),
        &comando::UNSEAL.to_be_bytes(),
    ])
}

/// Um passo da política medida.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Passo {
    /// `TPM2_PolicyPCR` com a seleção e o resumo dos valores esperados.
    Pcr,
    /// `TPM2_PolicyCommandCode(TPM_CC_Unseal)`: a sessão só serve para abrir.
    SoUnseal,
}

/// Os passos, na ordem em que se calculam e se provam.
pub const PASSOS: [Passo; 2] = [Passo::Pcr, Passo::SoUnseal];

/// O SHA-256 de `dado`: o resumo com que um evento entra no PCR, no banco
/// que a política e a leitura usam — o que o kernel estende no fecho, e o
/// que confere no registro de eventos.
pub fn resumo_do_evento(dado: &[u8]) -> [u8; TAM] {
    cripto::resumo(&[dado])
}

/// O SHA-256 da concatenação de `partes`, sem juntá-las: o mesmo resumo de
/// [`resumo_do_evento`], para quem confere um evento cujo dado vem em
/// pedaços — a `UEFI_VARIABLE_DATA` da avaliação da cadeia de medições
/// (`atualizacao::cadeia_tcg`), que o kernel faz no nascimento. Nenhuma
/// primitiva nova: a mesma conta, por partes.
pub fn resumo_das_partes(partes: &[&[u8]]) -> [u8; TAM] {
    cripto::resumo(partes)
}

/// Confere os parâmetros da resposta de um `TPM2_PCR_Event(dado)` — um
/// `TPML_DIGEST_VALUES`, um resumo por algoritmo de hash implementado pelo
/// TPM: cada algoritmo é um dos [`BANCOS_CONHECIDOS`], com o tamanho dele, e
/// aparece uma vez só; nada sobra depois da lista; e o SHA-256 está nela,
/// com `H(dado)`.
///
/// A resposta já chega aqui autenticada pela sessão: o que isto recusa é um
/// TPM que respondeu outra coisa que a especificação manda, ou um algoritmo
/// que a tabela não conhece. Que o banco SHA-256 está alocado e andou com o
/// evento, isto não diz: diz a leitura autenticada depois.
pub(crate) fn conferir_os_resumos_do_evento(rp: &[u8], dado: &[u8]) -> Result<(), Erro> {
    let mut l = Leitor { bytes: rp, pos: 0 };
    let quantos = l.u32()?;
    let mut vistos = 0u8;
    let mut com_o_sha256 = false;
    // Cada volta lê ao menos dois bytes: um `quantos` mentiroso esbarra no
    // fim da resposta.
    for _ in 0..quantos {
        let alg = l.u16()?;
        let (i, tam) = BANCOS_CONHECIDOS
            .iter()
            .enumerate()
            .find(|(_, (a, _))| *a == alg)
            .map(|(i, (_, tam))| (i, *tam))
            .ok_or(Erro::RespostaMalformada(
                "o PCR_Event devolveu um algoritmo de hash desconhecido",
            ))?;
        if vistos & (1 << i) != 0 {
            return Err(Erro::RespostaMalformada(
                "o PCR_Event devolveu o mesmo banco duas vezes",
            ));
        }
        vistos |= 1 << i;
        let resumo = l.bytes(tam)?;
        if alg == SHA256 {
            if resumo != resumo_do_evento(dado) {
                return Err(Erro::RespostaMalformada(
                    "o resumo SHA-256 do PCR_Event nao e o do evento",
                ));
            }
            com_o_sha256 = true;
        }
    }
    l.fim()?;
    if !com_o_sha256 {
        return Err(Erro::RespostaMalformada(
            "o PCR_Event nao devolveu o banco SHA-256",
        ));
    }
    Ok(())
}

/// O valor de um PCR depois de `TPM2_PCR_Extend(resumo)` sobre `antes`, no
/// banco SHA-256: `H(antes ‖ resumo)`. É a conta com que se prevê o valor
/// esperado de uma medição.
pub fn estendido(antes: &[u8; TAM], resumo: &[u8; TAM]) -> [u8; TAM] {
    cripto::resumo(&[antes, resumo])
}

/// Prova a política de `medicao` na sessão de política (ou de teste)
/// `sessao`: os [`PASSOS`], em ordem.
///
/// O `TPM2_PolicyPCR` leva o resumo dos valores **esperados**: numa sessão de
/// política, o TPM o compara com os PCR de agora e recusa na hora o que não
/// bate (`TPM_RC_VALUE`); numa sessão de teste, ele só entra no resumo.
pub fn provar<T: Tpm>(tpm: &mut T, sessao: u32, medicao: &Medicao) -> Result<(), Erro> {
    for passo in PASSOS {
        match passo {
            Passo::Pcr => provar_pcr(tpm, sessao, medicao)?,
            Passo::SoUnseal => provar_so_unseal(tpm, sessao)?,
        }
    }
    Ok(())
}

/// O `TPM2_PolicyPCR` da `medicao` na sessão `sessao`, sem sessão de
/// autorização: quem o troca no caminho só faz a política não satisfazer.
pub(crate) fn provar_pcr<T: Tpm>(tpm: &mut T, sessao: u32, medicao: &Medicao) -> Result<(), Erro> {
    let mut q = Quadro::novo(SEM_SESSOES, comando::POLICY_PCR);
    q.u32(sessao);
    q.tpm2b(&medicao.resumo());
    q.bytes(&medicao.selecao.bytes());
    sem_parametros(tpm, &mut q)
}

/// O `TPM2_PolicyCommandCode(TPM_CC_Unseal)` na sessão `sessao`.
pub(crate) fn provar_so_unseal<T: Tpm>(tpm: &mut T, sessao: u32) -> Result<(), Erro> {
    let mut q = Quadro::novo(SEM_SESSOES, comando::POLICY_COMMAND_CODE);
    q.u32(sessao);
    q.u32(comando::UNSEAL);
    sem_parametros(tpm, &mut q)
}

/// Manda um comando de política sem sessão e confere que a resposta é o
/// sucesso sem parâmetros.
fn sem_parametros<T: Tpm>(tpm: &mut T, q: &mut Quadro) -> Result<(), Erro> {
    let mut r = [0; MAIOR_QUADRO];
    let (c, leitor) = trocar(tpm, q.fechar(), &mut r)?;
    if c != codigo::SUCESSO {
        return Err(Erro::Codigo(c));
    }
    leitor.fim()
}

/// Um objeto selado preso a uma medição, como o disco o guardaria: a
/// política com que foi criado, o `unique` da parte pública — o resto dela
/// é o modelo — e o bloco privado, cifrado e autenticado pelo TPM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeladoMedido {
    politica: [u8; TAM],
    unico: [u8; TAM],
    privado: [u8; MAIOR_PRIVADO],
    tam: usize,
}

/// Se `privado` tem a forma do bloco que o `TPM2_Create` devolve sob o
/// primário do cofre, de nome SHA-256: a integridade de fora — um
/// `TPM2B_DIGEST` de [`TAM`] bytes — e o sensível cifrado depois dela. Com
/// essa forma, um bloco que o TPM não fez só pode dar `TPM_RC_INTEGRITY`.
fn privado_bem_formado(privado: &[u8]) -> bool {
    privado.len() > 2 + TAM && privado[..2] == (TAM as u16).to_be_bytes()
}

impl SeladoMedido {
    /// O selado a partir do que o disco guarda. Só os tamanhos se conferem
    /// aqui: o resto, quem confere é o TPM, no `TPM2_Load`.
    pub fn de_partes(politica: &[u8], unico: &[u8], privado: &[u8]) -> Result<Self, Erro> {
        let politica: [u8; TAM] = politica.try_into().map_err(|_| Erro::SeladoEstranho)?;
        let unico: [u8; TAM] = unico.try_into().map_err(|_| Erro::SeladoEstranho)?;
        if privado.is_empty() || privado.len() > MAIOR_PRIVADO {
            return Err(Erro::SeladoEstranho);
        }
        let mut p = [0; MAIOR_PRIVADO];
        p[..privado.len()].copy_from_slice(privado);
        Ok(SeladoMedido {
            politica,
            unico,
            privado: p,
            tam: privado.len(),
        })
    }

    /// A política com que o objeto foi selado — a que ele **diz** ter. Só a
    /// conferência pelo nome diz que é a que ele tem.
    pub fn politica(&self) -> &[u8; TAM] {
        &self.politica
    }

    /// O `unique` da parte pública.
    pub fn unico(&self) -> &[u8; TAM] {
        &self.unico
    }

    /// O bloco privado, cifrado pelo TPM.
    pub fn privado(&self) -> &[u8] {
        &self.privado[..self.tam]
    }

    /// A parte pública que o objeto tem de ter para a `politica`, e o nome
    /// dela.
    pub(crate) fn publico(&self, politica: &[u8; TAM]) -> (Quadro, [u8; 2 + TAM]) {
        let mut q = Quadro::vazio();
        publico_do_selado(&mut q, politica, &self.unico);
        let nome = nome_do_publico(&q.bytes[..q.tam]);
        (q, nome)
    }
}

impl Ancora {
    /// `TPM2_PCR_Extend(pcr, resumo)` no banco SHA-256, pela sessão
    /// salgada, conferido pela leitura autenticada do PCR.
    ///
    /// O sucesso autenticado do extend diz só que o TPM aceitou o comando:
    /// um banco que não está alocado ele pula em silêncio (parte 3, 22.2), e
    /// o `TPM_RH_NULL` aceita tudo sem guardar nada. A leitura depois, que
    /// só volta com o banco SHA-256 do PCR alocado, é o que diz que o extend
    /// valeu — a alocação só muda num reset, que derruba a sessão entre os
    /// dois. Um PCR fora dos 24 é recusado antes de ir ao TPM; um que não se
    /// estende desta localidade, o TPM recusa.
    pub fn estender_pcr<T: Tpm>(
        &mut self,
        tpm: &mut T,
        pcr: u32,
        resumo: &[u8; TAM],
        sorteio: &mut dyn Sorteio,
    ) -> Result<(), Erro> {
        let so_ele = Selecao::nova(&[pcr]).ok_or(Erro::RespostaMalformada(
            "o PCR nao e um dos 24 do banco SHA-256",
        ))?;
        // TPML_DIGEST_VALUES com um resumo.
        let mut p = [0u8; 4 + 2 + TAM];
        p[..4].copy_from_slice(&1u32.to_be_bytes());
        p[4..6].copy_from_slice(&BANCO.to_be_bytes());
        p[6..].copy_from_slice(resumo);
        let nome = pcr.to_be_bytes();
        let entidades = [Entidade {
            handle: pcr,
            nome: &nome,
        }];
        let mut saida = [0; MAIOR_QUADRO];
        let n = self.pela_sessao(
            tpm,
            sorteio,
            Pedido {
                codigo: comando::PCR_EXTEND,
                entidades: &entidades,
                senha: &[],
                parametros: &mut p,
                resto: &[],
                cifrar_o_primeiro: false,
                alca_da_resposta: None,
                decifrar_a_resposta: false,
                auditar: false,
            },
            &mut saida,
        )?;
        if n != 0 {
            return Err(Erro::RespostaMalformada("o comando nao devolve parametros"));
        }
        self.ler_pcrs(tpm, so_ele, sorteio).map(|_| ())
    }

    /// `TPM2_PCR_Event(pcr, dado)` pela sessão salgada, conferido pela
    /// resposta autenticada e pela leitura autenticada do PCR.
    ///
    /// Ao contrário do [`Ancora::estender_pcr`], que leva um resumo só — e o
    /// TPM não estende um banco sem resumo —, o TPM calcula aqui o resumo do
    /// `dado` em **cada** banco alocado e estende todos (parte 3, 22.3). No
    /// SHA-256, o PCR fica `H(antes ‖ H(dado))`: o mesmo valor do
    /// `estender_pcr(pcr, resumo_do_evento(dado))`.
    ///
    /// A resposta — um resumo por algoritmo de hash que o TPM implementa,
    /// e não por banco alocado — volta autenticada pelo HMAC da sessão, e
    /// tem de ser bem formada: cada algoritmo conhecido, com o tamanho dele,
    /// uma vez só, nada depois da lista, e o SHA-256 nela, com o `H(dado)`
    /// que se espera (`conferir_os_resumos_do_evento`). Um algoritmo que a
    /// âncora não conhece recusa a resposta, com o PCR já estendido: a falha
    /// é fechada. Como no extend, é a leitura autenticada do PCR depois que
    /// prova o banco SHA-256 dele alocado.
    ///
    /// Recusado antes de ir ao TPM: um PCR fora dos 24, um `dado` vazio, um
    /// maior que o `TPM2B_EVENT` ([`MAIOR_EVENTO`]) ou que o quadro
    /// ([`MAIOR_EVENTO_NO_QUADRO`]). O `dado` vai como está, sem cópia: o
    /// fecho chama isto no fim de um pânico, numa pilha curta.
    pub fn registrar_evento_pcr<T: Tpm>(
        &mut self,
        tpm: &mut T,
        pcr: u32,
        dado: &[u8],
        sorteio: &mut dyn Sorteio,
    ) -> Result<(), Erro> {
        let so_ele = Selecao::nova(&[pcr]).ok_or(Erro::RespostaMalformada(
            "o PCR nao e um dos 24 do banco SHA-256",
        ))?;
        if dado.is_empty() {
            return Err(Erro::RespostaMalformada("o evento do PCR esta vazio"));
        }
        if dado.len() > MAIOR_EVENTO {
            return Err(Erro::RespostaMalformada(
                "o evento do PCR passa dos 1024 bytes do TPM2B_EVENT",
            ));
        }
        if dado.len() > MAIOR_EVENTO_NO_QUADRO {
            return Err(Erro::RespostaMalformada(
                "o evento do PCR nao cabe num quadro da ancora",
            ));
        }
        // O tamanho do TPM2B_EVENT; os bytes dele vão como o resto.
        let mut tam = (dado.len() as u16).to_be_bytes();
        let nome = pcr.to_be_bytes();
        let entidades = [Entidade {
            handle: pcr,
            nome: &nome,
        }];
        let mut saida = [0; MAIOR_QUADRO];
        let n = self.pela_sessao(
            tpm,
            sorteio,
            Pedido {
                codigo: comando::PCR_EVENT,
                entidades: &entidades,
                senha: &[],
                parametros: &mut tam,
                resto: dado,
                cifrar_o_primeiro: false,
                alca_da_resposta: None,
                decifrar_a_resposta: false,
                auditar: false,
            },
            &mut saida,
        )?;
        conferir_os_resumos_do_evento(&saida[..n], dado)?;
        self.ler_pcrs(tpm, so_ele, sorteio).map(|_| ())
    }

    /// `TPM2_PCR_Read` da `selecao` no banco SHA-256, com a sessão salgada
    /// como sessão de auditoria: a resposta volta autenticada pelo HMAC
    /// dela. Uma resposta que não traz exatamente a seleção pedida — o TPM
    /// leu menos, ou outra — é recusada.
    pub fn ler_pcrs<T: Tpm>(
        &mut self,
        tpm: &mut T,
        selecao: Selecao,
        sorteio: &mut dyn Sorteio,
    ) -> Result<Medicao, Erro> {
        let mut p = selecao.bytes();
        let mut saida = [0; MAIOR_QUADRO];
        let n = self.pela_sessao(
            tpm,
            sorteio,
            Pedido {
                codigo: comando::PCR_READ,
                entidades: &[],
                senha: &[],
                parametros: &mut p,
                resto: &[],
                cifrar_o_primeiro: false,
                alca_da_resposta: None,
                decifrar_a_resposta: false,
                auditar: true,
            },
            &mut saida,
        )?;
        let mut l = Leitor {
            bytes: &saida[..n],
            pos: 0,
        };
        let _contador_de_mudancas = l.u32()?;
        if l.bytes(selecao.bytes().len())? != selecao.bytes() {
            return Err(Erro::RespostaMalformada(
                "o TPM nao leu os PCR que foram pedidos",
            ));
        }
        let quantos = l.u32()? as usize;
        if quantos != selecao.quantos() {
            return Err(Erro::RespostaMalformada(
                "o TPM nao leu os PCR que foram pedidos",
            ));
        }
        let mut m = Medicao {
            selecao,
            valores: [[0; TAM]; PCRS as usize],
        };
        for pcr in selecao.pcrs() {
            m.valores[pcr as usize] = l
                .tpm2b()?
                .try_into()
                .map_err(|_| Erro::RespostaMalformada("um PCR do SHA-256 sem 32 bytes"))?;
        }
        l.fim()?;
        Ok(m)
    }

    /// `TPM2_Create` de um objeto selado com `segredo`, filho do primário do
    /// `cofre`, preso à política de `medicao`. O segredo vai cifrado pela
    /// sessão salgada, e a resposta volta autenticada; a parte pública que
    /// volta é conferida byte a byte com o modelo, a política incluída.
    ///
    /// Selar não pede que os PCR estejam na `medicao`: um selo para a
    /// medição de um boot futuro se faz no boot de agora.
    pub fn selar_medido<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        segredo: &[u8; TAM],
        sorteio: &mut dyn Sorteio,
    ) -> Result<SeladoMedido, Erro> {
        conferir_a_selecao(medicao.selecao())?;
        self.selar_pela_politica(tpm, cofre, &medicao.politica(), segredo, sorteio)
    }

    /// `TPM2_Create` de um objeto selado com `segredo`, filho do primário do
    /// `cofre`, com a `authPolicy` `politica` — o caminho único de todo selo
    /// medido: o da I1 ([`Ancora::selar_medido`]) e os dois estágios
    /// ([`crate::estagios`]). O segredo vai cifrado pela sessão salgada, o
    /// bloco privado volta cifrado por ela, e a parte pública que volta é
    /// conferida byte a byte com o modelo, a política incluída.
    pub(crate) fn selar_pela_politica<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        politica: &[u8; TAM],
        segredo: &[u8; TAM],
        sorteio: &mut dyn Sorteio,
    ) -> Result<SeladoMedido, Erro> {
        let mut modelo = Quadro::vazio();
        publico_do_selado(&mut modelo, politica, &[]);
        let mut p = Quadro::vazio();
        // TPM2B_SENSITIVE_CREATE — o primeiro parâmetro, que vai cifrado:
        // sem senha, e o segredo como os dados.
        p.u16(2 + 2 + TAM as u16);
        p.tpm2b(&[]);
        p.tpm2b(segredo);
        p.tpm2b(&modelo.bytes[..modelo.tam]);
        p.tpm2b(&[]); // outsideInfo
        p.u32(0); // nenhuma seleção de PCR na criação
        let entidades = [Entidade {
            handle: cofre.handle,
            nome: &cofre.nome,
        }];
        let mut saida = [0; MAIOR_QUADRO];
        let tam = p.tam;
        let r = self.pela_sessao(
            tpm,
            sorteio,
            Pedido {
                codigo: comando::CREATE,
                entidades: &entidades,
                senha: &[],
                parametros: &mut p.bytes[..tam],
                resto: &[],
                cifrar_o_primeiro: true,
                alca_da_resposta: None,
                // O `outPrivate`, o primeiro parâmetro da resposta, volta
                // cifrado pela sessão: o bloco privado não passa em claro.
                decifrar_a_resposta: true,
                auditar: false,
            },
            &mut saida,
        );
        // O segredo esteve aqui em claro antes de cifrado.
        p.bytes.zeroize();
        let s = selado_da_resposta(&modelo, 0, &saida[..r?])?;
        SeladoMedido::de_partes(politica, s.unico(), s.privado())
    }

    /// Confere, **sem abrir**, que o `selado` é deste TPM, deste primário e
    /// preso à política de `medicao`: a política que ele diz ter é a
    /// esperada, e o `TPM2_Load` da parte pública refeita com ela devolve —
    /// autenticado — o nome dela. O bloco privado só carrega com a parte
    /// pública com que foi criado: um selado de outra política não passa.
    ///
    /// É o que se faz com um selo para a medição de outro boot, que não abre
    /// no boot de agora. O objeto sai do TPM no fim.
    ///
    /// Não diz **de quem** é o segredo: o primário é refeito por qualquer um
    /// que fale com o TPM (o kernel o cria com a senha do dono vazia), e o
    /// modelo e a política são públicos — um selado com um segredo escolhido
    /// por outro, posto no disco no lugar deste, passa aqui e abre na
    /// medição. O segredo aberto se confere por outro meio antes de cifrar
    /// algo novo com ele.
    pub fn conferir_selo_medido<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        selado: &SeladoMedido,
        sorteio: &mut dyn Sorteio,
    ) -> Result<(), Erro> {
        conferir_a_selecao(medicao.selecao())?;
        let alca = self.carregar_medido(tpm, cofre, medicao, selado, sorteio);
        match alca {
            Ok(a) => {
                let _ = esquecer(tpm, a);
                Ok(())
            }
            Err((a, e)) => {
                if a != 0 {
                    let _ = esquecer(tpm, a);
                }
                Err(e)
            }
        }
    }

    /// Abre o `selado` na medição de agora: o `TPM2_Load`, como em
    /// [`Ancora::conferir_selo_medido`]; uma sessão de política salgada,
    /// nova, em que se [`provar`] a política de `medicao`; e o
    /// `TPM2_Unseal` por ela, com o segredo voltando cifrado e a resposta
    /// autenticada. A sessão e o objeto saem do TPM no fim, aberto ou não.
    ///
    /// Os PCR de agora diferentes da `medicao` são recusados pelo TPM no
    /// `TPM2_PolicyPCR`; uma `medicao` que não é a do selado, já aqui.
    pub fn abrir_medido<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        selado: &SeladoMedido,
        sorteio: &mut dyn Sorteio,
    ) -> Result<Semente, Erro> {
        conferir_a_selecao(medicao.selecao())?;
        let (alca, nome) = match self.carregar_medido(tpm, cofre, medicao, selado, sorteio) {
            Ok(a) => (a, selado.publico(&medicao.politica()).1),
            Err((a, e)) => {
                if a != 0 {
                    let _ = esquecer(tpm, a);
                }
                return Err(e);
            }
        };
        let aberto = match abrir_sessao_do_tipo(tpm, &self.chave, SESSAO_POLITICA, sorteio) {
            Ok(mut sessao) => {
                let r = provar(tpm, sessao.handle, medicao)
                    .and_then(|()| abrir_pela_politica(tpm, &mut sessao, alca, &nome, sorteio));
                let _ = esquecer(tpm, sessao.handle);
                r
            }
            Err(e) => Err(e),
        };
        let _ = esquecer(tpm, alca);
        aberto
    }

    /// O `TPM2_Load` do `selado` com a parte pública da política de
    /// `medicao`, conferindo antes que é a política que ele diz ter.
    /// Devolve a alça; num erro, a alça (zero se nenhuma) para quem chama a
    /// tirar do TPM.
    fn carregar_medido<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        selado: &SeladoMedido,
        sorteio: &mut dyn Sorteio,
    ) -> Result<u32, (u32, Erro)> {
        self.carregar_pela_politica(tpm, cofre, &medicao.politica(), selado, sorteio)
    }

    /// O `TPM2_Load` do `selado` com a parte pública da política
    /// `esperada`, conferindo antes que é a política que ele diz ter.
    /// Devolve a alça; num erro, a alça (zero se nenhuma) para quem chama a
    /// tirar do TPM. O bloco privado vai cifrado pela sessão salgada
    /// ([`Ancora::carregar`]).
    pub(crate) fn carregar_pela_politica<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        esperada: &[u8; TAM],
        selado: &SeladoMedido,
        sorteio: &mut dyn Sorteio,
    ) -> Result<u32, (u32, Erro)> {
        if &selado.politica != esperada {
            return Err((0, Erro::SeladoEstranho));
        }
        // Um bloco malformado nos tamanhos — o que só o disco forja — o TPM
        // recusa pelo tamanho (`TPM_RC_SIZE`, `TPM_RC_INSUFFICIENT` no
        // `inPrivate`), e não pela integridade: esse código não é da
        // candidata, e pararia a ordem das candidatas na forjada posta na
        // frente da verdadeira (A12; o B2). Aqui ele é estranho, e se
        // descarta.
        if !privado_bem_formado(selado.privado()) {
            return Err((0, Erro::SeladoEstranho));
        }
        let (publico, nome) = selado.publico(esperada);
        let mut alca = 0u32;
        match self.carregar(
            tpm,
            cofre,
            selado.privado(),
            &publico.bytes[..publico.tam],
            &nome,
            &mut alca,
            sorteio,
        ) {
            Ok(()) => Ok(alca),
            Err(e) => Err((alca, e)),
        }
    }
}

/// Só com a feature `modo-teste` (R13-I4, I4.0, A14): o reinício de um PCR,
/// para a suíte simular boots dentro de um boot só.
#[cfg(feature = "modo-teste")]
impl Ancora {
    /// `TPM2_PCR_Reset(pcr)` pela sessão salgada, conferido pela leitura
    /// autenticada: o PCR tem de voltar a zero no banco SHA-256.
    ///
    /// Da localidade 0 só se reiniciam o 16 (o de depuração) e o 23 (o da
    /// aplicação): os outros o TPM recusa (parte 2, a tabela dos atributos
    /// dos PCR da plataforma de PC). É o que deixa a suíte trocar a medição
    /// num PCR que nenhum boot usa — o 23 —, nas duas arquiteturas e sem
    /// firmware. Nunca num kernel de produção: com ele, uma medição se
    /// desfaria. Por isso a feature, e não só a regra do TPM.
    pub fn reiniciar_pcr<T: Tpm>(
        &mut self,
        tpm: &mut T,
        pcr: u32,
        sorteio: &mut dyn Sorteio,
    ) -> Result<(), Erro> {
        let so_ele = Selecao::nova(&[pcr]).ok_or(Erro::RespostaMalformada(
            "o PCR nao e um dos 24 do banco SHA-256",
        ))?;
        let nome = pcr.to_be_bytes();
        let entidades = [Entidade {
            handle: pcr,
            nome: &nome,
        }];
        let mut saida = [0; MAIOR_QUADRO];
        let n = self.pela_sessao(
            tpm,
            sorteio,
            Pedido {
                codigo: comando::PCR_RESET,
                entidades: &entidades,
                senha: &[],
                parametros: &mut [],
                resto: &[],
                cifrar_o_primeiro: false,
                alca_da_resposta: None,
                decifrar_a_resposta: false,
                auditar: false,
            },
            &mut saida,
        )?;
        if n != 0 {
            return Err(Erro::RespostaMalformada("o comando nao devolve parametros"));
        }
        let lido = self.ler_pcrs(tpm, so_ele, sorteio)?;
        if lido.valor(pcr) != Some(&[0; TAM]) {
            return Err(Erro::RespostaMalformada(
                "o PCR reiniciado nao voltou a zero",
            ));
        }
        Ok(())
    }
}

/// O `TPM2_Unseal` do objeto `alca`, de nome `nome`, pela sessão de
/// política `sessao`, com a resposta cifrada por ela.
pub(crate) fn abrir_pela_politica<T: Tpm>(
    tpm: &mut T,
    sessao: &mut crate::Sessao,
    alca: u32,
    nome: &[u8; 2 + TAM],
    sorteio: &mut dyn Sorteio,
) -> Result<Semente, Erro> {
    let entidades = [Entidade { handle: alca, nome }];
    let mut saida = [0; MAIOR_QUADRO];
    let r = pela_sessao(
        tpm,
        sessao,
        sorteio,
        Pedido {
            codigo: comando::UNSEAL,
            entidades: &entidades,
            senha: &[],
            parametros: &mut [],
            resto: &[],
            cifrar_o_primeiro: false,
            alca_da_resposta: None,
            decifrar_a_resposta: true,
            auditar: false,
        },
        &mut saida,
    )
    .and_then(|n| {
        let mut l = Leitor {
            bytes: &saida[..n],
            pos: 0,
        };
        let dados: [u8; TAM] = l.tpm2b()?.try_into().map_err(|_| Erro::SeladoEstranho)?;
        l.fim()?;
        Ok(Semente(dados))
    });
    // O segredo esteve aqui, decifrado.
    saida.zeroize();
    r
}

#[cfg(test)]
mod testes {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn hex(s: &str) -> [u8; TAM] {
        let mut b = [0u8; TAM];
        for (i, par) in s.as_bytes().chunks(2).enumerate() {
            b[i] = u8::from_str_radix(core::str::from_utf8(par).unwrap(), 16).unwrap();
        }
        b
    }

    /// O resumo por partes é o SHA-256 da concatenação (o vetor "abc" da
    /// FIPS 180-2), qualquer que seja o corte, e o mesmo de
    /// [`resumo_do_evento`].
    #[test]
    fn o_resumo_das_partes_e_o_da_concatenacao() {
        let abc = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(resumo_das_partes(&[b"abc"]), abc);
        assert_eq!(resumo_das_partes(&[b"a", b"", b"bc"]), abc);
        assert_eq!(resumo_das_partes(&[b"ab", b"c"]), resumo_do_evento(b"abc"));
        assert_ne!(resumo_das_partes(&[b"ab"]), abc);
        let a = [1u8; TAM];
        let b = [2u8; TAM];
        assert_eq!(resumo_das_partes(&[&a, &b]), estendido(&a, &b));
    }

    #[test]
    fn a_selecao_e_os_bytes_da_especificacao() {
        // O PCR 8 no bit 0 do byte 1; o 23 no bit 7 do byte 2.
        let s = Selecao::nova(&[8, 0, 2, 4, 7, 23]).unwrap();
        assert_eq!(s.bytes(), [0, 0, 0, 1, 0x00, 0x0B, 3, 0x95, 0x01, 0x80]);
        assert_eq!(s.quantos(), 6);
        assert!(s.pcrs().eq([0, 2, 4, 7, 8, 23]));
        assert!(Selecao::nova(&[]).is_none());
        assert!(Selecao::nova(&[24]).is_none());
    }

    /// O B5 (b) do adversário do lote 1 da R13-I4: fora da compilação de
    /// teste, a seleção de um selo medido com o 16 ou o 23 é recusada — a
    /// dos selos ({0, 2, 4, 7, 8}) passa; na de teste, as duas passam. Os
    /// testes deste pacote compilam com a `modo-teste` (a dependência de si
    /// mesmo), e por isso a conta se confere pelos dois lados do `de_teste`.
    #[test]
    fn a_selecao_reiniciavel_so_na_compilacao_de_teste() {
        let dos_selos = Selecao::nova(&[0, 2, 4, 7, 8]).unwrap();
        for pcrs in [&[23][..], &[16], &[0, 2, 4, 7, 8, 23], &[8, 16]] {
            let s = Selecao::nova(pcrs).unwrap();
            assert!(!selecao_aceita(s, false), "{pcrs:?}");
            assert!(selecao_aceita(s, true), "{pcrs:?}");
        }
        assert!(selecao_aceita(dos_selos, false));
        assert!(selecao_aceita(dos_selos, true));
        for p in 0..PCRS {
            let s = Selecao::nova(&[p]).unwrap();
            assert_eq!(
                selecao_aceita(s, false),
                !PCRS_REINICIAVEIS.contains(&p),
                "{p}"
            );
        }
        // A desta compilação, com a feature (a dependência de si mesmo): o
        // 23 passa, como a suíte pede.
        assert_eq!(conferir_a_selecao(Selecao::nova(&[23]).unwrap()), Ok(()));
        assert_eq!(
            Erro::SelecaoReiniciavel.motivo(),
            "a medicao do selo tem um PCR reiniciavel (16 ou 23) fora da compilacao de teste"
        );
    }

    #[test]
    fn a_medicao_confere_o_numero_de_valores() {
        let s = Selecao::nova(&[0, 8]).unwrap();
        assert!(Medicao::nova(s, &[[1; TAM]]).is_none());
        assert!(Medicao::nova(s, &[[1; TAM]; 3]).is_none());
        let mut m = Medicao::nova(s, &[[1; TAM], [2; TAM]]).unwrap();
        assert_eq!(m.valor(8), Some(&[2; TAM]));
        assert_eq!(m.valor(1), None);
        assert!(!m.definir(1, &[3; TAM]));
        assert!(m.definir(8, &[3; TAM]));
        assert_eq!(m.valor(8), Some(&[3; TAM]));
    }

    /// Os vetores abaixo foram calculados fora deste pacote, com o
    /// `hashlib` do Python, a partir da especificação (parte 3, 23.7 e
    /// 23.11, e parte 1, 17.6): uma conta que não compartilha código com a
    /// deste módulo. Uma mudança no formato da política — a ordem dos
    /// passos, o banco, a seleção, um passo a menos — muda o resultado, e
    /// mudaria a `authPolicy` de todo objeto já selado.
    #[test]
    fn a_politica_e_a_da_especificacao() {
        let s = Selecao::nova(&[0, 2, 4, 7, 8]).unwrap();
        let valores = [
            [0x11; TAM],
            [0x22; TAM],
            [0x44; TAM],
            [0x77; TAM],
            [0x88; TAM],
        ];
        let m = Medicao::nova(s, &valores).unwrap();
        assert_eq!(m.resumo(), hex(RESUMO_02478));
        assert_eq!(m.politica(), hex(POLITICA_02478));
        let s = Selecao::nova(&[16]).unwrap();
        let m = Medicao::nova(s, &[[0; TAM]]).unwrap();
        assert_eq!(m.politica(), hex(POLITICA_16));
    }

    /// A seleção da suíte (R13-I4, I4.0): o PCR 23, reiniciado e estendido
    /// com dois eventos, e a política S1 sobre ele. Os vetores saíram do
    /// `hashlib` do Python, fora deste pacote:
    /// `E(E(0, H("evento M_a")), H("evento C_a"))`, a seleção com a máscara
    /// `00 00 80`, e os dois passos.
    #[test]
    fn a_politica_do_pcr_23_e_a_calculada_fora() {
        let v = estendido(
            &estendido(&[0; TAM], &resumo_do_evento(b"evento M_a")),
            &resumo_do_evento(b"evento C_a"),
        );
        assert_eq!(
            v,
            hex("d4b8bd8f126d316d0af838ed3ce8f2e6fa25d554c8a114d3def680a7f236357d")
        );
        let s = Selecao::nova(&[23]).unwrap();
        assert_eq!(s.bytes(), [0, 0, 0, 1, 0, 0x0B, 3, 0, 0, 0x80]);
        let m = Medicao::nova(s, &[v]).unwrap();
        assert_eq!(
            m.politica(),
            hex("b17928965f3809795daea49ac5f1943865204801692ff3b8956215a51c996e65")
        );
    }

    #[test]
    fn o_estendido_e_o_da_especificacao() {
        assert_eq!(estendido(&[0; TAM], &[0xAB; TAM]), hex(ESTENDIDO));
    }

    /// Uma resposta de `TPM2_PCR_Event`: a lista com estes bancos.
    fn lista(bancos: &[(u16, &[u8])]) -> Vec<u8> {
        let mut v = (bancos.len() as u32).to_be_bytes().to_vec();
        for (alg, r) in bancos {
            v.extend_from_slice(&alg.to_be_bytes());
            v.extend_from_slice(r);
        }
        v
    }

    /// A resposta de um TPM com os quatro bancos do `swtpm` passa; com só o
    /// SHA-256, também. Os resumos dos outros bancos só se conferem pelo
    /// tamanho.
    #[test]
    fn os_resumos_do_evento_bem_formados_passam() {
        let dado = b"Duke fecho v1";
        let h = resumo_do_evento(dado);
        let todos = lista(&[
            (0x0004, &[1; 20]),
            (SHA256, &h),
            (0x000C, &[3; 48]),
            (0x000D, &[4; 64]),
        ]);
        assert_eq!(conferir_os_resumos_do_evento(&todos, dado), Ok(()));
        assert_eq!(
            conferir_os_resumos_do_evento(&lista(&[(SHA256, &h)]), dado),
            Ok(())
        );
        // A ordem dos bancos é a do TPM, e não importa.
        let invertida = lista(&[(0x000C, &[3; 48]), (0x0012, &[5; 32]), (SHA256, &h)]);
        assert_eq!(conferir_os_resumos_do_evento(&invertida, dado), Ok(()));
    }

    /// Cada forma de uma resposta errada é recusada: o SHA-256 trocado,
    /// ausente ou repetido; outro banco repetido; um algoritmo desconhecido;
    /// a lista truncada, com bytes a mais, ou com uma contagem que mente; e
    /// um resumo com o tamanho de outro banco.
    #[test]
    fn os_resumos_do_evento_malformados_sao_recusados() {
        let dado = b"Duke fecho v1";
        let h = resumo_do_evento(dado);
        let mut trocado = h;
        trocado[31] ^= 1;
        let outro = resumo_do_evento(b"outro evento");
        let recusadas: [(&str, Vec<u8>); 13] = [
            (
                "sha-256 trocado",
                lista(&[(0x0004, &[1; 20]), (SHA256, &trocado)]),
            ),
            ("sha-256 de outro evento", lista(&[(SHA256, &outro)])),
            (
                "sha-256 ausente",
                lista(&[(0x0004, &[1; 20]), (0x000C, &[3; 48])]),
            ),
            ("lista vazia", lista(&[])),
            ("sha-256 repetido", lista(&[(SHA256, &h), (SHA256, &h)])),
            (
                "sha-256 repetido, o segundo outro",
                lista(&[(SHA256, &h), (SHA256, &outro)]),
            ),
            (
                "sha-1 repetido",
                lista(&[(0x0004, &[1; 20]), (SHA256, &h), (0x0004, &[1; 20])]),
            ),
            (
                "algoritmo desconhecido",
                lista(&[(SHA256, &h), (0x0010, &[0; 32])]),
            ),
            (
                "sha-384 com 32 bytes",
                lista(&[(SHA256, &h), (0x000C, &[3; 32])]),
            ),
            ("vazia de todo", Vec::new()),
            ("truncada", {
                let mut v = lista(&[(SHA256, &h), (0x000C, &[3; 48])]);
                v.pop();
                v
            }),
            ("um byte a mais", {
                let mut v = lista(&[(SHA256, &h)]);
                v.push(0);
                v
            }),
            ("a contagem que mente", {
                let mut v = lista(&[(SHA256, &h)]);
                v[..4].copy_from_slice(&u32::MAX.to_be_bytes());
                v
            }),
        ];
        for (caso, r) in recusadas {
            assert!(
                matches!(
                    conferir_os_resumos_do_evento(&r, dado),
                    Err(Erro::RespostaMalformada(_))
                ),
                "{caso}"
            );
        }
        // A contagem menor que a lista: sobram bytes.
        let mut v = lista(&[(SHA256, &h), (0x000C, &[3; 48])]);
        v[..4].copy_from_slice(&1u32.to_be_bytes());
        assert!(conferir_os_resumos_do_evento(&v, dado).is_err());
    }

    /// Os SHA-3 do registro da TCG: um TPM que os implementa os devolve na
    /// lista, com ou sem banco alocado. Com o tamanho certo, passam; com
    /// outro, ou repetidos, não.
    #[test]
    fn os_resumos_do_evento_com_o_sha3() {
        let dado = b"Duke fecho v1";
        let h = resumo_do_evento(dado);
        let todos = lista(&[
            (0x0004, &[1; 20]),
            (SHA256, &h),
            (0x0027, &[7; 32]),
            (0x0028, &[8; 48]),
            (0x0029, &[9; 64]),
        ]);
        assert_eq!(conferir_os_resumos_do_evento(&todos, dado), Ok(()));
        assert_eq!(
            conferir_os_resumos_do_evento(&lista(&[(SHA256, &h), (0x0027, &[7; 32])]), dado),
            Ok(())
        );
        let recusadas = [
            lista(&[(SHA256, &h), (0x0027, &[7; 48])]),
            lista(&[(SHA256, &h), (0x0027, &[7; 32]), (0x0027, &[7; 32])]),
            lista(&[(SHA256, &h), (0x0029, &[9; 48])]),
            lista(&[(SHA256, &h), (0x002A, &[0; 32])]),
        ];
        for r in recusadas {
            assert!(matches!(
                conferir_os_resumos_do_evento(&r, dado),
                Err(Erro::RespostaMalformada(_))
            ));
        }
    }

    /// O limite do evento no quadro: o quadro da âncora inteiro, menos o
    /// que o comando leva além do evento.
    #[test]
    fn o_maior_evento_cabe_no_quadro() {
        assert_eq!(MAIOR_EVENTO_NO_QUADRO, 931);
        const { assert!(MAIOR_EVENTO_NO_QUADRO < MAIOR_EVENTO) };
    }

    const RESUMO_02478: &str = "1dd7f26aa2818969c6f07eb6326c2a846eb7137ec5a9ad475c830408a0ec0a74";
    const POLITICA_02478: &str = "a9245eb7aed83902f0c4b2d84f350967f5c8985658ea3d760363c49bf7b62316";
    const POLITICA_16: &str = "798300a99901cc945c890790b7547ef209a8139647a0b34cd9bc25c5ca347a13";
    const ESTENDIDO: &str = "debb3e7acfff6dd18d501042273629f0b79cb206bb8c24f59f62ddb80849403b";
}
