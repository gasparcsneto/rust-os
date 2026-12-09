//! Os selos em dois estágios (R13-BOOT, a C-2 (b'), I4.2): o S1, a senha
//! do índice de geração presa só à medição, e o S2, a identidade presa à
//! medição **e** à geração.
//!
//! # O que há aqui, e o que não há
//!
//! Os blocos, e só eles: as duas políticas, calculadas em software por uma
//! lista de passos — [`politica_s1`], [`politica_s2`] — e selar e abrir
//! cada estágio — [`Ancora::selar_s1`], [`Ancora::abrir_s1`],
//! [`Ancora::selar_s2`], [`Ancora::abrir_s2`]. A área do disco que guarda os
//! selados, e a ordem em que o boot os tenta, estão em [`crate::area`]. O
//! nascimento e a abertura medidos do kernel (a I4.3) os usam pela
//! persistência — ver `kernel/src/selo.rs`.
//!
//! # As políticas
//!
//! No banco SHA-256, a partir do resumo zerado:
//!
//! ```text
//! S1 (a senha P do índice de geração, só na medição):
//!   d₁ = H(0…0 ‖ CC_PolicyPCR ‖ seleção ‖ H(PCRᵢ ‖ … ‖ PCRⱼ))
//!   d₂ = H(d₁ ‖ CC_PolicyCommandCode ‖ CC_Unseal)          = Medicao::politica (I1)
//!
//! S2 (a identidade, medição E geração):
//!   d₁ = H(0…0 ‖ CC_PolicyPCR ‖ seleção ‖ H(valores))
//!   d₂ = H(d₁ ‖ CC_PolicyNV ‖ H(k₈ ‖ 0u16 ‖ EQ) ‖ nome(índice, DA_ANCORA|ESCRITO))
//!   d₃ = H(d₂ ‖ CC_PolicyCommandCode ‖ CC_Unseal)
//! ```
//!
//! A mesma lista ([`PASSOS_S1`], [`PASSOS_S2`]) faz a conta e manda os
//! comandos: a conta e o TPM não divergem na ordem. Os passos são os da I1
//! ([`crate::medida`]) e o do cofre ([`crate::cofre::politica_da_geracao`]),
//! com as mesmas fórmulas.
//!
//! - **O índice não muda.** É o índice de geração do ICP-5, com os atributos
//!   [`crate::atributo::DA_ANCORA`], o mesmo nome e a mesma senha `P`. Nada
//!   migra, e as sementes não perdem o fator da senha.
//! - **Os dois objetos** têm os atributos de
//!   [`crate::cofre::objeto::DO_SELADO`] — sem `userWithAuth`, com
//!   `adminWithPolicy`, `fixedTPM`, `fixedParent` e `noDA` — e são filhos do
//!   primário do cofre.
//! - **O S2 leva o `PolicyPCR`** porque `P` é constante: uma cópia velha do
//!   S1 a entrega numa versão velha, e um S2 só com o `PolicyNV` abriria nela.
//!   Com o `PolicyPCR`, o S2 atual só abre na medição atual, e o S2 velho só
//!   com o índice na geração velha, que já passou.
//! - **O `PolicyNV` compara com igualdade** (`TPM_EO_EQ`): o S2 de `k` morre
//!   quando o índice avança para `k+1`, e o S2 de `k+1`, selado antes do
//!   avanço, só abre depois dele. Nunca os dois na mesma geração.
//! - **O S1 não leva o `PolicyNV`**: ele guarda a `P` que autoriza o
//!   `PolicyNV`, e o círculo não fecharia. Ele também não morre com o avanço.
//!
//! # O barramento
//!
//! O caminho é o de todo selado da âncora (A1): o `TPM2_Create` com o
//! segredo cifrado e o `outPrivate` voltando cifrado, o `TPM2_Load` com o
//! `inPrivate` cifrado, pela sessão salgada; o `TPM2_Unseal` pela sessão de
//! política, também salgada, com o segredo cifrado e a resposta
//! autenticada. O `PolicyNV` do S2 é autorizado por `P` pela sessão salgada
//! da âncora, como nas sementes: `P` nunca vai em claro, e uma `P` errada é
//! `TPM_RC_BAD_AUTH`, sem contar para o bloqueio (o índice é `NO_DA`).
//!
//! # O que este módulo não prova
//!
//! Que a identidade aberta nasceu aqui. Quem tem o dono do TPM refaz o
//! índice, o S1 e o S2 com uma identidade dele (o resíduo da C-ORIGEM, para
//! o dono); o boot confere a pública e a derivação de `P`, fora daqui.

use crate::cofre::{Cofre, Geracao, IGUAL, Semente, passo_nv};
use crate::cripto::TAM;
use crate::medida::{
    Medicao, SeladoMedido, abrir_pela_politica, conferir_a_selecao, passo_pcr, passo_so_unseal,
    provar_pcr, provar_so_unseal,
};
use crate::{Ancora, Erro, SESSAO_POLITICA, Sorteio, Tpm, abrir_sessao_do_tipo, esquecer};

/// Um passo de uma política em dois estágios.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Passo {
    /// `TPM2_PolicyPCR` com a seleção e o resumo dos valores esperados.
    Pcr,
    /// `TPM2_PolicyNV` do índice de geração, igual à geração do selo,
    /// autorizado pela senha dele.
    Nv,
    /// `TPM2_PolicyCommandCode(TPM_CC_Unseal)`: a sessão só serve para abrir.
    SoUnseal,
}

/// Os passos do S1, na ordem: só a medição. São os da I1
/// ([`crate::medida::PASSOS`]).
pub const PASSOS_S1: [Passo; 2] = [Passo::Pcr, Passo::SoUnseal];

/// Os passos do S2, na ordem: a medição, a geração, e só o `Unseal`.
pub const PASSOS_S2: [Passo; 3] = [Passo::Pcr, Passo::Nv, Passo::SoUnseal];

/// A comparação do `PolicyNV` do S2: a igualdade.
const OPERACAO_DO_S2: u16 = IGUAL;

/// A política dos `passos` para `medicao`, com o `PolicyNV` do índice e da
/// geração de `nv`. Um `PolicyNV` sem `nv` é [`Erro::SeladoEstranho`]: o
/// estágio não tem índice nem geração.
fn politica(
    passos: &[Passo],
    medicao: &Medicao,
    nv: Option<(u32, u64)>,
) -> Result<[u8; TAM], Erro> {
    let mut d = [0u8; TAM];
    for passo in passos {
        d = match passo {
            Passo::Pcr => passo_pcr(&d, medicao),
            Passo::Nv => {
                let (indice, valor) = nv.ok_or(Erro::SeladoEstranho)?;
                passo_nv(&d, indice, valor, OPERACAO_DO_S2)
            }
            Passo::SoUnseal => passo_so_unseal(&d),
        };
    }
    Ok(d)
}

/// A política do S1 para `medicao`: o `d₂` da I1, `Medicao::politica`.
pub fn politica_s1(medicao: &Medicao) -> Result<[u8; TAM], Erro> {
    politica(&PASSOS_S1, medicao, None)
}

/// A política do S2 para `medicao` e a geração `geracao` do índice
/// `indice`: o `d₃`.
pub fn politica_s2(medicao: &Medicao, indice: u32, geracao: u64) -> Result<[u8; TAM], Erro> {
    politica(&PASSOS_S2, medicao, Some((indice, geracao)))
}

impl Ancora {
    /// Sela a senha do índice de `geracao` — a `P` — no S1, preso à
    /// `medicao`. Como todo selo medido, não pede que os PCR estejam nela.
    pub fn selar_s1<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        geracao: &Geracao,
        sorteio: &mut dyn Sorteio,
    ) -> Result<SeladoMedido, Erro> {
        conferir_a_selecao(medicao.selecao())?;
        let politica = politica_s1(medicao)?;
        self.selar_pela_politica(tpm, cofre, &politica, geracao.senha(), sorteio)
    }

    /// Abre o S1 na medição de agora e devolve o índice `indice` com a
    /// senha que saiu dele. A senha **não** está conferida: um S1 forjado,
    /// com outra senha, abre do mesmo jeito. O que a confere é a leitura
    /// autenticada do índice com ela ([`Ancora::ler_geracao`]), que recusa
    /// uma senha errada com `TPM_RC_BAD_AUTH`, sem bloqueio.
    pub fn abrir_s1<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        selado: &SeladoMedido,
        indice: u32,
        sorteio: &mut dyn Sorteio,
    ) -> Result<Geracao, Erro> {
        conferir_a_selecao(medicao.selecao())?;
        let politica = politica_s1(medicao)?;
        let senha = self.abrir_pelos_passos(
            tpm, cofre, &PASSOS_S1, medicao, None, &politica, selado, sorteio,
        )?;
        Ok(Geracao::nova(indice, *senha.como_bytes()))
    }

    /// Sela a `identidade` no S2, preso à `medicao` e à geração `geracao` do
    /// índice `indice`. Selar não pede a senha do índice — a política só
    /// leva o nome dele — nem que o índice esteja em `geracao`: o S2 da
    /// geração seguinte se sela antes do avanço.
    #[allow(clippy::too_many_arguments)]
    pub fn selar_s2<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        indice: u32,
        geracao: u64,
        identidade: &[u8; TAM],
        sorteio: &mut dyn Sorteio,
    ) -> Result<SeladoMedido, Erro> {
        conferir_a_selecao(medicao.selecao())?;
        let politica = politica_s2(medicao, indice, geracao)?;
        self.selar_pela_politica(tpm, cofre, &politica, identidade, sorteio)
    }

    /// Abre o S2 de `valor` — a geração escrita ao lado dele — na medição de
    /// agora: o `PolicyPCR`, o `PolicyNV` com a senha de `geracao`, e o
    /// `Unseal`.
    ///
    /// As recusas, cada uma pelo TPM: o índice fora de `valor`, pelo
    /// `PolicyNV` (`TPM_RC_POLICY`); outra geração escrita ao lado, pelo
    /// `TPM2_Load` (a parte pública refeita com outra política não
    /// carrega); outros PCR, pelo `PolicyPCR`; outra senha, pela sessão
    /// salgada (`TPM_RC_BAD_AUTH`, sem bloqueio).
    #[allow(clippy::too_many_arguments)]
    pub fn abrir_s2<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        medicao: &Medicao,
        geracao: &mut Geracao,
        valor: u64,
        selado: &SeladoMedido,
        sorteio: &mut dyn Sorteio,
    ) -> Result<Semente, Erro> {
        conferir_a_selecao(medicao.selecao())?;
        let politica = politica_s2(medicao, geracao.indice(), valor)?;
        self.abrir_pelos_passos(
            tpm,
            cofre,
            &PASSOS_S2,
            medicao,
            Some((geracao, valor)),
            &politica,
            selado,
            sorteio,
        )
    }

    /// O `TPM2_Load` do `selado` com a parte pública da `politica`, uma
    /// sessão de política salgada nova em que se provam os `passos`, e o
    /// `TPM2_Unseal` por ela. A sessão e o objeto saem do TPM no fim, aberto
    /// ou não.
    #[allow(clippy::too_many_arguments)]
    fn abrir_pelos_passos<T: Tpm>(
        &mut self,
        tpm: &mut T,
        cofre: &Cofre,
        passos: &[Passo],
        medicao: &Medicao,
        mut nv: Option<(&mut Geracao, u64)>,
        politica: &[u8; TAM],
        selado: &SeladoMedido,
        sorteio: &mut dyn Sorteio,
    ) -> Result<Semente, Erro> {
        let alca = match self.carregar_pela_politica(tpm, cofre, politica, selado, sorteio) {
            Ok(a) => a,
            Err((a, e)) => {
                if a != 0 {
                    let _ = esquecer(tpm, a);
                }
                return Err(e);
            }
        };
        let nome = selado.publico(politica).1;
        let aberto = match abrir_sessao_do_tipo(tpm, &self.chave, SESSAO_POLITICA, sorteio) {
            Ok(mut sessao) => {
                let mut r = Ok(());
                for passo in passos {
                    r = match passo {
                        Passo::Pcr => provar_pcr(tpm, sessao.handle, medicao),
                        Passo::Nv => match nv.as_mut() {
                            Some((geracao, valor)) => self.provar_nv(
                                tpm,
                                sessao.handle,
                                geracao,
                                *valor,
                                OPERACAO_DO_S2,
                                sorteio,
                            ),
                            None => Err(Erro::SeladoEstranho),
                        },
                        Passo::SoUnseal => provar_so_unseal(tpm, sessao.handle),
                    };
                    if r.is_err() {
                        break;
                    }
                }
                let r =
                    r.and_then(|()| abrir_pela_politica(tpm, &mut sessao, alca, &nome, sorteio));
                let _ = esquecer(tpm, sessao.handle);
                r
            }
            Err(e) => Err(e),
        };
        let _ = esquecer(tpm, alca);
        aberto
    }
}

#[cfg(test)]
mod testes {
    extern crate std;

    use std::vec::Vec;

    use super::*;
    use crate::medida::Selecao;

    fn medicao() -> Medicao {
        let sel = Selecao::nova(&[0, 2, 4, 7, 8]).unwrap();
        let valores: [[u8; TAM]; 5] = core::array::from_fn(|i| [i as u8 + 1; TAM]);
        Medicao::nova(sel, &valores).unwrap()
    }

    /// O S1 é a política da I1, sem mudança.
    #[test]
    fn o_s1_e_a_politica_da_i1() {
        let m = medicao();
        assert_eq!(politica_s1(&m).unwrap(), m.politica());
    }

    /// O S2 é o `PolicyPCR`, o `PolicyNV` igual e o `PolicyCommandCode`, na
    /// ordem: a conta à mão, com as constantes da especificação escritas
    /// aqui, e não as do pacote.
    #[test]
    fn o_s2_e_pcr_nv_e_unseal_na_ordem() {
        use sha2::{Digest, Sha256};
        fn h(partes: &[&[u8]]) -> [u8; 32] {
            let mut s = Sha256::new();
            for p in partes {
                s.update(p);
            }
            s.finalize().into()
        }
        let m = medicao();
        let indice = 0x0180_D0E2u32;
        let k = 7u64;
        let mut valores = Vec::new();
        for i in 0..5u8 {
            valores.extend_from_slice(&[i + 1; 32]);
        }
        let selecao = [0, 0, 0, 1, 0x00, 0x0B, 3, 0x95, 0x01, 0x00];
        let d1 = h(&[&[0; 32], &0x17Fu32.to_be_bytes(), &selecao, &h(&[&valores])]);
        // O nome do índice escrito: TPMS_NV_PUBLIC com AUTHWRITE, COUNTER,
        // AUTHREAD, NO_DA e WRITTEN.
        let atributos: u32 = (1 << 2) | (1 << 4) | (1 << 18) | (1 << 25) | (1 << 29);
        let mut publico = Vec::new();
        publico.extend_from_slice(&indice.to_be_bytes());
        publico.extend_from_slice(&0x000Bu16.to_be_bytes());
        publico.extend_from_slice(&atributos.to_be_bytes());
        publico.extend_from_slice(&0u16.to_be_bytes());
        publico.extend_from_slice(&8u16.to_be_bytes());
        let mut nome = 0x000Bu16.to_be_bytes().to_vec();
        nome.extend_from_slice(&h(&[&publico]));
        let argumentos = h(&[&k.to_be_bytes(), &0u16.to_be_bytes(), &0u16.to_be_bytes()]);
        let d2 = h(&[&d1, &0x149u32.to_be_bytes(), &argumentos, &nome]);
        let d3 = h(&[&d2, &0x16Cu32.to_be_bytes(), &0x15Eu32.to_be_bytes()]);
        assert_eq!(politica_s2(&m, indice, k).unwrap(), d3);
        assert_ne!(politica_s2(&m, indice, k + 1).unwrap(), d3);
    }

    /// O S1 não tem `PolicyNV`, e o S2 tem os três passos.
    #[test]
    fn as_listas() {
        assert!(!PASSOS_S1.contains(&Passo::Nv));
        assert_eq!(
            &PASSOS_S2[..],
            &[Passo::Pcr, Passo::Nv, Passo::SoUnseal][..]
        );
    }
}
