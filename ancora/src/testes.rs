//! Os casos de unidade: os bytes que a especificação fixa.
//!
//! O resto — a sessão, o HMAC, a cifra do parâmetro, os códigos de erro —
//! só se confere contra um TPM de verdade, e mora em `tests/swtpm.rs`. Até
//! o 7.6 havia aqui um TPM simulado; com a sessão autenticada, um simulado
//! escrito junto com este pacote seria o pacote concordando consigo mesmo,
//! justamente onde um byte errado não dá erro aqui e sim um TPM que recusa.

use super::*;

#[test]
fn o_startup_e_os_bytes_da_especificacao() {
    // TPM2_Startup(TPM_SU_CLEAR), o comando mais citado da especificação:
    // 80 01 | 00 00 00 0c | 00 00 01 44 | 00 00.
    let mut q = Quadro::novo(SEM_SESSOES, comando::STARTUP);
    q.u16(REINICIO_LIMPO);
    assert_eq!(
        q.fechar(),
        &[0x80, 0x01, 0, 0, 0, 0x0c, 0, 0, 0x01, 0x44, 0, 0]
    );
}

#[test]
fn o_nome_muda_com_a_primeira_escrita() {
    let antes = nome_do_indice(0x0180_D0E0, atributo::DA_ANCORA);
    let depois = nome_do_indice(0x0180_D0E0, atributo::DA_ANCORA | atributo::ESCRITO);
    assert_eq!(&antes[..2], &[0x00, 0x0B]);
    assert_ne!(antes, depois);
    assert_ne!(antes, nome_do_indice(0x0180_D0E1, atributo::DA_ANCORA));
}

/// Um barramento que não pode ser chamado: os pedidos abaixo são recusados
/// antes do TPM. Não é um TPM simulado — não responde nada.
struct Mudo;
impl Tpm for Mudo {
    fn trocar(&mut self, _: &[u8], _: &mut [u8; MAIOR_QUADRO]) -> Result<usize, Erro> {
        panic!("o pedido recusado chegou ao barramento");
    }
}

struct Fixo;
impl Sorteio for Fixo {
    fn sortear(&mut self, destino: &mut [u8]) -> Result<(), Erro> {
        destino.fill(0x42);
        Ok(())
    }
}

/// O parâmetro cifrado com um `resto` depois dele, e o parâmetro cifrado
/// sem os bytes que o tamanho dele promete, são recusados com `Err` — sem
/// pânico e sem ir ao TPM. Nenhum pedido do pacote faz isso; a recusa é
/// para o que um pedido novo faria por engano, no caminho do fim de um
/// pânico.
fn cifrado_pela_sessao(parametros: &mut [u8], resto: &[u8]) -> Result<usize, Erro> {
    let mut sessao = Sessao {
        handle: 0x0300_0000,
        chave: [1; TAM],
        nonce_tpm: [2; TAM],
    };
    let mut saida = [0; MAIOR_QUADRO];
    pela_sessao(
        &mut Mudo,
        &mut sessao,
        &mut Fixo,
        Pedido {
            codigo: comando::CREATE,
            entidades: &[],
            senha: &[],
            parametros,
            resto,
            cifrar_o_primeiro: true,
            alca_da_resposta: None,
            decifrar_a_resposta: false,
            auditar: false,
        },
        &mut saida,
    )
}

#[test]
fn o_parametro_cifrado_mal_montado_e_recusado_sem_panico() {
    let recusado = |r: Result<usize, Erro>| matches!(r, Err(Erro::RespostaMalformada(_)));
    // O tamanho em `parametros`, os bytes no `resto`.
    assert!(recusado(cifrado_pela_sessao(&mut [0, 4], &[9, 9, 9, 9])));
    // Um resto qualquer depois de um TPM2B inteiro.
    assert!(recusado(cifrado_pela_sessao(&mut [0, 1, 7], &[9])));
    // O tamanho promete mais do que há.
    assert!(recusado(cifrado_pela_sessao(&mut [0, 4, 1], &[])));
    // Nem o tamanho.
    assert!(recusado(cifrado_pela_sessao(&mut [0], &[])));
    assert!(recusado(cifrado_pela_sessao(&mut [], &[])));
}
