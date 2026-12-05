//! O contrato entre o iniciador UEFI e o kernel.
//!
//! # Por que um pacote, e não duas declarações iguais
//!
//! Porque duas declarações iguais são duas declarações que podem divergir. O
//! iniciador compila para `x86_64-unknown-uefi` e o kernel para
//! `x86_64-unknown-none`; são workspaces diferentes, alvos diferentes, e
//! nenhum deles depende do outro. O que os une é este pacote, que os dois
//! incluem por caminho.
//!
//! A alternativa — declarar a `struct` dos dois lados e conferir com um teste
//! — é o arranjo que este projeto usa onde ele **não tem escolha**: o padrão
//! por setor do disco, por exemplo, tem uma metade num programa do
//! hospedeiro e outra no kernel, e não há pacote que caiba nos dois. Aqui há.
//!
//! # O que acontece quando o contrato muda
//!
//! O iniciador e o kernel são compilados juntos e vão para o mesmo disco, mas
//! nada garante que o disco tenha os dois da mesma versão: uma ESP é um
//! sistema de arquivos, e alguém pode copiar um `.efi` novo sobre um kernel
//! velho. Por isso a entrega carrega três campos antes de qualquer conteúdo:
//!
//! - [`MAGICA`], que diz que o ponteiro aponta para uma entrega e não para
//!   lixo;
//! - [`VERSAO`], que muda quando o significado dos campos muda;
//! - o **tamanho**, que muda quando campos são acrescentados.
//!
//! O kernel confere os três antes de ler o resto. Sem eles, um iniciador de
//! outra versão entregaria campos deslocados — e um mapa de memória lido com
//! deslocamento errado não dá erro, dá um alocador que entrega páginas do
//! firmware.

#![cfg_attr(not(test), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod dns;
#[cfg(feature = "alloc")]
pub mod handoff;
pub mod json;
pub mod mapa;
pub mod partes;
#[cfg(feature = "alloc")]
pub mod quadro;
pub mod usuario;

/// `DUKEBOOT`, em little-endian.
///
/// Oito bytes legíveis num despejo de memória, de propósito: quem estiver
/// olhando a entrega num depurador reconhece o começo dela sem consultar
/// nada.
pub const MAGICA: u64 = u64::from_le_bytes(*b"DUKEBOOT");

/// A versão do contrato.
///
/// Sobe quando o **significado** de um campo muda. Acrescentar um campo no
/// fim não exige subi-la: o tamanho já denuncia a diferença, e um kernel
/// novo lendo uma entrega antiga sabe que os campos novos não estão lá.
pub const VERSAO: u32 = 1;

/// O que o iniciador entrega ao kernel, no primeiro argumento.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Entrega {
    pub magica: u64,
    pub versao: u32,
    /// `size_of::<Entrega>()`, escrito por quem montou.
    pub tamanho: u32,
    /// Por onde o kernel enxerga a memória física. É o
    /// [`mapa::BASE_DA_MEMORIA_FISICA`], repetido aqui porque o kernel não
    /// deve precisar deduzir de uma constante o que a entrega pode afirmar.
    pub deslocamento_fisico: u64,
    /// Onde as regiões estão, em endereço **virtual** do kernel.
    ///
    /// Um `u64` e não um ponteiro: um ponteiro numa `struct` de ABI convida a
    /// desreferenciá-lo sem pensar, e este só é válido depois que o mapa novo
    /// estiver instalado.
    pub regioes: u64,
    pub quantas_regioes: u64,
    pub video: Video,
    /// Onde o device tree está, em endereço **físico**, ou zero quando não há.
    ///
    /// # Por que ele vem aqui, e por que só no ARM
    ///
    /// Porque no ARM o device tree é a fonte de tudo que não está no
    /// processador: onde a RAM começa, onde está o controlador de
    /// interrupções, onde está o ECAM do PCI. O protocolo de imagem crua do
    /// arm64 o entrega em `x0`, e o registrador passa a carregar a entrega —
    /// então ele precisa de outro caminho.
    ///
    /// Na UEFI ele não vem em registrador nenhum: ele é uma entrada da
    /// **tabela de configuração**, identificada por um GUID, que o iniciador
    /// procura. Passá-lo já achado poupa ao kernel percorrer a tabela, e mais
    /// que isso: depois do `ExitBootServices` a tabela do sistema pode não
    /// estar mais mapeada, e o kernel não teria onde procurar.
    ///
    /// No x86 é zero, e é a resposta certa: não há device tree numa máquina
    /// PC, e o mapa de memória vem do próprio firmware pelas regiões acima.
    ///
    /// # Por que é físico, ao contrário das regiões
    ///
    /// Porque quem o mapeia é o kernel, e ele já tem um caminho para isso —
    /// no ARM o mapa é de identidade, então o endereço físico serve direto.
    /// As regiões são virtuais porque o iniciador as escreve dentro do
    /// espaço que montou para o kernel; o device tree não é dele, é da
    /// placa.
    pub dispositivos: u64,
    /// Onde a RSDP da ACPI está, em endereço **físico**, ou zero quando não
    /// há.
    ///
    /// # Por que ela vem aqui
    ///
    /// Pelo mesmo motivo do device tree, do outro lado: é uma entrada da
    /// tabela de configuração da UEFI, e depois do `ExitBootServices` o
    /// kernel não teria onde procurá-la. Num PC é a ACPI que diz quantos
    /// núcleos a máquina tem — a tabela MADT lista um APIC local por
    /// processador —, e sem ela o kernel não saberia a quem mandar o sinal
    /// de partida.
    ///
    /// No ARM é zero: lá os núcleos estão no device tree, em `/cpus`.
    ///
    /// # Por que acrescentar não subiu a versão
    ///
    /// Porque o significado de nenhum campo anterior mudou. O tamanho é o que
    /// denuncia a diferença — ver [`VERSAO`] —, e o kernel recusa uma
    /// entrega menor do que a que ele lê.
    pub acpi: u64,
    /// De que slot da atualização A/B o kernel veio, e como — ver
    /// [`Arranque`].
    ///
    /// # O único campo que pode faltar
    ///
    /// O iniciador não se atualiza pela atualização A/B: ele mora na ESP, e
    /// só uma reinstalação o troca. Um kernel novo vai bootar, por anos, com
    /// o iniciador da instalação — e um iniciador de antes deste campo
    /// monta uma entrega que acaba em [`Entrega::acpi`]. O kernel aceita
    /// essa entrega, a [`TAMANHO_SEM_ARRANQUE`], e a lê como um kernel que
    /// não veio de slot nenhum. Todo campo acrescentado depois deste também
    /// terá de poder faltar, pela mesma razão.
    pub arranque: Arranque,
    /// O registro de eventos do TCG que o iniciador copiou, e o que ele
    /// mediu — ver [`RegistroTcg`].
    ///
    /// # Por que não está dentro de [`Arranque`]
    ///
    /// Porque o [`Arranque`] diz de que **slot** o kernel veio, e este campo
    /// vale também para o kernel lido da ESP; e porque acrescentar ao fim do
    /// [`Arranque`] faria um kernel novo, lendo a entrega de um iniciador de
    /// antes (de 136 bytes, com o arranque inteiro), tomar o arranque por
    /// ausente e perder o slot. Como campo próprio ao fim, as três formas da
    /// entrega — sem o arranque, com ele, e com este — se distinguem pelo
    /// tamanho, e cada kernel lê o que existe.
    ///
    /// O kernel confere os números contra o mapa desta entrega
    /// ([`RegistroTcg::faixas`]) e só lê os bytes depois do fecho do PCR 8
    /// (R13-BOOT, I3).
    pub registro_tcg: RegistroTcg,
}

/// O tamanho da entrega dos iniciadores de antes de [`Entrega::arranque`].
pub const TAMANHO_SEM_ARRANQUE: usize = core::mem::offset_of!(Entrega, arranque);

/// O tamanho da entrega dos iniciadores de antes de [`Entrega::registro_tcg`]:
/// com o arranque, sem o registro.
pub const TAMANHO_SEM_REGISTRO: usize = core::mem::offset_of!(Entrega, registro_tcg);

impl Entrega {
    /// Completa uma entrega que veio de um iniciador mais antigo: os campos
    /// que o tamanho dela não cobre voltam ao valor de "não veio" — o
    /// arranque de nenhum slot, o registro ausente.
    ///
    /// Devolve `false`, sem tocar em nada, se a entrega é menor que o mínimo
    /// que o kernel lê ([`TAMANHO_SEM_ARRANQUE`]): essa o kernel recusa.
    ///
    /// O que o tamanho cobre é decidido só por ele, e nunca pelo conteúdo: um
    /// byte do disco ou do firmware não amplia o que o kernel lê.
    pub fn completar(&mut self) -> bool {
        let tamanho = self.tamanho as usize;
        if tamanho < TAMANHO_SEM_ARRANQUE {
            return false;
        }
        if tamanho < TAMANHO_SEM_REGISTRO {
            self.arranque = Arranque::default();
        }
        if tamanho < size_of::<Entrega>() {
            self.registro_tcg = RegistroTcg::default();
        }
        true
    }
}

/// De onde o kernel veio, quando veio de um slot da atualização A/B. Os
/// formatos e as regras são do crate `atualizacao`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Arranque {
    /// O slot: 1 é o A, 2 o B. Zero quando o kernel não veio de um slot —
    /// o iniciador o leu da ESP, ou ele foi carregado direto, sem iniciador.
    pub slot: u8,
    /// Como o iniciador escolheu o slot: `atualizacao::controle::Modo`.
    pub modo: u8,
    pub reservado: [u8; 6],
    /// O BLAKE2s-256 do manifesto que o iniciador leu do cabeçalho do slot,
    /// e com que conferiu o kernel.
    pub manifesto: [u8; 32],
}

/// O registro de eventos do TCG que o iniciador copiou antes de sair dos
/// serviços de boot, e o que ele mediu — R13-BOOT, I2.
///
/// # O que é, e o que não é
///
/// São **bytes do firmware e do disco, sem autoridade nenhuma**: o kernel
/// que os ler os confere contra os PCR do TPM — pelo caminho que ele mesmo
/// autentica — e não decide nada pelo que dizem. Um registro que não fecha
/// com os PCR é um registro que mente, e nada mais.
///
/// # O formato
///
/// Um bloco só, no endereço **físico** `em` — memória do iniciador, que o
/// mapa da entrega marca como dele e que o kernel não entrega ao alocador —,
/// com o registro de eventos no formato crypto-agile do TCG (o `GetEventLog`
/// do `EFI_TCG2_PROTOCOL`, o último evento incluído), seguido, no próximo
/// múltiplo de 8, da tabela dos eventos finais (`EFI_TCG2_FINAL_EVENTS_TABLE`)
/// que o firmware tinha **naquele instante**. Os eventos do próprio
/// `ExitBootServices` ainda não existem nela: quem os quer lê a tabela viva,
/// em `finais_vivos`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegistroTcg {
    /// Onde o bloco copiado está, em endereço físico. Zero quando não há
    /// cópia ([`estado_tcg::SEM_TCG2`], ou o firmware sem registro).
    pub em: u64,
    /// Quantos bytes tem o registro de eventos, no começo do bloco.
    pub eventos: u64,
    /// Quantos bytes tem a tabela dos eventos finais copiada, depois do
    /// registro e alinhada a 8. Zero quando o firmware não a publicou.
    pub finais: u64,
    /// Onde está, em endereço físico, a tabela **viva** dos eventos finais
    /// do firmware — a que ainda recebe os eventos do `ExitBootServices` —,
    /// ou zero. Só um endereço: a memória é do firmware, e o kernel a lê com
    /// o mesmo cuidado que ao resto.
    pub finais_vivos: u64,
    /// O que o iniciador fez com o TPM: ver [`estado_tcg`].
    ///
    /// É a **palavra** do iniciador, e não prova nada: um iniciador de antes
    /// deste campo, ou outro carregador qualquer, escreve aqui o que quiser.
    /// Se a máquina tem boot medido quem diz é o TPM — os PCR, conferidos
    /// contra o registro —, e nunca este byte: um `SEM_TCG2` numa máquina com
    /// TPM não pode levar o kernel ao caminho de quem não tem medição.
    pub estado: u8,
    pub reservado: [u8; 7],
}

/// O maior registro de eventos, e a maior tabela de eventos finais, que o
/// kernel aceita numa entrega: 64 KiB cada, o que o OVMF reserva — o mesmo
/// teto de `atualizacao::medicao::MAIOR_REGISTRO`, que o kernel confere.
pub const MAIOR_PARTE_DO_REGISTRO: u64 = 64 * 1024;

/// Onde está o que o [`RegistroTcg`] aponta, conferido contra o mapa de
/// memória da mesma entrega — ver [`RegistroTcg::faixas`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaixasDoRegistro {
    /// O bloco copiado, se veio um: o endereço físico, o tamanho do registro
    /// e o da cópia da tabela dos finais — que começa no primeiro múltiplo
    /// de 8 depois do registro.
    pub bloco: Option<(u64, u64, u64)>,
    /// A tabela viva, se veio: o endereço físico e o **teto** — quantos
    /// bytes há dela até o fim da região reservada em que começa. Ninguém lê
    /// além do teto.
    pub vivos: Option<(u64, u64)>,
}

impl FaixasDoRegistro {
    /// Onde começa a cópia da tabela dos finais, a partir do começo do
    /// bloco.
    pub fn desvio_dos_finais(eventos: u64) -> Option<u64> {
        eventos.checked_next_multiple_of(8)
    }
}

impl RegistroTcg {
    /// Confere os números do registro contra o mapa de memória `regioes` da
    /// mesma entrega, **sem ler byte nenhum** do que eles apontam:
    ///
    /// - os tamanhos com teto ([`MAIOR_PARTE_DO_REGISTRO`]) e as somas sem
    ///   estouro;
    /// - o bloco inteiro em regiões [`tipo::DO_INICIADOR`], sem tocar
    ///   nenhuma de outro tipo — memória que o kernel não entrega ao
    ///   alocador, e de onde ele copia antes de ler;
    /// - a tabela viva começando numa região [`tipo::RESERVADA`] (no EDK II
    ///   ela é `EfiACPIMemoryNVS`), com o cabeçalho de dezesseis bytes dentro
    ///   dela, e o teto no fim dela;
    /// - nada solto: um endereço sem tamanho, ou um tamanho sem endereço.
    ///
    /// O iniciador escreve os dois — o registro e o mapa —, e a conferência
    /// não o torna confiável: ela impede que um número errado faça o kernel
    /// ler memória que é do alocador, ou além de uma região. O que os bytes
    /// dizem, o kernel confere depois contra os PCR.
    pub fn faixas(&self, regioes: &[Regiao]) -> Result<FaixasDoRegistro, &'static str> {
        let mut f = FaixasDoRegistro::default();
        if self.em == 0 {
            if self.eventos != 0 || self.finais != 0 {
                return Err("o registro tem tamanho e nao tem endereco");
            }
        } else {
            if self.eventos == 0 && self.finais == 0 {
                return Err("o registro tem endereco e nenhum byte");
            }
            if self.eventos > MAIOR_PARTE_DO_REGISTRO || self.finais > MAIOR_PARTE_DO_REGISTRO {
                return Err("o registro passa do teto de 64 KiB");
            }
            let fim = FaixasDoRegistro::desvio_dos_finais(self.eventos)
                .and_then(|d| d.checked_add(self.finais))
                .and_then(|n| self.em.checked_add(n))
                .ok_or("o bloco do registro passa do fim do espaco fisico")?;
            if regioes
                .iter()
                .any(|r| r.tipo != tipo::DO_INICIADOR && r.inicio < fim && self.em < r.fim)
            {
                return Err("o bloco do registro toca memoria que nao e do iniciador");
            }
            // Coberto, de ponta a ponta, por regiões do iniciador — que podem
            // ser mais de uma, uma colada na outra.
            let mut ate = self.em;
            let mut voltas = 0;
            while ate < fim {
                let Some(r) = regioes
                    .iter()
                    .find(|r| r.tipo == tipo::DO_INICIADOR && r.inicio <= ate && ate < r.fim)
                else {
                    return Err("o bloco do registro nao esta inteiro na memoria do iniciador");
                };
                ate = r.fim;
                voltas += 1;
                if voltas > regioes.len() {
                    return Err("o mapa de memoria se repete");
                }
            }
            f.bloco = Some((self.em, self.eventos, self.finais));
        }
        if self.finais_vivos != 0 {
            let v = self.finais_vivos;
            let r = regioes
                .iter()
                .find(|r| r.inicio <= v && v < r.fim)
                .ok_or("a tabela viva esta fora do mapa de memoria")?;
            if r.tipo != tipo::RESERVADA {
                return Err("a tabela viva nao esta numa regiao reservada");
            }
            let teto = r.fim - v;
            if teto < 16 {
                return Err("o cabecalho da tabela viva passa do fim da regiao");
            }
            // As outras regiões: nenhuma de outro tipo dá os mesmos bytes —
            // a da tabela já foi conferida acima, e fica de fora desta conta,
            // para que cada conferência valha por si.
            if regioes.iter().any(|o| {
                !core::ptr::eq(o, r) && o.tipo != tipo::RESERVADA && o.inicio < r.fim && v < o.fim
            }) {
                return Err("a tabela viva cruza memoria que nao e reservada");
            }
            f.vivos = Some((v, teto.min(MAIOR_PARTE_DO_REGISTRO)));
        }
        Ok(f)
    }
}

/// O que o iniciador fez com o TPM, no [`RegistroTcg::estado`].
pub mod estado_tcg {
    /// O iniciador não mediu: ou é de antes deste campo, ou o firmware não
    /// tem o `EFI_TCG2_PROTOCOL`. O kernel boota assim: recusar seria uma
    /// decisão do dono, e não do iniciador.
    pub const SEM_TCG2: u8 = 0;
    /// O iniciador estendeu o PCR 8 com o evento do kernel que conferiu: o
    /// `HashLogExtendEvent` devolveu sucesso.
    pub const MEDIDO: u8 = 1;
    /// O firmware tem o protocolo, e o `HashLogExtendEvent` falhou: o PCR 8
    /// pode não ter o evento. O iniciador relatou e bootou.
    pub const FALHOU: u8 = 2;
}

/// Quantas regiões de memória uma entrega pode carregar, no máximo.
///
/// É contrato, e não detalhe de um dos lados, porque os dois precisam do
/// mesmo número. O iniciador recusa um mapa maior que isto enquanto ainda há
/// como relatar; o kernel dimensiona a tabela dele por aqui. Quando os dois
/// eram constantes separadas — 256 de um lado, 64 do outro —, o iniciador
/// entregava as 133 regiões que o firmware do x86 descreve e o kernel
/// guardava as 64 primeiras: 28 MiB de RAM sumiam do alocador com a suíte
/// inteira passando.
///
/// Duzentas e cinquenta e seis. O firmware do emulador descreve cento e
/// trinta; o dobro é a folga para uma máquina de verdade, que tem mais
/// dispositivos.
pub const MAX_REGIOES: usize = 256;

/// O framebuffer, já mapeado pelo iniciador.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Video {
    /// Zero quando não há vídeo. Um `u32` em vez de um `bool` porque o
    /// tamanho de um `bool` em ABI é uma coisa que ninguém deveria precisar
    /// procurar.
    pub presente: u32,
    /// Ver [`formato`].
    pub formato: u32,
    /// Endereço virtual do começo do buffer.
    pub em: u64,
    pub bytes: u64,
    pub largura: u32,
    pub altura: u32,
    /// Quantos pixels cabem numa linha da memória, que pode ser mais que a
    /// largura visível.
    pub pixels_por_linha: u32,
    pub bytes_por_pixel: u32,
}

/// Os formatos de pixel que o contrato descreve.
pub mod formato {
    pub const RGB: u32 = 0;
    pub const BGR: u32 = 1;
}

/// Uma faixa de memória física, e de quem ela é.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Regiao {
    pub inicio: u64,
    /// Exclusivo.
    pub fim: u64,
    /// Ver [`tipo`].
    pub tipo: u32,
    _preenchimento: u32,
}

impl Regiao {
    pub const fn nova(inicio: u64, fim: u64, tipo: u32) -> Regiao {
        Regiao {
            inicio,
            fim,
            tipo,
            _preenchimento: 0,
        }
    }
}

/// De quem é uma região.
pub mod tipo {
    /// Livre para o kernel usar.
    pub const UTILIZAVEL: u32 = 0;
    /// Do iniciador: a imagem do kernel, as tabelas de página, a pilha, a
    /// própria entrega. O kernel não pode entregá-la ao alocador — ele está
    /// rodando dentro dela.
    pub const DO_INICIADOR: u32 = 1;
    /// Do firmware, ou de hardware. Não é para ninguém.
    pub const RESERVADA: u32 = 2;
}

// O tamanho da entrega faz parte do contrato, e mudá-lo sem querer é fácil:
// um campo acrescentado no meio empurra todos os de baixo. A asserção não
// impede a mudança — ela obriga quem a fizer a passar por aqui e subir a
// versão se o significado mudou.
const _: () = {
    assert!(size_of::<Entrega>() == 176);
    assert!(TAMANHO_SEM_ARRANQUE == 96);
    assert!(TAMANHO_SEM_REGISTRO == 136);
    assert!(size_of::<Arranque>() == 40);
    assert!(size_of::<RegistroTcg>() == 40);
    assert!(size_of::<Video>() == 40);
    assert!(size_of::<Regiao>() == 24);
};

#[cfg(test)]
mod testes {
    use super::*;

    fn entrega_de(tamanho: usize) -> Entrega {
        Entrega {
            magica: MAGICA,
            versao: VERSAO,
            tamanho: tamanho as u32,
            deslocamento_fisico: 0,
            regioes: 0,
            quantas_regioes: 0,
            video: Video {
                presente: 0,
                formato: 0,
                em: 0,
                bytes: 0,
                largura: 0,
                altura: 0,
                pixels_por_linha: 0,
                bytes_por_pixel: 0,
            },
            dispositivos: 0,
            acpi: 0,
            arranque: Arranque {
                slot: 2,
                modo: 1,
                reservado: [0; 6],
                manifesto: [7; 32],
            },
            registro_tcg: RegistroTcg {
                em: 0x1000,
                eventos: 10,
                finais: 20,
                finais_vivos: 0x2000,
                estado: estado_tcg::MEDIDO,
                reservado: [0; 7],
            },
        }
    }

    #[test]
    fn a_entrega_inteira_fica_como_veio() {
        let mut e = entrega_de(size_of::<Entrega>());
        let antes = e;
        assert!(e.completar());
        assert_eq!(e.arranque, antes.arranque);
        assert_eq!(e.registro_tcg, antes.registro_tcg);
    }

    /// O iniciador do arranque, de 136 bytes: o slot continua valendo, e o
    /// registro — que ele não escreveu — volta a ausente, mesmo que a
    /// memória depois dos 136 bytes tenha lixo.
    #[test]
    fn a_entrega_sem_o_registro_guarda_o_arranque() {
        let mut e = entrega_de(TAMANHO_SEM_REGISTRO);
        let antes = e;
        assert!(e.completar());
        assert_eq!(e.arranque, antes.arranque);
        assert_eq!(e.registro_tcg, RegistroTcg::default());
        assert_eq!(e.registro_tcg.estado, estado_tcg::SEM_TCG2);
    }

    #[test]
    fn a_entrega_sem_o_arranque_perde_os_dois() {
        let mut e = entrega_de(TAMANHO_SEM_ARRANQUE);
        assert!(e.completar());
        assert_eq!(e.arranque, Arranque::default());
        assert_eq!(e.registro_tcg, RegistroTcg::default());
    }

    #[test]
    fn um_tamanho_entre_as_formas_nao_amplia_o_que_o_kernel_le() {
        // Entre o fim do arranque e o registro: o registro não vale.
        let mut e = entrega_de(TAMANHO_SEM_REGISTRO + 8);
        assert!(e.completar());
        assert_eq!(e.registro_tcg, RegistroTcg::default());
        // Entre o começo do arranque e o registro: o arranque não vale.
        let mut e = entrega_de(TAMANHO_SEM_REGISTRO - 8);
        assert!(e.completar());
        assert_eq!(e.arranque, Arranque::default());
    }

    #[test]
    fn a_entrega_menor_que_o_minimo_e_recusada_sem_mexer() {
        let mut e = entrega_de(TAMANHO_SEM_ARRANQUE - 1);
        let antes = e;
        assert!(!e.completar());
        assert_eq!(e.arranque, antes.arranque);
        assert_eq!(e.registro_tcg, antes.registro_tcg);
    }

    /// Um mapa como o da UEFI: RAM, o iniciador em dois pedaços colados, a
    /// ACPI NVS reservada e mais RAM.
    fn mapa() -> [Regiao; 5] {
        [
            Regiao::nova(0x0, 0x10_0000, tipo::UTILIZAVEL),
            Regiao::nova(0x10_0000, 0x20_0000, tipo::DO_INICIADOR),
            Regiao::nova(0x20_0000, 0x30_0000, tipo::DO_INICIADOR),
            Regiao::nova(0x30_0000, 0x30_4000, tipo::RESERVADA),
            Regiao::nova(0x30_4000, 0x100_0000, tipo::UTILIZAVEL),
        ]
    }

    fn registro(em: u64, eventos: u64, finais: u64, vivos: u64) -> RegistroTcg {
        RegistroTcg {
            em,
            eventos,
            finais,
            finais_vivos: vivos,
            estado: estado_tcg::MEDIDO,
            reservado: [0; 7],
        }
    }

    #[test]
    fn as_faixas_de_um_registro_bom() {
        let r = registro(0x1F_F000, 0x1001, 0x100, 0x30_1000);
        let f = r.faixas(&mapa()).unwrap();
        // O bloco atravessa os dois pedaços do iniciador.
        assert_eq!(f.bloco, Some((0x1F_F000, 0x1001, 0x100)));
        assert_eq!(FaixasDoRegistro::desvio_dos_finais(0x1001), Some(0x1008));
        // O teto da viva é o fim da região reservada.
        assert_eq!(f.vivos, Some((0x30_1000, 0x3000)));
    }

    #[test]
    fn sem_registro_nao_ha_faixa() {
        let f = RegistroTcg::default().faixas(&mapa()).unwrap();
        assert_eq!(f, FaixasDoRegistro::default());
        // Só a viva, sem cópia: o iniciador não copiou nada.
        let f = registro(0, 0, 0, 0x30_0000).faixas(&mapa()).unwrap();
        assert_eq!(f.bloco, None);
        assert_eq!(f.vivos, Some((0x30_0000, 0x4000)));
    }

    #[test]
    fn os_numeros_soltos_e_os_tetos_sao_recusados() {
        let m = mapa();
        assert!(registro(0, 1, 0, 0).faixas(&m).is_err());
        assert!(registro(0, 0, 1, 0).faixas(&m).is_err());
        assert!(registro(0x10_0000, 0, 0, 0).faixas(&m).is_err());
        assert!(
            registro(0x10_0000, MAIOR_PARTE_DO_REGISTRO + 1, 0, 0)
                .faixas(&m)
                .is_err()
        );
        assert!(
            registro(0x10_0000, 8, MAIOR_PARTE_DO_REGISTRO + 1, 0)
                .faixas(&m)
                .is_err()
        );
        // As somas que estouram.
        assert!(registro(u64::MAX - 4, 8, 8, 0).faixas(&m).is_err());
        assert!(registro(0x10_0000, u64::MAX, 0, 0).faixas(&m).is_err());
    }

    #[test]
    fn o_bloco_fora_da_memoria_do_iniciador_e_recusado() {
        let m = mapa();
        // Na RAM do alocador.
        assert!(registro(0x1000, 0x100, 0, 0).faixas(&m).is_err());
        // Começa no iniciador e entra na região reservada.
        assert!(registro(0x2F_FF00, 0x200, 0, 0).faixas(&m).is_err());
        // Começa antes do iniciador.
        assert!(registro(0xF_FF00, 0x200, 0, 0).faixas(&m).is_err());
        // Num buraco do mapa.
        let buraco = [
            Regiao::nova(0x10_0000, 0x10_1000, tipo::DO_INICIADOR),
            Regiao::nova(0x10_2000, 0x10_3000, tipo::DO_INICIADOR),
        ];
        assert!(registro(0x10_0800, 0x1000, 0, 0).faixas(&buraco).is_err());
        // O mesmo bloco num mapa que diz que aquela memória é do alocador
        // também — dois tipos para os mesmos bytes.
        let dobrado = [
            Regiao::nova(0x10_0000, 0x20_0000, tipo::DO_INICIADOR),
            Regiao::nova(0x10_0000, 0x20_0000, tipo::UTILIZAVEL),
        ];
        assert!(registro(0x10_0000, 0x100, 0, 0).faixas(&dobrado).is_err());
        // Com os finais: o fim do bloco conta com eles, alinhados a 8.
        assert!(registro(0x2F_FF00, 0xF9, 0, 0).faixas(&m).is_ok());
        assert!(registro(0x2F_FF00, 0xF9, 0x1, 0).faixas(&m).is_err());
    }

    #[test]
    fn a_tabela_viva_so_numa_regiao_reservada() {
        let m = mapa();
        // Na RAM, no iniciador, fora do mapa.
        assert!(registro(0, 0, 0, 0x1000).faixas(&m).is_err());
        assert!(registro(0, 0, 0, 0x10_0000).faixas(&m).is_err());
        assert!(registro(0, 0, 0, 0x2000_0000).faixas(&m).is_err());
        // Tão perto do fim da região que o cabeçalho não cabe.
        assert!(registro(0, 0, 0, 0x30_3FF8).faixas(&m).is_err());
        assert!(registro(0, 0, 0, 0x30_3FF0).faixas(&m).is_ok());
        // Uma região reservada que outra, do alocador, também diz ter.
        let dobrado = [
            Regiao::nova(0x30_0000, 0x30_4000, tipo::RESERVADA),
            Regiao::nova(0x30_2000, 0x30_3000, tipo::UTILIZAVEL),
        ];
        assert!(registro(0, 0, 0, 0x30_1000).faixas(&dobrado).is_err());
        // O teto nunca passa de 64 KiB.
        let grande = [Regiao::nova(0x30_0000, 0x40_0000, tipo::RESERVADA)];
        assert_eq!(
            registro(0, 0, 0, 0x30_0000).faixas(&grande).unwrap().vivos,
            Some((0x30_0000, MAIOR_PARTE_DO_REGISTRO))
        );
    }

    #[test]
    fn um_tamanho_maior_que_o_do_kernel_nao_muda_nada() {
        let mut e = entrega_de(size_of::<Entrega>() + 64);
        let antes = e;
        assert!(e.completar());
        assert_eq!(e.registro_tcg, antes.registro_tcg);
    }
}
