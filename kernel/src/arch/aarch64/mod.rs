//! Backend de arquitetura para aarch64 (ARM 64 bits).
//!
//! # O contraste com o x86
//!
//! O iniciador deste projeto sobe nas duas arquiteturas, e o que ele entrega
//! difere. No x86 ele monta tabelas de página, escolhe uma pilha e salta com
//! as duas no lugar: o kernel acorda com paginação ativa e `RSP` válido. No
//! ARM ele **desliga** a MMU antes de saltar e entrega um registrador — o
//! resto é trabalho nosso.
//!
//! E precisa continuar sendo, porque aqui ele não é o único caminho. Pelo
//! protocolo de imagem crua do arm64 — que é como o QEMU carrega o kernel com
//! `-kernel`, e como a suíte sobe — não há iniciador nenhum: o emulador
//! deposita a imagem, põe o endereço do device tree em `x0` e salta. Já
//! estamos em 64 bits, com a MMU desligada, sem pilha e sem `.bss` zerado.
//!
//! Escrever a entrada para o pior dos dois casos é o que faz uma só servir
//! aos dois. É por isso que este módulo tem assembly e o do x86 não.

pub mod botao;
pub mod contexto;
pub(crate) mod fdt;
pub mod gic;
pub mod mmu;
pub mod pci;
pub mod smp;
pub mod uart;
pub mod usuario;
pub mod vetores;

pub use contexto::{
    Contexto, ceder_cpu, preparar_contexto, preparar_contexto_de_fork, redirecionar_para,
};
pub use usuario::{entrar as entrar_em_usuario, init as init_usuario};

pub use uart::Uart;

use aarch64_cpu::asm::{wfe, wfi};
use aarch64_cpu::registers::{DAIF, MIDR_EL1, MPIDR_EL1};
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use tock_registers::interfaces::Readable;

use crate::machine::{Regiao, TipoRegiao};

/// Onde o firmware depositou o device tree, e quanto ele ocupa.
///
/// Guardado no boot porque o alocador de frames precisa saber disso muito
/// depois, e o ponteiro só chega uma vez, em `x0`.
static DTB_INICIO: AtomicU64 = AtomicU64::new(0);
static DTB_TAMANHO: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// O mapa do espaço virtual
// ---------------------------------------------------------------------------
//
// O ARM chega ao mesmo objetivo do x86 por outro caminho. Lá a regra é "metade
// baixa para o usuário, alta para o kernel", porque uma entrada de topo cobre
// 512 GiB e não dá para fatiar mais fino. Aqui não existe metade alta — o
// `TCR_EL1` deste kernel configura 39 bits de endereço virtual e desliga as
// buscas por TTBR1 —, mas também não é preciso: a raiz é uma tabela de nível 1
// e **cada entrada dela cobre 1 GiB**.
//
// Com essa granularidade as regiões já ocupam entradas de topo distintas, sem
// precisar de endereços altos:
//
//   L1[0]    periféricos da máquina `virt` (UART, GIC)
//   L1[1]    imagem do kernel, em 0x4008_0000
//   L1[4]    espaço do usuário
//   L1[64]   heap do kernel
//   L1[128]  pilhas de fio
//   L1[192]  memória de dispositivo mapeada sob demanda
//   L1[256]  superfícies gráficas
//
// É o que permite montar uma tabela por processo do mesmo jeito nas duas
// arquiteturas: copiam-se as entradas de topo do kernel, e as do usuário ficam
// de fora.

/// Onde a faixa de memória de dispositivo começa. 192 GiB.
///
/// Mapear um BAR aqui, e não confiar no mapa de identidade que já cobre o
/// primeiro GiB como dispositivo, é o que faz o driver ser o mesmo nas duas
/// arquiteturas. O endereço físico continua alcançável pela identidade
/// também; duas traduções para a mesma página, ambas de dispositivo, é algo
/// que a arquitetura permite.
pub const BASE_DE_MMIO: u64 = 0x0000_0030_0000_0000;

/// Onde o heap do kernel começa. 64 GiB.
pub const BASE_DO_HEAP: u64 = 0x0000_0010_0000_0000;

/// Onde a área das pilhas de fio começa. 128 GiB.
pub const BASE_DAS_PILHAS: u64 = 0x0000_0020_0000_0000;

/// Onde moram as superfícies gráficas. 256 GiB.
///
/// A mesma razão do x86: o heap tem 8 MiB e uma tela inteira tem 4, então
/// o buffer de uma superfície sai direto do alocador de frames, aqui.
pub const BASE_DAS_SUPERFICIES: u64 = 0x0000_0040_0000_0000;

/// Quanto espaço virtual uma entrada da tabela de topo cobre.
///
/// A raiz aqui é uma tabela de nível 1, e cada entrada cobre 1 GiB — 512 vezes
/// mais fino que a PML4 do x86. É por isso que este lado não precisa de
/// endereços altos para separar kernel de usuário.
pub const COBERTURA_DA_ENTRADA_DE_TOPO: u64 = 1024 * 1024 * 1024;

/// Não há mouse de fábrica no ARM: a máquina `virt` não tem 8042, e o
/// ponteiro chega por um tablet virtio — ver [`crate::virtio::teclado`] — ou
/// por um mouse USB — ver [`crate::usb::hid`].
pub fn iniciar_mouse() -> bool {
    false
}

/// Nome da arquitetura, exposto no protocolo do agente.
pub const fn nome() -> &'static str {
    "aarch64"
}

// O ponto de entrada do kernel, em assembly.
//
// Precisa ser assembly porque as três primeiras tarefas são impossíveis de
// expressar em Rust: não há pilha para chamar funções, não há `.bss` zerado
// para os `static` funcionarem, e é preciso decidir o que fazer com os
// núcleos secundários antes que qualquer código Rust rode.
//
// `.text.boot` é uma seção própria que o linker script posiciona no início
// da imagem e marca com KEEP, garantindo que o ponto de entrada seja
// realmente o primeiro byte do kernel.
core::arch::global_asm!(
    r#"
.section .text.boot
.global _start
_start:
    // --- Cabeçalho de imagem arm64 (64 bytes) ---------------------------
    //
    // Este cabeçalho é o que transforma o binário numa imagem inicializável
    // pelo protocolo de boot do arm64. Sem ele, o QEMU trata o arquivo como
    // código solto e NÃO entrega o endereço do device tree — foi exatamente
    // esse o bug que o `log.tail` revelou: x0 chegava zerado.
    //
    // Com o cabeçalho, quem carrega (QEMU, U-Boot ou firmware UEFI) passa a
    // seguir o contrato documentado: device tree em x0, x1-x3 zerados.
    b       .Lprimary           // code0: desvia por cima do cabeçalho
    .long   0                   // code1: reservado
    .quad   0x80000             // text_offset: deslocamento de carga
    .quad   __image_size        // tamanho efetivo, .bss incluído
    .quad   0                   // flags: little-endian, página não fixada
    .quad   0                   // res2
    .quad   0                   // res3
    .quad   0                   // res4
    .ascii  "ARM\x64"          // magic: identifica uma imagem arm64
    .long   0                   // res5

.Lprimary:
    // x0 = endereço físico do device tree, por contrato do boot do arm64.
    // Precisa sobreviver até a chamada em Rust, então só tocamos x1 e x2.

    // Em SMP, todos os núcleos entram aqui. Apenas o núcleo 0 prossegue;
    // os demais ficam estacionados até termos um scheduler para eles.
    mrs     x1, mpidr_el1
    and     x1, x1, #0xFF
    cbnz    x1, .Lestacionar

    // O índice deste núcleo no kernel, onde todo código o vai procurar — ver
    // `nucleo_atual`. O valor de reset do registrador é indefinido, e o
    // primeiro núcleo é o zero por definição.
    msr     tpidr_el1, xzr

    // Duas pilhas, e a separação entre elas é o que torna um estouro
    // diagnosticável.
    //
    // Entramos com SPSel=1, ou seja, `sp` é SP_EL1. Apontamos SP_EL1 para a
    // pilha de exceção e então trocamos para SP_EL0, que passa a ser a pilha
    // normal do kernel.
    //
    // O ganho vem de uma regra da arquitetura: ao tomar uma exceção para EL1,
    // o processador usa SP_EL1 automaticamente. Então, quando a pilha do
    // kernel estourar e bater na guard page, o handler já roda numa pilha
    // intacta — sem precisar de nenhum código nosso para trocar. É o
    // equivalente ARM da Interrupt Stack Table do x86.
    adrp    x1, __exc_stack_top
    add     x1, x1, :lo12:__exc_stack_top
    mov     sp, x1

    msr     spsel, #0
    adrp    x1, __stack_top
    add     x1, x1, :lo12:__stack_top
    mov     sp, x1

    // Zerar o .bss. O firmware não garante nada sobre o conteúdo da RAM, e
    // todo `static` do kernel vive aqui — inclusive os spinlocks e o ring
    // buffer de log. Pular este passo produz corrupção não determinística,
    // do tipo mais caro de depurar.
    adrp    x1, __bss_start
    add     x1, x1, :lo12:__bss_start
    adrp    x2, __bss_end
    add     x2, x2, :lo12:__bss_end
.Llimpar_bss:
    cmp     x1, x2
    b.hs    .Lem_rust
    str     xzr, [x1], #8
    b       .Llimpar_bss

.Lem_rust:
    bl      {entrada}

    // `entrada` é divergente, então nunca voltamos. Se voltarmos, algo está
    // profundamente errado e parar é mais seguro que continuar.
.Lestacionar:
    wfe
    b       .Lestacionar
"#,
    entrada = sym inicio_aarch64,
);

/// Primeira função Rust a executar no ARM.
///
/// # Dois caminhos de boot, um registrador
///
/// `x0` carrega coisas diferentes conforme quem carregou o kernel:
///
/// - pelo **protocolo de imagem crua do arm64**, que é como o QEMU o carrega
///   com `-kernel`, ele traz o endereço do device tree;
/// - pelo **iniciador UEFI** deste projeto, ele traz uma
///   [`protocolo::Entrega`], que carrega o mapa de memória que o firmware
///   deu e, dentro dela, o device tree que a tabela de configuração
///   publicou.
///
/// Distinguir os dois é barato e não depende de convenção nenhuma: cada um
/// começa com uma magia própria, e elas não colidem. Uma entrega começa com
/// `DUKEBOOT`; um device tree, com `0xd00dfeed` em big-endian.
///
/// # Por que os dois continuam existindo
///
/// Porque o iniciador ainda não é o único caminho no ARM, e fingir que é
/// custaria o `-kernel` — que é como a suíte de testes sobe hoje, em
/// segundos, sem precisar de um disco montado nem de firmware instalado. O
/// dia em que o boot por UEFI for o único, este `match` some.
#[unsafe(no_mangle)]
extern "C" fn inicio_aarch64(x0: u64) -> ! {
    // A serial vem antes de qualquer outra coisa. Sem ela, qualquer falha a
    // partir daqui seria silêncio absoluto — no ARM nem tela preta existe.
    let canal = crate::serial::init();

    // O regime que o firmware deixou, antes de a MMU do kernel ligar — só
    // para o log do boot.
    usuario::guardar_o_regime_do_firmware();

    // SAFETY: `x0` veio do firmware ou do iniciador, e é o contrato dos dois
    // protocolos de boot. `entrega_em` só devolve um ponteiro depois de
    // conferir a magia, a versão e o tamanho.
    let dtb = match unsafe { entrega_em(x0) } {
        Some(entrega) => {
            // SAFETY: a entrega passou pelas três conferências, então o
            // ponteiro e a contagem são os que o iniciador escreveu. O mapa
            // é de identidade no ARM, então o endereço serve direto.
            unsafe { adotar_as_regioes(&entrega) };
            crate::slots::registrar(entrega.arranque);
            // O registro do TCG: os números contra o mapa da mesma entrega,
            // sem ler nada — os bytes, só depois do fecho.
            //
            // SAFETY: como em `adotar_as_regioes`: o ponteiro e a contagem
            // vieram da entrega conferida, e o mapa é de identidade.
            let regioes = unsafe {
                core::slice::from_raw_parts(
                    entrega.regioes as *const protocolo::Regiao,
                    (entrega.quantas_regioes as usize).min(protocolo::MAX_REGIOES),
                )
            };
            crate::registro_tcg::registrar(&entrega.registro_tcg, regioes);
            crate::log_info!(
                "boot",
                "entrega do iniciador: {} regioes, device tree em {:#x}",
                entrega.quantas_regioes,
                entrega.dispositivos
            );

            // E a tela que o firmware configurou, que até aqui era jogada
            // fora. O mapa é de identidade, então o endereço da entrega já é
            // o endereço pelo qual o kernel vai desenhar — e ele continua
            // sendo depois de a MMU ligar: nesta máquina o bloco de 1 GiB da
            // RAM utilizável já cobre o framebuffer, e `mmu::init` cuida do
            // caso em que não cobrisse (ver `cobrir_a_tela`, que mede os dois
            // desfechos no log).
            //
            // Adotar aqui, e não depois da paginação, é o que dá ao ARM a
            // mesma propriedade que o x86 tem desde o primeiro dia: uma tela
            // de falha disponível antes de o kernel ter uma tabela de
            // página sua. É onde a tela é mais necessária — antes disso, um
            // erro é silêncio absoluto se a serial não responder.
            //
            // SAFETY: a faixa é a que o firmware alocou e o iniciador
            // reservou no mapa, com o tamanho que a geometria descreve. A
            // identidade da UEFI ainda é o mapa ativo neste ponto.
            if unsafe { crate::tela::adotar(&entrega.video) } {
                // "alocados", e não "ocupados": este é o tamanho do buffer
                // que o firmware reservou, que não é o que a geometria
                // ocupa. Na máquina `virt` o EDK II aloca 3 MiB para uma
                // tela de 800x600x4, que ocupa 1875 KiB. Confundir os dois
                // é comparar grandezas diferentes — a sonda reprovou
                // exatamente por isso antes de aprender a diferença.
                crate::log_info!(
                    "video",
                    "tela do firmware adotada: {:#x}, {} bytes alocados",
                    entrega.video.em,
                    entrega.video.bytes
                );
            }

            entrega.dispositivos
        }
        None => {
            // O caminho antigo: `x0` é o device tree, e a memória vem dele.
            // Ele descreve a RAM instalada e não marca o que já está
            // ocupado — o próprio kernel está dentro de uma dessas faixas, e
            // reconciliar isso é tarefa do alocador de frames, que usa os
            // símbolos do linker script para se excluir.
            //
            // SAFETY: o parser valida a assinatura antes de confiar no resto.
            let resultado = unsafe {
                fdt::percorrer_memoria(x0 as *const u8, |inicio, tamanho| {
                    crate::machine::adicionar_regiao(Regiao {
                        inicio,
                        fim: inicio + tamanho,
                        tipo: TipoRegiao::Utilizavel,
                    });
                })
            };
            if let Err(erro) = resultado {
                crate::log_error!("fdt", "device tree ilegivel: {}", erro);
            }
            x0
        }
    };

    // SAFETY: o ponteiro é o de um device tree, e `tamanho_total` confere a
    // assinatura antes de ler o resto.
    if let Some(tamanho) = unsafe { fdt::tamanho_total(dtb as *const u8) } {
        DTB_INICIO.store(dtb, Ordering::Relaxed);
        DTB_TAMANHO.store(tamanho, Ordering::Relaxed);
    }

    crate::inicio_comum(canal)
}

/// Lê uma entrega em `x0`, se for uma.
///
/// Devolve `None` quando o valor é outra coisa — o que no ARM quer dizer "é
/// o device tree do protocolo de imagem crua", e não "é lixo".
///
/// # Safety
///
/// `x0` precisa ser o valor que o protocolo de boot pôs no registrador. A
/// função lê a memória apontada, e é por isso que ela confere o alinhamento
/// antes: uma leitura desalinhada de um `u64` é falha de alinhamento em EL1.
unsafe fn entrega_em(x0: u64) -> Option<protocolo::Entrega> {
    if x0 == 0 || !x0.is_multiple_of(align_of::<protocolo::Entrega>() as u64) {
        return None;
    }
    let ponteiro = x0 as *const protocolo::Entrega;

    // A magia é lida primeiro e sozinha: ela é o que autoriza ler o resto.
    // Um device tree começa com `0xd00dfeed` em big-endian, que como `u64`
    // little-endian não tem como coincidir com `DUKEBOOT`.
    //
    // SAFETY: o ponteiro está alinhado e, nos dois protocolos de boot, ele
    // aponta para memória que existe — um blob de device tree tem pelo menos
    // um cabeçalho, e uma entrega tem pelo menos a magia.
    if unsafe { core::ptr::read(core::ptr::addr_of!((*ponteiro).magica)) } != protocolo::MAGICA {
        return None;
    }

    // SAFETY: a magia confere, então a entrega está ali — no começo de uma
    // página do iniciador, onde a struct inteira cabe mesmo quando ele é de
    // antes do último campo.
    let mut entrega = unsafe { core::ptr::read(ponteiro) };

    if entrega.versao != protocolo::VERSAO {
        crate::log_error!(
            "boot",
            "a entrega e da versao {} e este kernel fala a {}",
            entrega.versao,
            protocolo::VERSAO
        );
        return None;
    }
    // O arranque e o registro do TCG são os campos que podem faltar — ver
    // `protocolo::Entrega::completar`.
    if !entrega.completar() {
        crate::log_error!(
            "boot",
            "a entrega tem {} bytes e este kernel espera {}",
            entrega.tamanho,
            size_of::<protocolo::Entrega>()
        );
        return None;
    }
    Some(entrega)
}

/// Copia as regiões que o iniciador descreveu para o mapa da máquina.
///
/// # Safety
///
/// `entrega` precisa ter passado pelas conferências de [`entrega_em`], e o
/// ponteiro de regiões dela precisa continuar válido — o que no ARM é o
/// caso, porque o mapa é de identidade e a memória do iniciador está
/// marcada como dele.
unsafe fn adotar_as_regioes(entrega: &protocolo::Entrega) {
    for i in 0..entrega.quantas_regioes {
        // SAFETY: o ponteiro e a contagem vieram da entrega conferida.
        let r = unsafe { *(entrega.regioes as *const protocolo::Regiao).add(i as usize) };
        let tipo = match r.tipo {
            protocolo::tipo::UTILIZAVEL => TipoRegiao::Utilizavel,
            // O que é do iniciador **não** pode virar utilizável: a imagem
            // do kernel está dentro disso, e entregá-la ao alocador de
            // frames seria dar as páginas em que ele mesmo está rodando.
            _ => TipoRegiao::Reservada,
        };
        crate::machine::adicionar_regiao(Regiao {
            inicio: r.inicio,
            fim: r.fim,
            tipo,
        });
    }
}

/// Abre as portas seriais: (console humano, canal do agente).
///
/// A máquina `virt` do QEMU expõe **uma única** PL011 — verificado no device
/// tree que ela mesma gera. (Há uma segunda com `secure=on`, mas ela vive no
/// mundo seguro e fica inacessível a um kernel em EL1 não-seguro.)
///
/// Com uma porta só, a escolha é clara: ela vai para o canal do agente. Não
/// há console humano em texto no ARM, e isso não é uma perda — os registros
/// de log continuam todos no ring buffer, acessíveis por `log.tail`. É o
/// próprio canal estruturado servindo de interface de depuração, que é a
/// premissa do projeto.
pub fn init_seriais() -> (Option<Uart>, Option<Uart>) {
    // SAFETY: rodamos antes de qualquer outro código tocar na PL011, em
    // núcleo único, então o acesso é de fato exclusivo.
    let porta = unsafe { Uart::abrir(uart::PL011_BASE) };

    if cfg!(feature = "modo-teste") {
        // Na suíte de testes não há agente: o que precisamos é ver o relatório
        // em texto. Com uma porta só, ela vira o console.
        (porta, None)
    } else {
        (None, porta)
    }
}

/// Monta o mapa de identidade e liga a MMU.
///
/// Antes desta chamada todo endereço é físico. Depois dela, a tradução está
/// ativa — mas como o mapa é de identidade, nada muda de lugar, que é
/// precisamente o que torna a transição sobrevivível.
pub fn init_paginacao() {
    // SAFETY: chamada uma única vez no boot, com as interrupções ainda
    // mascaradas neste ponto do fluxo.
    unsafe { mmu::init() };
}

/// Só para a suíte: o par de conversões de permissão deste backend.
#[cfg(feature = "modo-teste")]
pub use mmu::permissoes_ida_e_volta;

pub use mmu::{
    acesso_fisico, copia_na_escrita_em, criar_espaco, desmapear, destravar_paginacao,
    destruir_espaco, espaco_atual, espaco_do_kernel, gravavel_pelo_usuario, mapear_frame,
    marcar_compartilhada, marcar_copia_na_escrita, percorrer_paginas_do_usuario,
    sincronizar_instrucoes, traduzir, trocar_espaco,
};

/// O nome da falha que um estouro de pilha produz nesta arquitetura.
///
/// A pilha bate na guard page, que está desmapeada, e o acesso gera uma falha
/// de tradução — que a arquitetura classifica como *data abort* do nível atual.
pub const fn falha_de_estouro_de_pilha() -> &'static str {
    "data_abort"
}

/// Informa faixas de memória física que o alocador de frames não pode
/// entregar.
///
/// No ARM isto não é opcional, e o motivo é uma diferença de fundo em relação
/// ao x86: o device tree descreve a **RAM instalada**, não a RAM *livre*. Ele
/// não tem como saber o que o firmware já colocou ali.
///
/// Duas coisas estão dentro dessa RAM "utilizável" e não podem ser entregues:
///
/// 1. A imagem do kernel, delimitada pelos símbolos do linker script. Inclui
///    o `.bss` e, portanto, a pilha em que estamos rodando agora.
/// 2. O próprio device tree, que o firmware depositou na RAM.
///
/// Sem isto, a primeira alocação de frame devolveria alegremente o pedaço de
/// memória onde o kernel está executando.
pub fn reservar_faixas(mut f: impl FnMut(u64, u64)) {
    // SAFETY: símbolos definidos pelo linker script; só tomamos seus
    // endereços, nunca lemos através deles.
    unsafe extern "C" {
        static __image_start: u8;
        static __image_end: u8;
    }
    let inicio = &raw const __image_start as u64;
    let fim = &raw const __image_end as u64;
    f(inicio, fim);

    let dtb = DTB_INICIO.load(Ordering::Relaxed);
    let tamanho = DTB_TAMANHO.load(Ordering::Relaxed);
    if tamanho > 0 {
        f(dtb, dtb + tamanho);
    }
}

// ---------------------------------------------------------------------------
// Vários núcleos
// ---------------------------------------------------------------------------

/// Em que núcleo este código está rodando.
///
/// Pelo `TPIDR_EL1`, que cada núcleo recebe com o seu índice ao acordar — o
/// primeiro, no código de boot. É o registrador que a arquitetura reserva
/// para isto, e o processo não o alcança: em EL0 ele não existe.
pub fn nucleo_atual() -> usize {
    let indice: u64;
    // SAFETY: leitura de um registrador de sistema de EL1, sem efeito.
    unsafe { asm!("mrs {}, tpidr_el1", out(reg) indice, options(nomem, nostack, preserves_flags)) };
    (indice as usize).min(crate::nucleos::MAX_NUCLEOS - 1)
}

/// O contador de tempo da arquitetura, `CNTVCT_EL0`: anda numa frequência
/// fixa, igual em todos os núcleos. É a régua das medidas de custo — ver
/// [`crate::metricas`] —, que a convertem pelo próprio relógio do kernel:
/// nada aqui depende da frequência.
pub fn ciclos() -> u64 {
    let valor: u64;
    // SAFETY: leitura de um registrador de sistema que EL1 sempre alcança,
    // sem efeito; o `isb` antes impede que a leitura venha adiantada da
    // instrução medida.
    unsafe {
        asm!("isb", "mrs {}, cntvct_el0", out(reg) valor, options(nomem, nostack, preserves_flags))
    };
    valor
}

/// A frequência de [`ciclos`] e o erro máximo dela, em ppm: a que o
/// firmware declara em `CNTFRQ_EL0` — o contador anda nela, e ninguém a
/// mede. Zero, que um firmware descuidado deixa, é `None`: sem frequência,
/// o contador não é régua de nada.
pub fn frequencia_dos_ciclos() -> Option<(u64, u64)> {
    use aarch64_cpu::registers::CNTFRQ_EL0;
    let hz = CNTFRQ_EL0.get();
    (hz > 0).then_some((hz, 0))
}

/// O `MPIDR` deste núcleo, só com os campos de afinidade — é como o device
/// tree e a PSCI o chamam.
pub fn hardware_deste_nucleo() -> u64 {
    MPIDR_EL1.get() & 0xFF_00FF_FFFF
}

/// Chama `f` com o `MPIDR` de cada núcleo que o device tree descreve.
pub fn descobrir_nucleos(f: impl FnMut(u64)) {
    smp::descobrir(f);
}

/// O GIC alcança o núcleo `indice`? O GICv2 endereça no máximo
/// [`gic::MAIS_INTERFACES`] interfaces de CPU — uma por núcleo, e as SGIs e
/// as linhas compartilhadas só chegam a elas. O limite é deste
/// controlador, e mora aqui.
pub fn nucleo_enderecavel(indice: usize, _hardware: u64) -> Result<(), &'static str> {
    if indice >= gic::MAIS_INTERFACES {
        return Err("o GICv2 endereca no maximo oito interfaces de CPU");
    }
    Ok(())
}

/// A pilha de exceção do primeiro núcleo, como a dos outros — ver
/// [`smp::trocar_a_pilha_de_excecao_do_primeiro`].
pub fn preparar_o_primeiro_nucleo() -> Result<(), &'static str> {
    smp::trocar_a_pilha_de_excecao_do_primeiro()
}

/// Acorda o núcleo de `MPIDR` `hardware` como o núcleo `indice`, na pilha
/// `topo`.
pub fn partir_nucleo(indice: usize, hardware: u64, topo: u64) -> Result<(), &'static str> {
    smp::partir(indice, hardware, topo)
}

pub use smp::{parar_este_nucleo, parar_os_outros};

/// Acorda os núcleos da máscara, se estiverem dormindo — ver
/// [`crate::nucleos::cutucar`].
pub fn cutucar(mascara: crate::nucleos::Mascara) {
    gic::enviar_sgi(mascara, gic::SGI_CUTUCAO);
}

/// Zero, sempre: aqui não há pedido a outro núcleo para largar uma
/// tradução — as invalidações são as da família `...is`, que o hardware
/// difunde. Existe para o canal do agente perguntar a mesma coisa às duas
/// arquiteturas.
pub fn invalidacoes_remotas() -> u64 {
    0
}

/// Sempre zero: sem descarte por aviso, não há o que reenviar.
pub fn reavisos_remotos() -> u64 {
    0
}

/// Liga as IRQs deste núcleo.
///
/// Sem o `nomem`, como todas as escritas do `DAIF` deste backend: a máscara
/// é também uma barreira para o compilador — ver [`mascarar_irqs`].
pub fn ligar_interrupcoes() {
    // SAFETY: há tabela de vetores instalada e um handler para toda classe.
    unsafe { asm!("msr daifclr, #2", options(nostack)) };
}

/// Instala a tabela de vetores de exceção em `VBAR_EL1`.
///
/// Antes desta chamada, uma exceção salta para onde quer que o firmware tenha
/// deixado o VBAR apontando — na prática, comportamento indefinido.
pub fn init_excecoes() {
    vetores::init();
    crate::log_info!(
        "traps",
        "vetores instalados, rodando em EL{}",
        vetores::nivel_de_excecao()
    );
}

/// Inicializa o GIC e o timer genérico, e desmascara as IRQs.
///
/// Exige que [`init_excecoes`] já tenha rodado: habilitar interrupções sem
/// tabela de vetores instalada é pedir um salto para lugar nenhum.
pub fn init_interrupcoes() {
    /// 100 Hz dá resolução de 10 ms — suficiente para medir uptime e para o
    /// scheduler da fase 1, sem custo perceptível de handler.
    const HZ: u32 = 100;

    // SAFETY: as IRQs ainda estão mascaradas neste ponto (só as
    // desmascaramos no fim), e a tabela de vetores já está instalada.
    let efetiva = unsafe {
        gic::init();
        gic::init_timer(HZ)
    };

    crate::tempo::registrar_frequencia(efetiva);
    crate::irq::nomear(gic::INTID_TIMER as usize, "timer-generico");

    // Desmascara IRQs (bit I do DAIF). A partir daqui o timer preempta o
    // kernel periodicamente. Sem o `nomem` — ver [`mascarar_irqs`].
    // SAFETY: há tabela de vetores instalada e um handler para toda classe.
    unsafe { asm!("msr daifclr, #2", options(nostack)) };

    crate::log_info!("irq", "GIC ativo, timer a {} Hz", efetiva);
}

/// Espera pela próxima interrupção, em baixo consumo.
///
/// Devolve o controle imediatamente se as IRQs estiverem mascaradas: `wfi`
/// com interrupções desabilitadas pararia o núcleo para sempre.
/// Dorme até a próxima interrupção, mesmo com elas mascaradas.
///
/// # Por que aqui não há o `if` que o x86 tem
///
/// Porque `wfi` não é `hlt`. A arquitetura define que ele acorda com um
/// *wake-up event* pendente **independentemente** de `PSTATE.I` — mascarar
/// adia a entrega da interrupção, não o despertar. Um `wfi` com IRQ
/// mascarada dorme e acorda; um `hlt` com `IF=0` dorme para sempre.
///
/// A versão anterior copiava a guarda do x86 e caía num `spin_loop` quando
/// mascarada — jogando fora justamente a propriedade que distingue as duas
/// instruções. E o pior é onde isso doía: dentro de um handler de exceção,
/// que é onde [`vetores`] estaciona um fio, as IRQ estão sempre mascaradas
/// pela entrada da exceção. O comentário de lá dizia que o `wfi` nos traria
/// de volta; o código garantia que ele nunca rodasse.
///
/// Medido antes da correção: o ramo mascarado foi tomado **zero** vezes na
/// suíte inteira, nas duas arquiteturas. Não era um defeito vivo — era um
/// que esperava a primeira máquina sem outro fio pronto.
///
/// # E esta correção, hoje, não muda nada
///
/// Dito porque é verdade e porque um dia alguém vai medir. Os caminhos que
/// podiam chegar aqui mascarados — os dois que estacionam um fio — passaram
/// a usar [`dormir_parado`], e os que sobraram (o coletor e o laço do
/// agente) rodam com as interrupções ligadas. Ou seja: o `if` que saiu daqui
/// escolheria o `wfi` de qualquer jeito nos chamadores de hoje.
///
/// A correção fica porque a guarda era **errada sobre a instrução**, e uma
/// guarda errada só é inofensiva até o primeiro chamador novo.
pub fn esperar_interrupcao() {
    wfi();
}

/// Dorme até a próxima interrupção, para quem não pode prosseguir.
///
/// Aqui é [`esperar_interrupcao`], sem diferença: o `wfi` já acorda com a
/// interrupção mascarada. A função existe porque no x86 as duas **não** são
/// a mesma coisa — lá dormir mascarado exige ligar as interrupções antes —,
/// e um kernel que chama nomes diferentes para a mesma intenção acaba com a
/// intenção escrita numa arquitetura só.
pub fn dormir_parado() {
    wfi();
}

/// Onde o firmware depositou o device tree.
///
/// Guardado em vez de repassado porque quem precisa dele não está no caminho
/// do boot: a descoberta de interrupção de um dispositivo PCI acontece muito
/// depois, e o ponteiro só chega uma vez, em `x0`.
pub fn dtb() -> *const u8 {
    DTB_INICIO.load(Ordering::Relaxed) as *const u8
}

/// Não há timer a promover: o do ARM já é o definitivo.
///
/// O timer genérico faz parte do próprio processador — cada núcleo tem o seu,
/// acessado por registradores de sistema, e ele informa a própria frequência
/// em `CNTFRQ_EL0`. É exatamente o que o x86 só alcança trocando o PIT pelo
/// APIC local, e ainda assim precisando medir a frequência contra outro
/// relógio.
///
/// Existe para que o caminho de boot seja o mesmo nas duas plataformas.
pub fn init_timer_definitivo() {}

/// Quanto do ECAM vale mapear: um barramento inteiro.
///
/// Cada função tem 4 KiB de configuração, e um barramento tem 256 funções —
/// 1 MiB. A janela completa que a placa declara cobre os 256 barramentos
/// possíveis (256 MiB), e mapear tudo custaria 65 mil páginas para varrer um.
const TAMANHO_DE_UM_BARRAMENTO: u64 = 1024 * 1024;

/// Descobre onde a configuração PCI está mapeada, lendo o device tree.
///
/// Chamada antes da enumeração. Se a máquina não descrever um barramento — ou
/// se o device tree não chegou —, a enumeração simplesmente não acontece e o
/// kernel diz isso no log, em vez de ler um endereço inventado.
pub fn init_pci() {
    let dtb = dtb();

    // SAFETY: o ponteiro veio do firmware em `x0` e foi guardado no boot;
    // `encontrar_ecam` confere a assinatura antes de olhar qualquer campo, e
    // trata o ponteiro nulo.
    let Some(barramento) = (unsafe { fdt::encontrar_barramento_pci(dtb) }) else {
        crate::log_warn!("pci", "device tree nao descreve barramento PCI");
        return;
    };
    let (base, tamanho) = barramento.ecam;

    // O ECAM fica **fora** do mapa de identidade: a máquina `virt` o coloca em
    // 0x40_1000_0000, muito acima do primeiro GiB que o boot mapeia. Precisa
    // ser mapeado, e como memória de dispositivo — uma leitura de configuração
    // servida pelo cache devolveria um valor velho, e o barramento não avisa.
    //
    // Mapeamos só um barramento, e não a janela inteira que a placa declara:
    // ela cobre os 256 barramentos possíveis, e mapeá-la custaria 65 mil
    // páginas para varrer um.
    let janela = tamanho.min(TAMANHO_DE_UM_BARRAMENTO);
    let onde = match crate::mmio::mapear(base, janela) {
        Ok(onde) => onde,
        Err(motivo) => {
            crate::log_warn!("pci", "ECAM nao pode ser mapeado: {}", motivo);
            return;
        }
    };

    crate::log_info!(
        "pci",
        "ECAM em {:#x}, {} KiB mapeados de {} KiB",
        base,
        janela / 1024,
        tamanho / 1024
    );
    pci::registrar(onde, janela);

    // A janela de MMIO é onde o kernel vai pôr os BARs. Ela não é mapeada
    // aqui: quem precisa de um BAR é o driver daquele dispositivo, e mapear
    // 751 MiB para usar alguns KiB seria 190 mil páginas de desperdício. Ver
    // [`crate::mmio`].
    let Some((no_barramento, na_cpu, tamanho)) = barramento.mmio32 else {
        crate::log_warn!("pci", "device tree nao declara janela de MMIO de 32 bits");
        return;
    };

    crate::log_info!(
        "pci",
        "janela de MMIO em {:#x} (barramento {:#x}), {} MiB",
        na_cpu,
        no_barramento,
        tamanho / (1024 * 1024)
    );
    pci::registrar_janela(no_barramento, na_cpu, tamanho);

    // E a janela de 64 bits, que serve só para **ler**.
    //
    // O kernel nunca atribui nela: um BAR de 32 bits não alcança
    // `0x80_0000_0000`. Mas um firmware UEFI atribui, e é lá que ele põe os
    // BARs de 64 bits dos dispositivos virtio antes de entregar a máquina.
    // Sem conhecê-la, o kernel lê aqueles endereços, não sabe traduzi-los e
    // conclui que o dispositivo não tem região — o disco e a rede não sobem,
    // com um aviso por BAR e nenhuma pista do motivo.
    if let Some((no_barramento, na_cpu, tamanho)) = barramento.mmio64 {
        crate::log_info!(
            "pci",
            "janela de 64 bits em {:#x} (barramento {:#x}), {} MiB, so para leitura",
            na_cpu,
            no_barramento,
            tamanho / (1024 * 1024)
        );
        pci::registrar_janela_alta(no_barramento, na_cpu, tamanho);
    }
}

/// Faz a serial do agente interromper quando chegar um byte.
///
/// Fica separada de [`init_interrupcoes`] porque a ordem importa: só faz
/// sentido liberar a linha depois que existe quem consuma os bytes.
pub fn init_interrupcao_serial() {
    // Antes de ligar a recepção: o FIFO pode ter um pedaço de requisição de
    // quem conectou enquanto o kernel ainda bootava. Ver
    // `tarefas::entrada::descartar_pendentes` — deixá-lo ali contamina a
    // requisição seguinte.
    let descartados = crate::tarefas::entrada::descartar_pendentes();
    if descartados > 0 {
        crate::log_warn!(
            "agent",
            "{} bytes descartados: chegaram antes do canal subir",
            descartados
        );
    }

    sem_interrupcoes(|| {
        let mut guarda = crate::serial::AGENT_LINK.lock();
        let Some(porta) = guarda.as_mut() else {
            return;
        };
        porta.habilitar_interrupcao_recepcao();

        // SAFETY: os vetores e o GIC já estão instalados, e estamos com as
        // interrupções mascaradas.
        unsafe { gic::habilitar_uart() };
    });

    crate::irq::nomear(gic::INTID_UART as usize, "pl011-agente");
    crate::log_info!("irq", "PL011 interrompendo no INTID {}", gic::INTID_UART);
}

/// Dorme até a próxima interrupção, mas só se `ocioso` confirmar que não há
/// trabalho — e sem deixar fresta entre as duas coisas.
///
/// # Por que no ARM isto é mais simples que no x86
///
/// O x86 precisa de um par `sti; hlt` cuidadosamente ordenado para não perder
/// uma interrupção que chegue entre a checagem e o adormecer. No ARM a
/// corrida simplesmente não existe: o manual (Arm ARM, *Wait For Interrupt*)
/// define que uma IRQ pendente é um evento de despertar do `wfi`
/// **independentemente de PSTATE.I** — ou seja, mesmo mascarada, ela acorda o
/// núcleo.
///
/// Isso nos dá a atomicidade de graça. Mascaramos as IRQs, checamos, e
/// dormimos: qualquer interrupção que tenha chegado nesse meio-tempo já está
/// pendente e o `wfi` retorna de imediato. Só depois desmascaramos, e aí ela é
/// entregue.
pub fn dormir_se_ocioso(ocioso: impl FnOnce() -> bool) {
    let estavam_habilitadas = mascarar_irqs();

    if ocioso() {
        wfi();
    }

    restaurar_irqs(estavam_habilitadas);
}

/// As IRQs estão desmascaradas?
pub fn interrupcoes_habilitadas() -> bool {
    DAIF.matches_all(DAIF::I::Unmasked)
}

/// Mascara as IRQs e devolve se elas *estavam* habilitadas.
///
/// # Por que `daifset` à mão, e não o registrador tipado
///
/// Este é o caso em que a versão escrita à mão é melhor, e vale registrar por
/// quê. Escrever `DAIF` pelo caminho tipado emite `msr daif, x`, que grava os
/// quatro bits de uma vez — mexeríamos em D, A e F sem querer. A alternativa
/// tipada que preserva os outros (`modify`) é leitura-modificação-escrita:
/// três instruções onde a arquitetura oferece uma.
///
/// `daifset #2` liga *apenas* o bit I, numa instrução só. Não há aritmética
/// de bits para errar aqui — o `#2` é o seletor de campo que o assembler
/// entende —, então o crate não teria o que melhorar.
///
/// # Por que sem o `nomem`
///
/// Porque a máscara tem de ser também uma barreira para o compilador. Com o
/// `nomem`, o `asm!` dizia que não toca a memória, e o compilador podia
/// passar um acesso para o outro lado dele: a pergunta de
/// [`dormir_se_ocioso`] — o atômico que o chamado do coletor escreve —
/// podia subir para antes do `msr daifset`, e a janela que ela fecha
/// voltava; um acesso de uma seção de [`sem_interrupcoes`] podia sair dela.
/// Sem ele, a instrução conta como um acesso à memória, e nenhum outro a
/// atravessa — como o `cli` e o `sti` do crate `x86_64` (o item 3 do
/// adversário do lote B3 do #448). A desmontagem do kernel de produção em
/// release, antes e depois, tem a mesma ordem — o `msr`, a pergunta, o
/// `wfi` —: o compilador de hoje não movia, e agora não pode.
fn mascarar_irqs() -> bool {
    let estavam_habilitadas = interrupcoes_habilitadas();
    // SAFETY: mascarar IRQs não tem pré-condição; sem o `nomem`, o
    // compilador não move acesso à memória através da instrução, e o
    // `nostack` diz que ela não usa a pilha.
    unsafe { asm!("msr daifset, #2", options(nostack)) };
    estavam_habilitadas
}

/// Desmascara as IRQs, mas só se `estavam_habilitadas`.
///
/// Reabilitar incondicionalmente quebraria o aninhamento: um chamador externo
/// que as mascarou de propósito as veria ligadas de volta ao fim da *nossa*
/// seção crítica, e não da dele.
fn restaurar_irqs(estavam_habilitadas: bool) {
    if estavam_habilitadas {
        // SAFETY: mesma justificativa de `mascarar_irqs`, e também sem o
        // `nomem`: nenhum acesso da seção sai dela pelo fim.
        unsafe { asm!("msr daifclr, #2", options(nostack)) };
    }
}

/// Dispara um breakpoint (`brk`), que é tratado e retorna normalmente.
///
/// Existe para que o agente possa verificar, em tempo de execução, que o
/// caminho de exceções está de fato funcionando — ver o comando
/// `debug.trigger`.
pub fn disparar_breakpoint() {
    // SAFETY: `brk` gera uma exceção síncrona que o handler em `vetores`
    // reconhece e da qual retoma, avançando o ELR por cima desta instrução.
    unsafe { asm!("brk #0", options(nomem, nostack)) };
}

/// Estoura a pilha de exceção deste núcleo de propósito. Nunca retorna.
///
/// Serve ao `debug.trigger` com `kind: "stack_overflow"`: um `brk` com o
/// imediato que o handler reconhece, e de lá uma recursão na pilha de
/// exceção até a guarda. O que a fumaça confere é o desfecho — a falha
/// relatada como estouro, com o `pc` de quem estourou, e o post-mortem de
/// pé —, porque sem a conferência da entrada dos vetores o quadro descia
/// pela guarda até a vaga vizinha.
pub fn disparar_estouro_em_excecao() -> ! {
    // SAFETY: nenhuma; é o ponto. O handler do `brk` não volta.
    unsafe {
        asm!(
            "brk #{imediato}",
            imediato = const vetores::IMEDIATO_DO_ESTOURO,
            options(nomem, nostack, noreturn)
        )
    }
}

/// Estoura a pilha de exceção na borda da guarda, de propósito. Nunca
/// retorna. Serve ao `debug.trigger` com `kind: "stack_overflow_edge"` —
/// ver `vetores::pisar_no_fundo_da_guarda`.
pub fn disparar_estouro_na_borda() -> ! {
    // SAFETY: nenhuma; é o ponto. O handler do `brk` não volta.
    unsafe {
        asm!(
            "brk #{imediato}",
            imediato = const vetores::IMEDIATO_DO_ESTOURO_NA_BORDA,
            options(nomem, nostack, noreturn)
        )
    }
}

/// Endereço garantidamente não mapeado, para provocar uma falha de propósito.
///
/// O mapa de identidade cobre o bloco de dispositivos (o primeiro GiB) e os
/// blocos de 1 GiB que contêm RAM — na máquina `virt`, a partir de
/// `0x4000_0000`. Este endereço cai no quarto bloco, que nunca é mapeado.
const ENDERECO_INVALIDO: u64 = 0xDEAD_0000;

/// Provoca uma falha irrecuperável de propósito. Nunca retorna.
///
/// Serve ao comando `debug.trigger` com `kind: "fatal"`, que existe para
/// exercitar o modo post-mortem sem precisar plantar um defeito no código e
/// recompilar.
pub fn disparar_falha_fatal() -> ! {
    // SAFETY: nenhuma. É deliberadamente inválida — escrever aqui é o ponto.
    // O resultado é um data abort, que os vetores reconhecem e encaminham ao
    // modo post-mortem.
    unsafe { core::ptr::write_volatile(ENDERECO_INVALIDO as *mut u64, 0) };

    // Inalcançável se a MMU estiver funcionando. Se chegarmos aqui, o fato de
    // *não* ter falhado é em si o diagnóstico.
    crate::log_error!(
        "debug",
        "escrita em {:#x} nao falhou; a MMU nao esta protegendo nada",
        ENDERECO_INVALIDO
    );
    halt_forever()
}

/// Executa `f` com as interrupções mascaradas, restaurando o estado ao sair.
///
/// No ARM as máscaras vivem no registrador `DAIF`, um por classe de exceção:
/// **D**ebug, **A**bort (SError), **I**RQ e **F**IQ. Mexemos apenas no bit I,
/// que é o equivalente do `cli`/`sti` do x86.
pub fn sem_interrupcoes<R>(f: impl FnOnce() -> R) -> R {
    let estavam_habilitadas = mascarar_irqs();
    let resultado = f();
    restaurar_irqs(estavam_habilitadas);
    resultado
}

/// Mascara as IRQs deste núcleo, sem devolver o estado de antes: para quem
/// não volta mais — o handler de pânico, que roda assim até reiniciar ou
/// parar, como o caminho da falha fatal, que a exceção já mascara.
///
/// Sem o `nomem`, como [`mascarar_irqs`]: a máscara também é uma barreira
/// para o compilador, que não passa um acesso à memória do relato para antes
/// dela — como o `cli` do crate `x86_64`.
pub fn mascarar_as_interrupcoes() {
    // SAFETY: mascarar IRQs não tem pré-condição; sem `nomem`, a instrução
    // conta como um acesso à memória, e o compilador não reordena outros
    // através dela.
    unsafe { asm!("msr daifset, #2", options(nostack)) };
}

/// Para a CPU até o próximo evento, para sempre.
///
/// `wfe` (*wait for event*) é o análogo do `hlt` do x86: coloca o núcleo em
/// baixo consumo em vez de queimar ciclos num laço vazio.
pub fn halt_forever() -> ! {
    loop {
        wfe();
    }
}

/// Identifica o fabricante da CPU pelo registrador `MIDR_EL1`.
///
/// O ARM não tem nada como o `CPUID` do x86, que devolve uma string pronta.
/// O que existe é um byte de código de fabricante nos bits 31:24, atribuído
/// pela ARM Ltd. e documentado no manual de arquitetura.
pub fn identificar_cpu() -> super::IdCpu {
    let fabricante: &[u8] = match MIDR_EL1.read(MIDR_EL1::Implementer) {
        0x41 => b"ARM Limited",
        0x42 => b"Broadcom",
        0x43 => b"Cavium",
        0x44 => b"Digital Equipment",
        0x46 => b"Fujitsu",
        0x48 => b"HiSilicon",
        0x49 => b"Infineon",
        0x4e => b"NVIDIA",
        0x50 => b"Applied Micro",
        0x51 => b"Qualcomm",
        0x56 => b"Marvell",
        0x61 => b"Apple",
        0x69 => b"Intel",
        0xc0 => b"Ampere",
        _ => b"desconhecido",
    };

    super::IdCpu::de_bytes(fabricante)
}

/// Reinicia a máquina pela PSCI — ver [`crate::energia`]. Nunca volta: se
/// o firmware recusar, ou não houver PSCI, o núcleo para aqui, e a máquina
/// fica parada até alguém cortar a energia.
/// Como esta máquina reinicia e desliga: pela PSCI, pelo conduto que o
/// device tree declara (`psci-hvc`, `psci-smc`), ou por nenhum.
pub fn meios_da_energia() -> (&'static str, &'static str) {
    let meio = match smp::conduto_da_maquina() {
        Some(fdt::Conduto::Hvc) => "psci-hvc",
        Some(fdt::Conduto::Smc) => "psci-smc",
        None => "nenhum",
    };
    (meio, meio)
}

// Na suíte a energia só anota a ação — ver `crate::energia`.
#[cfg_attr(feature = "modo-teste", allow(dead_code))]
pub fn reiniciar_a_maquina() -> ! {
    match smp::chamar_para_a_maquina(smp::SYSTEM_RESET) {
        Some(erro) => crate::log_error!("energia", "a PSCI recusou o reinicio: {}", erro),
        None => crate::log_error!("energia", "sem PSCI para reiniciar"),
    }
    halt_forever()
}

/// Desliga a máquina pela PSCI — ver [`crate::energia`]. Nunca volta.
// Na suíte a energia só anota a ação — ver `crate::energia`.
#[cfg_attr(feature = "modo-teste", allow(dead_code))]
pub fn desligar_a_maquina() -> ! {
    match smp::chamar_para_a_maquina(smp::SYSTEM_OFF) {
        Some(erro) => crate::log_error!("energia", "a PSCI recusou o desligamento: {}", erro),
        None => crate::log_error!("energia", "sem PSCI para desligar"),
    }
    halt_forever()
}

/// Encerra o QEMU por *semihosting*.
///
/// O ARM não tem nada como o `isa-debug-exit` do x86. O que existe é o
/// semihosting: uma convenção em que o programa executa `hlt #0xF000` e o
/// emulador (ou um depurador conectado) interpreta os registradores como uma
/// chamada de serviço do host. É assim que firmware embarcado imprime em
/// console e termina processos durante testes.
///
/// Requer que o QEMU seja iniciado com `-semihosting-config enable=on`; sem
/// isso a instrução vira uma exceção comum. O xtask cuida disso.
#[cfg_attr(not(feature = "modo-teste"), allow(dead_code))]
pub fn encerrar_emulador(resultado: crate::qemu::Resultado) -> ! {
    use crate::qemu::Resultado;

    /// `SYS_EXIT_EXTENDED`: permite informar um código de saída arbitrário,
    /// diferente do `SYS_EXIT` simples que só sinaliza "terminou".
    const SYS_EXIT_EXTENDED: u64 = 0x20;

    /// `ADP_Stopped_ApplicationExit`: encerramento normal da aplicação.
    const ADP_STOPPED_APPLICATION_EXIT: u64 = 0x20026;

    // Sucesso é 33, e não 0, porque o semihosting repassa este número
    // literalmente para o código de saída do processo do QEMU — e 0 é o que o
    // QEMU produz em toda saída limpa: um desligamento por PSCI, um `quit` no
    // monitor, uma máquina que terminou sem nunca ter chegado à suíte. Com 0,
    // qualquer um desses casos era lido pelo `xtask` como "todos os testes
    // passaram", e um arnês que aprova sem nada ter rodado invalida todo
    // resultado verde. 33 é o mesmo valor do x86 (lá, `(0x10 << 1) | 1` do
    // `isa-debug-exit`): nada além de um encerramento deliberado o produz.
    //
    // Falha continua 1, que o QEMU também usa para os erros dele. A confusão
    // aqui é inofensiva na direção que importa: um falso "falhou" para o CI
    // vermelho, e alguém olha. Um falso "passou" não é olhado por ninguém.
    let codigo: u64 = match resultado {
        Resultado::Sucesso => 33,
        Resultado::Falha => 1,
    };

    // A operação recebe os argumentos por um bloco em memória, não por
    // registradores: x1 aponta para [motivo, código].
    let bloco: [u64; 2] = [ADP_STOPPED_APPLICATION_EXIT, codigo];

    // SAFETY: com semihosting habilitado, o QEMU intercepta esta instrução e
    // encerra o processo. Com ele desabilitado vira uma exceção, que também
    // interrompe a execução — em nenhum caso corrompemos estado.
    unsafe {
        asm!(
            "hlt #0xF000",
            in("x0") SYS_EXIT_EXTENDED,
            in("x1") bloco.as_ptr(),
            options(nostack),
        );
    }

    // Inalcançável sob o QEMU, mas o kernel também roda em hardware real,
    // onde não há semihosting para atender a chamada.
    halt_forever()
}
