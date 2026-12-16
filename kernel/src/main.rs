//! # Duke — kernel agent-native em Rust
//!
//! Um kernel escrito do zero para **x86_64 e aarch64**, projetado desde o
//! início para ser operado por um agente além de por humanos.
//!
//! ## O que "agent-native" significa aqui
//!
//! Não é um cliente de API embutido no kernel. É um conjunto de decisões de
//! projeto que tornam o sistema legível e operável por máquina:
//!
//! - Um [canal estruturado](agent) JSON-RPC sobre a porta serial, ativo desde
//!   o primeiro milissegundo do boot.
//! - Um [registro de comandos](agent::registry) que descreve a si mesmo, de
//!   modo que o agente descubra a superfície do sistema em vez de adivinhá-la.
//! - [Logging estruturado](log): todo evento é um registro tipado num ring
//!   buffer consultável, não texto solto para parsear com regex.
//! - [Falhas contabilizadas](traps) e um **modo post-mortem**: uma exceção
//!   fatal não mata o canal do agente, que segue respondendo o que aconteceu.
//!
//! No ARM essa premissa deixa de ser conveniência e vira necessidade: a
//! máquina `virt` do QEMU tem uma única porta serial, então o canal do agente
//! é literalmente a *única* interface de depuração do sistema.
//!
//! ## Os dois atributos do topo
//!
//! `#![no_std]` desliga a biblioteca padrão. A `std` assume um sistema
//! operacional por baixo — ela quer threads, arquivos, sockets e um heap
//! prontos. Nós *somos* o sistema operacional, então nada disso existe ainda.
//! Ficamos com a `core`: a parte da std que não depende de SO.
//!
//! `#![no_main]` desliga o ponto de entrada normal do Rust. Um binário comum
//! começa na `main` da libc, que prepara argumentos e ambiente. Não há libc
//! aqui: quem nos chama é o iniciador deste projeto, ou — no ARM que sobe por
//! imagem crua — o próprio emulador, e cada caso é tratado no backend de
//! arquitetura correspondente.

#![no_std]
#![no_main]
// Handlers de interrupção do x86 precisam de uma convenção de chamada própria
// (o retorno é `iretq`, não `ret`, e todos os registradores são preservados).
// O `cfg_attr` mantém o atributo fora do build de ARM, onde a ABI não existe
// e declará-la geraria aviso.
#![cfg_attr(target_arch = "x86_64", feature(abi_x86_interrupt))]
// `cfg(overflow_checks)`: a resposta do próprio compilador sobre se esta
// compilação para ou dá a volta quando uma conta não cabe.
//
// É instável, e vale o gate por um motivo específico: as alternativas todas
// olham para o binário depois de pronto, e as duas que tentei se mostraram
// enganosas — a mensagem de pânico continua no ELF com a checagem desligada,
// e o símbolo `panic_const_add_overflow` aparece na compilação de teste por
// outro caminho do link. Perguntar ao `rustc` é exato; adivinhar pelo
// artefato não é.
//
// Só no modo de teste, porque é só lá que ele é usado: fora dele o atributo
// vira um `unused-features`, que este projeto trata como erro.
#![cfg_attr(feature = "modo-teste", feature(cfg_overflow_checks))]

// A `alloc` é a parte da biblioteca padrão que depende apenas de um alocador,
// e não de um sistema operacional. Com o heap no ar, ela nos dá `Box`, `Vec`,
// `String` e companhia — o vocabulário normal do Rust, que até aqui estava
// fora de alcance.
extern crate alloc;

mod agent;
mod aleatorio;
mod arch;
mod armazem;
mod atividade;
mod autorizacao;
mod aviso;
mod barra;
mod bloco;
mod boot_medido;
mod botao;
mod chaves;
mod configuracao;
mod configuracao_nova;
mod contencao;
mod contrapressao;
mod coordenacao;
mod copia;
mod dispositivos;
mod e1000;
mod energia;
mod enlace;
mod eventos;
mod fecho;
mod fios;
mod fluxo;
mod frames;
mod grafico;
mod heap;
mod hora;
mod identidade;
mod imagem;
mod interpretador;
mod irq;
mod log;
mod machine;
mod malha;
mod mensagens;
mod metricas;
mod mmio;
mod nativo;
mod nucleos;
mod nvme;
mod oleoduto;
#[cfg(feature = "modo-teste")]
mod ordem_das_travas;
mod paginacao;
mod pareamento;
mod particoes;
mod pci;
mod persistencia;
mod pessoas;
mod ponteiro;
mod pseudoterminal;
mod qemu;
#[cfg(feature = "quedas")]
mod quedas;
mod rastro;
mod rede;
mod registro_tcg;
mod relogio;
mod seguranca;
mod selo;
mod serial;
mod sessoes;
mod slots;
mod superficies;
mod tarefas;
mod teclado;
mod tela;
mod tempo;
mod temporizador;
#[cfg(feature = "modo-teste")]
mod testes;
mod tpm;
mod traps;
mod trava;
mod ui;
mod usb;
mod usuario;
mod vfs;
mod virtio;
mod volume;

use core::panic::PanicInfo;

/// A última fase **completa** do roteiro do README.
///
/// É o número que o banner, a primeira linha de log e `system.info` publicam.
/// Os três disseram "fase 0" durante cinco fases: estavam escritos à mão em
/// três lugares, e nada os ligava ao roteiro que dizia outra coisa. Agora há
/// um lugar só, e `cargo xtask invariantes` reprova se ele divergir da última
/// fase marcada como feita no README.
///
/// Completa, e não "em andamento": o trabalho às vezes adianta uma fase — a
/// pilha gráfica da fase 10 começou antes da 6 —, e um número que dissesse
/// "10" prometeria vários núcleos que o kernel não tem.
pub const FASE: &str = "12";

/// Para o boot quando falta uma base sobre a qual tudo o que vem depois se
/// apoia, e continua respondendo pelo caminho que não depende dela.
///
/// # Por que parar, e não seguir tolerando
///
/// Porque seguir não é tolerância: é adiar a morte e piorar o relato. Os dois
/// chamadores mediram isso.
///
/// Sem **heap**, o kernel atravessava mais vinte linhas de log e morria com
///
///     panicked at library/alloc/src/alloc.rs:673:9:
///     memory allocation of 8 bytes failed
///
/// — uma mensagem que aponta para o primeiro que tentou alocar, e não para a
/// causa, que passou muito antes e ficou para trás no log.
///
/// Sem **frames** é pior, porque a linha seguinte liga a MMU: a tabela de
/// tradução nasce sem mapear nada, a busca da próxima instrução aborta, e o
/// vetor que atenderia esse abort está igualmente desmapeado. Medido, com um
/// device tree ilegível: 21,3 milhões de prefetch aborts em vinte segundos,
/// sem um byte de saída e sem post-mortem.
///
/// # Por que o canal ainda funciona aqui
///
/// Porque [`agent::servir`] é o mesmo caminho direto do modo post-mortem: não
/// aloca, não depende do escalonador, e a serial já está aberta desde o
/// primeiro milissegundo do boot. Parar e continuar respondendo sobre o que
/// aconteceu é incomparavelmente mais útil que morrer adiante.
///
/// Está numa função só porque os dois desfechos precisam ser o mesmo. Duas
/// cópias divergiriam na primeira correção que só uma recebesse — e foi
/// exatamente assim que o caminho de frames ficou para trás do de heap.
//
// `canal_agente` só é consultado fora do modo de teste, onde o desfecho é o
// código de saída e não um canal aberto.
#[cfg_attr(feature = "modo-teste", allow(unused_variables))]
fn parar_sem_base(subsistema: &'static str, motivo: &str, canal_agente: bool) -> ! {
    log_error!(subsistema, "nao foi possivel inicializar: {}", motivo);
    log_error!(
        subsistema,
        "tudo daqui para baixo depende disto; o kernel para nesta linha"
    );

    // A suíte precisa das duas bases para existir, então em modo de teste o
    // desfecho é o código de falha que o CI entende — e não um canal aberto
    // que ninguém vai consultar.
    #[cfg(feature = "modo-teste")]
    qemu::encerrar(qemu::Resultado::Falha);

    #[cfg(not(feature = "modo-teste"))]
    if canal_agente {
        agent::servir()
    } else {
        arch::halt_forever()
    }
}

/// Registra no log a tela que existe, e desenha o indicador de vida.
///
/// Devolve se havia uma. Os dois chamadores precisam saber: o primeiro porque
/// no ARM por imagem crua ninguém procurou ainda, e o segundo porque é ele
/// quem reporta a ausência **depois** de ter procurado.
fn anunciar_tela() -> bool {
    let Some(t) = tela::tela_fisica() else {
        return false;
    };

    // A extensão vai junto com a geometria, e não é enfeite: é o único campo
    // desta linha que depende do `stride`, e é o que a sonda compara com o
    // que o iniciador relatou ter entregado. Geometria igual com extensão
    // diferente é um kernel que entendeu a tela de outro jeito.
    let (_, bytes) = t.faixa();
    log_info!(
        "video",
        "framebuffer {}x{} {} ({} bytes/pixel, {} KiB)",
        t.largura,
        t.altura,
        t.formato.como_str(),
        t.bytes_por_pixel,
        bytes / 1024
    );
    // O indicador de que há um kernel vivo desenhando. Vem logo depois do
    // log, e não antes, para que uma falha ao desenhar apareça depois de já
    // sabermos que a tela existe.
    tela::banner();
    true
}

/// O fluxo de boot comum às duas arquiteturas.
///
/// Quando chegamos aqui, o backend de arquitetura já fez o trabalho sujo: as
/// seriais estão abertas e [`machine`] está preenchido com o mapa de memória
/// e o vídeo. Daqui para baixo, nenhuma linha do kernel sabe em que
/// processador está rodando.
///
/// `canal_agente` diz se há um canal do agente disponível.
pub fn inicio_comum(canal_agente: bool) -> ! {
    banner();

    log_info!("boot", "Duke iniciado em {}, fase {}", arch::nome(), FASE);

    let cpu = arch::identificar_cpu();
    log_info!("cpu", "fabricante: {}", cpu.como_str());

    // Instalar exceções cedo é o que transforma qualquer falha posterior num
    // relatório em vez de num reboot silencioso. Tudo que vem depois desta
    // linha é depurável.
    arch::init_excecoes();
    // O primeiro núcleo é o que está rodando, e entra na tabela agora: os
    // outros só são procurados bem mais tarde, com o escalonador no ar.
    nucleos::registrar_o_primeiro(arch::hardware_deste_nucleo());

    // Com exceções instaladas, é seguro ligar as interrupções de hardware.
    // A partir daqui o kernel tem noção de tempo, e os registros de log
    // passam a carregar um carimbo de uptime de verdade.
    arch::init_interrupcoes();

    let mem = machine::estatisticas();
    log_info!(
        "mem",
        "{} regioes: {} MiB utilizaveis, {} MiB retidos pelo iniciador, {} MiB de espaco descrito",
        mem.regioes,
        mem.utilizavel / 1024 / 1024,
        mem.bootloader / 1024 / 1024,
        mem.descrito / 1024 / 1024
    );

    // Nunca deixamos um mapa truncado passar em silêncio: um agente não tem
    // como desconfiar de um número que parece plausível. As duas causas saem
    // em linhas separadas porque só uma delas custa memória — e a mensagem
    // única que existia antes atribuía as duas à falta de espaço.
    let sem_vaga = machine::regioes_sem_vaga();
    if sem_vaga > 0 {
        log_warn!(
            "mem",
            "{} regioes descartadas por falta de espaco na tabela",
            sem_vaga
        );
    }
    let degeneradas = machine::regioes_descartadas() - sem_vaga;
    if degeneradas > 0 {
        log_warn!(
            "mem",
            "{} regioes recusadas por nao descreverem faixa nenhuma",
            degeneradas
        );
    }

    // O alocador de frames precisa do mapa de memória já traduzido, e das
    // faixas que cada arquitetura sabe estarem ocupadas.
    //
    // Sem frames o boot não continua, e a razão é mais dura que a do heap: a
    // linha seguinte liga a MMU, e uma tabela de tradução que não mapeia nada
    // faz a busca da próxima instrução abortar — e o vetor que atenderia esse
    // abort também está desmapeado. Medido, com um device tree ilegível a
    // ponto de não sobrar região nenhuma: 21,3 milhões de prefetch aborts em
    // vinte segundos, sem um byte de saída e sem post-mortem. Um kernel que
    // para aqui, pelo caminho direto que não depende de MMU nem de heap,
    // ainda consegue dizer o que houve.
    if let Err(motivo) = frames::init() {
        parar_sem_base("frames", motivo, canal_agente);
    }

    // Com frames disponíveis, a paginação pode criar tabelas. No x86 isto
    // assume o controle do que o iniciador montou; no ARM, liga a MMU pela
    // primeira vez — lá ela chega desligada pelos dois caminhos de boot.
    arch::init_paginacao();

    // Com a paginação no ar, o heap pode mapear sua faixa. A partir daqui o
    // kernel pode alocar memória dinâmica.
    if let Err(motivo) = heap::init() {
        parar_sem_base("heap", motivo, canal_agente);
    }

    // A tela que chegou pronta na entrega, se chegou alguma. É o caso dos dois
    // boots por UEFI: quem deixa um modo configurado é o firmware, o iniciador
    // lê a geometria dele e a põe na entrega, e o kernel a adota sem
    // programar coisa nenhuma.
    //
    // Não há `else` aqui de propósito: no ARM que sobe por imagem crua
    // ninguém entrega nada, e dizer "nenhum framebuffer nesta plataforma"
    // agora seria uma conclusão tirada antes de procurar. Quem procura é
    // [`tela::bochs`], e ele precisa do barramento PCI enumerado — o que só
    // acontece bem mais abaixo.
    anunciar_tela();

    // Com a GDT carregada, o mecanismo de chamadas de sistema pode ser
    // ligado. Precisa vir antes de qualquer processo existir, e depois das
    // exceções: uma chamada atendida com metade da configuração no lugar
    // saltaria para um endereço indefinido.
    //
    // SAFETY: `init_excecoes` já carregou a GDT de onde saem os seletores.
    unsafe { arch::init_usuario() };

    // Com a paginação no ar, o timer provisório do boot pode dar lugar ao
    // definitivo. Antes do escalonador de propósito: é o timer que o
    // preempta, e trocá-lo com fios já rodando seria trocar o chão sob eles.
    arch::init_timer_definitivo();
    // A régua das medidas de custo: o contador da arquitetura contra o
    // relógio do kernel, desde aqui — ver `metricas`.
    metricas::iniciar();

    // Com heap e paginação no ar, o escalonador pode adotar o contexto atual
    // como primeiro fio de execução. A partir daqui o kernel é preemptável: o
    // timer pode tirar a CPU de quem estiver rodando.
    fios::init();

    // Com paginação e heap no ar, o barramento pode ser varrido: é a primeira
    // vez que o kernel pergunta ao hardware o que existe em vez de já saber.
    arch::init_pci();
    pci::init();

    // E com o barramento varrido, os dispositivos que ele revelou podem ser
    // ligados. A ordem não é escolha: um driver virtio precisa dos BARs já
    // atribuídos e do decodificador já ligado, que é o que a varredura faz.
    // Com o barramento enumerado, o adaptador de vídeo pode ser procurado e
    // programado. Só onde ninguém entregou uma tela pronta: trocar um
    // framebuffer que o firmware já configurou por outro não consertaria
    // nada, e custaria a tela durante a troca.
    if tela::tela_fisica().is_none() {
        tela::bochs::init();
        // E, por último, um adaptador que não varre memória nenhuma sozinho:
        // o `virtio-gpu`. É o que sobra em máquinas que não têm outro — uma VM
        // ARM de nuvem, ou a que o UTM monta num Mac —, e sem ele elas ficavam
        // sem tela. Por último porque um framebuffer linear, quando existe, é
        // melhor para o caminho de falha: ele aparece sem mandar nada a
        // ninguém.
        if tela::tela_fisica().is_none() {
            virtio::gpu::init();
        }
        if !anunciar_tela() {
            log_info!("video", "nenhum framebuffer nesta maquina");
        }
    }

    // A pilha gráfica, sobre a tela que as duas rotas acima tenham publicado.
    // Depois das duas, e não dentro de uma: pela UEFI a tela vem da entrega,
    // pelo `-kernel` ela vem do `bochs`, e a pilha não tem por que saber qual.
    grafico::iniciar();
    // E a barra superior, que é uma camada dele.
    barra::iniciar();

    virtio::blk::init();
    // O NVMe, depois: numa máquina com os dois, o disco do sistema é o
    // virtio — ver [`bloco`].
    nvme::init();
    // O TPM e o relógio de parede: a âncora e o tempo da persistência.
    tpm::init();
    relogio::init();
    // As placas de rede — a virtio e a Intel — e a da pilha.
    rede::placa::init();
    virtio::teclado::init();
    virtio::console::init();
    // A entropia, e o gerador que ela semeia. Antes das tarefas das portas,
    // que sorteiam uma chave efêmera a cada aperto de mão.
    virtio::entropia::init();
    aleatorio::init();
    // A pilha IP, sobre a placa e com a semente do gerador. O fio dela pede
    // o endereço ao DHCP enquanto o resto do boot segue.
    rede::pilha::iniciar();
    // O mouse de fábrica do x86. No ARM o ponteiro vem de um tablet virtio,
    // ligado junto com o teclado logo acima.
    if arch::iniciar_mouse() {
        log_info!("mouse", "mouse PS/2 pronto, na IRQ 12");
    }
    usb::xhci::init();

    // E o sistema de arquivos virtual, com o único sistema que existe por
    // enquanto: os programas embutidos no binário, servidos em `/bin`.
    //
    // Depois dos dispositivos de propósito. Hoje este sistema de arquivos não
    // depende de nenhum deles, mas o próximo depende — e montar o disco antes
    // de o disco existir é o tipo de ordem que funciona até deixar de
    // funcionar.
    match vfs::montar(
        "programas",
        vfs::DIRETORIO_DOS_PROGRAMAS,
        vfs::Origem::Imagem,
        alloc::boxed::Box::new(vfs::programas::Programas),
    ) {
        Ok(()) => log_info!(
            "vfs",
            "{} montado com os programas embutidos",
            vfs::DIRETORIO_DOS_PROGRAMAS
        ),
        Err(motivo) => log_error!("vfs", "nao foi possivel montar: {}", motivo.motivo()),
    }
    // E o armazém, a árvore gravável — vazio até a persistência repô-lo do
    // journal, mais abaixo. Ver [`armazem`].
    match armazem::montar() {
        Ok(()) => log_info!("vfs", "{} montado com o armazem", armazem::RAIZ),
        Err(motivo) => log_error!(
            "vfs",
            "nao foi possivel montar o armazem: {}",
            motivo.motivo()
        ),
    }

    // E a raiz, do disco. Vem depois de `/bin` de propósito: a regra da
    // montagem mais longa é o que faz `/bin/exemplo` continuar saindo dos
    // programas embutidos com a raiz montada por cima, e montar nesta ordem é
    // o que exercita essa regra em toda execução.
    let raiz_montada = match particoes::varrer() {
        Ok(tabela) => {
            // As janelas de escrita, antes de qualquer outra coisa usar o
            // disco: a partição de estado, para o journal, e a do armazém,
            // para o volume dele — e só elas, cada uma pelo nome, e sem se
            // cruzar. Ver [`bloco::fixar_janela_de_escrita`]. Sem a de
            // estado, o disco fica só de leitura, e a persistência diz que
            // não há onde gravar; sem a do armazém, o armazém fica
            // indisponível, e o estado não muda por isso.
            for (tipo, janela) in [
                (particoes::Tipo::Estado, bloco::Janela::Estado),
                (particoes::Tipo::Armazem, bloco::Janela::Armazem),
            ] {
                let Some(p) = tabela.primeira(tipo) else {
                    log_warn!(
                        "disco",
                        "sem particao {}: nada se grava nela",
                        tipo.como_str()
                    );
                    continue;
                };
                match bloco::fixar_janela_de_escrita(janela, p.primeiro, p.setores) {
                    Ok(()) => log_info!(
                        "disco",
                        "janela de escrita: setores {}..{} (particao {})",
                        p.primeiro,
                        p.primeiro + p.setores,
                        tipo.como_str()
                    ),
                    Err(motivo) => log_error!(
                        "disco",
                        "a janela da particao {} nao foi fixada: {}",
                        tipo.como_str(),
                        motivo
                    ),
                }
            }
            // As partições da atualização A/B, e a janela do controle de
            // boot — ver [`slots`].
            slots::anotar(&tabela);
            montar_a_raiz(&tabela);
            true
        }
        Err(motivo) => {
            log_warn!("vfs", "a tabela de particoes nao foi lida: {}", motivo);
            false
        }
    };
    // A configuração de confiança (R13-I4, C-1): `/etc/duke` lido inteiro,
    // o `C` calculado e estendido no PCR 8 — antes de qualquer leitor dela e
    // de qualquer selo, e fora do braço da tabela: sem raiz, mede-se a raiz
    // ilegível, e o evento é um por boot, sempre. Daqui em diante, nenhum
    // leitor lê o disco: eles leem esta instantânea. Ver [`configuracao`].
    //
    // A régua antes dela: o evento no PCR 8 é um comando ao TPM, e a espera
    // por ele vale o prazo de [`tpm`] em milissegundos só com a frequência
    // do contador conhecida — sem ela, o teto em voltas, curto demais para
    // um TPM que demora. Ainda com um núcleo só, como a medida pede (no x86,
    // contra o PIT). Ver [`hora::iniciar_a_regua`].
    hora::iniciar_a_regua();
    // A EK do TPM fixada pela área do selo, antes da medição: o `ev(C)` se
    // estende numa sessão salgada para a EK do nascimento da identidade, e
    // não para a que responder (R13-I4, o I1). Ver [`selo`].
    selo::fixar_a_ek_do_boot();
    configuracao::medir();
    // A imagem de onde o kernel veio, conferida com o registro de chaves
    // medido; e o pacote dela, por cima da raiz.
    if raiz_montada {
        slots::conferir_e_montar();
    }

    // A rede sem DHCP, se a imagem a escreve: o `/etc/duke/rede`, do disco
    // que acabou de montar — ver [`rede::configuracao`]. A pilha subiu
    // pedindo ao DHCP; sem o arquivo, segue pedindo.
    rede::configuracao::carregar();

    // Quem pode falar pelas portas: os registros, do disco que acabou de
    // montar, e a chave do Duke, se a imagem a traz.
    identidade::carregar();
    // E de onde veio o disco: a imagem de produção ou a da bancada — só
    // para dizer, no log e no `system.info`; ver [`imagem`].
    imagem::carregar();
    // E o registro de domínios de assinatura, do mesmo disco — ver
    // [`chaves`].
    chaves::carregar();
    // O relógio civil, com os tetos do registro de fontes de hora que veio
    // junto: a régua, já medida antes do PCR 8, e o RTC. Antes da política
    // e do journal — o tempo lógico de todo
    // registro da auditoria, daqui em diante, é o civil com o piso. Ver
    // [`hora`].
    hora::iniciar_civil();
    // E o que cada papel pode: a política, do mesmo disco. Sem ela, a de
    // emergência — ver [`autorizacao`].
    autorizacao::carregar();
    // E as pessoas que podem entrar pelo console — ver [`pessoas`].
    pessoas::carregar();
    // A identidade do Duke: a chave da imagem, ou a do selo no TPM, ou uma
    // nascida agora, numa instalação nova — ver [`selo`]. Antes do journal,
    // que deriva dela os segredos dele; depois do `policy.load`, que
    // continua o primeiro registro da auditoria de um boot.
    selo::estabelecer();
    // E o journal por cima dos três: o que mudou depois da imagem — as
    // lápides, os registros, a política em vigor —, conferido contra a
    // âncora do TPM. Antes das portas e do primeiro desafio: não há janela
    // em que uma credencial revogada da imagem esteja ativa.
    persistencia::abrir();
    // O fecho do PCR 8 (R13-BOOT, I3): a última abertura do boot — as
    // sementes — ficou para trás, aberta ou não, e nenhuma política medida
    // se satisfaz mais até o próximo reset do TPM. Com qualquer desfecho da
    // abertura, a recusa inclusive, e antes da reconciliação, dos serviços,
    // dos programas, das portas e dos canais. O que roda antes dele está em
    // `docs/DECISOES.md` (R13-BOOT, I3). Na bancada, a falha logo antes
    // dele, para ver o pânico e a falha fatal fecharem — ver `quedas`.
    #[cfg(feature = "quedas")]
    quedas::antes_do_fecho();
    fecho::fechar();
    // E só depois dele, o registro de eventos do firmware conferido contra
    // os PCR — informação, que não decide nada. Ver [`registro_tcg`].
    registro_tcg::conferir();
    // A atualização A/B, com o journal aberto: a imagem que bootou contra o
    // estado dele — o piso, a ativa, a candidata — e o controle de boot.
    // Antes de qualquer serviço: um boot recusado não decide nada, e um que
    // precisa voltar para o slot bom reinicia aqui.
    slots::reconciliar();
    // O fio que para a máquina, parado até um `system.reboot` ou um
    // `system.poweroff` o acordar: nasce aqui, com a tabela de fios vazia,
    // e não a cada pedido — com a tabela cheia, o pedido já no journal não
    // teria quem o fizesse. Antes do botão, que pede o desligamento. Ver
    // `energia`.
    energia::iniciar();
    // O botão de energia, com o journal aberto e a reconciliação feita: o
    // evento do hardware ligado — o aperto de antes, o que ligou a máquina
    // inclusive, é limpo e não pede nada — e o fio que pede o desligamento
    // ao gate, como o sistema. Na suíte, só o hardware: cada caso faz as
    // rodadas dele. Ver `botao`.
    botao::iniciar();
    // O tecido de segurança, com a auditoria que o journal repôs como
    // história: ele lê pelo gate, com o papel do serviço `nsf` — ver
    // `docs/SEGURANCA.md`. Na suíte, cada caso faz as voltas dele.
    #[cfg(not(feature = "modo-teste"))]
    seguranca::iniciar();
    // O serviço de hora, com a rede no ar: o fio `hora`, que pede às fontes
    // do registro pelo gate, com o papel do serviço — ver `hora::servico`.
    // Na suíte, cada caso faz as rodadas dele.
    #[cfg(not(feature = "modo-teste"))]
    hora::servico::iniciar();

    // Os demais núcleos, com o boot inteiro feito. Ligá-los antes daria a
    // eles fios para rodar no meio da inicialização dos dispositivos, que foi
    // escrita — e medida — para um núcleo só. Daqui em diante tudo o que roda
    // foi escrito para concorrer: os fios do kernel, os processos, o canal.
    if let Err(motivo) = arch::preparar_o_primeiro_nucleo() {
        log_error!(
            "smp",
            "o primeiro nucleo ficou na pilha de excecao do boot: {}",
            motivo
        );
    }
    nucleos::ligar_os_demais();

    // A versão nova que bootou numa tentativa se confirma aqui, com o boot
    // inteiro de pé — o journal, os serviços, os núcleos —, e antes dos
    // programas e dos canais: é o ponto sem volta da atualização. Um pânico
    // antes daqui reinicia, e o iniciador conta a tentativa.
    slots::confirmar_se_pendente();

    // O servidor de janelas e o Terminal, agora que o disco onde eles moram
    // está montado. Na suíte, é o caso de cada um que o lança. Depois deles,
    // o kernel não lança mais nada por conta própria: o que se lança daqui
    // em diante é de um comando decidido — o `user.run` —, e o que nasce de
    // um processo nasce pelo `fork` dele, pelo gate (ver
    // `autorizacao::reconfirmar_o_lancamento`). O trinco, logo depois dos
    // dois, e pelo caminho do pacote, que nada no bloco sombreia: o `xtask`
    // confere as três chamadas seguidas, nesta forma.
    #[cfg(not(feature = "modo-teste"))]
    {
        usuario::lancar_o_servidor_de_janelas();
        usuario::lancar_o_terminal();
        crate::autorizacao::fechar_os_lancamentos_do_kernel();
    }

    // Com heap e interrupções no ar, a serial do agente pode deixar de ser
    // consultada em laço e passar a avisar quando chega um byte. É o que
    // transforma o canal numa tarefa que dorme de verdade.
    if canal_agente {
        arch::init_interrupcao_serial();
    }

    // O rastro da tecla: cada contador que os relatórios retêm durante uma
    // linha secreta é lido uma vez aqui, antes de o primeiro console abrir —
    // a tarefa do console, ou a suíte —, e "o valor de antes da linha"
    // existe para todos: ninguém o fixa na hora que escolhe, dentro dela.
    // Ver `rastro` (a DT-1, a 3(c)).
    agent::commands::semear_o_rastro();

    // Em modo de teste o kernel não atende ninguém: roda a suíte, imprime o
    // relatório e encerra o emulador com um código que o CI interpreta.
    #[cfg(feature = "modo-teste")]
    testes::executar_todos();

    #[cfg(not(feature = "modo-teste"))]
    if canal_agente {
        log_info!("agent", "canal do agente disponivel");
        // A partir daqui o kernel é dirigido pelo escalonador cooperativo, e
        // o canal do agente é apenas uma das tarefas que ele roda. Esta
        // chamada nunca retorna: é o laço principal do sistema.
        let mut executor = tarefas::executor::Executor::novo();
        executor.lancar(tarefas::Tarefa::nova(
            "agent",
            agent::atender(agent::sessao::Canal::Serial),
        ));
        // Uma tarefa por porta de agente, se o console virtio está de pé:
        // cada agente é atendido na sua, e um não espera o outro.
        if virtio::console::presente() {
            const NOMES: [&str; virtio::console::PORTAS as usize] =
                ["agente 1", "agente 2", "agente 3", "agente 4"];
            for (i, nome) in NOMES.iter().enumerate() {
                let canal = agent::sessao::Canal::Porta(i as u8 + 1);
                executor.lancar(tarefas::Tarefa::nova(nome, agent::atender(canal)));
            }
        }
        // E uma por vaga do canal por TCP, se a pilha IP está no ar: as
        // mesmas sessões cifradas, pela rede — ver `rede::canal`.
        if rede::pilha::resumo().is_some() {
            const NOMES: [&str; rede::canal::VAGAS as usize] = [
                "agente tcp 1",
                "agente tcp 2",
                "agente tcp 3",
                "agente tcp 4",
            ];
            for (i, nome) in NOMES.iter().enumerate() {
                let canal = agent::sessao::Canal::Tcp(i as u8 + 1);
                executor.lancar(tarefas::Tarefa::nova(nome, agent::atender(canal)));
            }
            log_info!(
                "agent",
                "canal do agente por TCP na porta {}",
                rede::canal::PORTA
            );
            // E uma por vaga do enlace entre dispositivos, na porta dele: o
            // firewall só deixa o SYN entrar com uma relação — ver
            // `enlace` —, e o serviço que leva os pedidos daqui ao par.
            const DO_ENLACE: [&str; rede::canal::VAGAS_DO_ENLACE as usize] =
                ["enlace 1", "enlace 2", "enlace 3", "enlace 4"];
            for (i, nome) in DO_ENLACE.iter().enumerate() {
                let v = rede::canal::VAGAS + 1 + i as u8;
                executor.lancar(tarefas::Tarefa::nova(nome, enlace::atender(v)));
            }
            enlace::iniciar();
        }
        executor.lancar(tarefas::Tarefa::nova("pulso", pulso()));
        // Os pedidos dos programas ao registro — ver `nativo`.
        executor.lancar(tarefas::Tarefa::nova("programas", nativo::servir()));
        // E o interpretador, que atende quem estiver na frente da máquina.
        executor.lancar(tarefas::Tarefa::nova("console", interpretador::atender()));
        // E o relógio da barra superior, que se redesenha a cada segundo.
        executor.lancar(tarefas::Tarefa::nova("barra", barra::relogio()));
        executor.rodar()
    } else {
        log_error!("agent", "nenhuma porta serial para o canal do agente");
        arch::halt_forever()
    }
}

/// Batimento periódico: registra que o sistema está vivo.
///
/// Existe por duas razões. A prática: um agente lendo `log.tail` consegue
/// distinguir "o kernel travou" de "o kernel está ocioso" sem precisar fazer
/// uma pergunta. E a didática: é a segunda tarefa do executor, o que torna a
/// concorrência visível — enquanto ela dorme um minuto inteiro, o canal do
/// agente segue atendendo normalmente, no mesmo núcleo e na mesma pilha.
///
/// O intervalo é longo de propósito. O ring buffer de log tem tamanho fixo, e
/// um batimento frequente empurraria para fora dele justamente os registros
/// do boot, que são os mais úteis.
#[cfg(not(feature = "modo-teste"))]
async fn pulso() {
    const INTERVALO_MS: u64 = 60_000;

    loop {
        tarefas::relogio::por_ms(INTERVALO_MS).await;
        log_debug!("pulso", "vivo ha {} ms", tempo::uptime_ms());
    }
}

/// Cabeçalho no console humano.
///
/// Sai na tela nas duas arquiteturas, e também na COM1 no x86. No ARM não há
/// serial de console — a única é do canal do agente —, e quem lê pelo
/// hospedeiro tem a mesma informação nos registros de log, por `log.tail`.
fn banner() {
    serial_println!();
    serial_println!("=============================================");
    serial_println!(
        "  Duke :: agent-native :: {} :: fase {}",
        arch::nome(),
        FASE
    );
    serial_println!("=============================================");
}

/// Chamado pelo compilador quando qualquer código do kernel entra em pânico.
///
/// Num programa comum o pânico desenrola a stack e mata a thread. Aqui não há
/// para onde voltar: um pânico no kernel é terminal. O melhor que podemos
/// fazer é registrar o máximo de contexto possível — essa mensagem costuma
/// ser a única evidência disponível de por que a máquina morreu.
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // As interrupções deste núcleo, antes de tudo, e para sempre: o pânico
    // roda mascarado até reiniciar ou parar, como a falha fatal, que entra
    // por um portão de exceção, já mascarada.
    //
    // Um pânico de fio chegava aqui com elas ligadas, e cada
    // `serial_println!` só as mascara por dentro. Entre uma linha do relato
    // e a seguinte, o tique entrava — no núcleo dos dispositivos, ele toma a
    // trava dos dormentes, e, para acordar um fio vencido, a do escalonador
    // —, e um núcleo que a NMI de parada pegou no meio da seção crítica de
    // uma delas a deixa presa para sempre. O relato parava na primeira
    // linha, e a tentativa da atualização não reiniciava: o travamento da
    // CI 492, que a bancada da atualização reproduz de propósito com um
    // núcleo parado segurando a trava dos dormentes (ver
    // `docs/PERSISTENCIA.md`, *O pânico que parava na primeira linha*).
    //
    // Nada no relato depende de interrupção: a serial é por varredura, e a
    // tela, num pânico do núcleo dos dispositivos, se desenha ali mesmo — o
    // de outro núcleo fica na serial, porque só o dos dispositivos apresenta
    // a tela. No ARM, a parada dos outros é uma SGI, que um núcleo mascarado
    // não ouve — ele fica sem resposta, em `nucleos::parada_do_fim`, como na
    // falha fatal.
    arch::mascarar_as_interrupcoes();

    // Destravar antes de escrever, exatamente como [`traps::fatal`] faz — e
    // pela mesma razão, que este handler documentava e não aplicava por
    // inteiro.
    //
    // Evitar o `log` cobria uma das duas travas do caminho de saída. A outra
    // é a da própria serial, e um pânico que tenha acontecido com ela na mão
    // — formatando um argumento, por exemplo, que é trabalho feito *dentro*
    // do bloqueio — giraria para sempre em `serial_println!`. O sintoma seria
    // o pior possível: um kernel travado sem uma linha de explicação, que é o
    // oposto do que um handler de pânico existe para dar.
    //
    // Antes de destravar qualquer coisa, parar os outros núcleos — ver
    // `nucleos::reivindicar_o_fim`. Um núcleo que também entre em pânico
    // agora para aqui dentro, sem escrever por cima deste.
    nucleos::reivindicar_o_fim();

    // SAFETY: o kernel já está em falha irrecuperável, os outros núcleos
    // foram parados, e a alternativa é o deadlock.
    unsafe { serial::destravar() };

    // E para o escalonador, também como no caminho de falha fatal: sem isto o
    // timer continuaria trocando de fio enquanto a mensagem é impressa, e os
    // outros fios rodariam por cima de um estado que já se sabe ruim.
    fios::congelar();

    // Escrevemos direto na serial, sem passar pelo `log`: o caminho de log
    // pega o lock do ring buffer, e se o pânico veio de dentro de uma seção
    // que já o segurava, tentaríamos um lock não reentrante e travaríamos.
    serial_println!();
    serial_println!("!!! PANICO NO KERNEL !!!");
    serial_println!("{}", info);

    // O fecho do PCR 8, se o boot ainda não o fez — antes de parar, de
    // reiniciar ou de encerrar o emulador: um pânico antes do fecho não
    // deixa o TPM abrível até alguém reiniciar a máquina. Depois do relato,
    // que é a evidência; com as travas do caminho do TPM soltas, como na
    // falha fatal, e sem o log. Ver `fecho::no_fim`.
    //
    // A entropia entra com o gerador: a cada tantos pedidos, ele se
    // realimenta do virtio-rng (`aleatorio::preencher`), e um núcleo parado
    // com a trava dela na mão — ou este, num pânico de dentro dela — deixaria
    // o fecho girando ali para sempre, sem reiniciar a tentativa. A falha
    // fatal já a destrava.
    //
    // SAFETY: como acima: o kernel já está em falha irrecuperável e os
    // outros núcleos foram parados.
    unsafe {
        tpm::destravar();
        persistencia::destravar();
        virtio::entropia::destravar();
        aleatorio::destravar();
        fecho::destravar();
    }
    match fecho::no_fim(fecho::Via::Panico) {
        Some(Ok(texto)) => serial_println!("fecho: {}", texto),
        Some(Err(motivo)) => serial_println!("fecho: o fecho falhou: {}", motivo),
        None => {}
    }

    // Na suíte de testes, parar a CPU seria o pior desfecho possível: o
    // emulador ficaria rodando para sempre e o CI penduraria até estourar o
    // tempo do job, sem dizer o que houve. Encerramos com código de falha, que
    // é o que transforma um pânico em "teste falhou" em vez de "trabalho
    // travado".
    #[cfg(feature = "modo-teste")]
    qemu::encerrar(qemu::Resultado::Falha);

    // Numa tentativa da atualização A/B, a máquina reinicia em vez de
    // parar: o iniciador já contou esta tentativa, e o boot seguinte tenta
    // de novo ou volta para a versão velha. Parar deixaria a máquina sem
    // ninguém até alguém desligá-la.
    #[cfg(not(feature = "modo-teste"))]
    if slots::em_tentativa() {
        serial_println!("tentativa da versao nova: reiniciando");
        // O reinício do x86 acha o registrador de reinício pela ACPI, que
        // traduz endereços pela tabela de páginas, com a trava dela: um
        // núcleo parado com ela na mão — ou este, se o pânico veio de
        // dentro dela — a deixaria presa, e a tentativa pararia aqui, depois
        // do relato inteiro. A falha fatal a destrava pelo mesmo motivo. A
        // bancada da atualização o mostra: o pânico na tentativa com um
        // núcleo parado segurando a trava da paginação.
        //
        // SAFETY: como na falha fatal: este núcleo não volta para soltar uma
        // guarda que tivesse, e os outros estão parados ou sem resposta. No
        // x86, o reinício só lê a tabela de páginas — um registrador de
        // reinício na memória, que ele mapearia, a FADT do QEMU não usa: o
        // dela é uma porta (ver `docs/PERSISTENCIA.md`, *O que fica* da CI
        // 492) —; no ARM, ele é pela PSCI, e nada mais toma a trava.
        unsafe { arch::destravar_paginacao() };
        arch::reiniciar_a_maquina()
    }

    #[cfg(not(feature = "modo-teste"))]
    arch::halt_forever()
}

/// Monta a raiz, em Btrfs, da partição de dados do disco.
fn montar_a_raiz(tabela: &particoes::Tabela) {
    match tabela.primeira(particoes::Tipo::Dados) {
        Some(particao) => match vfs::btrfs::Sistema::abrir(particao.primeiro) {
            Ok(sistema) => match vfs::montar(
                "btrfs",
                "/",
                vfs::Origem::Imagem,
                alloc::boxed::Box::new(sistema),
            ) {
                Ok(()) => log_info!("vfs", "/ montado do disco, em btrfs"),
                Err(motivo) => {
                    log_error!("vfs", "a raiz nao montou: {}", motivo.motivo())
                }
            },
            Err(motivo) => log_warn!("vfs", "o btrfs do disco nao abriu: {}", motivo),
        },
        None => log_info!("vfs", "nao ha particao de dados para montar em /"),
    }
}
