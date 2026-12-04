//! As tabelas e os protocolos da UEFI, declarados à mão.
//!
//! # Por que à mão, e não por um crate
//!
//! Porque o ponto desta peça é **não** depender de um bootloader de
//! terceiros, e trocar o `bootloader` por um `uefi` seria trocar uma
//! dependência por outra no lugar exato onde este projeto quer saber o que
//! está acontecendo.
//!
//! O que está aqui é a categoria que este projeto já escreve à mão em todo
//! lugar: **protocolo e estrutura**. Não há aritmética de bits a acertar, não
//! há palavra de configuração a montar — há um layout de struct C descrito
//! num documento público, e declará-lo em Rust é transcrição, não invenção.
//!
//! # Como um erro de transcrição aparece
//!
//! É a pergunta que importa, porque um campo no deslocamento errado não dá
//! erro de compilação. Três coisas o denunciam, e as três são conferidas em
//! [`crate::relatorio`] antes de qualquer ponteiro ser chamado:
//!
//! 1. **A assinatura.** Cada uma das três tabelas carrega uma constante de
//!    oito bytes no começo. Ler a do meio errado dá lixo.
//! 2. **O CRC-32 do cabeçalho.** O firmware o calculou sobre os bytes da
//!    tabela; nós o recalculamos. Ele confere o tamanho e o conteúdo do
//!    cabeçalho contra o que o firmware escreveu.
//! 3. **A revisão.** Um número com maior e menor, que tem de fazer sentido
//!    como versão da UEFI — 2.x, e não 0x4141.
//!
//! As três juntas não provam que o campo número trinta está certo. O que
//! prova isso é chamá-lo e ver o que volta, e é por isso que o relatório
//! imprime o resultado de cada chamada em vez de só dizer que ela retornou.

use core::ffi::c_void;

/// O tipo de retorno de toda função da UEFI.
///
/// Zero é sucesso. O bit mais alto ligado marca erro — é assim que a UEFI
/// distingue erro de aviso sem um segundo canal, e é a mesma ideia do
/// negativo nas chamadas de sistema do Duke.
pub type Status = usize;

pub const SUCESSO: Status = 0;

/// O bit que marca um `Status` como erro.
pub const BIT_DE_ERRO: Status = 1 << (usize::BITS - 1);

/// Se um `Status` é erro.
pub fn deu_errado(status: Status) -> bool {
    status & BIT_DE_ERRO != 0
}

/// O erro "o buffer que você deu é pequeno demais".
///
/// Não é uma falha: é como a UEFI responde a pergunta "de que tamanho
/// precisa?", devolvendo o tamanho junto. Quem chama `GetMemoryMap` o recebe
/// na primeira tentativa por construção.
pub const BUFFER_PEQUENO: Status = BIT_DE_ERRO | 5;

pub type Handle = *mut c_void;

/// Um identificador de protocolo.
///
/// O formato é o de um GUID da Microsoft: os três primeiros campos em
/// little-endian, os oito bytes finais na ordem em que aparecem escritos. É
/// por isso que `9042a9de-23dc-4a38-96fb-7aded080516a` vira
/// `(0x9042a9de, 0x23dc, 0x4a38, [0x96, 0xfb, ...])` e não uma sequência de
/// dezesseis bytes.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub a: u32,
    pub b: u16,
    pub c: u16,
    pub d: [u8; 8],
}

/// O cabeçalho comum das três tabelas da UEFI.
#[repr(C)]
pub struct Cabecalho {
    pub assinatura: u64,
    pub revisao: u32,
    pub tamanho: u32,
    pub crc32: u32,
    pub reservado: u32,
}

/// `IBI SYST`, em little-endian.
pub const ASSINATURA_DO_SISTEMA: u64 = 0x5453_5953_2049_4249;
/// `BOOTSERV`.
pub const ASSINATURA_DOS_SERVICOS_DE_BOOT: u64 = 0x5652_4553_544f_4f42;
/// `RUNTSERV`.
pub const ASSINATURA_DOS_SERVICOS_DE_EXECUCAO: u64 = 0x5652_4553_544e_5552;

/// A tabela que o firmware entrega no segundo argumento de `efi_main`.
///
/// É a raiz de tudo: dela saem os dois conjuntos de serviços e o console.
#[repr(C)]
pub struct Sistema {
    pub cabecalho: Cabecalho,
    /// O nome do firmware, em UTF-16 terminado em zero.
    pub fabricante: *const u16,
    pub revisao_do_firmware: u32,
    _entrada_do_console: Handle,
    _entrada: *mut c_void,
    _saida_do_console: Handle,
    pub saida: *mut SaidaDeTexto,
    _erro_do_console: Handle,
    _erro: *mut c_void,
    pub execucao: *mut ServicosDeExecucao,
    pub boot: *mut ServicosDeBoot,
    pub quantas_configuracoes: usize,
    pub configuracoes: *const Configuracao,
}

/// Uma entrada da tabela de configuração: um GUID e o que ele identifica.
///
/// É por onde o firmware publica o que não cabe na tabela do sistema — a
/// ACPI, o SMBIOS, e no ARM o device tree. A tabela é um vetor simples, e
/// achar alguma coisa nela é percorrê-lo comparando GUIDs.
#[repr(C)]
pub struct Configuracao {
    pub guid: Guid,
    pub em: *const c_void,
}

/// `EFI_ACPI_20_TABLE_GUID`: a RSDP da ACPI 2.0 ou posterior.
///
/// É a que traz o ponteiro de 64 bits para a XSDT. Toda máquina UEFI de
/// x86 publica esta; a da ACPI 1.0, logo abaixo, fica como reserva.
pub const GUID_DA_ACPI_2: Guid = Guid {
    a: 0x8868_e871,
    b: 0xe4f1,
    c: 0x11d3,
    d: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};

/// `ACPI_TABLE_GUID`: a RSDP da ACPI 1.0, só com a RSDT de 32 bits.
pub const GUID_DA_ACPI_1: Guid = Guid {
    a: 0xeb9d_2d30,
    b: 0x2d88,
    c: 0x11d3,
    d: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
};

/// O que uma RSDP traz nos oito primeiros bytes: `"RSD PTR "`.
pub const ASSINATURA_DA_RSDP: [u8; 8] = *b"RSD PTR ";

/// `EFI_DTB_TABLE_GUID`: o device tree que a placa descreve.
///
/// Só existe em máquinas que têm um — na `virt` do QEMU tem, num PC não. A
/// ausência não é erro: é a resposta.
pub const GUID_DO_DEVICE_TREE: Guid = Guid {
    a: 0xb1b6_21d5,
    b: 0xf19c,
    c: 0x41a5,
    d: [0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0],
};

/// A magia de um device tree achatado, nos quatro primeiros bytes.
///
/// Big-endian, como todo o formato: ele nasceu no PowerPC. Conferi-la é o
/// que separa "o firmware publicou um device tree" de "o firmware publicou
/// um ponteiro com o GUID certo" — e a diferença aparece como um kernel que
/// não acha memória nenhuma.
pub const MAGICA_DO_DEVICE_TREE: u32 = 0xd00d_feed;

/// O console de texto do firmware.
///
/// Só o suficiente para escrever: o resto do protocolo — cores, cursor, modos
/// — não tem uso aqui, e declarar campos que ninguém chama seria descrever
/// capacidade que este programa não tem.
#[repr(C)]
pub struct SaidaDeTexto {
    _reiniciar: *const c_void,
    pub escrever: unsafe extern "efiapi" fn(*mut SaidaDeTexto, *const u16) -> Status,
    _resto: [*const c_void; 8],
}

/// Os serviços que só existem antes de o kernel assumir a máquina.
///
/// **Todos** os ponteiros de função estão declarados, inclusive os que este
/// programa nunca chama. É o que mantém os deslocamentos honestos: pular os
/// que não interessam exigiria contar bytes à mão, e um erro de contagem
/// chamaria a função errada — que numa tabela de funções com assinaturas
/// diferentes é um salto para o lugar errado, não um erro de tipo.
#[repr(C)]
pub struct ServicosDeBoot {
    pub cabecalho: Cabecalho,

    // Prioridade de tarefa.
    _elevar_tpl: *const c_void,
    _restaurar_tpl: *const c_void,

    // Memória.
    pub alocar_paginas: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    pub liberar_paginas: unsafe extern "efiapi" fn(u64, usize) -> Status,
    pub mapa_de_memoria:
        unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    pub alocar_pool: unsafe extern "efiapi" fn(u32, usize, *mut *mut u8) -> Status,
    pub liberar_pool: unsafe extern "efiapi" fn(*mut u8) -> Status,

    // Eventos e temporizadores.
    _criar_evento: *const c_void,
    _programar_temporizador: *const c_void,
    _esperar_evento: *const c_void,
    _sinalizar_evento: *const c_void,
    _fechar_evento: *const c_void,
    _conferir_evento: *const c_void,

    // Protocolos.
    _instalar_protocolo: *const c_void,
    _reinstalar_protocolo: *const c_void,
    _desinstalar_protocolo: *const c_void,
    pub protocolo_do_handle:
        unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    _reservado: *const c_void,
    _registrar_notificacao: *const c_void,
    _localizar_handle: *const c_void,
    /// `LocateDevicePath`: o dispositivo mais fundo de um caminho que tem o
    /// protocolo pedido. É por ele que o iniciador sobe da partição de onde
    /// veio até o disco inteiro.
    pub localizar_caminho:
        unsafe extern "efiapi" fn(*const Guid, *mut *const NoDoCaminho, *mut Handle) -> Status,
    _instalar_configuracao: *const c_void,

    // Imagens.
    _carregar_imagem: *const c_void,
    _iniciar_imagem: *const c_void,
    _sair: *const c_void,
    _descarregar_imagem: *const c_void,
    pub sair_dos_servicos_de_boot: unsafe extern "efiapi" fn(Handle, usize) -> Status,

    // Diversos.
    _contador_monotonico: *const c_void,
    _esperar: *const c_void,
    _cao_de_guarda: *const c_void,

    // Drivers.
    _conectar_controlador: *const c_void,
    _desconectar_controlador: *const c_void,

    // Abrir e fechar protocolo.
    _abrir_protocolo: *const c_void,
    _fechar_protocolo: *const c_void,
    _informacao_de_protocolo: *const c_void,

    // Biblioteca.
    _protocolos_por_handle: *const c_void,
    _localizar_handles: *const c_void,
    pub localizar_protocolo:
        unsafe extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
    _instalar_varios: *const c_void,
    _desinstalar_varios: *const c_void,

    // CRC-32.
    pub calcular_crc32: unsafe extern "efiapi" fn(*const u8, usize, *mut u32) -> Status,

    // Mais diversos.
    _copiar_memoria: *const c_void,
    _preencher_memoria: *const c_void,
    _criar_evento_ex: *const c_void,
}

/// Os serviços que continuam existindo depois que o kernel assume.
///
/// Deste conjunto só interessa desligar a máquina: é como o iniciador
/// encerra uma execução de diagnóstico sem deixar o emulador pendurado.
#[repr(C)]
pub struct ServicosDeExecucao {
    pub cabecalho: Cabecalho,
    _hora: *const c_void,
    _definir_hora: *const c_void,
    _hora_de_despertar: *const c_void,
    _definir_despertar: *const c_void,
    _mapa_virtual: *const c_void,
    _converter_ponteiro: *const c_void,
    _variavel: *const c_void,
    _proxima_variavel: *const c_void,
    _definir_variavel: *const c_void,
    _contador_alto: *const c_void,
    pub reiniciar: unsafe extern "efiapi" fn(u32, Status, usize, *const c_void) -> !,
}

/// O que `ResetSystem` faz: desligar.
pub const DESLIGAR: u32 = 2;

/// Um descritor do mapa de memória.
///
/// O mapa é um vetor destes — mas **não** com este passo. A UEFI devolve o
/// tamanho de cada descritor junto com o mapa, e ele pode ser maior que esta
/// struct: o firmware tem direito de acrescentar campos no fim.
///
/// **Não é hipótese.** O EDK II que roda aqui declara descritores de 48
/// bytes, e esta struct tem 40. Percorrer de `size_of` em `size_of` sairia do
/// compasso no segundo descritor e leria o mapa inteiro deslocado — com
/// números plausíveis, porque os campos vizinhos também são endereços e
/// contagens.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Descritor {
    pub tipo: u32,
    _preenchimento: u32,
    pub fisico: u64,
    pub virtual_: u64,
    pub paginas: u64,
    pub atributos: u64,
}

/// Os tipos de memória que interessam a quem vai assumir a máquina.
pub mod memoria {
    /// Memória livre, que o kernel pode usar para o que quiser.
    pub const CONVENCIONAL: u32 = 7;
    /// Código e dados do próprio iniciador.
    pub const CODIGO_DO_CARREGADOR: u32 = 1;
    pub const DADOS_DO_CARREGADOR: u32 = 2;
    /// Do firmware, e livre depois de `ExitBootServices`.
    pub const CODIGO_DE_BOOT: u32 = 3;
    pub const DADOS_DE_BOOT: u32 = 4;

    /// Os que **não** são RAM: blocos de dispositivo e espaço que o firmware
    /// reservou para hardware. O mapa da memória física não os cobre.
    pub const RESERVADA: u32 = 0;
    pub const MAPEADA_EM_MEMORIA: u32 = 11;
    pub const PORTA_MAPEADA: u32 = 12;
}

/// O tamanho de uma página da UEFI. Sempre 4 KiB, em toda arquitetura.
pub const PAGINA: u64 = 4096;

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
pub const GUID_DO_VIDEO: Guid = Guid {
    a: 0x9042_a9de,
    b: 0x23dc,
    c: 0x4a38,
    d: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};

#[repr(C)]
pub struct Video {
    _consultar_modo: *const c_void,
    _definir_modo: *const c_void,
    _transferir: *const c_void,
    pub modo: *const ModoDeVideo,
}

#[repr(C)]
pub struct ModoDeVideo {
    pub quantos_modos: u32,
    pub modo_atual: u32,
    pub informacao: *const InformacaoDeVideo,
    pub tamanho_da_informacao: usize,
    pub buffer: u64,
    pub tamanho_do_buffer: usize,
}

#[repr(C)]
pub struct InformacaoDeVideo {
    pub versao: u32,
    pub largura: u32,
    pub altura: u32,
    pub formato: u32,
    pub mascaras: [u32; 4],
    pub pixels_por_linha: u32,
}

/// Os formatos de pixel que a UEFI descreve.
pub mod formato {
    /// Vermelho, verde, azul, reservado — um byte cada.
    pub const RGB: u32 = 0;
    /// Azul, verde, vermelho, reservado.
    pub const BGR: u32 = 1;
    /// Descrito por máscaras de bits, que este iniciador não interpreta.
    pub const MASCARAS: u32 = 2;
    /// Sem buffer alcançável: só a operação de transferência.
    pub const SO_TRANSFERENCIA: u32 = 3;
}

// ---------------------------------------------------------------------------
// Os protocolos que levam ao arquivo do kernel
// ---------------------------------------------------------------------------
//
// A corrente tem três elos, e nenhum deles é evitável: o firmware não diz
// "aqui está o disco de onde você veio". Ele diz qual **imagem** está
// rodando; a imagem sabe de qual **dispositivo** foi carregada; e o
// dispositivo, se for um volume, oferece um **sistema de arquivos**.
//
// Seguir a corrente é o que faz o iniciador achar o kernel no disco de onde
// ele mesmo veio, e não num disco qualquer que tenha uma ESP. Numa máquina
// com dois discos bootáveis, a diferença entre as duas coisas é o kernel de
// outra instalação.

/// `EFI_LOADED_IMAGE_PROTOCOL`.
pub const GUID_DA_IMAGEM: Guid = Guid {
    a: 0x5b1b_31a1,
    b: 0x9562,
    c: 0x11d2,
    d: [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

/// O que o firmware sabe sobre a aplicação que está rodando.
#[repr(C)]
pub struct ImagemCarregada {
    pub revisao: u32,
    _pai: Handle,
    _sistema: *const c_void,
    /// O dispositivo de onde esta imagem foi carregada.
    pub dispositivo: Handle,
    _caminho: *const c_void,
    _reservado: *const c_void,
    _tamanho_das_opcoes: u32,
    _opcoes: *const c_void,
    /// Onde o firmware pôs esta imagem, e quanto ela ocupa.
    pub base: *const c_void,
    pub tamanho: u64,
    _tipo_de_codigo: u32,
    _tipo_de_dados: u32,
    _descarregar: *const c_void,
}

/// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`.
pub const GUID_DO_SISTEMA_DE_ARQUIVOS: Guid = Guid {
    // `964e5b22`, e não `0964e5b2`. O primeiro campo de um GUID tem oito
    // dígitos hexadecimais, e escrevê-lo com um zero na frente desloca todos
    // eles — o valor continua sendo um `u32` plausível, e o firmware responde
    // "protocolo nao suportado" sobre um handle que suporta o protocolo. Foi
    // o primeiro erro de transcrição deste arquivo, e custou uma execução
    // para aparecer.
    a: 0x964e_5b22,
    b: 0x6459,
    c: 0x11d2,
    d: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

#[repr(C)]
pub struct SistemaDeArquivos {
    pub revisao: u64,
    pub abrir_volume:
        unsafe extern "efiapi" fn(*mut SistemaDeArquivos, *mut *mut Arquivo) -> Status,
}

/// Um arquivo ou diretório aberto.
///
/// As três funções que não são chamadas aqui continuam declaradas, pela mesma
/// razão dos serviços de boot: pular um ponteiro de função exigiria contar
/// bytes, e errar a conta chama outra função.
#[repr(C)]
pub struct Arquivo {
    pub revisao: u64,
    pub abrir:
        unsafe extern "efiapi" fn(*mut Arquivo, *mut *mut Arquivo, *const u16, u64, u64) -> Status,
    pub fechar: unsafe extern "efiapi" fn(*mut Arquivo) -> Status,
    _apagar: *const c_void,
    pub ler: unsafe extern "efiapi" fn(*mut Arquivo, *mut usize, *mut u8) -> Status,
    _escrever: *const c_void,
    pub posicao: unsafe extern "efiapi" fn(*mut Arquivo, *mut u64) -> Status,
    pub definir_posicao: unsafe extern "efiapi" fn(*mut Arquivo, u64) -> Status,
    _informacao: *const c_void,
    _definir_informacao: *const c_void,
    _descarregar: *const c_void,
}

/// Abrir só para leitura.
pub const MODO_LEITURA: u64 = 1;

/// A posição que significa "o fim do arquivo".
///
/// É como se descobre o tamanho sem pedir a estrutura de informação do
/// arquivo: posicionar no fim, perguntar onde se está, e voltar ao começo. A
/// alternativa — `GetInfo` — exige um GUID a mais, uma struct a mais e a
/// mesma dança de dois passos para descobrir o tamanho do buffer.
pub const FIM_DO_ARQUIVO: u64 = u64::MAX;

/// O protocolo do caminho de dispositivo: como o firmware nomeia de onde
/// uma coisa veio — a placa, o disco, a partição —, um nó atrás do outro.
pub const GUID_DO_CAMINHO: Guid = Guid {
    a: 0x0957_6e91,
    b: 0x6d3f,
    c: 0x11d2,
    d: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

/// O cabeçalho de um nó do caminho de dispositivo. O nó continua por
/// `tamanho` bytes, contando o cabeçalho.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NoDoCaminho {
    pub tipo: u8,
    pub subtipo: u8,
    /// Little-endian, e sem alinhamento: o nó pode começar em qualquer
    /// byte.
    pub tamanho: [u8; 2],
}

/// O tipo e o subtipo do nó de partição de disco rígido — `HD(...)` —, o
/// que separa a partição do disco que a contém.
pub const NO_DE_MIDIA: u8 = 4;
pub const NO_DE_PARTICAO: u8 = 1;

/// O nó que fecha um caminho inteiro.
pub const NO_DO_FIM: NoDoCaminho = NoDoCaminho {
    tipo: 0x7f,
    subtipo: 0xff,
    tamanho: [4, 0],
};

/// O protocolo de bloco: ler e escrever blocos de um disco, ou de uma
/// partição, sem sistema de arquivos no meio.
pub const GUID_DO_BLOCO: Guid = Guid {
    a: 0x964e_5b21,
    b: 0x6459,
    c: 0x11d2,
    d: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

#[repr(C)]
pub struct Bloco {
    pub revisao: u64,
    pub midia: *const Midia,
    _reiniciar: *const c_void,
    pub ler: unsafe extern "efiapi" fn(*mut Bloco, u32, u64, usize, *mut u8) -> Status,
    pub escrever: unsafe extern "efiapi" fn(*mut Bloco, u32, u64, usize, *const u8) -> Status,
    pub descarregar: unsafe extern "efiapi" fn(*mut Bloco) -> Status,
}

/// A mídia de um protocolo de bloco. Os campos da revisão 2 em diante não
/// são lidos: o iniciador não precisa deles, e um firmware da revisão 1
/// não os tem.
#[repr(C)]
pub struct Midia {
    pub id: u32,
    pub removivel: u8,
    pub presente: u8,
    pub particao: u8,
    pub so_leitura: u8,
    pub cache_de_escrita: u8,
    pub tamanho_do_bloco: u32,
    /// O alinhamento que o buffer de uma transferência precisa ter; zero ou
    /// um, nenhum.
    pub alinhamento: u32,
    pub ultimo_bloco: u64,
}

/// `AllocateAnyPages`: o firmware escolhe onde.
pub const ALOCAR_QUALQUER: u32 = 0;

/// `AllocateAddress`: o firmware dá **este** endereço ou recusa.
///
/// Nunca outro, e é o que torna o modo útil: quem pede um endereço fixo
/// precisa dele exatamente, e receber "quase ali" seria pior que a recusa.
/// É por ele que o kernel do ARM, que é ligado num endereço fixo, chega ao
/// lugar onde os ponteiros constantes dele já apontam.
#[cfg_attr(target_arch = "x86_64", allow(dead_code))]
pub const ALOCAR_NO_ENDERECO: u32 = 2;

/// O que a tela **é**, depois de o protocolo de vídeo ser consultado.
///
/// Mora aqui, e não junto de quem a mapeia, porque descobri-la é trabalho do
/// firmware: o `Graphics Output Protocol` é da especificação e responde a
/// mesma coisa nas duas arquiteturas. Quem a mapeia é que difere.
///
/// O nome é `Tela`, e não `Video`, porque [`Video`] já é o protocolo — a
/// tabela de ponteiros que o firmware entrega. São coisas diferentes: uma é
/// a pergunta, a outra é a resposta.
///
/// Os campos ficam todos declarados nas duas arquiteturas embora só o x86
/// os leia hoje: quem os lê é o mapeamento do vídeo, que é a parte que o
/// ARM ainda não tem.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct Tela {
    pub fisico: u64,
    pub bytes: u64,
    pub formato: u32,
    pub largura: u32,
    pub altura: u32,
    pub pixels_por_linha: u32,
    pub bytes_por_pixel: u32,
}

/// `EFI_TCG2_PROTOCOL`: o que o firmware oferece para falar com o TPM e
/// para ler o registro de eventos que ele guardou do boot.
pub const GUID_DO_TCG2: Guid = Guid {
    a: 0x607f_766c,
    b: 0x7455,
    c: 0x42be,
    d: [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
};

/// `EFI_TCG2_FINAL_EVENTS_TABLE_GUID` (`1e2ed096-30e2-4254-bd89-863bbef82325`,
/// a especificação do protocolo TCG2 e o `Tcg2Protocol.h` do EDK II): a tabela
/// de configuração dos eventos que o firmware registrou depois de entregar o
/// registro a quem o pediu.
///
/// Os dois últimos bytes já foram `0x22, 0x47`: com eles o iniciador nunca
/// achava a tabela, que o OVMF e o AAVMF publicam, e a entrega ia sem ela
/// (adversário da I2). A bancada da medição exige a tabela desde então.
pub const GUID_DOS_EVENTOS_FINAIS: Guid = Guid {
    a: 0x1e2e_d096,
    b: 0x30e2,
    c: 0x4254,
    d: [0xbd, 0x89, 0x86, 0x3b, 0xbe, 0xf8, 0x23, 0x25],
};

/// O protocolo do TPM. Só as cinco funções que o iniciador chama têm
/// assinatura — as quatro do relatório e o `HashLogExtendEvent`, com que ele
/// mede o kernel no PCR 8 (R13-BOOT, I2); as outras duas (as de trocar os
/// bancos) ficam declaradas como ponteiros opacos — este programa **não**
/// muda os bancos —, para os deslocamentos ficarem honestos.
#[repr(C)]
pub struct Tcg2 {
    /// `GetCapability`: preenche a estrutura de capacidades, que o chamador
    /// aloca com o tamanho no primeiro byte.
    pub capacidade: unsafe extern "efiapi" fn(*mut Tcg2, *mut u8) -> Status,
    /// `GetEventLog`: o formato, o endereço do registro, o do último evento
    /// e se o registro foi truncado (`BOOLEAN`, um byte).
    pub registro: unsafe extern "efiapi" fn(*mut Tcg2, u32, *mut u64, *mut u64, *mut u8) -> Status,
    /// `HashLogExtendEvent`: as opções, o endereço e o tamanho do dado a
    /// medir, e o evento (`EFI_TCG2_EVENT`) que vai para o registro. Estende
    /// o PCR do evento em todo banco ativo.
    pub medir: unsafe extern "efiapi" fn(*mut Tcg2, u64, u64, u64, *const u8) -> Status,
    /// `SubmitCommand`: um comando cru ao TPM e a resposta crua.
    pub submeter: unsafe extern "efiapi" fn(*mut Tcg2, u32, *const u8, u32, *mut u8) -> Status,
    /// `GetActivePcrBanks`: a máscara dos bancos que o firmware estende.
    pub bancos_ativos: unsafe extern "efiapi" fn(*mut Tcg2, *mut u32) -> Status,
    _definir_bancos_ativos: *const c_void,
    _resultado_dos_bancos: *const c_void,
}
