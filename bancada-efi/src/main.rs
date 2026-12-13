//! # O programa EFI de bancada (a I6.4 da R13-I6)
//!
//! Um programa **só de bancada**, no molde do iniciador (`no_std`, o alvo da
//! UEFI, compilado pelo `xtask`): faz na máquina virtual o que o operador
//! faz numa máquina de verdade pelo setup do firmware ou por uma ferramenta
//! do fabricante — mudar uma variável do Secure Boot — e o que um carregador
//! intermediário faria — encadear o iniciador —, para os cenários da C-3 (p)
//! do PCR 7. **Nunca** se publica nem entra numa imagem de produção: o
//! `cargo xtask publicar` e o `provisionar` levam só o `iniciador.efi`, e
//! este programa só existe nos discos que a bancada monta e apaga
//! (`xtask/src/bancada_efi.rs`).
//!
//! O kernel não escreve variável nem a ESP (a C-e do desenho da I6): quem
//! muda o `dbx` aqui é este programa, fora do Duke.
//!
//! # O pedido
//!
//! O programa lê `\EFI\bancada\pedido` do volume de onde o firmware o
//! carregou — uma linha, em ASCII:
//!
//! - `variavel <db|dbx>`: grava a variável com os bytes de
//!   `\EFI\bancada\valor` — uma lista de assinaturas, os bytes exatos que o
//!   firmware guarda e mede —, relata o `SetupMode`, o `SecureBoot`, o
//!   status do `SetVariable` e a leitura de volta, e desliga a máquina. A
//!   variável muda o PCR 7 só no boot **seguinte**: o firmware as mede antes
//!   do gerenciador de boot. A bancada sobe a máquina de novo com as
//!   variáveis que este boot deixou, e o iniciador sozinho no PCR 4.
//! - `variavel <db|dbx> encadear`: o mesmo, e depois encadeia o iniciador,
//!   em vez de desligar.
//! - `acrescentar <db|dbx>`: grava a variável com o `valor`, como o
//!   `variavel`, e depois acrescenta a ela, duas vezes, as listas de
//!   `\EFI\bancada\acrescimo`, pelo `SetVariable` com
//!   `EFI_VARIABLE_APPEND_WRITE`; a cada vez, lê a variável de volta e a
//!   compara com `\EFI\bancada\esperado` — o que o `cargo xtask plataforma
//!   calcular --variavel` prevê. A segunda vez não traz nada novo: o
//!   firmware pode recusá-la, e a variável tem de ficar como estava. A
//!   conferência da regra do acréscimo (`cargo xtask medicao acrescimo
//!   --arch aarch64`).
//! - `encadear`: carrega `\EFI\bancada\iniciador.efi` pelo `LoadImage` e o
//!   inicia pelo `StartImage`: o firmware mede as duas imagens — este
//!   programa e o iniciador — no PCR 4.
//!
//! Só o `db` e o `dbx`: o `PK` tiraria o firmware do modo de configuração e
//! mudaria o `SecureBoot`, que a (p) não prevê (a C-c).
//!
//! # A gravação no modo de configuração
//!
//! As quatro variáveis do Secure Boot são autenticadas por tempo
//! (`EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS`): o dado do
//! `SetVariable` começa pelo `EFI_VARIABLE_AUTHENTICATION_2` — a hora e um
//! `WIN_CERTIFICATE_UEFI_GUID` do tipo PKCS #7 —, e o resto é a lista. No
//! modo de configuração (o `PK` vazio: as variáveis sem chaves da bancada,
//! `OVMF_VARS_4M.fd` e `AAVMF_VARS.fd`), o firmware não confere a
//! assinatura: só a forma da lista. Um firmware sem a autenticação recusa
//! os atributos, e então o programa grava a variável sem eles e diz qual
//! das duas formas valeu.
//!
//! # A saída
//!
//! Pela serial, direto na UART da placa, como o iniciador: cada linha com o
//! prefixo `bancada-efi: `, e `bancada-efi: fim` no fim — o que a bancada
//! espera.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::panic::PanicInfo;

// ---------------------------------------------------------------------------
// A UART
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
mod uart {
    /// A COM1, que o firmware já programou para o banner dele.
    const COM1: u16 = 0x3F8;
    const ESTADO_DA_LINHA: u16 = 5;
    const PODE_TRANSMITIR: u8 = 1 << 5;

    pub fn escrever_byte(byte: u8) {
        // SAFETY: a porta é a COM1 da placa, programada pelo firmware, e este
        // programa é o único núcleo que roda; `in` e `out` não tocam memória.
        unsafe {
            loop {
                let estado: u8;
                core::arch::asm!(
                    "in al, dx",
                    in("dx") COM1 + ESTADO_DA_LINHA,
                    out("al") estado,
                    options(nomem, nostack, preserves_flags)
                );
                if estado & PODE_TRANSMITIR != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            core::arch::asm!(
                "out dx, al",
                in("dx") COM1,
                in("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod uart {
    use core::ptr::{read_volatile, write_volatile};

    /// A PL011 da `virt` do QEMU, a mesma do iniciador.
    const UART: usize = 0x0900_0000;
    const DADOS: usize = 0x00;
    const BANDEIRAS: usize = 0x18;
    const FILA_CHEIA: u32 = 1 << 5;

    pub fn escrever_byte(byte: u8) {
        // SAFETY: a base é a da PL011 desta placa, mapeada pelo firmware em
        // identidade; as leituras e escritas são de registradores de
        // dispositivo, por isso voláteis.
        unsafe {
            while read_volatile((UART + BANDEIRAS) as *const u32) & FILA_CHEIA != 0 {
                core::hint::spin_loop();
            }
            write_volatile((UART + DADOS) as *mut u32, u32::from(byte));
        }
    }
}

/// A serial.
struct Serial;

impl Write for Serial {
    fn write_str(&mut self, texto: &str) -> fmt::Result {
        for byte in texto.bytes() {
            if byte == b'\n' {
                uart::escrever_byte(b'\r');
            }
            uart::escrever_byte(byte);
        }
        Ok(())
    }
}

/// Uma linha, com o prefixo que a bancada procura.
macro_rules! relatar {
    ($($arg:tt)*) => {{
        let _ = write!(Serial, "bancada-efi: ");
        let _ = writeln!(Serial, $($arg)*);
    }};
}

// ---------------------------------------------------------------------------
// As tabelas e os protocolos da UEFI que este programa usa
// ---------------------------------------------------------------------------

type Status = usize;
type Handle = *mut c_void;

const SUCESSO: Status = 0;
const BIT_DE_ERRO: Status = 1 << (usize::BITS - 1);

fn deu_errado(s: Status) -> bool {
    s & BIT_DE_ERRO != 0
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}

impl Guid {
    /// Os 16 bytes, como a UEFI os grava: os três primeiros campos em
    /// little-endian.
    fn bytes(&self) -> [u8; 16] {
        let mut g = [0u8; 16];
        g[0..4].copy_from_slice(&self.a.to_le_bytes());
        g[4..6].copy_from_slice(&self.b.to_le_bytes());
        g[6..8].copy_from_slice(&self.c.to_le_bytes());
        g[8..16].copy_from_slice(&self.d);
        g
    }
}

#[repr(C)]
struct Cabecalho {
    _assinatura: u64,
    _revisao: u32,
    _tamanho: u32,
    _crc32: u32,
    _reservado: u32,
}

#[repr(C)]
struct Sistema {
    _cabecalho: Cabecalho,
    _fabricante: *const u16,
    _revisao_do_firmware: u32,
    _entrada_do_console: Handle,
    _entrada: *mut c_void,
    _saida_do_console: Handle,
    _saida: *mut c_void,
    _erro_do_console: Handle,
    _erro: *mut c_void,
    execucao: *mut ServicosDeExecucao,
    boot: *mut ServicosDeBoot,
}

/// Os serviços de execução: todos os ponteiros até o `ResetSystem`, para os
/// deslocamentos ficarem honestos.
#[repr(C)]
struct ServicosDeExecucao {
    _cabecalho: Cabecalho,
    _hora: *const c_void,
    _definir_hora: *const c_void,
    _hora_de_despertar: *const c_void,
    _definir_despertar: *const c_void,
    _mapa_virtual: *const c_void,
    _converter_ponteiro: *const c_void,
    ler_variavel:
        unsafe extern "efiapi" fn(*const u16, *const Guid, *mut u32, *mut usize, *mut u8) -> Status,
    _proxima_variavel: *const c_void,
    definir_variavel:
        unsafe extern "efiapi" fn(*const u16, *const Guid, u32, usize, *const u8) -> Status,
    _contador_alto: *const c_void,
    reiniciar: unsafe extern "efiapi" fn(u32, Status, usize, *const c_void) -> !,
}

/// O que `ResetSystem` faz: desligar.
const DESLIGAR: u32 = 2;

/// Os serviços de boot, até o `StartImage`: os dezesseis primeiros
/// ponteiros (do `RaiseTPL` ao `UninstallProtocolInterface`) e os cinco do
/// meio (do reservado ao `InstallConfigurationTable`) não se chamam aqui.
#[repr(C)]
struct ServicosDeBoot {
    _cabecalho: Cabecalho,
    _antes: [*const c_void; 16],
    protocolo_do_handle: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    _meio: [*const c_void; 5],
    carregar_imagem:
        unsafe extern "efiapi" fn(u8, Handle, *const u8, *const u8, usize, *mut Handle) -> Status,
    iniciar_imagem: unsafe extern "efiapi" fn(Handle, *mut usize, *mut *mut u16) -> Status,
}

/// `EFI_LOADED_IMAGE_PROTOCOL`.
const GUID_DA_IMAGEM: Guid = Guid {
    a: 0x5b1b_31a1,
    b: 0x9562,
    c: 0x11d2,
    d: [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

#[repr(C)]
struct ImagemCarregada {
    _revisao: u32,
    _pai: Handle,
    _sistema: *const c_void,
    dispositivo: Handle,
}

/// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`.
const GUID_DO_SISTEMA_DE_ARQUIVOS: Guid = Guid {
    a: 0x964e_5b22,
    b: 0x6459,
    c: 0x11d2,
    d: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

#[repr(C)]
struct SistemaDeArquivos {
    _revisao: u64,
    abrir_volume: unsafe extern "efiapi" fn(*mut SistemaDeArquivos, *mut *mut Arquivo) -> Status,
}

#[repr(C)]
struct Arquivo {
    _revisao: u64,
    abrir:
        unsafe extern "efiapi" fn(*mut Arquivo, *mut *mut Arquivo, *const u16, u64, u64) -> Status,
    fechar: unsafe extern "efiapi" fn(*mut Arquivo) -> Status,
    _apagar: *const c_void,
    ler: unsafe extern "efiapi" fn(*mut Arquivo, *mut usize, *mut u8) -> Status,
}

const MODO_LEITURA: u64 = 1;

/// `EFI_DEVICE_PATH_PROTOCOL`.
const GUID_DO_CAMINHO: Guid = Guid {
    a: 0x0957_6e91,
    b: 0x6d3f,
    c: 0x11d2,
    d: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

/// `EFI_GLOBAL_VARIABLE`: o `SetupMode` e o `SecureBoot`.
const GUID_GLOBAL: Guid = Guid {
    a: 0x8be4_df61,
    b: 0x93ca,
    c: 0x11d2,
    d: [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
};

/// `EFI_IMAGE_SECURITY_DATABASE_GUID`: o `db` e o `dbx`.
const GUID_BASE_DE_SEGURANCA: Guid = Guid {
    a: 0xd719_b2cb,
    b: 0x3d3a,
    c: 0x4596,
    d: [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f],
};

/// `EFI_CERT_TYPE_PKCS7_GUID`, o tipo do certificado do
/// `EFI_VARIABLE_AUTHENTICATION_2`.
const GUID_PKCS7: Guid = Guid {
    a: 0x4aaf_d29d,
    b: 0x68df,
    c: 0x49ee,
    d: [0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7],
};

const NAO_VOLATIL: u32 = 0x01;
const DE_BOOT: u32 = 0x02;
const DE_EXECUCAO: u32 = 0x04;
const AUTENTICADA_POR_TEMPO: u32 = 0x20;
const ACRESCIMO: u32 = 0x40;

// ---------------------------------------------------------------------------
// A memória: buffers estáticos, sem alocação
// ---------------------------------------------------------------------------

/// Um buffer estático de `N` bytes. Um núcleo só roda este programa, e cada
/// buffer tem um uso só por vez.
struct Buffer<const N: usize>(UnsafeCell<[u8; N]>);

// SAFETY: um núcleo só, e nenhuma interrupção nossa: nada acessa o buffer ao
// mesmo tempo.
unsafe impl<const N: usize> Sync for Buffer<N> {}

impl<const N: usize> Buffer<N> {
    const fn novo() -> Self {
        Buffer(UnsafeCell::new([0; N]))
    }

    fn ptr(&self) -> *mut u8 {
        self.0.get().cast()
    }
}

/// O maior valor de variável que o pedido traz: o `dbx` da Microsoft tem
/// uns 15 KiB.
const MAIOR_VALOR: usize = 64 * 1024;
/// O cabeçalho do `EFI_VARIABLE_AUTHENTICATION_2` sem o dado do
/// certificado: a hora (16) e o `WIN_CERTIFICATE_UEFI_GUID` (8 + 16).
const CABECALHO_DA_AUTENTICACAO: usize = 16 + 8 + 16;

static VALOR: Buffer<{ CABECALHO_DA_AUTENTICACAO + MAIOR_VALOR }> = Buffer::novo();
static DE_VOLTA: Buffer<MAIOR_VALOR> = Buffer::novo();
static ESPERADO: Buffer<MAIOR_VALOR> = Buffer::novo();
static PEDIDO: Buffer<256> = Buffer::novo();
static CAMINHO: Buffer<1024> = Buffer::novo();

// ---------------------------------------------------------------------------
// O programa
// ---------------------------------------------------------------------------

/// O texto em UTF-16 terminado em zero, numa pilha de `N` unidades.
fn utf16<const N: usize>(texto: &str) -> [u16; N] {
    let mut v = [0u16; N];
    for (i, c) in texto.encode_utf16().take(N - 1).enumerate() {
        v[i] = c;
    }
    v
}

/// O que o programa precisa do firmware, conferido contra nulo.
struct Firmware {
    imagem: Handle,
    boot: &'static ServicosDeBoot,
    execucao: &'static ServicosDeExecucao,
}

impl Firmware {
    /// O dispositivo de onde o firmware carregou este programa.
    fn dispositivo(&self) -> Result<Handle, &'static str> {
        let mut carregada: *mut c_void = core::ptr::null_mut();
        // SAFETY: o handle é o que o firmware passou em `efi_main`, o GUID é
        // uma constante e o destino, uma local.
        let s = unsafe {
            (self.boot.protocolo_do_handle)(self.imagem, &GUID_DA_IMAGEM, &mut carregada)
        };
        if deu_errado(s) || carregada.is_null() {
            return Err("a imagem carregada nao respondeu");
        }
        // SAFETY: o firmware devolveu o protocolo da imagem, que vive
        // enquanto ela vive; lê-se só o campo do dispositivo.
        Ok(unsafe { (*carregada.cast::<ImagemCarregada>()).dispositivo })
    }

    /// Lê o arquivo `caminho` do volume deste programa para `destino`, até
    /// `teto` bytes. Devolve quantos.
    fn ler_arquivo(
        &self,
        caminho: &str,
        destino: *mut u8,
        teto: usize,
    ) -> Result<usize, &'static str> {
        let dispositivo = self.dispositivo()?;
        let mut fs: *mut c_void = core::ptr::null_mut();
        // SAFETY: o handle do dispositivo veio do protocolo da imagem.
        let s = unsafe {
            (self.boot.protocolo_do_handle)(dispositivo, &GUID_DO_SISTEMA_DE_ARQUIVOS, &mut fs)
        };
        if deu_errado(s) || fs.is_null() {
            return Err("o volume deste programa nao tem o sistema de arquivos");
        }
        let fs = fs.cast::<SistemaDeArquivos>();
        let mut raiz: *mut Arquivo = core::ptr::null_mut();
        // SAFETY: o protocolo veio do firmware para este dispositivo.
        let s = unsafe { ((*fs).abrir_volume)(fs, &mut raiz) };
        if deu_errado(s) || raiz.is_null() {
            return Err("o volume nao abriu");
        }
        let nome: [u16; 128] = utf16(caminho);
        let mut arquivo: *mut Arquivo = core::ptr::null_mut();
        // SAFETY: a raiz veio do `OpenVolume`; o nome termina em zero.
        let s = unsafe { ((*raiz).abrir)(raiz, &mut arquivo, nome.as_ptr(), MODO_LEITURA, 0) };
        if deu_errado(s) || arquivo.is_null() {
            // SAFETY: a raiz está aberta.
            unsafe { ((*raiz).fechar)(raiz) };
            return Err("o arquivo nao abriu");
        }
        let mut lidos = 0usize;
        let mut erro = None;
        loop {
            let mut n = teto - lidos;
            if n == 0 {
                // Um byte a mais diria que o arquivo passa do teto.
                let mut um = [0u8; 1];
                let mut n1 = 1usize;
                // SAFETY: o arquivo está aberto, e o destino é uma local.
                let s = unsafe { ((*arquivo).ler)(arquivo, &mut n1, um.as_mut_ptr()) };
                if !deu_errado(s) && n1 != 0 {
                    erro = Some("o arquivo passa do teto");
                }
                break;
            }
            // SAFETY: `destino` tem `teto` bytes, e `lidos + n <= teto`.
            let s = unsafe { ((*arquivo).ler)(arquivo, &mut n, destino.add(lidos)) };
            if deu_errado(s) {
                erro = Some("a leitura do arquivo falhou");
                break;
            }
            if n == 0 {
                break;
            }
            lidos += n;
        }
        // SAFETY: os dois estão abertos.
        unsafe {
            ((*arquivo).fechar)(arquivo);
            ((*raiz).fechar)(raiz);
        }
        match erro {
            Some(e) => Err(e),
            None => Ok(lidos),
        }
    }

    /// Lê a variável `nome` de `guid` para `destino` (até `teto` bytes):
    /// o status, os atributos e o tamanho.
    fn ler_variavel(
        &self,
        nome: &str,
        guid: &Guid,
        destino: *mut u8,
        teto: usize,
    ) -> (Status, u32, usize) {
        let nome: [u16; 32] = utf16(nome);
        let mut atributos = 0u32;
        let mut n = teto;
        // SAFETY: o nome termina em zero, e o destino tem `teto` bytes.
        let s = unsafe {
            (self.execucao.ler_variavel)(nome.as_ptr(), guid, &mut atributos, &mut n, destino)
        };
        (s, atributos, n)
    }

    /// O primeiro byte de uma variável global pequena, para o relatório.
    fn byte_global(&self, nome: &str) -> Option<u8> {
        let mut b = [0u8; 8];
        let (s, _, n) = self.ler_variavel(nome, &GUID_GLOBAL, b.as_mut_ptr(), b.len());
        (!deu_errado(s) && n >= 1).then_some(b[0])
    }

    fn desligar(&self) -> ! {
        relatar!("fim");
        // SAFETY: o serviço de execução veio da tabela do sistema.
        unsafe { (self.execucao.reiniciar)(DESLIGAR, SUCESSO, 0, core::ptr::null()) }
    }
}

/// Escreve em `dado` o `EFI_VARIABLE_AUTHENTICATION_2`: a hora (1/1/2026
/// 0:00, sem fuso), e o `WIN_CERTIFICATE_UEFI_GUID` sem o dado do
/// certificado — o modo de configuração não o confere.
fn cabecalho_da_autenticacao(dado: *mut u8) {
    let mut cabecalho = [0u8; CABECALHO_DA_AUTENTICACAO];
    cabecalho[0..2].copy_from_slice(&2026u16.to_le_bytes());
    cabecalho[2] = 1;
    cabecalho[3] = 1;
    cabecalho[16..20].copy_from_slice(&24u32.to_le_bytes());
    cabecalho[20..22].copy_from_slice(&0x0200u16.to_le_bytes());
    cabecalho[22..24].copy_from_slice(&0x0EF1u16.to_le_bytes());
    cabecalho[24..40].copy_from_slice(&GUID_PKCS7.bytes());
    // SAFETY: quem chama passa o `VALOR`, que tem pelo menos o cabeçalho.
    unsafe { core::ptr::copy_nonoverlapping(cabecalho.as_ptr(), dado, CABECALHO_DA_AUTENTICACAO) };
}

/// `acrescentar <db|dbx>`: grava o `valor` e acrescenta o `acrescimo` duas
/// vezes, comparando a variável, a cada vez, com o `esperado`.
fn acrescentar(fw: &Firmware, nome: &str) -> Result<(), &'static str> {
    variavel(fw, nome)?;
    let esperado = ESPERADO.ptr();
    let m = fw.ler_arquivo("\\EFI\\bancada\\esperado", esperado, MAIOR_VALOR)?;
    let dado = VALOR.ptr();
    // SAFETY: o buffer tem o cabeçalho e `MAIOR_VALOR` bytes depois dele.
    let n = fw.ler_arquivo(
        "\\EFI\\bancada\\acrescimo",
        unsafe { dado.add(CABECALHO_DA_AUTENTICACAO) },
        MAIOR_VALOR,
    )?;
    cabecalho_da_autenticacao(dado);
    let nome16: [u16; 8] = utf16(nome);
    let atributos = NAO_VOLATIL | DE_BOOT | DE_EXECUCAO | AUTENTICADA_POR_TEMPO | ACRESCIMO;
    for vez in 1..=2 {
        // SAFETY: o nome termina em zero; o dado tem o cabeçalho e os `n` bytes.
        let s = unsafe {
            (fw.execucao.definir_variavel)(
                nome16.as_ptr(),
                &GUID_BASE_DE_SEGURANCA,
                atributos,
                CABECALHO_DA_AUTENTICACAO + n,
                dado,
            )
        };
        let volta = DE_VOLTA.ptr();
        let (s2, guardados, lido) =
            fw.ler_variavel(nome, &GUID_BASE_DE_SEGURANCA, volta, MAIOR_VALOR);
        // SAFETY: os dois buffers têm `MAIOR_VALOR` bytes, e `lido` e `m` não
        // passam disso.
        let igual = !deu_errado(s2)
            && lido == m
            && unsafe {
                core::slice::from_raw_parts(volta, lido) == core::slice::from_raw_parts(esperado, m)
            };
        relatar!(
            "acrescimo {} ao {}: status {:#x}; lido de volta com status {:#x}, atributos {:#x}, {} bytes, {}",
            vez,
            nome,
            s,
            s2,
            guardados,
            lido,
            if igual {
                "igual ao previsto"
            } else {
                "DIFERENTE do previsto"
            }
        );
        // Na segunda vez, o pacote não traz nada novo: o firmware pode
        // recusá-lo (o AAVMF diz `EFI_INVALID_PARAMETER`) — o que se confere
        // é a variável, que fica como estava.
        if (vez == 1 && deu_errado(s)) || !igual {
            return Err("o acrescimo nao deu o previsto");
        }
    }
    Ok(())
}

/// `variavel <db|dbx>`: grava a variável com os bytes de
/// `\EFI\bancada\valor`.
fn variavel(fw: &Firmware, nome: &str) -> Result<(), &'static str> {
    if nome != "db" && nome != "dbx" {
        return Err("so o db e o dbx: o PK mudaria o SecureBoot");
    }
    relatar!(
        "SetupMode={:?} SecureBoot={:?}",
        fw.byte_global("SetupMode"),
        fw.byte_global("SecureBoot")
    );
    let dado = VALOR.ptr();
    // SAFETY: o buffer tem o cabeçalho e `MAIOR_VALOR` bytes depois dele.
    let n = fw.ler_arquivo(
        "\\EFI\\bancada\\valor",
        unsafe { dado.add(CABECALHO_DA_AUTENTICACAO) },
        MAIOR_VALOR,
    )?;
    cabecalho_da_autenticacao(dado);
    let nome16: [u16; 8] = utf16(nome);
    let autenticada = NAO_VOLATIL | DE_BOOT | DE_EXECUCAO | AUTENTICADA_POR_TEMPO;
    // SAFETY: o nome termina em zero; o dado tem o cabeçalho e os `n` bytes.
    let s = unsafe {
        (fw.execucao.definir_variavel)(
            nome16.as_ptr(),
            &GUID_BASE_DE_SEGURANCA,
            autenticada,
            CABECALHO_DA_AUTENTICACAO + n,
            dado,
        )
    };
    relatar!(
        "SetVariable {} autenticada: {} bytes, status {:#x}",
        nome,
        n,
        s
    );
    let forma = if deu_errado(s) {
        let simples = NAO_VOLATIL | DE_BOOT | DE_EXECUCAO;
        // SAFETY: como acima, sem o cabeçalho.
        let s = unsafe {
            (fw.execucao.definir_variavel)(
                nome16.as_ptr(),
                &GUID_BASE_DE_SEGURANCA,
                simples,
                n,
                dado.add(CABECALHO_DA_AUTENTICACAO),
            )
        };
        relatar!("SetVariable {} simples: status {:#x}", nome, s);
        if deu_errado(s) {
            return Err("o firmware recusou a variavel nas duas formas");
        }
        "simples"
    } else {
        "autenticada"
    };
    let volta = DE_VOLTA.ptr();
    let (s, atributos, lido) = fw.ler_variavel(nome, &GUID_BASE_DE_SEGURANCA, volta, MAIOR_VALOR);
    // SAFETY: os dois buffers têm pelo menos `n` bytes, e `lido <= MAIOR_VALOR`.
    let igual = !deu_errado(s)
        && lido == n
        && unsafe {
            core::slice::from_raw_parts(volta, n)
                == core::slice::from_raw_parts(dado.add(CABECALHO_DA_AUTENTICACAO), n)
        };
    relatar!(
        "variavel {} gravada ({}): lida de volta com status {:#x}, atributos {:#x}, {} bytes, {}",
        nome,
        forma,
        s,
        atributos,
        lido,
        if igual { "igual" } else { "DIFERENTE" }
    );
    if !igual {
        return Err("a variavel lida de volta nao e a gravada");
    }
    relatar!(
        "depois: SetupMode={:?} SecureBoot={:?}",
        fw.byte_global("SetupMode"),
        fw.byte_global("SecureBoot")
    );
    Ok(())
}

/// O caminho do iniciador: o do dispositivo deste programa, com o nó do
/// arquivo e o fim.
fn caminho_do_iniciador(fw: &Firmware) -> Result<*const u8, &'static str> {
    let dispositivo = fw.dispositivo()?;
    let mut caminho: *mut c_void = core::ptr::null_mut();
    // SAFETY: o handle veio do protocolo da imagem.
    let s = unsafe { (fw.boot.protocolo_do_handle)(dispositivo, &GUID_DO_CAMINHO, &mut caminho) };
    if deu_errado(s) || caminho.is_null() {
        return Err("o dispositivo nao tem o caminho");
    }
    let destino = CAMINHO.ptr();
    let teto = 1024usize;
    // Os nós do dispositivo, até o de fim (o tipo 0x7F e o subtipo 0xFF).
    let mut n = 0usize;
    let origem = caminho.cast::<u8>();
    loop {
        // SAFETY: o caminho do firmware é uma sequência de nós, cada um com o
        // tamanho no cabeçalho, terminada pelo de fim.
        let (tipo, subtipo, tamanho) = unsafe {
            let p = origem.add(n);
            (
                *p,
                *p.add(1),
                u16::from_le_bytes([*p.add(2), *p.add(3)]) as usize,
            )
        };
        if tipo == 0x7F && subtipo == 0xFF {
            break;
        }
        if tamanho < 4 || n + tamanho > teto / 2 {
            return Err("o caminho do dispositivo e grande demais ou mal formado");
        }
        n += tamanho;
    }
    // SAFETY: os `n` bytes são do caminho do firmware, e cabem no buffer.
    unsafe { core::ptr::copy_nonoverlapping(origem, destino, n) };
    let nome: [u16; 64] = utf16("\\EFI\\bancada\\iniciador.efi");
    let unidades = nome.iter().position(|&c| c == 0).unwrap_or(63) + 1;
    let tamanho = 4 + 2 * unidades;
    if n + tamanho + 4 > teto {
        return Err("o caminho do iniciador nao cabe");
    }
    // SAFETY: tudo dentro do buffer, conferido acima.
    unsafe {
        let p = destino.add(n);
        *p = 0x04;
        *p.add(1) = 0x04;
        p.add(2)
            .copy_from_nonoverlapping((tamanho as u16).to_le_bytes().as_ptr(), 2);
        for (i, c) in nome[..unidades].iter().enumerate() {
            p.add(4 + 2 * i)
                .copy_from_nonoverlapping(c.to_le_bytes().as_ptr(), 2);
        }
        let fim = p.add(tamanho);
        fim.copy_from_nonoverlapping([0x7Fu8, 0xFF, 0x04, 0x00].as_ptr(), 4);
    }
    Ok(destino)
}

/// `encadear`: o `LoadImage` e o `StartImage` do iniciador. Não volta se o
/// iniciador sobe o kernel.
fn encadear(fw: &Firmware) -> Result<(), &'static str> {
    let caminho = caminho_do_iniciador(fw)?;
    let mut iniciador: Handle = core::ptr::null_mut();
    // SAFETY: o caminho é o montado acima, terminado pelo nó de fim; sem o
    // buffer, o firmware lê o arquivo pelo caminho — e o mede no PCR 4.
    let s = unsafe {
        (fw.boot.carregar_imagem)(0, fw.imagem, caminho, core::ptr::null(), 0, &mut iniciador)
    };
    relatar!("LoadImage do iniciador: status {:#x}", s);
    if deu_errado(s) || iniciador.is_null() {
        return Err("o LoadImage do iniciador falhou");
    }
    relatar!("encadeando o iniciador");
    let mut n = 0usize;
    let mut dado: *mut u16 = core::ptr::null_mut();
    // SAFETY: o handle veio do `LoadImage`.
    let s = unsafe { (fw.boot.iniciar_imagem)(iniciador, &mut n, &mut dado) };
    relatar!("o iniciador voltou: status {:#x}", s);
    Err("o iniciador voltou")
}

fn rodar(fw: &Firmware) -> Result<(), &'static str> {
    let n = fw.ler_arquivo("\\EFI\\bancada\\pedido", PEDIDO.ptr(), 255)?;
    // SAFETY: os `n` bytes foram lidos para o buffer.
    let pedido = unsafe { core::slice::from_raw_parts(PEDIDO.ptr(), n) };
    let pedido = core::str::from_utf8(pedido).map_err(|_| "o pedido nao e texto")?;
    let mut partes = pedido.split_whitespace();
    relatar!("pedido: {}", pedido.trim());
    match (partes.next(), partes.next(), partes.next(), partes.next()) {
        (Some("variavel"), Some(nome), None, None) => {
            variavel(fw, nome)?;
            fw.desligar()
        }
        (Some("variavel"), Some(nome), Some("encadear"), None) => {
            variavel(fw, nome)?;
            encadear(fw)
        }
        (Some("acrescentar"), Some(nome), None, None) => {
            acrescentar(fw, nome)?;
            fw.desligar()
        }
        (Some("encadear"), None, None, None) => encadear(fw),
        _ => Err("o pedido nao e variavel <db|dbx> [encadear], acrescentar <db|dbx> nem encadear"),
    }
}

/// A entrada que o firmware chama: o handle desta imagem e a tabela do
/// sistema.
#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(imagem: Handle, sistema: *mut c_void) -> Status {
    principal(imagem, sistema.cast())
}

fn principal(imagem: Handle, sistema: *mut Sistema) -> Status {
    relatar!("vivo");
    if sistema.is_null() {
        relatar!("ERRO sem a tabela do sistema");
        return BIT_DE_ERRO | 2;
    }
    // SAFETY: o ponteiro veio do firmware, conferido contra nulo.
    let sistema = unsafe { &*sistema };
    if sistema.boot.is_null() || sistema.execucao.is_null() {
        relatar!("ERRO sem os servicos");
        return BIT_DE_ERRO | 2;
    }
    // SAFETY: os dois serviços vêm da tabela do sistema e vivem enquanto o
    // firmware vive; este programa só sai pelo desligamento ou pelo
    // iniciador.
    let fw = Firmware {
        imagem,
        boot: unsafe { &*sistema.boot },
        execucao: unsafe { &*sistema.execucao },
    };
    if let Err(e) = rodar(&fw) {
        relatar!("ERRO {}", e);
    }
    fw.desligar()
}

#[panic_handler]
fn panico(info: &PanicInfo) -> ! {
    relatar!("PANICO {}", info.message());
    loop {
        core::hint::spin_loop();
    }
}
