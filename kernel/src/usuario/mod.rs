//! Userspace: código sem privilégio e as chamadas de sistema que ele faz.
//!
//! # A linha que este módulo desenha
//!
//! Até aqui todo código do kernel era igualmente poderoso: qualquer função
//! podia escrever em qualquer endereço e falar com qualquer dispositivo. Um
//! erro em qualquer lugar podia corromper tudo.
//!
//! Ring 3 (no x86) e EL0 (no ARM) mudam isso no hardware. O processo executa
//! num modo em que instruções privilegiadas simplesmente não funcionam, e só
//! alcança as páginas marcadas como dele. A única porta para o kernel é a
//! instrução de chamada de sistema — `syscall` num, `svc` no outro.
//!
//! O ganho não é só de segurança. É de **diagnóstico**: um processo que tente
//! algo indevido gera uma falha localizada, com endereço e causa, em vez de
//! corromper silenciosamente uma estrutura do kernel.
//!
//! # A regra que vale para todo argumento
//!
//! Tudo que chega numa chamada de sistema veio de código sem privilégio, e
//! portanto **não é confiável**. Um ponteiro pode apontar para dentro do
//! kernel; um comprimento pode ser absurdo; os dois juntos podem transbordar.
//!
//! O kernel não desreferencia nada antes de [`validar_faixa`] confirmar que a
//! faixa inteira está na metade do usuário e mapeada. É a checagem que separa
//! um sistema operacional de uma biblioteca com etapas extras.
//!
//! # O que já existe, e o que ainda não
//!
//! Cada processo tem o próprio espaço de endereços, com as entradas de topo do
//! kernel copiadas e a do usuário só dele; `bifurcar` o duplica com cópia na
//! escrita, `executar` troca a imagem, `esperar` colhe o filho, e `mapear`
//! dá memória nova ao processo. São onze chamadas de sistema, listadas em
//! [`numero`].
//!
//! Os processos rodam em qualquer núcleo — um processo é um fio só, e o
//! escalonador nunca põe o mesmo fio em dois núcleos ao mesmo tempo; ver
//! [`crate::nucleos`].
//!
//! O que não existe: sinais e memória compartilhada entre processos. E não
//! existirá uma ABI de outro sistema: os programas do Duke falam a língua
//! dele — ver `docs/INTERFACE.md`, a fase 7 do roteiro.

pub mod codigo;
pub mod descritores;
pub mod elf;
pub mod exemplo;
pub mod programa;

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use politica::Permissao;

// A ABI com os programas — os números das chamadas, os erros e o mapa do
// espaço do usuário — é declarada uma vez só, no pacote que os programas
// também incluem. Ver `protocolo::usuario`.
pub use protocolo::usuario::{BASE, TETO, erro, evento, numero};

/// Onde ficam, no disco, os programas compilados à parte — os do pacote
/// `programas`, que o `xtask` põe na raiz.
///
/// Um diretório por arquitetura, porque o disco de testes é um só para as
/// duas máquinas e um executável do x86 não roda no ARM. O nome do
/// diretório é o que [`crate::arch::nome`] devolve, e a suíte confere que
/// os dois não divergiram.
///
/// É de onde o kernel lança o servidor de janelas no boot — ver
/// [`lancar_o_servidor_de_janelas`].
#[cfg(target_arch = "x86_64")]
pub const DIRETORIO_DOS_COMPILADOS: &str = "/programas/x86_64";
#[cfg(target_arch = "aarch64")]
pub const DIRETORIO_DOS_COMPILADOS: &str = "/programas/aarch64";

/// Lança o servidor de janelas, do disco.
///
/// Só com compositor: sem tela não há janela a servir. E sem o programa no
/// disco — uma máquina sem o disco dos programas —, o kernel segue sem
/// janelas, e diz por quê. A suíte não passa por aqui: ela lança o servidor
/// no caso dela, e o encerra no fim, para ele não ficar vivo nos seguintes.
#[cfg_attr(feature = "modo-teste", allow(dead_code))]
pub fn lancar_o_servidor_de_janelas() {
    if crate::grafico::relatorio().is_none() {
        crate::log_info!("janelas", "sem compositor, sem servidor de janelas");
        return;
    }
    let caminho = alloc::format!("{DIRETORIO_DOS_COMPILADOS}/janelas");
    match lancar_como_sistema(Some(&caminho)) {
        Ok(id) => crate::log_info!("janelas", "servidor de janelas no fio {}", id),
        Err(motivo) => crate::log_warn!(
            "janelas",
            "servidor de janelas nao lancado de {}: {}",
            caminho,
            motivo
        ),
    }
}

/// Lança o Terminal, do disco — o interpretador numa janela, ao lado do
/// servidor de janelas.
///
/// No boot, pelo kernel, como o servidor: é o que a pessoa vê ao ligar a
/// máquina. Depois, quem o lança de novo é o servidor, pelo botão da barra
/// — ver `barra::pressionar_terminal_por`. Nas mesmas condições do servidor, e
/// pelos mesmos motivos; a suíte o lança no caso dela.
#[cfg_attr(feature = "modo-teste", allow(dead_code))]
pub fn lancar_o_terminal() {
    if crate::grafico::relatorio().is_none() {
        return;
    }
    let caminho = alloc::format!("{DIRETORIO_DOS_COMPILADOS}/terminal");
    match lancar_como_sistema(Some(&caminho)) {
        Ok(id) => crate::log_info!("janelas", "terminal no fio {}", id),
        Err(motivo) => {
            crate::log_warn!("janelas", "terminal nao lancado de {}: {}", caminho, motivo)
        }
    }
}

// O espaço do usuário inteiro tem de caber numa única entrada da tabela de
// topo, e nenhuma região do kernel pode dividir essa entrada com ele.
//
// É a condição que torna possível dar uma tabela de tradução a cada processo:
// a tabela nova recebe uma cópia das entradas de topo do kernel, e as que
// sobram são do processo. Se uma entrada servisse aos dois, copiá-la levaria
// junto o mapa do processo anterior — ou, escolhendo o outro lado, deixaria o
// kernel sem heap no instante em que o processo assumisse.
//
// Conferido aqui, em tempo de compilação, porque o erro é de *aritmética de
// endereço*: mover uma constante 512 GiB para o lado não quebra nada visível
// até um processo carregar e o kernel sumir de baixo dele.
const _: () = {
    use crate::arch::entrada_de_topo;

    assert!(
        entrada_de_topo(BASE) == entrada_de_topo(TETO - 1),
        "o espaco do usuario atravessa duas entradas da tabela de topo"
    );
    assert!(
        entrada_de_topo(BASE) != entrada_de_topo(crate::heap::HEAP_INICIO as u64),
        "o heap do kernel divide a entrada de topo com o espaco do usuario"
    );
    assert!(
        entrada_de_topo(BASE) != entrada_de_topo(crate::fios::pilha::BASE),
        "as pilhas de fio dividem a entrada de topo com o espaco do usuario"
    );
};

/// Maior transferência que uma chamada aceita de uma vez, nos dois sentidos.
///
/// Um teto explícito é obrigatório: sem ele, um processo pediria uma escrita
/// de tamanho arbitrário e o kernel gastaria tempo ilimitado dentro de uma
/// chamada — negação de serviço por um número grande.
///
/// Ele vale para `ler` também, e ali o teto faz uma segunda coisa: é o que
/// limita o buffer que o kernel aloca por leitura. Sem ele, um processo
/// escolheria quanto do heap do kernel quer consumir por chamada.
///
/// É o teto do tamanho que o **processo** escolhe a cada chamada. Uma cópia
/// cujo tamanho já tem outro limite usa o dela — ver [`validar_faixa_ate`]:
/// o anexo de um pedido vai até `MAIOR_ANEXO`, e a resposta de um pedido
/// tem o tamanho que o kernel deu a ela.
const MAX_TRANSFERENCIA: u64 = 4096;

/// Maior nome de programa que `executar` aceita: o mesmo teto de um
/// caminho de `abrir`, [`MAX_CAMINHO`].
///
/// Um teto explícito porque o tamanho vem do usuário, e porque o nome é
/// copiado para a pilha do kernel **antes** de a imagem ser trocada — ver
/// [`executar`] para o porquê. Era 32: o bastante para `/bin/<nome>` e
/// `/programas/<arquitetura>/<nome>`, e curto para o código instalado no
/// armazém — `/armazem/compartilhado/codigo/vindo` tem 35 —, que um
/// processo não conseguia executar pelo caminho que ele mesmo gravou.
const MAX_NOME: usize = MAX_CAMINHO;

static CHAMADAS: AtomicU64 = AtomicU64::new(0);
static BIFURCACOES: AtomicU64 = AtomicU64::new(0);
static TROCAS_DE_IMAGEM: AtomicU64 = AtomicU64::new(0);
/// Quantas vezes uma troca de imagem deu a vez e pediu para rodar de novo,
/// com a ordem das gravações nas mãos de outro fio — ver [`executar`].
static TROCAS_ADIADAS: AtomicU64 = AtomicU64::new(0);
static RECUSADAS: AtomicU64 = AtomicU64::new(0);
static BYTES_ESCRITOS: AtomicU64 = AtomicU64::new(0);
/// Quantas chamadas a `mapear` deram certo, e quantas páginas elas deram.
static MAPEAMENTOS: AtomicU64 = AtomicU64::new(0);
static PAGINAS_MAPEADAS: AtomicU64 = AtomicU64::new(0);

/// Código de saída do último processo encerrado, se houve algum.
///
/// `i64::MIN` marca "nenhum": um processo pode sair com qualquer valor, e
/// usar zero como sentinela confundiria "saiu com sucesso" com "não rodou".
///
/// # Por que isto não é a resposta que um processo quer
///
/// Porque é uma global, e "o último" deixou de ser uma pergunta respondível
/// quando `bifurcar` apareceu: dois filhos que saem deixam um valor só, e
/// quem perguntou não sabe de quem ele é. O caso da bifurcação contorna isso
/// lendo os dois códigos do anel de log — o que serve a um teste e não serve
/// a um programa.
///
/// A resposta por processo é [`esperar`], que guarda o código **no fio** e o
/// entrega a quem tem direito a ele. Esta global fica porque continua sendo
/// útil ao agente e à suíte: ela responde "alguma coisa saiu, e com quanto",
/// que é uma pergunta legítima de quem observa a máquina de fora.
static ULTIMA_SAIDA: AtomicI64 = AtomicI64::new(i64::MIN);

/// Quantos processos já encerraram.
///
/// Passou a ser necessário quando `bifurcar` apareceu: com um processo só,
/// "houve saída" e "a saída foi esta" eram a mesma pergunta. Com dois, quem
/// espera precisa saber **quantas** já aconteceram antes de olhar qualquer
/// coisa.
static SAIDAS: AtomicU64 = AtomicU64::new(0);

/// Confere que `[inicio, inicio + tamanho)` está inteiramente na faixa do
/// usuário.
///
/// # Por que a soma é conferida
///
/// Porque os dois números vêm do usuário. `inicio + tamanho` com valores
/// grandes transborda, e um transbordo silencioso produziria uma faixa que
/// *parece* pequena e válida enquanto aponta para qualquer lugar.
///
/// `checked_add` transforma o ataque num erro comum — e num erro, e não num
/// número. Saturar também impediria o transbordo, mas devolveria uma faixa
/// que continua parecendo legítima; recusar diz o que aconteceu.
pub fn validar_faixa(inicio: u64, tamanho: u64) -> Result<(), i64> {
    validar_faixa_ate(inicio, tamanho, MAX_TRANSFERENCIA)
}

/// [`validar_faixa`], com `teto` no lugar do de uma transferência comum:
/// para as cópias cujo tamanho já tem outro limite — o anexo de um pedido,
/// até `MAIOR_ANEXO`; a resposta de um pedido, que o kernel montou, e não
/// o processo. Com o teto comum, as duas eram cortadas em 4 KiB, contra o
/// que a interface promete: um anexo de 5 KiB era recusado, e uma resposta
/// de 5 KiB — um `net.recv` de 4096 bytes, em base64 — nunca chegava ao
/// programa, que ouvia `TAMANHO_INVALIDO` a cada vez que a buscava.
pub fn validar_faixa_ate(inicio: u64, tamanho: u64, teto: u64) -> Result<(), i64> {
    if tamanho == 0 {
        return Ok(());
    }
    if tamanho > teto {
        return Err(erro::TAMANHO_INVALIDO);
    }
    let fim = inicio.checked_add(tamanho).ok_or(erro::ENDERECO_INVALIDO)?;
    if inicio < BASE || fim > TETO {
        return Err(erro::ENDERECO_INVALIDO);
    }

    // Estar na faixa não basta: a página pode não estar mapeada. Conferimos
    // página a página, porque uma faixa pode atravessar a fronteira entre uma
    // mapeada e outra que não.
    let mut endereco = inicio & !(crate::arch::TAMANHO_PAGINA - 1);
    while endereco < fim {
        if crate::arch::traduzir(endereco).is_none() {
            return Err(erro::ENDERECO_INVALIDO);
        }
        endereco += crate::arch::TAMANHO_PAGINA;
    }
    Ok(())
}

/// Como [`validar_faixa`], e a faixa inteira precisa ser **gravável** pelo
/// processo.
///
/// # Por que mapeada não basta
///
/// Porque o kernel escreve nela, pelo anel zero, com a proteção de escrita
/// do processador ligada. Uma página de código é do processo e está
/// mapeada — passa por [`validar_faixa`] — e é só de leitura: a escrita do
/// kernel falhava ali, a falha era do **kernel**, e era fatal. Qualquer
/// processo derrubava a máquina com um `ler` para o endereço de uma função.
/// Medido com o programa `ponteiros`: `FALHA FATAL #1: page_fault`, com o
/// endereço acusado dentro do código dele.
///
/// Uma página de cópia na escrita conta como gravável, e é de propósito: o
/// processo pode escrever nela, e a escrita do kernel é resolvida pelo
/// tratador de falha como a dele seria — ver `resolver_copia_na_escrita`.
pub fn validar_escrita(inicio: u64, tamanho: u64) -> Result<(), i64> {
    validar_escrita_ate(inicio, tamanho, MAX_TRANSFERENCIA)
}

/// [`validar_escrita`], com `teto` no lugar do de uma transferência comum —
/// ver [`validar_faixa_ate`].
pub fn validar_escrita_ate(inicio: u64, tamanho: u64, teto: u64) -> Result<(), i64> {
    validar_faixa_ate(inicio, tamanho, teto)?;
    if tamanho == 0 {
        return Ok(());
    }
    let fim = inicio + tamanho;
    let mut endereco = inicio & !(crate::arch::TAMANHO_PAGINA - 1);
    while endereco < fim {
        if !crate::arch::gravavel_pelo_usuario(endereco) {
            return Err(erro::ENDERECO_INVALIDO);
        }
        endereco += crate::arch::TAMANHO_PAGINA;
    }
    Ok(())
}

/// Atende uma chamada de sistema. Chamado pelo backend de arquitetura.
/// # Safety
///
/// `quadro` precisa apontar para o quadro de usuário desta chamada, montado
/// pelo backend de arquitetura. `bifurcar` e `executar` o leem e o reescrevem.
pub unsafe fn despachar(
    numero: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    quadro: *mut core::ffi::c_void,
) -> i64 {
    CHAMADAS.fetch_add(1, Ordering::Relaxed);

    match numero {
        numero::SAIR => sair(a0 as i64),
        numero::ESCREVER => escrever(a0, a1, a2),
        numero::ID => crate::fios::id_atual() as i64,
        // A vez é dada ao voltar, pelo backend — ver
        // [`crate::fios::pedir_cessao`] para por que não daqui.
        numero::CEDER => {
            crate::fios::pedir_cessao();
            0
        }
        numero::ABRIR => abrir(a0, a1),
        numero::LER => ler(a0, a1, a2),
        numero::FECHAR => fechar(a0),
        numero::ESPERAR => esperar(a0, a1),
        numero::MAPEAR => mapear(a0, a1),
        numero::ESCUTAR => escutar(a0, a1),
        numero::SUPERFICIE => superficie(a0, a1),
        numero::CONTROLAR => controlar(a0, a1, a2),
        numero::DESCREVER => descrever(a0, a1, a2),
        numero::TERMINAL => terminal(a0),
        numero::VALOR => valor(a0, a1, a2),
        numero::PEDIR => crate::nativo::pedir(a0, a1),
        numero::RESPOSTA => crate::nativo::resposta(a0, a1),
        numero::PEDIR_COM_ANEXO => crate::nativo::pedir_com_anexo(a0, a1, a2),
        // SAFETY: o quadro é o desta chamada, garantido por quem nos chamou.
        numero::BIFURCAR => unsafe { bifurcar(quadro) },
        numero::EXECUTAR => unsafe { executar(quadro, a0, a1) },
        _ => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::NUMERO_INVALIDO
        }
    }
}

/// O maior pedido que `mapear` atende de uma vez: 16 MiB.
///
/// Não é cota — uma cota por processo é trabalho da fase de consentimento, e
/// sem ela um processo pode pedir de 16 em 16 até o fim da memória, e ouvir
/// [`erro::SEM_MEMORIA`]. É teto de **latência**: a chamada roda com as
/// interrupções mascaradas, e zerar 4096 páginas de uma vez já é o bastante
/// para um tique do relógio esperar.
pub const MAIOR_MAPEAMENTO: u64 = 16 * 1024 * 1024;

/// Confere uma faixa que o processo quer ocupar com memória nova: alinhada,
/// dentro de [`protocolo::usuario::MAPEAVEL`], e livre. Os mesmos erros para
/// `mapear` e para `superficie`, porque a pergunta é a mesma.
fn conferir_faixa_livre(endereco: u64, tamanho: u64) -> Result<(), i64> {
    use crate::arch::TAMANHO_PAGINA;
    let (inicio, fim) = protocolo::usuario::MAPEAVEL;

    if !endereco.is_multiple_of(TAMANHO_PAGINA) {
        return Err(erro::ENDERECO_INVALIDO);
    }
    // A soma vem do usuário: conferida antes de comparar.
    let Some(ate) = endereco.checked_add(tamanho) else {
        return Err(erro::ENDERECO_INVALIDO);
    };
    if endereco < inicio || ate > fim {
        return Err(erro::ENDERECO_INVALIDO);
    }
    let paginas = tamanho.div_ceil(TAMANHO_PAGINA);
    if (0..paginas).any(|i| crate::arch::traduzir(endereco + i * TAMANHO_PAGINA).is_some()) {
        return Err(erro::JA_MAPEADO);
    }
    Ok(())
}

/// `mapear(endereco, tamanho)`: memória nova para o processo.
///
/// # Quem escolhe o endereço, e por quê
///
/// O processo, como num `mmap` com endereço fixo. A alternativa — o kernel
/// guardar onde o monte de cada processo termina, como o `brk` — precisaria
/// de estado novo por processo, e esse estado teria de acompanhar `fork`
/// (copiado) e `exec` (zerado). Com o endereço vindo do processo, o estado
/// mora na memória dele: o `fork` o copia junto com o resto, e o `exec` o
/// joga fora junto com o resto. O que o kernel guarda é o que ele sempre
/// guardou — as tabelas de páginas.
///
/// # Tudo ou nada
///
/// A faixa inteira é conferida antes de a primeira página ser mapeada, e
/// uma falha no meio desfaz as que já foram: um erro devolvido com metade da
/// faixa mapeada deixaria o processo sem saber o que tem.
fn mapear(endereco: u64, tamanho: u64) -> i64 {
    use crate::arch::TAMANHO_PAGINA;

    if !endereco.is_multiple_of(TAMANHO_PAGINA) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::ENDERECO_INVALIDO;
    }
    if tamanho == 0 || !tamanho.is_multiple_of(TAMANHO_PAGINA) || tamanho > MAIOR_MAPEAMENTO {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::TAMANHO_INVALIDO;
    }
    match conferir_faixa_livre(endereco, tamanho) {
        Ok(()) => {}
        Err(erro::JA_MAPEADO) => return erro::JA_MAPEADO,
        Err(e) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return e;
        }
    }

    let paginas = tamanho / TAMANHO_PAGINA;

    for i in 0..paginas {
        let pagina = endereco + i * TAMANHO_PAGINA;
        if crate::paginacao::mapear_novo(pagina, crate::arch::Permissoes::DADOS_USUARIO).is_err() {
            for j in 0..i {
                let _ = crate::paginacao::desmapear_e_liberar(endereco + j * TAMANHO_PAGINA);
            }
            return erro::SEM_MEMORIA;
        }
    }

    MAPEAMENTOS.fetch_add(1, Ordering::Relaxed);
    PAGINAS_MAPEADAS.fetch_add(paginas, Ordering::Relaxed);
    0
}

/// `sair(codigo)`.
///
/// Marca o fio como encerrado e **retorna**, em vez de trocar de contexto aqui
/// mesmo. A troca é trabalho do backend de arquitetura, que faz isso logo
/// depois — ver [`crate::fios::marcar_terminado`] para o porquê: no ARM esta
/// função roda dentro de um handler de exceção, e ceder de lá aninharia uma
/// exceção sobre a outra.
fn sair(codigo: i64) -> i64 {
    ULTIMA_SAIDA.store(codigo, Ordering::SeqCst);
    SAIDAS.fetch_add(1, Ordering::SeqCst);
    crate::log_info!("usuario", "processo encerrou com codigo {}", codigo);
    // O código vai junto: é `marcar_terminado` quem o guarda no fio e quem
    // acorda o pai, e os dois precisam acontecer na mesma seção crítica.
    // `ULTIMA_SAIDA` acima continua existindo, mas é uma global — com dois
    // processos saindo ela guarda o último, e "o último" não é pergunta que
    // alguém queira fazer. Quem quer saber de um processo específico usa
    // `esperar`.
    crate::fios::marcar_terminado(Some(codigo));
    codigo
}

/// `escrever(descritor, ptr, tamanho)`: bytes do usuário para onde o
/// descritor apontar.
///
/// # Por que existe um descritor se só há um destino possível
///
/// Porque o argumento faz parte da ABI, e a ABI é a única coisa aqui que não
/// se corrige depois: mudá-la quebra todo programa de usuário já escrito. O
/// destino é o que pode crescer sem quebrar ninguém — um arquivo, um socket,
/// outro processo —, e é justamente isso que a indireção protege.
fn escrever(descritor: u64, ponteiro: u64, tamanho: u64) -> i64 {
    // O descritor primeiro, antes de olhar o ponteiro. A ordem importa: um
    // processo que varra endereços com um descritor inválido não deve
    // conseguir distinguir "não mapeado" de "mapeado" pela resposta.
    //
    // # Por que a tabela é consultada, e não uma constante
    //
    // Porque a tabela é do processo e muda: um descritor aberto por `abrir`
    // não existia quando o programa começou, e um fechado por `fechar` deixou
    // de existir. Antes desta etapa havia um `static` de três posições, e ele
    // dava a resposta certa por não haver nenhuma outra possível.
    let nivel = match crate::fios::com_descritores(|t| t.alvo(descritor)).flatten() {
        Some(descritores::Alvo::Terminal { chave }) => {
            return escrever_no_terminal(chave, ponteiro, tamanho);
        }
        Some(descritores::Alvo::Registro) => crate::log::Level::Info,
        Some(descritores::Alvo::Diagnostico) => crate::log::Level::Error,
        // Um arquivo não recebe escrita neste kernel, e um número que não
        // está na tabela não recebe nada. As duas respostas são a mesma de
        // propósito: um processo que sondasse descritores alheios não deve
        // aprender, pelo motivo, qual deles existe.
        Some(
            descritores::Alvo::Arquivo { .. }
            | descritores::Alvo::Eventos { .. }
            | descritores::Alvo::Superficie { .. },
        )
        | None => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return erro::DESCRITOR_INVALIDO;
        }
    };

    if let Err(e) = validar_faixa(ponteiro, tamanho) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }
    if tamanho == 0 {
        return 0;
    }

    // SAFETY: `validar_faixa` confirmou que a faixa inteira está na metade do
    // usuário e mapeada. Lemos como bytes, então não há alinhamento a
    // respeitar nem interpretação a errar.
    let bytes = unsafe { core::slice::from_raw_parts(ponteiro as *const u8, tamanho as usize) };

    // Texto do usuário não é confiável nem como UTF-8. Substituir em vez de
    // recusar mantém a chamada útil para quem escreve bytes crus.
    let texto = core::str::from_utf8(bytes).unwrap_or("<bytes nao-utf8>");
    let legivel = texto.len() == tamanho as usize;

    // Chamada direta em vez de macro porque o número de volta importa: o
    // registro cabe 160 bytes e esta chamada aceita até 4096. Devolver o
    // tamanho pedido depois de guardar menos é dizer ao programa que escreveu
    // o que não escreveu — e programa nenhum tem como desconfiar.
    //
    // Uma escrita curta é a resposta certa, e é o que todo `write` faz: quem
    // chamou repete com o resto. Aqui isso produz um registro por pedaço, que
    // é o desfecho útil — nada se perde e cada pedaço fica datado.
    let guardados =
        crate::log::registrar(nivel, crate::log::DOS_PROCESSOS, format_args!("{}", texto));

    // Quando o texto não era UTF-8 o que foi ao registro é um marcador, não o
    // texto: aí o que se consumiu foi o buffer inteiro, e o tamanho pedido é a
    // resposta honesta.
    let aceitos = if legivel {
        guardados.min(tamanho as usize) as u64
    } else {
        tamanho
    };

    BYTES_ESCRITOS.fetch_add(aceitos, Ordering::Relaxed);
    aceitos as i64
}

/// Maior caminho que `abrir` aceita.
///
/// O nome é copiado para a pilha do kernel, e a pilha de um fio tem tamanho
/// fixo. Um teto explícito é o que impede um processo de escolher quanto da
/// pilha do kernel ele quer ocupar.
const MAX_CAMINHO: usize = 128;

static ABERTURAS: AtomicU64 = AtomicU64::new(0);
static LEITURAS: AtomicU64 = AtomicU64::new(0);
static BYTES_LIDOS: AtomicU64 = AtomicU64::new(0);

/// Copia um caminho do espaço do usuário para a pilha do kernel.
///
/// Devolve o buffer e quantos bytes valem, porque devolver uma `&str` que
/// aponta para dentro do buffer exigiria que o buffer sobrevivesse — e ele é
/// local de quem chamou.
fn copiar_caminho(ponteiro: u64, tamanho: u64) -> Result<([u8; MAX_CAMINHO], usize), i64> {
    if tamanho == 0 || tamanho as usize > MAX_CAMINHO {
        return Err(erro::TAMANHO_INVALIDO);
    }
    validar_faixa(ponteiro, tamanho)?;

    let mut buffer = [0u8; MAX_CAMINHO];
    let tamanho = tamanho as usize;
    // SAFETY: `validar_faixa` confirmou que a faixa está no espaço do usuário
    // e mapeada, e ainda estamos no espaço de endereços em que ela vale.
    unsafe {
        core::ptr::copy_nonoverlapping(ponteiro as *const u8, buffer.as_mut_ptr(), tamanho);
    }
    Ok((buffer, tamanho))
}

/// `abrir(ptr, tamanho)`: abre um arquivo e devolve o descritor dele.
///
/// # Por que o caminho é resolvido aqui e o vnode guardado
///
/// Porque é isso que um descritor **é**: o resultado de uma resolução de nome
/// feita uma vez. Guardar o caminho e resolvê-lo a cada leitura daria outra
/// coisa — um nome que pode passar a apontar para outro arquivo entre duas
/// leituras —, e é justamente a diferença que o Unix tem desde sempre.
fn abrir(ponteiro: u64, tamanho: u64) -> i64 {
    let (buffer, tamanho) = match copiar_caminho(ponteiro, tamanho) {
        Ok(par) => par,
        Err(e) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return e;
        }
    };

    let Ok(caminho) = core::str::from_utf8(&buffer[..tamanho]) else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::NAO_ENCONTRADO;
    };

    // A vez, antes de o gate decidir: sem ela, o processo dorme e a chamada
    // roda de novo — ver `crate::contrapressao`.
    if !crate::contrapressao::vez_da_chamada() {
        return 0;
    }
    // Antes de resolver: um processo que um agente lançou abre o que o papel
    // do agente lê, e nada mais. Decidir antes de olhar o disco também não
    // conta a quem foi recusado se o caminho existe.
    if !crate::autorizacao::autorizar_processo(Permissao::FsRead, caminho, "fs.open").permite() {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::NEGADO;
    }

    let vnode = match crate::vfs::resolver(caminho) {
        Ok(vnode) => vnode,
        Err(_) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return erro::NAO_ENCONTRADO;
        }
    };
    if vnode.no.tipo != crate::vfs::Tipo::Arquivo {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::NAO_EH_ARQUIVO;
    }

    match crate::fios::com_descritores(|t| t.abrir(vnode)) {
        Some(Some(fd)) => {
            ABERTURAS.fetch_add(1, Ordering::Relaxed);
            fd as i64
        }
        // A tabela do processo está cheia, ou não há fio atual. A segunda não
        // acontece numa chamada de sistema — ela exige um processo, e um
        // processo exige um fio.
        _ => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::SEM_DESCRITOR
        }
    }
}

/// `ler(descritor, ptr, tamanho)`: bytes de onde o descritor apontar.
///
/// # Os três tempos, e por que eles não podem virar um
///
/// O alvo sai da tabela com a trava do escalonador na mão; a leitura acontece
/// **fora** dela; a posição é avançada com a trava de novo. Ler lá dentro
/// pararia o escalonador pelo tempo de uma ida ao disco — com as interrupções
/// desligadas, e portanto sem nem o relógio andando.
///
/// O preço dos três tempos é uma janela: entre pegar o alvo e avançar a
/// posição, outro fio poderia mexer no mesmo descritor. Não pode acontecer
/// hoje — a tabela é do processo e um processo tem um fio só —, e no dia em
/// que um processo tiver dois, é aqui que a corrida mora.
fn ler(descritor: u64, ponteiro: u64, tamanho: u64) -> i64 {
    // O descritor primeiro, antes de olhar o ponteiro — a mesma ordem de
    // `escrever`, e pelo mesmo motivo: um processo que varra endereços com um
    // descritor inválido não deve distinguir "mapeado" de "não mapeado" pela
    // resposta.
    let Some(Some(alvo)) = crate::fios::com_descritores(|t| t.alvo(descritor)) else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    };
    if let descritores::Alvo::Eventos { chave } = alvo {
        return ler_eventos(chave, ponteiro, tamanho);
    }
    if let descritores::Alvo::Terminal { chave } = alvo {
        return ler_do_terminal(chave, ponteiro, tamanho);
    }
    let descritores::Alvo::Arquivo { vnode, posicao } = alvo else {
        // Os destinos de log não leem. Devolver zero fingiria um arquivo
        // vazio, e um programa que leia até o fim entenderia isso como "o
        // arquivo acabou" em vez de "este descritor não é de leitura".
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    };

    if let Err(e) = validar_escrita(ponteiro, tamanho) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }
    if tamanho == 0 {
        return 0;
    }

    // Os bytes passam por um buffer do kernel antes de chegar ao usuário.
    //
    // Escrever direto no ponteiro do usuário pareceria mais barato e seria
    // errado: a leitura pode levar milissegundos no disco, e o relógio
    // preempta o fio no meio dela. Quando ele voltar, o espaço de endereços
    // ativo é outro — e a escrita teria ido para a memória de outro processo,
    // no mesmo endereço.
    let mut buffer = alloc::vec![0u8; tamanho as usize];
    let lidos = match crate::vfs::ler_em(&vnode, posicao, &mut buffer) {
        Ok(lidos) => lidos,
        Err(motivo) => {
            crate::log_warn!("usuario", "ler falhou: {}", motivo.motivo());
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return match motivo {
                crate::vfs::Erro::Mudou => erro::MUDOU,
                _ => erro::ENDERECO_INVALIDO,
            };
        }
    };

    if lidos > 0 {
        // SAFETY: `validar_faixa` confirmou que a faixa inteira está no
        // espaço do usuário e mapeada, e `lidos` não passa de `tamanho`.
        // Estamos no espaço de endereços em que ela vale: a preempção durante
        // a leitura acima devolve o fio ao mesmo espaço antes de continuar.
        unsafe {
            core::ptr::copy_nonoverlapping(buffer.as_ptr(), ponteiro as *mut u8, lidos);
        }
    }

    crate::fios::com_descritores(|t| t.avancar(descritor, lidos as u64));
    LEITURAS.fetch_add(1, Ordering::Relaxed);
    BYTES_LIDOS.fetch_add(lidos as u64, Ordering::Relaxed);
    lidos as i64
}

/// Quantos eventos uma leitura entrega, no máximo.
///
/// Eles passam por um buffer na pilha do kernel antes de ir ao processo —
/// ver [`ler_eventos`] —, e dezesseis são 512 bytes. Um programa que queira
/// mais lê de novo; a fila não perde nada entre uma leitura e outra.
const EVENTOS_POR_LEITURA: usize = 16;

/// `escutar(ptr, tamanho)`: torna o processo o ouvinte do canal de eventos
/// com o nome dado, e devolve um descritor para ler dele.
///
/// Num [nome do sistema](crate::eventos::NOMES_DO_SISTEMA), só com
/// `system.listen`: a recusa é `NEGADO`, e a decisão vai à auditoria — ver
/// [`protocolo::usuario::numero::ESCUTAR`].
fn escutar(ponteiro: u64, tamanho: u64) -> i64 {
    if tamanho == 0 || tamanho as usize > crate::eventos::NOME_MAX {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::TAMANHO_INVALIDO;
    }
    if let Err(e) = validar_faixa(ponteiro, tamanho) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }
    let mut nome = [0u8; crate::eventos::NOME_MAX];
    // SAFETY: `validar_faixa` confirmou a faixa no espaço do usuário e
    // mapeada, e estamos no espaço do processo que chamou; o tamanho cabe no
    // buffer pela conferência acima.
    unsafe {
        core::ptr::copy_nonoverlapping(ponteiro as *const u8, nome.as_mut_ptr(), tamanho as usize);
    }
    // Um nome do sistema — `terminal`, `janelas` — é de quem a política
    // deixa: o `escutar` dele é `system.listen`, decidido pelo gate e
    // gravado, permitido ou não, com o nome no recurso — como o
    // `terminal.attach` do pseudo-terminal. Quem o escuta recebe o que a
    // Pessoa pede ao Terminal e ao servidor de janelas (a DT-1, a 1(b)). Os
    // outros nomes continuam do primeiro que os escuta, sem decisão.
    let sistema = crate::eventos::nome_do_sistema(&nome[..tamanho as usize]);
    // A vez, antes de o gate decidir — ver `crate::contrapressao`.
    if sistema.is_some() && !crate::contrapressao::vez_da_chamada() {
        return 0;
    }
    if let Some(sistema) = sistema
        && !crate::autorizacao::autorizar_processo(
            Permissao::SystemListen,
            sistema,
            "system.listen",
        )
        .permite()
    {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::NEGADO;
    }
    let ouvinte = crate::fios::id_atual();
    // O teto por processo — um canal para o laço dele e um de folga — é
    // conferido em `eventos::escutar`, na mesma seção crítica que insere e
    // na mesma varredura: os canais são da máquina inteira, e um processo
    // que escutasse quantos nomes quisesse tiraria a vaga dos outros. A
    // recusa dele é o mesmo `OCUPADO` de sempre.
    let chave = match crate::eventos::escutar(&nome[..tamanho as usize], ouvinte) {
        Ok(chave) => chave,
        Err(crate::eventos::Recusa::NomeInvalido) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return erro::TAMANHO_INVALIDO;
        }
        Err(crate::eventos::Recusa::TetoDoOuvinte) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return erro::OCUPADO;
        }
        Err(crate::eventos::Recusa::Ocupado) => return erro::OCUPADO,
    };
    match crate::fios::com_descritores(|t| t.instalar(descritores::Alvo::Eventos { chave })) {
        Some(Some(descritor)) => descritor as i64,
        // Sem vaga na tabela, o canal aberto agora não teria como ser lido
        // por ninguém: ele é largado antes de a recusa voltar.
        _ => {
            crate::eventos::largar(chave, ouvinte);
            erro::SEM_DESCRITOR
        }
    }
}

/// `superficie(tamanho, endereco)`: uma camada do compositor, com os pixels
/// mapeados no processo — ver [`protocolo::usuario::numero::SUPERFICIE`] e
/// [`crate::superficies`].
///
/// A ordem das conferências é a de `mapear`: primeiro o que se sabe sem
/// tocar em nada — o tamanho, a faixa —, depois a criação, e o descritor por
/// último. Sem vaga de descritor, a superfície recém-criada é desfeita: um
/// processo não pode ficar com uma camada que ele não tem como controlar
/// nem fechar.
fn superficie(tamanho: u64, endereco: u64) -> i64 {
    let (largura, altura) = protocolo::usuario::superficie::de_tamanho(tamanho);
    let Some(bytes) = crate::superficies::bytes_de(largura, altura) else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::TAMANHO_INVALIDO;
    };
    match conferir_faixa_livre(endereco, bytes) {
        Ok(()) => {}
        Err(erro::JA_MAPEADO) => return erro::JA_MAPEADO,
        Err(e) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return e;
        }
    }

    let dono = crate::fios::id_atual();
    // A autoridade do processo é o principal da janela: quem ela não deixa
    // cobrir a que pede uma credencial, e o dono que a barra mostra (a DT-1,
    // a C1).
    let autoridade = crate::fios::autoridade_atual();
    let chave = match crate::superficies::criar(dono, autoridade, largura, altura, endereco) {
        Ok(chave) => chave,
        Err(crate::superficies::Recusa::SemTela) => return erro::SEM_TELA,
        Err(crate::superficies::Recusa::Tamanho) => return erro::TAMANHO_INVALIDO,
        Err(_) => return erro::SEM_MEMORIA,
    };
    match crate::fios::com_descritores(|t| t.instalar(descritores::Alvo::Superficie { chave })) {
        Some(Some(descritor)) => descritor as i64,
        _ => {
            crate::superficies::largar(chave, dono);
            erro::SEM_DESCRITOR
        }
    }
}

/// `controlar(descritor, operacao, argumento)`: mexe na camada de uma
/// superfície.
fn controlar(descritor: u64, op: u64, argumento: u64) -> i64 {
    let Some(Some(descritores::Alvo::Superficie { chave })) =
        crate::fios::com_descritores(|t| t.alvo(descritor))
    else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    };
    let dono = crate::fios::id_atual();
    let feito = if op == protocolo::usuario::superficie::operacao::ENTRADA {
        // O argumento é um descritor, e tem de ser de um canal que este
        // processo escuta: apontar a entrada de uma janela para o canal de
        // outro processo seria mandar a ele o que a pessoa digita aqui.
        match crate::fios::com_descritores(|t| t.alvo(argumento)) {
            Some(Some(descritores::Alvo::Eventos { chave: canal }))
                if crate::eventos::e_ouvinte(canal, dono) =>
            {
                crate::superficies::definir_entrada(chave, dono, canal)
            }
            _ => Err(crate::superficies::Recusa::Argumento),
        }
    } else if op == protocolo::usuario::superficie::operacao::FOCO {
        match argumento {
            1 => pedir_o_foco(chave, dono),
            0 => crate::superficies::soltar_o_foco_pedido(chave, dono),
            _ => Err(crate::superficies::Recusa::Argumento),
        }
    } else {
        crate::superficies::controlar(chave, dono, op, argumento)
    };
    match feito {
        Ok(()) => 0,
        Err(crate::superficies::Recusa::Argumento) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::ARGUMENTO_INVALIDO
        }
        // O foco sem motivo (a 2(a)), ou com um que o gate recusou (a 2(f)).
        Err(crate::superficies::Recusa::SemMotivo) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::NEGADO
        }
        // O foco num console que pede uma credencial (a 2(b)).
        Err(crate::superficies::Recusa::Segurado) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::OCUPADO
        }
        // O filho que herdou o descritor: para ele, este descritor não
        // aponta para nada que seja dele.
        Err(_) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::DESCRITOR_INVALIDO
        }
    }
}

/// O pedido de foco de um processo para a superfície da `chave` — o
/// caminho seguro da Pessoa (a DT-1: a 2(a), a 2(b) e a 2(f)):
///
/// 1. um motivo, uma vez — a superfície acaba de abrir, ou a barra chamou o
///    processo pela Pessoa ([`crate::superficies::motivo_do_foco`]); sem
///    ele, `NEGADO`, sem decisão: o foco muda pelo clique;
/// 2. o foco não sai de um console cuja linha pede uma credencial
///    ([`crate::superficies::foco_segurado`]): `OCUPADO`, antes do gate —
///    um pedido que a linha recusa não pede decisão;
/// 3. a decisão do gate: `system.listen`, a permissão dos nomes do sistema
///    (a 1(b)), gravada permitida ou não, com o motivo no recurso
///    (`abertura` ou `barra`) — a janela de outro principal só ganha o foco
///    pelo clique: `NEGADO`;
/// 4. a troca, com a linha de credencial conferida de novo junto dela, e
///    sem um clique da Pessoa desde o motivo
///    ([`crate::superficies::pedir_o_foco`]).
///
/// O motivo se gasta no passo 1, dado o foco ou não: a recusa não deixa um
/// pedido guardado para depois da credencial.
fn pedir_o_foco(
    chave: crate::superficies::Chave,
    dono: u64,
) -> Result<(), crate::superficies::Recusa> {
    // A vez, antes de o motivo se gastar e de o gate decidir — ver
    // `crate::contrapressao`. Sem ela, nada mudou, e a chamada roda de novo.
    if !crate::contrapressao::vez_da_chamada() {
        return Ok(());
    }
    let Some(pedido) = crate::superficies::motivo_do_foco(chave, dono)? else {
        return Ok(());
    };
    if crate::superficies::foco_segurado() {
        crate::superficies::foco_negado();
        return Err(crate::superficies::Recusa::Segurado);
    }
    if !crate::autorizacao::autorizar_processo(
        Permissao::SystemListen,
        pedido.motivo.recurso(),
        "surface.focus",
    )
    .permite()
    {
        crate::superficies::foco_negado();
        return Err(crate::superficies::Recusa::SemMotivo);
    }
    crate::superficies::pedir_o_foco(chave, dono, pedido)
}

/// `descrever(descritor, ptr, tamanho)`: o que a janela de uma superfície é,
/// para a árvore semântica — ver [`protocolo::usuario::descricao`].
fn descrever(descritor: u64, ponteiro: u64, tamanho: u64) -> i64 {
    let Some(Some(descritores::Alvo::Superficie { chave })) =
        crate::fios::com_descritores(|t| t.alvo(descritor))
    else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    };
    if tamanho == 0 || tamanho as usize > protocolo::usuario::descricao::MAIOR {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::TAMANHO_INVALIDO;
    }
    if let Err(e) = validar_faixa(ponteiro, tamanho) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }
    let mut copia = alloc::vec![0u8; tamanho as usize];
    // SAFETY: `validar_faixa` confirmou a faixa no espaço do usuário e
    // mapeada, e estamos no espaço do processo que chamou; a cópia tem o
    // tamanho dela.
    unsafe {
        core::ptr::copy_nonoverlapping(ponteiro as *const u8, copia.as_mut_ptr(), copia.len());
    }
    let Ok(texto) = core::str::from_utf8(&copia) else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::ARGUMENTO_INVALIDO;
    };
    match crate::superficies::descrever(chave, crate::fios::id_atual(), texto) {
        Ok(()) => 0,
        Err(crate::superficies::Recusa::Argumento) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::ARGUMENTO_INVALIDO
        }
        Err(_) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::DESCRITOR_INVALIDO
        }
    }
}

/// Quantos bytes uma leitura ou escrita do pseudo-terminal move, no máximo.
///
/// Passam por um buffer na pilha do kernel, pelo motivo de [`ler_eventos`]. O
/// resto fica para a próxima chamada — as duas direções aceitam uma resposta
/// parcial.
const BYTES_DO_TERMINAL: usize = 512;

/// `terminal(canal)`: abre o pseudo-terminal, com os avisos de saída no
/// canal de eventos do descritor `canal`.
///
/// O canal tem de ser um que este processo escuta: o aviso vai para quem
/// ouve o canal, e um processo que apontasse o canal de outro faria o kernel
/// acordar um processo alheio a cada linha impressa.
fn terminal(canal: u64) -> i64 {
    // O pseudo-terminal é a linha de comando da pessoa: o que se digita nele
    // o interpretador executa como ela. Prender-se a ele é `terminal.attach`,
    // uma permissão que a política enumera — no papel `sistema`, e em nenhum
    // dos agentes: um processo que um agente lançou não o abre, nem quando
    // ele está livre, com a janela do Terminal fechada. A vez antes — ver
    // `crate::contrapressao`.
    if !crate::contrapressao::vez_da_chamada() {
        return 0;
    }
    if !crate::autorizacao::autorizar_processo(Permissao::TerminalAttach, "", "terminal.attach")
        .permite()
    {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::NEGADO;
    }
    let fio = crate::fios::id_atual();
    let Some(Some(descritores::Alvo::Eventos { chave: canal })) =
        crate::fios::com_descritores(|t| t.alvo(canal))
    else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    };
    if !crate::eventos::e_ouvinte(canal, fio) {
        // O filho de um `fork` com o descritor do pai: o canal não é dele.
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    }
    let chave = match crate::pseudoterminal::abrir(fio, canal) {
        Ok(chave) => chave,
        Err(crate::pseudoterminal::Recusa::Ocupado) => return erro::OCUPADO,
    };
    match crate::fios::com_descritores(|t| t.instalar(descritores::Alvo::Terminal { chave })) {
        Some(Some(descritor)) => descritor as i64,
        _ => {
            crate::pseudoterminal::fechar(chave, fio);
            erro::SEM_DESCRITOR
        }
    }
}

/// `escrever` no pseudo-terminal: digitar no interpretador.
///
/// O que o Terminal digita pode ser uma senha — a do login, a da `senha`, a
/// do pareamento —, e a cópia que passa pela pilha do kernel é zerada antes
/// de a chamada voltar, também quando ela recusa o texto.
fn escrever_no_terminal(chave: crate::pseudoterminal::Chave, ponteiro: u64, tamanho: u64) -> i64 {
    if let Err(e) = validar_faixa(ponteiro, tamanho) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }
    let n = (tamanho as usize).min(BYTES_DO_TERMINAL);
    let mut copia = [0u8; BYTES_DO_TERMINAL];
    // SAFETY: `validar_faixa` confirmou a faixa no espaço do usuário e
    // mapeada, e estamos no espaço do processo que chamou; `n` cabe nela e
    // no buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(ponteiro as *const u8, copia.as_mut_ptr(), n);
    }
    let digitados = digitar_no_terminal(chave, &copia[..n]);
    politica::sigiloso::zerar(&mut copia);
    digitados
}

/// Digita `copia` no pseudo-terminal da `chave` — o miolo de
/// [`escrever_no_terminal`], que zera a cópia na volta.
fn digitar_no_terminal(chave: crate::pseudoterminal::Chave, copia: &[u8]) -> i64 {
    // Um caractere cortado no fim do pedaço não é texto inválido: é o começo
    // do próximo pedaço. Só o que vem antes dele é digitado agora.
    let texto = match core::str::from_utf8(copia) {
        Ok(texto) => texto,
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => {
            // SAFETY: `valid_up_to` é, por contrato, onde o UTF-8 válido acaba.
            unsafe { core::str::from_utf8_unchecked(&copia[..e.valid_up_to()]) }
        }
        Err(_) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return erro::ARGUMENTO_INVALIDO;
        }
    };
    match crate::pseudoterminal::escrever(chave, crate::fios::id_atual(), texto) {
        Some(aceitos) => aceitos as i64,
        None => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::DESCRITOR_INVALIDO
        }
    }
}

/// `ler` no pseudo-terminal: o que o kernel imprimiu, sem bloquear.
fn ler_do_terminal(chave: crate::pseudoterminal::Chave, ponteiro: u64, tamanho: u64) -> i64 {
    let n = (tamanho as usize).min(BYTES_DO_TERMINAL);
    if let Err(e) = validar_escrita(ponteiro, n as u64) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }
    let mut buffer = [0u8; BYTES_DO_TERMINAL];
    let Some(lidos) = crate::pseudoterminal::ler(chave, crate::fios::id_atual(), &mut buffer[..n])
    else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    };
    // SAFETY: `validar_escrita` confirmou os `n` bytes no espaço do usuário,
    // mapeados e graváveis, e `lidos <= n`.
    unsafe {
        core::ptr::copy_nonoverlapping(buffer.as_ptr(), ponteiro as *mut u8, lidos);
    }
    lidos as i64
}

/// `valor(descritor, ptr, tamanho)`: o texto mais antigo que um agente
/// pediu para um campo da janela da superfície — ver
/// [`protocolo::usuario::numero::VALOR`].
///
/// Passa por um buffer do kernel, pelo motivo de [`ler_eventos`]: a tranca
/// das superfícies não fica tomada enquanto se escreve na memória do
/// processo.
fn valor(descritor: u64, ponteiro: u64, tamanho: u64) -> i64 {
    use crate::superficies::SemValor;
    let Some(Some(descritores::Alvo::Superficie { chave })) =
        crate::fios::com_descritores(|t| t.alvo(descritor))
    else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::DESCRITOR_INVALIDO;
    };
    let n = (tamanho as usize).min(protocolo::usuario::descricao::MAIOR_TEXTO);
    if let Err(e) = validar_escrita(ponteiro, n as u64) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }
    let mut buffer = [0u8; protocolo::usuario::descricao::MAIOR_TEXTO];
    match crate::superficies::tirar_valor(chave, crate::fios::id_atual(), &mut buffer[..n]) {
        Ok(lidos) => {
            // SAFETY: `validar_escrita` confirmou os `n` bytes no espaço do
            // usuário, mapeados e graváveis, e `lidos <= n`.
            unsafe {
                core::ptr::copy_nonoverlapping(buffer.as_ptr(), ponteiro as *mut u8, lidos);
            }
            lidos as i64
        }
        Err(SemValor::Nenhum) => erro::NAO_ENCONTRADO,
        Err(SemValor::NaoCabe) => erro::TAMANHO_INVALIDO,
        Err(SemValor::NaoEhSua) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::DESCRITOR_INVALIDO
        }
    }
}

/// `ler` num canal de eventos: eventos inteiros, ou o fio estaciona.
///
/// # Por que passar por um buffer, se as interrupções estão mascaradas
///
/// Porque a cópia para o processo acontece **fora** da tranca dos canais, e
/// não dentro: escrever na memória do processo pode falhar numa página de
/// cópia na escrita e passar pelo tratador de falha, e isso não é coisa
/// para se fazer com a tranca de um recurso que handlers de interrupção
/// também tomam.
///
/// E o buffer é zerado antes de a chamada voltar — os eventos e os bytes de
/// cada um: um evento pode ser uma tecla da janela do Terminal, de uma
/// senha. O anel do canal já não a guarda (ver [`crate::eventos::colher`]);
/// a pilha do kernel também não.
fn ler_eventos(chave: crate::eventos::Chave, ponteiro: u64, tamanho: u64) -> i64 {
    let tamanho_do_evento = evento::TAMANHO as u64;
    // Um buffer menor que um evento é recusado, em vez de receber metade de
    // um — o formato só funciona se o leitor sempre souber onde um evento
    // começa.
    if tamanho < tamanho_do_evento {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::TAMANHO_INVALIDO;
    }
    let cabem = ((tamanho / tamanho_do_evento) as usize).min(EVENTOS_POR_LEITURA);
    if let Err(e) = validar_escrita(ponteiro, cabem as u64 * tamanho_do_evento) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }

    let mut eventos = [evento::Evento::default(); EVENTOS_POR_LEITURA];
    let lidos = match crate::eventos::colher(chave, crate::fios::id_atual(), &mut eventos[..cabem])
    {
        crate::eventos::Colheita::Entregues(n) => {
            for (i, e) in eventos[..n].iter().enumerate() {
                let mut bytes = e.em_bytes();
                // SAFETY: `validar_escrita` confirmou os `cabem` eventos no
                // espaço do usuário, mapeados e graváveis, e `i < n <= cabem`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        (ponteiro + i as u64 * tamanho_do_evento) as *mut u8,
                        bytes.len(),
                    );
                }
                politica::sigiloso::zerar(&mut bytes);
            }
            (n as u64 * tamanho_do_evento) as i64
        }
        // O fio foi estacionado. O backend de arquitetura reexecuta a
        // chamada quando ele acordar; o valor daqui não chega a ninguém.
        crate::eventos::Colheita::Estacionado => 0,
        crate::eventos::Colheita::NaoEhSeu => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::DESCRITOR_INVALIDO
        }
    };
    for e in eventos.iter_mut() {
        // SAFETY: `e` é um `&mut Evento` válido deste vetor; a escrita
        // volátil só impede o compilador de tirá-la — o vetor morre aqui.
        unsafe { core::ptr::write_volatile(e, evento::Evento::default()) };
    }
    lidos
}

/// `fechar(descritor)`: devolve a vaga à tabela do processo.
fn fechar(descritor: u64) -> i64 {
    // Um canal de eventos é largado antes da vaga: o nome fica livre para o
    // próximo ouvinte na hora, e não quando alguém tropeçar no ouvinte morto.
    //
    // Uma superfície, pelo mesmo motivo: a camada sai da tela quando o
    // processo fecha, e não quando ele morrer.
    match crate::fios::com_descritores(|t| t.alvo(descritor)) {
        Some(Some(descritores::Alvo::Eventos { chave })) => {
            crate::eventos::largar(chave, crate::fios::id_atual());
        }
        Some(Some(descritores::Alvo::Superficie { chave })) => {
            crate::superficies::largar(chave, crate::fios::id_atual());
        }
        Some(Some(descritores::Alvo::Terminal { chave })) => {
            crate::pseudoterminal::fechar(chave, crate::fios::id_atual());
        }
        _ => {}
    }
    match crate::fios::com_descritores(|t| t.fechar(descritor)) {
        Some(true) => 0,
        _ => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::DESCRITOR_INVALIDO
        }
    }
}

// O desfecho que `esperar` escreve é ABI, e mora com o resto dela — ver
// `protocolo::usuario::BYTES_DO_DESFECHO`.
pub use protocolo::usuario::{BYTES_DO_DESFECHO, desfecho};

/// `esperar(id, ponteiro)`: colhe um filho que terminou.
///
/// Devolve o identificador do filho colhido, e escreve o código de saída
/// dele no ponteiro quando ele não é nulo.
///
/// # Por que esta chamada precisa poder ser reexecutada
///
/// Porque ela é a única que bloqueia, e bloquear no ARM não é possível de
/// onde ela roda. Uma chamada de sistema ali acontece **dentro de um handler
/// de exceção**, e trocar de fio no meio dela abandonaria a pilha de kernel
/// em que o handler está — quando o fio voltasse, ele retomaria pelo quadro
/// da exceção, e não de dentro desta função. As linhas depois do bloqueio
/// nunca rodariam.
///
/// A saída é não bloquear aqui dentro. Quando não há filho para colher,
/// [`crate::fios::colher_filho`] marca o fio como
/// [`Estado::Esperando`](crate::fios::Estado) e esta função **retorna**; o
/// backend de arquitetura vê que o fio parou, o estaciona, e quando ele
/// acorda **chama a chamada de novo**, com os mesmos argumentos. A segunda
/// passagem acha o filho e devolve o resultado de verdade.
///
/// É o que um sistema operacional chama de chamada reiniciável, e o preço é
/// um invariante: `esperar` não pode ter efeito nenhum no caminho em que
/// devolve "ainda não". Ela não tem — só lê a tabela e marca o próprio fio.
///
/// O valor devolvido nesse caminho não chega a usuário nenhum: o backend o
/// descarta e reexecuta. Devolvemos zero por ser o mais inofensivo se um dia
/// alguém esquecer de descartá-lo.
fn esperar(alvo: u64, ponteiro: u64) -> i64 {
    // O ponteiro é conferido **antes** da colheita, e a ordem não é estilo.
    //
    // Colher é destrutivo: marca o filho como colhido e libera o zumbi para o
    // coletor. Conferindo depois, um ponteiro ruim recusaria a chamada com o
    // filho já consumido — o código de saída dele deixaria de existir, e a
    // segunda tentativa do processo ouviria que não há mais filho nenhum. Um
    // argumento inválido custaria a resposta em vez de custar a chamada.
    //
    // Medido: com a conferência depois da colheita, o caso do paciente
    // reprova — ele pede de propósito uma espera com o endereço 1 antes da
    // legítima, e do outro lado não acha mais o filho.
    if ponteiro != 0
        && let Err(erro) = validar_escrita(ponteiro, BYTES_DO_DESFECHO)
    {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro;
    }

    match crate::fios::colher_filho((alvo != 0).then_some(alvo)) {
        crate::fios::Colheita::Colhido(id, saida) => {
            if ponteiro != 0 {
                // O código **e** se ele vale. Ver [`BYTES_DO_DESFECHO`] para
                // por que a segunda palavra não é opcional.
                let (codigo, valeu) = match saida {
                    Some(codigo) => (codigo, desfecho::SAIU),
                    None => (0, desfecho::MORTO),
                };

                // SAFETY: `validar_faixa` conferiu acima que os dezesseis
                // bytes estão na faixa do usuário e mapeados, e estamos no
                // espaço de endereços do processo que chamou.
                //
                // Sem alinhamento garantido: o ponteiro vem do usuário, e um
                // `write` comum de `i64` num endereço ímpar é comportamento
                // indefinido no x86 e falha de alinhamento no ARM.
                unsafe {
                    let destino = ponteiro as *mut i64;
                    destino.write_unaligned(codigo);
                    destino.add(1).write_unaligned(valeu);
                }
            }
            id as i64
        }
        // O fio já saiu da lista do escalonador — quem o tirou foi a própria
        // colheita, na mesma seção crítica em que viu que não havia o que
        // colher. Esta chamada será reexecutada quando ele voltar; ver o
        // cabeçalho, e `fios::colher_filho` para o porquê de não haver aqui
        // uma segunda chamada marcando o estado.
        crate::fios::Colheita::Aguardando => 0,
        crate::fios::Colheita::SemFilhos => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::SEM_FILHOS
        }
    }
}

/// `bifurcar()`: duplica o processo.
///
/// O filho recebe uma cópia do espaço de endereços e acorda retornando `0`
/// desta mesma chamada; o pai recebe o identificador do fio do filho.
///
/// # Safety
///
/// `quadro` precisa ser o quadro de usuário desta chamada.
unsafe fn bifurcar(quadro: *mut core::ffi::c_void) -> i64 {
    // A vez, antes de tudo — a cota, que grava a recusa, e o gate: ver
    // `crate::contrapressao`.
    if !crate::contrapressao::vez_da_chamada() {
        return 0;
    }
    // O filho herda a autoridade, e conta na cota do papel dela.
    let autoridade = crate::fios::autoridade_atual();
    let Ok(cota) = crate::autorizacao::permitir_processo(autoridade, "process.fork") else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::NEGADO;
    };
    let espaco = match crate::paginacao::Espaco::clonar_o_ativo(programa::ENTRADA_PRIVADA) {
        Ok(espaco) => espaco,
        Err(motivo) => {
            crate::log_warn!("usuario", "bifurcar falhou: {}", motivo);
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return erro::SEM_MEMORIA;
        }
    };

    // A última palavra antes de o filho poder rodar: as perguntas do gate
    // sobre quem bifurca, de novo, menos a conta — o gate as fez antes de
    // copiar o espaço, e um `process.isolate`, uma credencial suspensa ou
    // a sessão que acaba no meio deixariam nascer um filho que o gate
    // recusaria; recusado, a recusa vai para a auditoria como a do gate, e
    // o filho não nasce. Passando, o filho, na auditoria, em nome do pai —
    // antes de ele poder rodar: o primeiro pedido do filho vem depois do
    // registro que diz quem o criou.
    let nasce = |id: crate::fios::IdFio| {
        crate::autorizacao::reconfirmar_bifurcacao(autoridade)
            .map_err(|_| "o gate recusou quem bifurca antes de o filho nascer")?;
        crate::autorizacao::auditar_bifurcacao(id.numero());
        Ok(())
    };
    // SAFETY: o quadro é o desta chamada e o espaço é cópia do ativo, que é o
    // do fio que chamou — exatamente o que `bifurcar` exige.
    match unsafe {
        crate::fios::bifurcar(
            crate::fios::NOME_DO_PROCESSO,
            quadro as *const _,
            espaco,
            cota,
            &nasce,
        )
    } {
        Ok(id) => {
            BIFURCACOES.fetch_add(1, Ordering::Relaxed);
            id.numero() as i64
        }
        Err(crate::fios::NaoNasceu::Cota(ocupacao)) => {
            crate::autorizacao::recusar_pela_cota(autoridade, "process.fork", ocupacao, cota);
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::NEGADO
        }
        // A recusa já está na auditoria, pela reconfirmação.
        Err(crate::fios::NaoNasceu::Recusado(_)) => {
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::NEGADO
        }
        Err(crate::fios::NaoNasceu::Falha(motivo)) => {
            crate::log_warn!("usuario", "bifurcar falhou: {}", motivo);
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            erro::SEM_VAGA_DE_FIO
        }
    }
}

/// `executar(ptr, tamanho)`: troca a imagem deste processo por outra.
///
/// Em caso de sucesso não retorna para quem chamou — retorna para o primeiro
/// endereço do programa novo, porque o quadro da chamada foi reescrito.
///
/// # O detalhe que não pode ser invertido
///
/// O nome é copiado para a pilha do kernel **antes** de a imagem ser trocada.
/// A troca (`programa::Preparada::trocar`) instala um espaço de endereços
/// novo, e no instante em que isso acontece o ponteiro do usuário deixa de
/// significar qualquer coisa: ele apontava para memória que já não está
/// mapeada. Ler depois seria ler o programa novo achando que é o nome.
///
/// # A ordem das gravações, que não se espera aqui
///
/// Os fluxos de que o processo é ponta acabam na troca — `o programa mudou`
/// (a DF-1) —, antes de a imagem nova rodar; e o fim muda a tabela dos
/// fluxos e vai à cadeia dentro da ordem das gravações, antes de acordar
/// quem espera (a regra do DN-2). Mas esta chamada roda num handler — no x86
/// com as interrupções mascaradas pelo `SFMask`, no ARM na pilha de exceção
/// do núcleo —, e ali não se espera a ordem nem se compacta o journal:
/// esperá-la era, na depuração, a asserção de
/// [`crate::persistencia::em_ordem`] nas duas arquiteturas; na de release,
/// o pânico de `ceder_cpu` no ARM e, no x86, um giro com as interrupções
/// mascaradas.
///
/// Então quem é ponta toma a ordem **sem esperar**
/// ([`crate::persistencia::em_ordem_sem_esperar`]), depois de tudo o que
/// pode falhar e antes do ponto sem volta, e a segura só por ele — a
/// decisão de novo (ver abaixo), a troca, que não falha — e pelo fim dos
/// fluxos. Largar o espaço anterior e mapear
/// a imagem nova vêm depois, com a ordem já solta: um trabalho do tamanho
/// do que o processo mapeou e do que a imagem pede, que a ordem — o ponto
/// de serialização do journal, dos comandos, das revogações e do coletor —
/// não segura (ver `programa::Trocada`). Com ela nas mãos de outro fio, a
/// chamada larga o que preparou — o processo segue intacto —, dá a vez e
/// roda de novo ([`crate::fios::ceder_e_reexecutar`]): a espera de
/// `em_ordem`, ceder e tentar outra vez, feita do lado de fora do handler.
/// E isso já antes do gate: com a ordem com outro, a chamada dá a vez sem
/// decidir, e a espera não grava uma decisão a cada volta.
///
/// # A decisão de novo, no ponto sem volta
///
/// O gate decide `process.run` sobre o caminho antes de o arquivo ser lido;
/// depois vêm a leitura, a conferência do código e a preparação da imagem —
/// o tempo do arquivo: a troca para o `livro` levou de 370 a 970 ms na
/// suíte. Uma revogação, uma política nova ou uma contenção que chegasse
/// nesse meio não parava a troca, que seguia com o `ALLOW` de antes (o F4
/// do adversário do AE-1). Agora, imediatamente antes de trocar, a decisão
/// é feita de novo — a mesma conta do gate, sobre a mesma permissão e o
/// mesmo caminho, com o registro, a política, a contenção e a confiança no
/// editor de agora
/// ([`crate::autorizacao::DecisaoDoProcesso::reconfirmar_com_o_codigo`]) —,
/// com o que mais mudou no meio: se o processo ainda pede — o fim pedido
/// sem o isolamento, com o teto de isolados cheio, que o gate não vê —, e
/// a confiança no editor da imagem nova, que a conferência do código
/// perguntou antes de preparar, pela mesma regra dela. Recusada, nada se
/// troca: a preparada sai, o processo segue com a imagem dele — ou, com o
/// fim pedido, morre na volta da chamada, sem a troca e sem o fim dos
/// fluxos por ela —, e ouve [`erro::NEGADO`], o mesmo do gate no começo da
/// chamada.
///
/// Quem é ponta de fluxo decide de novo com a ordem das gravações na mão,
/// dentro da mesma tomada da troca: a revogação e a política nova, que
/// gravam com a mesma ordem, ou são vistas — e recusam — ou vêm depois da
/// troca inteira. Quem não é ponta decide de novo sem a ordem, e sem
/// esperá-la — esperá-la aqui seria o defeito do AE-1 de volta —: isso
/// estreita a janela à troca, e não a fecha. Uma revogação que chega entre
/// a decisão de novo e a troca acha a imagem nova já no lugar, como uma de
/// um instante depois; cada pedido dela passa pelo gate, com o que valer
/// então.
///
/// # A execução da decisão, na auditoria
///
/// A decisão que o gate grava aqui ganha na cadeia o registro da execução
/// dela, que a cita, em cada um dos seis casos em que a troca permitida
/// não chega ao fim:
///
/// - o arquivo que não se lê (`ERROR`, com o motivo da leitura);
/// - o código que não confere (`DENY_POLICY`);
/// - a imagem que falha antes do ponto sem volta (`ERROR`, com o motivo):
///   a que não se confere — não é ELF, um segmento fora do lugar, o
///   manifesto que não se lê —, que o processo ouve como
///   `PROGRAMA_DESCONHECIDO`, ou o espaço novo sem memória, `SEM_MEMORIA`
///   (desde o #471, no lote A4; antes, as duas eram `SEM_MEMORIA`);
/// - a ordem que foi para outro fio **depois** de decidida (`CONFLICT`,
///   "adiada");
/// - a decisão feita de novo no ponto sem volta, recusada (o código e o
///   motivo da recusa: os do gate; `DENY_CONTAINED`, "processo encerrado",
///   do fim pedido no meio; ou `DENY_POLICY`, com o motivo da falta e o
///   editor, da confiança na imagem nova tirada no meio);
/// - a imagem nova que não se mapeia **depois** do ponto sem volta
///   (`ERROR`, com o motivo).
///
/// Nos cinco primeiros o processo segue intacto — o que tem o fim pedido
/// morre na volta da chamada, com a imagem dele. A volta adiada não muda
/// nada — a seguinte decide de novo, com a política de então. No último não
/// há para onde voltar: os fluxos de quem era ponta já acabaram na troca
/// (`o programa mudou`), o registro vai em nome de quem o gate decidiu — o
/// programa que pediu, e não o que o processo adotou na troca, que não
/// rodou uma instrução (o F2 do adversário do AE-1) —, e o processo acaba.
/// Dizer cada um é o que impede a cadeia de mostrar um `process.exec`
/// permitido sem troca nenhuma, ou sem o fim que a troca teve. A que chega
/// ao fim não grava execução: a imagem nova roda, e é o que a decisão
/// permitiu.
///
/// Quem não é ponta de fluxo nenhum nem dono de endpoint não toma a ordem:
/// não há fim a gravar. E não vira nenhum dos dois no meio da chamada —
/// abrir e aceitar um fluxo, e oferecer um endpoint, são pedidos do próprio
/// processo, e ele está aqui. Na suíte, que pede como o processo de outro
/// fio, a premissa é conferida depois da troca.
///
/// # A malha da imagem anterior (a M-EXEC)
///
/// Para a malha, a troca é o fim do processo, pelo mesmo caminho
/// ([`crate::malha::imagem_trocada`]), dentro da mesma tomada da ordem: as
/// designações e os avisos na fila saem, os fluxos de que ele é ponta
/// acabam (`o programa mudou`), os endpoints fecham e o que esperava neles
/// é anulado — o fecho e a anulação vão à auditoria com o motivo —, a
/// janela de nonces sai, e o que a imagem anterior mandou — as entregas, o
/// que ela ainda lia dos fluxos — segue para o destino, mas a nova não o
/// alcança. O dono de endpoint toma a ordem como quem é ponta: fechar um
/// endpoint acaba os pedidos de fluxo que esperavam nele, e isso se grava.
/// O fio, a autoridade e a proveniência do que foi mandado não mudam.
///
/// # Safety
///
/// `quadro` precisa ser o quadro de usuário desta chamada.
unsafe fn executar(quadro: *mut core::ffi::c_void, ponteiro: u64, tamanho: u64) -> i64 {
    if tamanho == 0 || tamanho as usize > MAX_NOME {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::TAMANHO_INVALIDO;
    }
    if let Err(e) = validar_faixa(ponteiro, tamanho) {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return e;
    }

    let mut buffer = [0u8; MAX_NOME];
    let tamanho = tamanho as usize;
    // SAFETY: `validar_faixa` confirmou que a faixa está no espaço do usuário
    // e mapeada, e ainda estamos no espaço de endereços em que ela vale.
    unsafe {
        core::ptr::copy_nonoverlapping(ponteiro as *const u8, buffer.as_mut_ptr(), tamanho);
    }

    let Ok(nome) = core::str::from_utf8(&buffer[..tamanho]) else {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::PROGRAMA_DESCONHECIDO;
    };
    // O programa vem do sistema de arquivos, e não mais de uma busca numa
    // tabela estática. A tabela continua existindo — ela é o que
    // `/bin` serve —, mas quem a consulta agora é o VFS, e trocá-la pelo
    // Btrfs não muda nenhuma linha daqui. É a promessa que o README fazia
    // desde que `executar` existe.
    //
    // Um nome sem barra é procurado em `/bin`, que é o caminho de busca
    // inteiro deste kernel. Um nome absoluto é usado como veio, o que já
    // permite executar qualquer coisa que esteja montada.
    let caminho = if nome.starts_with('/') {
        alloc::string::String::from(nome)
    } else {
        alloc::format!("{}/{}", crate::vfs::DIRETORIO_DOS_PROGRAMAS, nome)
    };

    // Quem é ponta de fluxo troca com a ordem das gravações na mão — ver o
    // cabeçalho. Com ela já com outro fio, a vez vai antes do gate: nada se
    // decide nem se grava a cada volta da espera.
    let fio = crate::fios::id_atual();
    let ponta = crate::fluxo::processo_e_ponta(fio);
    // O dono de endpoint também: o fecho dele, na troca, acaba os pedidos de
    // fluxo que esperavam nele, e grava — ver "A malha da imagem anterior".
    let com_a_ordem = ponta || crate::malha::processo_tem_endpoint(fio);
    if com_a_ordem && crate::persistencia::ordem_com_outro() {
        return adiar_a_troca();
    }

    // A vez, depois da espera pela ordem — que não gasta a ficha a cada
    // volta — e antes de o gate decidir: ver `crate::contrapressao`.
    if !crate::contrapressao::vez_da_chamada() {
        return 0;
    }
    // A decisão é sobre o caminho já resolvido: um nome sem barra vira o de
    // `/bin`, e é esse que a política confere.
    let decisao = crate::autorizacao::autorizar_processo_com_decisao(
        Permissao::ProcessRun,
        &caminho,
        "process.exec",
    );
    if !decisao.codigo().permite() {
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::NEGADO;
    }

    // O código, lido e conferido pela mesma regra do `user.run`: o de fora
    // da imagem só com o selo de um editor em que o papel confia. O que é
    // conferido é o que se carrega — ver `codigo`.
    let lido = codigo::obter(&caminho, crate::fios::autoridade_atual());
    #[cfg(feature = "modo-teste")]
    let lido = match falha_da_troca_de_teste::leitura(fio) {
        Some(e) => Err(codigo::Recusa::Leitura(e)),
        None => lido,
    };
    let codigo = match lido {
        Ok(c) => c,
        // O gate deixou o caminho, e o arquivo não se lê: o processo segue
        // inteiro — nada foi trocado —, e a execução da decisão diz que a
        // troca falhou, e por quê. O processo ouve o erro da leitura: a
        // falta de heap, `SEM_MEMORIA` — ler de novo depois pode dar certo
        // —; o resto, `PROGRAMA_DESCONHECIDO`.
        Err(recusa @ codigo::Recusa::Leitura(_)) => {
            crate::autorizacao::auditar_execucao_do_processo(
                &decisao,
                "process.exec",
                &caminho,
                politica::Codigo::Error,
                recusa.motivo(),
            );
            crate::log_warn!(
                "usuario",
                "executar: `{}` nao pode ser lido: {}",
                caminho,
                recusa.motivo()
            );
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return recusa.erro();
        }
        // O gate deixou o caminho, e o arquivo não prova de onde veio: a
        // execução recusa, em nome do processo, com a decisão. O processo
        // segue inteiro — nada foi trocado.
        Err(recusa) => {
            crate::autorizacao::auditar_execucao_do_processo(
                &decisao,
                "process.exec",
                &caminho,
                politica::Codigo::DenyPolicy,
                recusa.motivo(),
            );
            crate::log_warn!(
                "usuario",
                "executar: `{}` recusado: {}",
                caminho,
                recusa.motivo()
            );
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return recusa.erro();
        }
    };
    let editor = codigo.selo.as_ref().map(|s| s.editor);
    let imagem = codigo.imagem;

    // A imagem conferida antes do espaço novo — o ELF, os segmentos, o
    // manifesto (`programa::conferir_a_imagem`), a conta pura do primeiro
    // passo da carga —: a que não se confere não é um programa que este
    // processador carregue, e o processo ouve `PROGRAMA_DESCONHECIDO`, o
    // erro da leitura do que não é programa — tentar de novo não adianta.
    // Antes, toda falha do primeiro passo devolvia `SEM_MEMORIA`, também a
    // imagem que não é ELF e o manifesto que não se lê (o #471, no lote A4).
    // O processo segue intacto, e a execução da decisão diz por quê, como
    // sempre: `ERROR`, com o motivo, antes do ponto sem volta.
    if let Err(motivo) = programa::conferir_a_imagem(&imagem) {
        crate::autorizacao::auditar_execucao_do_processo(
            &decisao,
            "process.exec",
            &caminho,
            politica::Codigo::Error,
            motivo,
        );
        crate::log_warn!("usuario", "executar recusado: {}", motivo);
        RECUSADAS.fetch_add(1, Ordering::Relaxed);
        return erro::PROGRAMA_DESCONHECIDO;
    }

    let preparada = programa::preparar(&imagem, editor);
    #[cfg(feature = "modo-teste")]
    let preparada =
        if falha_da_troca_de_teste::falhar(fio, falha_da_troca_de_teste::Etapa::Preparacao) {
            Err(falha_da_troca_de_teste::PREPARACAO)
        } else {
            preparada
        };
    let preparada = match preparada {
        Ok(preparada) => preparada,

        // Falhou antes do ponto de não retorno: o processo que chamou está
        // inteiro — a imagem dele mapeada, a pilha no lugar, os fluxos dele
        // abertos — e devolver um erro é o que um `execve` faz quando recusa
        // o arquivo.
        //
        // Esta distinção não existia, e o tratamento era o do pior caso para
        // os dois: qualquer falha matava o processo. Uma imagem malformada ou
        // uma falta momentânea de memória em `Espaco::novo`, as duas
        // recuperáveis, custavam o processo inteiro por uma premissa — "sem a
        // anterior" — que só vale do outro lado da troca.
        //
        // Com a imagem já conferida logo acima, o que falha aqui é a memória
        // do espaço novo: `SEM_MEMORIA` — tentar de novo depois pode dar
        // certo.
        //
        // A decisão do gate já foi gravada: a execução dela diz que a troca
        // falhou, e por quê — como a do código que não confere.
        Err(motivo) => {
            crate::autorizacao::auditar_execucao_do_processo(
                &decisao,
                "process.exec",
                &caminho,
                politica::Codigo::Error,
                motivo,
            );
            crate::log_warn!("usuario", "executar recusado: {}", motivo);
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return erro::SEM_MEMORIA;
        }
    };

    // O ponto sem volta: a decisão do gate, feita de novo agora — ver "A
    // decisão de novo, no ponto sem volta", no cabeçalho —, e a troca. Para
    // quem é ponta de fluxo ou dono de endpoint, as duas com a ordem das
    // gravações na mão — tomada sem esperar — até a malha da imagem
    // anterior acabar; para quem não é, sem a ordem, e sem esperá-la.
    #[cfg(feature = "modo-teste")]
    pausa_da_troca_de_teste::talvez_pausar(fio);
    let trocada = if com_a_ordem {
        // Recusada, a preparada sai ali mesmo: é só o espaço novo, ainda
        // vazio — os segmentos são mapeados depois da troca —, e que nunca
        // esteve ativo; largá-lo não tem o tamanho de nada que o processo
        // mapeou nem que a imagem pede.
        match crate::persistencia::em_ordem_sem_esperar(|| {
            match decisao.reconfirmar_com_o_codigo(editor.as_ref()) {
                Ok(()) => Ok(trocar_a_imagem(preparada, fio, ponta)),
                Err(recusa) => {
                    drop(preparada);
                    Err(recusa)
                }
            }
        }) {
            Some(Ok(trocada)) => trocada,
            // A decisão de novo recusou, com a ordem na mão: a revogação, a
            // política nova, a contenção, o fim pedido ou a confiança no
            // editor da imagem nova tirada chegaram antes. O processo segue
            // intacto.
            Some(Err((codigo, motivo))) => {
                return recusar_a_troca(&decisao, &caminho, codigo, &motivo);
            }
            // A ordem foi para outro fio depois da conferência lá de cima:
            // a preparada saiu com a closure, o processo segue intacto, e a
            // chamada roda de novo. A decisão desta volta já foi gravada: a
            // execução dela diz que ficou para depois — a volta seguinte
            // decide de novo.
            None => {
                crate::autorizacao::auditar_execucao_do_processo(
                    &decisao,
                    "process.exec",
                    &caminho,
                    politica::Codigo::Conflict,
                    "adiada: a ordem das gravacoes com outro fio",
                );
                return adiar_a_troca();
            }
        }
    } else {
        // Sem a ordem: quem não é ponta não grava nada na troca, e a ordem
        // não se espera aqui. A decisão de novo estreita a janela à troca,
        // e não a fecha — ver o cabeçalho.
        if let Err((codigo, motivo)) = decisao.reconfirmar_com_o_codigo(editor.as_ref()) {
            drop(preparada);
            return recusar_a_troca(&decisao, &caminho, codigo, &motivo);
        }
        let trocada = trocar_a_imagem(preparada, fio, false);
        // A premissa de quem não é ponta: ninguém o fez ponta no meio da
        // chamada — em produção, só pedidos dele o fariam, e ele está aqui.
        // A suíte pede como o processo, de outro fio: se um caso a quebrar,
        // a imagem nova estaria com o fluxo da anterior, e o erro aparece
        // aqui, na hora. A de quem não era dono de endpoint é conferida no
        // fecho deles, na malha.
        #[cfg(feature = "modo-teste")]
        assert!(
            !crate::fluxo::processo_e_ponta(fio),
            "o processo virou ponta de fluxo no meio da troca de imagem sem a ordem"
        );
        trocada
    };

    // Depois do ponto sem volta, e com a ordem das gravações já solta — ou
    // sem ela, para quem não é ponta: o que era da imagem anterior sai, e a
    // nova é mapeada.
    let novo = match trocada.mapear() {
        Ok(programa) => programa,

        // Aqui sim: sem imagem e sem a anterior, não há para onde voltar.
        // Encerrar é o único desfecho honesto, e é o que um `execve` que falha
        // depois do ponto de não retorno faz em qualquer sistema. Os fluxos
        // de quem era ponta já acabaram na troca — o programa já tinha
        // mudado —, e a morte não acha mais nenhum.
        //
        // A decisão do gate já foi gravada: a execução dela diz que a troca
        // não chegou ao fim, e por quê, antes de o processo acabar. Vai em
        // nome de quem o gate decidiu — o programa que pediu, e não o que o
        // processo adotou na troca, que não rodou uma instrução —, como as
        // outras execuções da decisão, e a citação a liga a ela.
        Err(motivo) => {
            crate::autorizacao::auditar_execucao_do_processo(
                &decisao,
                "process.exec",
                &caminho,
                politica::Codigo::Error,
                motivo,
            );
            crate::log_error!("usuario", "executar falhou depois de trocar: {}", motivo);
            RECUSADAS.fetch_add(1, Ordering::Relaxed);
            return sair(erro::SEM_MEMORIA);
        }
    };

    crate::log_info!("usuario", "processo trocou de imagem para `{}`", nome);
    TROCAS_DE_IMAGEM.fetch_add(1, Ordering::Relaxed);

    // SAFETY: o quadro é o desta chamada, e entrada e pilha acabaram de ser
    // mapeadas com permissão de usuário no espaço que agora está ativo.
    unsafe { crate::arch::redirecionar_para(quadro, novo.entrada(), novo.topo_da_pilha()) };
    0
}

/// O ponto sem volta de [`executar`] e o que vem com ele: a imagem nova no
/// lugar da anterior, o espaço dela ativo e ainda vazio; e a malha da
/// anterior acabada, como no fim do processo
/// ([`crate::malha::imagem_trocada`]): as designações fora, e os avisos que
/// ainda esperavam na fila dos canais do processo com elas — antes de os
/// fluxos acabarem: a imagem nova não ouve os avisos da anterior —; se o
/// processo é `ponta`, os fluxos dele encerrados — a outra ponta de cada um
/// viu outro programa (`fluxo::programa_mudou`) —; os endpoints fechados,
/// com o que esperava neles; a janela de nonces fora; e o que a anterior
/// mandou largado. A ponta e o dono de endpoint chegam aqui com a ordem das
/// gravações na mão, e é só isto que eles a seguram: o resto da carga
/// ([`programa::Trocada::mapear`]) vem depois de soltá-la.
fn trocar_a_imagem<'a>(
    preparada: programa::Preparada<'a>,
    fio: u64,
    ponta: bool,
) -> programa::Trocada<'a> {
    let trocada = preparada.trocar();
    crate::malha::imagem_trocada(fio, ponta);
    trocada
}

/// A troca que a decisão de novo recusou no ponto sem volta (ver
/// [`executar`]): nada foi trocado — a preparada já saiu, e o processo
/// segue com a imagem dele, os fluxos e o resto —, a execução da decisão do
/// gate vai à auditoria com o código e o motivo da recusa, em nome de quem
/// o gate decidiu, e o processo ouve [`erro::NEGADO`], o mesmo do gate que
/// recusa no começo da chamada: a recusa é dele, feita de novo.
fn recusar_a_troca(
    decisao: &crate::autorizacao::DecisaoDoProcesso,
    caminho: &str,
    codigo: politica::Codigo,
    motivo: &str,
) -> i64 {
    crate::autorizacao::auditar_execucao_do_processo(
        decisao,
        "process.exec",
        caminho,
        codigo,
        motivo,
    );
    crate::log_warn!(
        "usuario",
        "executar: `{}` recusado no ponto sem volta: {}",
        caminho,
        motivo
    );
    RECUSADAS.fetch_add(1, Ordering::Relaxed);
    erro::NEGADO
}

/// A troca não segue agora — a ordem das gravações está com outro fio — e
/// não mudou nada que a volta seguinte refaça: dá a vez e roda de novo, como
/// a espera de [`crate::persistencia::em_ordem`]. Ver [`executar`].
fn adiar_a_troca() -> i64 {
    TROCAS_ADIADAS.fetch_add(1, Ordering::Relaxed);
    crate::fios::ceder_e_reexecutar();
    0
}

/// Só para a suíte: uma pausa na troca de imagem de um processo, depois de
/// tudo o que pode falhar e antes do ponto sem volta — da decisão de novo
/// e, para quem é ponta de fluxo, de tomar a ordem das gravações. É a
/// janela em que outro fio toma a ordem depois da conferência do começo da
/// chamada, e a ordem tomada sem esperar ouve que ela está com outro — o
/// caso "fluxo: a troca de imagem com a ordem tomada no meio" —; e a janela
/// em que a revogação, a política nova ou a contenção chegam entre a decisão
/// do gate e a troca — os casos `troca:` da decisão de novo. Cada caso a
/// abre, uma vez, para um processo só. Fora da suíte não existe.
#[cfg(feature = "modo-teste")]
pub mod pausa_da_troca_de_teste {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// O processo que para, como `fio + 1`; zero, nenhum.
    static ARMADA: AtomicU64 = AtomicU64::new(0);
    static PARADA: AtomicBool = AtomicBool::new(false);
    static SOLTA: AtomicBool = AtomicBool::new(false);

    /// A próxima troca de imagem do processo `fio` para antes do ponto sem
    /// volta — e, se ele é ponta de fluxo, antes de tomar a ordem.
    pub fn armar(fio: u64) {
        SOLTA.store(false, Ordering::Release);
        PARADA.store(false, Ordering::Release);
        ARMADA.store(fio + 1, Ordering::Release);
    }

    /// O processo chegou à pausa.
    pub fn parada() -> bool {
        PARADA.load(Ordering::Acquire)
    }

    /// Solta o processo parado, e desarma.
    pub fn soltar() {
        ARMADA.store(0, Ordering::Release);
        SOLTA.store(true, Ordering::Release);
    }

    /// Chamada pela troca de imagem, antes do ponto sem volta. Gira, e não
    /// dorme: é o handler da chamada de sistema, com as interrupções
    /// mascaradas — quem arma prende o processo a um núcleo que não é o da
    /// suíte. Um teto de voltas, para um caso que não soltasse não travar o
    /// núcleo para sempre; a suíte solta assim que faz o que tinha de fazer
    /// no meio, muito antes dele.
    pub(super) fn talvez_pausar(fio: u64) {
        if ARMADA
            .compare_exchange(fio + 1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        PARADA.store(true, Ordering::Release);
        let mut voltas = 0u64;
        while !SOLTA.load(Ordering::Acquire) && voltas < 400_000_000 {
            core::hint::spin_loop();
            voltas += 1;
        }
    }
}

/// Só para a suíte: a próxima troca de imagem do processo armado falha
/// numa etapa escolhida, depois do gate, como falharia de verdade:
///
/// - `Etapa::Leitura`: o arquivo não se lê — a leitura de
///   [`crate::usuario::codigo::obter`] devolve o erro `LEITURA`, o do
///   dispositivo que recusa, ou, armada por `armar_leitura`, o da falta de
///   heap;
/// - `Etapa::Preparacao`: o primeiro passo da carga, antes do ponto sem
///   volta e depois da conferência da imagem — como o espaço novo sem
///   memória, que o processo ouve como `SEM_MEMORIA` (a imagem que o
///   validador recusa é recusada antes, na conferência, com
///   `PROGRAMA_DESCONHECIDO`: o #471, no lote A4);
/// - `Etapa::Mapeamento`: o terceiro passo
///   ([`crate::usuario::programa::Trocada::mapear`]), **depois** do ponto
///   sem volta e de o que era da imagem anterior sair — como a falta de
///   memória ao mapear os segmentos.
///
/// Os casos "fluxo: a troca de imagem cujo arquivo nao se le", "... cujo
/// arquivo nao cabe no heap", "... que falha antes do ponto sem volta" e
/// "... que falha depois do ponto sem volta" a armam para um processo que é
/// ponta de fluxo. Fora da suíte não existe.
#[cfg(feature = "modo-teste")]
pub mod falha_da_troca_de_teste {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// A etapa da troca de imagem que falha.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Etapa {
        /// A leitura do arquivo.
        Leitura,
        /// O primeiro passo da carga, antes do ponto sem volta.
        Preparacao,
        /// O terceiro passo da carga, depois do ponto sem volta.
        Mapeamento,
    }

    /// O erro da leitura que falha — o do dispositivo que recusa —; o
    /// motivo dele é o que a execução da decisão grava. É o de [`armar`];
    /// o da falta de heap se arma com [`armar_leitura`].
    pub const LEITURA: crate::vfs::Erro = crate::vfs::Erro::DoDispositivo;

    /// Se a leitura armada falha sem heap — `vfs::Erro::SemMemoria` — em
    /// vez do dispositivo que recusa ([`LEITURA`]).
    static LEITURA_SEM_HEAP: AtomicBool = AtomicBool::new(false);

    /// O motivo da preparação que falha, como a execução da decisão o grava.
    pub const PREPARACAO: &str = "a preparacao da imagem falhou de proposito";

    /// O motivo do mapeamento que falha, como a execução da decisão o grava.
    pub const MAPEAMENTO: &str = "o mapeamento da imagem falhou de proposito";

    /// O processo cuja troca falha em cada etapa, como `fio + 1`; zero,
    /// nenhum.
    static ARMADA: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

    /// A próxima troca de imagem do processo `fio` falha na etapa `etapa` —
    /// a leitura, com o erro do dispositivo ([`LEITURA`]).
    pub fn armar(fio: u64, etapa: Etapa) {
        if etapa == Etapa::Leitura {
            LEITURA_SEM_HEAP.store(false, Ordering::Release);
        }
        ARMADA[etapa as usize].store(fio + 1, Ordering::Release);
    }

    /// A próxima troca de imagem do processo `fio` falha na leitura, com
    /// `erro`: o do dispositivo que recusa ([`LEITURA`]), que o processo
    /// ouve como `PROGRAMA_DESCONHECIDO`, ou o da falta de heap,
    /// `vfs::Erro::SemMemoria`, que ele ouve como `SEM_MEMORIA`. Outro erro
    /// é engano do caso.
    pub fn armar_leitura(fio: u64, erro: crate::vfs::Erro) {
        use crate::vfs::Erro;
        assert!(
            matches!(erro, Erro::DoDispositivo | Erro::SemMemoria),
            "a leitura da troca falha so pelo dispositivo ou sem heap"
        );
        LEITURA_SEM_HEAP.store(erro == Erro::SemMemoria, Ordering::Release);
        ARMADA[Etapa::Leitura as usize].store(fio + 1, Ordering::Release);
    }

    /// A sessão de pessoa que acaba quando a leitura armada falha — depois
    /// da decisão do gate e antes de a execução dela ser gravada —: os oito
    /// bytes dela, e se há uma.
    static SESSAO_NO_MEIO: AtomicU64 = AtomicU64::new(0);
    static HA_SESSAO_NO_MEIO: AtomicBool = AtomicBool::new(false);

    /// Com a leitura armada, a sessão `sessao` acaba quando ela falha:
    /// entre a decisão do gate e a gravação da execução — a pessoa que sai
    /// com a troca dela no meio.
    pub fn acabar_a_sessao_no_meio(sessao: crate::pessoas::IdSessao) {
        SESSAO_NO_MEIO.store(u64::from_le_bytes(sessao.0), Ordering::Release);
        HA_SESSAO_NO_MEIO.store(true, Ordering::Release);
    }

    /// Desarma as três etapas — o caso que falha antes de usar a sua não a
    /// deixa armada para o seguinte —, e a sessão que acabaria no meio.
    pub fn desarmar() {
        for armada in &ARMADA {
            armada.store(0, Ordering::Release);
        }
        LEITURA_SEM_HEAP.store(false, Ordering::Release);
        HA_SESSAO_NO_MEIO.store(false, Ordering::Release);
    }

    /// Se a leitura da troca do processo `fio` falha agora — uma vez, como
    /// [`falhar`] —, e com que erro. Falhando, a sessão de
    /// [`acabar_a_sessao_no_meio`] acaba aqui.
    pub(super) fn leitura(fio: u64) -> Option<crate::vfs::Erro> {
        if !falhar(fio, Etapa::Leitura) {
            return None;
        }
        if HA_SESSAO_NO_MEIO.swap(false, Ordering::AcqRel) {
            let sessao = SESSAO_NO_MEIO.load(Ordering::Acquire).to_le_bytes();
            crate::pessoas::sair(crate::pessoas::IdSessao(sessao));
        }
        Some(if LEITURA_SEM_HEAP.load(Ordering::Acquire) {
            crate::vfs::Erro::SemMemoria
        } else {
            LEITURA
        })
    }

    /// Se a troca do processo `fio` falha agora na etapa `etapa` — uma vez:
    /// a pergunta desarma.
    pub(super) fn falhar(fio: u64, etapa: Etapa) -> bool {
        ARMADA[etapa as usize]
            .compare_exchange(fio + 1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Lança um programa no anel sem privilégio, num fio próprio, **com a
/// autoridade do sistema**, pelo próprio kernel.
///
/// Sem caminho, lança o exemplo embutido. Com caminho, lê a imagem do VFS —
/// que é o que permite rodar um programa **do disco**, sem que ele precise
/// estar embutido no kernel.
///
/// Devolve o identificador do fio. Não espera o processo terminar — o
/// resultado aparece depois em `user.stats`.
///
/// É o kernel que lança, por conta própria, com a autoridade do sistema:
/// o servidor de janelas e o Terminal, no boot — ver [`lancar_pelo_kernel`].
///
/// # O nome único
///
/// É o lançador mais forte: `Autoridade::Sistema`, e fora de um comando sem
/// decisão nenhuma de `process.run` — até o boot fechar os lançamentos do
/// kernel. Chamava-se `lancar`, que não serve de palavra protegida — colide
/// com `executor.lancar(` —, e se protegia pelo texto com o caminho, que um
/// `use … as …`, o `use crate::usuario as u`, o espaço antes do parêntese,
/// um ponteiro de função, o `super::` e uma macro contornavam. Com o nome
/// único, o `xtask` o protege pela palavra: fora deste arquivo, só a suíte
/// o nomeia, em qualquer forma, e nenhum arquivo fora da suíte o renomeia
/// (o item 1 do lote A3 do #448). Dentro de um comando, ele só passa do
/// começo do lançamento, e só nasce, se for o lançamento do comando — um
/// `user.run` com a autoridade do sistema e o mesmo caminho — (ver
/// [`crate::autorizacao::conferir_o_lancamento`] e
/// [`crate::autorizacao::reconfirmar_o_lancamento`]).
pub fn lancar_como_sistema(caminho: Option<&str>) -> Result<u64, &'static str> {
    lancar_como(caminho, crate::autorizacao::Autoridade::Sistema)
}

/// Como [`lancar_como_sistema`], com a autoridade dada: um processo que um
/// agente lança age como o agente — ver [`crate::fios::criar_como`].
/// Também o kernel por conta própria ([`lancar_pelo_kernel`]): fora da
/// suíte, só o boot, pelo [`lancar_como_sistema`].
pub fn lancar_como(
    caminho: Option<&str>,
    autoridade: crate::autorizacao::Autoridade,
) -> Result<u64, &'static str> {
    lancar_pelo_kernel(caminho, autoridade).map_err(|n| n.motivo_fixo())
}

/// [`lancar_conferido`] pelo próprio kernel, e não por um comando: o
/// servidor de janelas e o Terminal, no boot ([`lancar_como_sistema`]); e
/// a suíte, que lança direto. Ninguém pediu, e fora de um comando a última
/// palavra do nascimento não tem decisão a conferir de novo — ver
/// [`crate::autorizacao::reconfirmar_o_lancamento`] e
/// [`crate::autorizacao::Lancador::Kernel`]. Dentro de um comando, o
/// lançamento é dele: decidido de novo, e só com a autoridade e um dos
/// caminhos que o gate decidiu.
pub fn lancar_pelo_kernel(
    caminho: Option<&str>,
    autoridade: crate::autorizacao::Autoridade,
) -> Result<u64, NaoLancou> {
    lancar_por(caminho, autoridade, crate::autorizacao::Lancador::Kernel)
}

/// Por que um lançamento não aconteceu.
#[derive(Debug)]
pub enum NaoLancou {
    /// O código não se leu, ou é de fora da imagem e não prova de onde veio
    /// — ver [`codigo`]. Vai à auditoria como o desfecho: `ERROR` com o
    /// motivo da leitura, `DENY_POLICY` com o da procedência.
    Codigo(codigo::Recusa),
    /// A imagem se leu e não se carrega: não é um ELF64 deste processador,
    /// tem entradas, notas ou páginas demais, um segmento fora do lugar ou
    /// que invade a pilha, o manifesto que não se lê
    /// ([`programa::conferir_a_imagem`]). Conferida antes de o fio
    /// nascer — antes, o fio nascia, o nascimento ia à auditoria como
    /// "processo N lancado", e o fio novo morria com o erro só no log (a
    /// nona do lote A3 do #448; o #467, no lote A4). Vai à auditoria como o
    /// desfecho, `ERROR` com o motivo, como a leitura que falha.
    Imagem(&'static str),
    /// O fio não nasceu: as vagas do escalonador, a memória da pilha, ou o
    /// escalonamento congelado depois de uma falha fatal. Não é recusa de
    /// ninguém, e vai à auditoria como o desfecho, `ERROR` com o motivo.
    Fio(&'static str),
    /// O gate recusou, na última palavra do nascimento — ou, antes dela, no
    /// começo do lançamento, pela mesma pergunta —: o código e o
    /// motivo, já gravados como a execução do comando — ou, fora de um, em
    /// nome do kernel. O comando decidido de novo — quem pediu foi contido,
    /// saiu ou foi revogado no meio, ou a política mudou —, ou a confiança
    /// no editor do código que vai rodar, perguntada de novo e tirada no
    /// meio; ou o lançamento que não é o do comando, e o do kernel depois do
    /// boot — `ERROR`, "fora de um comando autorizado" —, estes já no
    /// começo do lançamento, antes de o código ser lido, pela mesma pergunta
    /// ([`crate::autorizacao::conferir_o_lancamento`]). Ver
    /// [`lancar_conferido`].
    Recusado(politica::Codigo, &'static str),
    /// O gate recusou nas perguntas sobre quem pede o processo, e não sobre
    /// o comando: o código e o motivo, já gravados. Antes de o código ser
    /// lido — o journal recusado, quem pede encerrado ou contido, o editor
    /// em quem o papel não confia, o papel que falta, a cota esgotada
    /// ([`crate::autorizacao::permitir_processo_com_o_detalhe`]) —; na
    /// cota, contada de novo ao reservar a vaga
    /// ([`crate::fios::COTA_ESGOTADA`]); ou na última palavra, quem pediu
    /// acabou ou tem o fim pedido ([`crate::contencao::PROCESSO_ENCERRADO`]).
    ///
    /// Já gravados: nas perguntas do começo e na cota, a recusa do gate,
    /// como ele a grava — `process.run`, com quem pede — e, dentro de um
    /// comando, o desfecho do `user.run`, a execução da decisão dele com o
    /// mesmo código e o detalhe que o gate gravou — o editor pelo nome, a
    /// contagem da cota —, para o `ALLOW` não ficar sem desfecho (o #466, no
    /// lote A4); fora de um comando, só a do gate. Acima do teto do detalhe
    /// ([`politica::auditoria::MAIOR_DETALHE`]), a citação da decisão alonga
    /// o do desfecho, e ele sai abreviado como todo detalhe acima do teto — a
    /// descrição de quem pediu e depois o fim do texto, que leva o editor ou
    /// a contagem —: a recusa do gate, sem a citação, tem mais lugar, e,
    /// quando só um dos dois registros os guarda inteiros, é ela (o I1 do
    /// adversário do lote A4). Na última palavra, a recusa já é a execução
    /// da decisão, gravada uma vez (ver `lancar_por`).
    ///
    /// À parte de [`NaoLancou::Recusado`] porque quem responde não as
    /// explica: a explicação de uma recusa depois do gate lê a decisão do
    /// comando — a permissão e o papel com que o gate o decidiu
    /// (`autorizacao::recusa_da_execucao`) —, e estas não são ela. A cota
    /// esgotada sairia como "o seu papel não permite `process.run`", que é
    /// falso; a sessão que acabou, com o papel de quando o gate decidiu; o
    /// encerrado, com "um administrador pode liberá-la". O código e o motivo
    /// são os de verdade, e bastam.
    PorQuemPede(politica::Codigo, &'static str),
}

impl NaoLancou {
    /// O motivo, para o log e para a resposta.
    pub fn motivo(&self) -> &str {
        match self {
            NaoLancou::Codigo(r) => r.motivo(),
            NaoLancou::Imagem(m)
            | NaoLancou::Fio(m)
            | NaoLancou::Recusado(_, m)
            | NaoLancou::PorQuemPede(_, m) => m,
        }
    }

    /// O motivo sem o que é deste caso — o nome do editor —, para quem só
    /// guarda texto estático.
    fn motivo_fixo(&self) -> &'static str {
        match self {
            NaoLancou::Codigo(codigo::Recusa::Leitura(e)) => e.motivo(),
            NaoLancou::Codigo(codigo::Recusa::Procedencia(f, _)) => f.motivo(),
            NaoLancou::Imagem(m)
            | NaoLancou::Fio(m)
            | NaoLancou::Recusado(_, m)
            | NaoLancou::PorQuemPede(_, m) => m,
        }
    }
}

/// O lançamento do `user.run`: o comando em execução neste fio, que o gate
/// decidiu, lança o programa com a autoridade de quem pediu — e é decidido
/// de novo no nascimento ([`crate::autorizacao::Lancador::Comando`]). Com o
/// motivo inteiro da recusa — o código de fora da imagem sem selo, com o
/// selo que não confere, de um editor em que o papel não confia —, e o
/// código e o motivo de cada recusa do gate ([`NaoLancou::Recusado`] e
/// [`NaoLancou::PorQuemPede`]), para quem responde a um agente.
///
/// A `autoridade` e o `caminho` são os do comando — a autoridade dele
/// ([`crate::autorizacao::autoridade_atual`]) e um dos caminhos que o gate
/// decidiu —: outro lançamento, de dentro do mesmo comando, é recusado como
/// fora de um comando autorizado já no começo, antes de o código ser lido
/// ([`crate::autorizacao::conferir_o_lancamento`]), e de novo na última
/// palavra ([`crate::autorizacao::reconfirmar_o_lancamento`]). O handler do
/// `user.run` passa a autoridade de agora e o `path` do pedido.
///
/// Fora de um comando decidido, a pergunta da última palavra recusa, já no
/// começo do lançamento: o kernel que lança por conta própria usa
/// [`lancar_pelo_kernel`].
pub fn lancar_conferido(
    caminho: Option<&str>,
    autoridade: crate::autorizacao::Autoridade,
) -> Result<u64, NaoLancou> {
    lancar_por(caminho, autoridade, crate::autorizacao::Lancador::Comando)
}

/// [`lancar_conferido`] e [`lancar_pelo_kernel`]: o lançamento, com quem
/// lança dito pela última palavra do nascimento.
///
/// # O código é lido aqui, e não no fio novo
///
/// O fio recebe os bytes **já conferidos** — ver [`codigo::obter`] —, num
/// ponteiro: [`crate::fios::criar`] carrega um `u64` até a função de
/// entrada, e é nele que vai a `Carga` vazada de propósito; o fio a
/// reconstrói e a larga (`carregar_a_carga`). A carga vai sempre numa
/// caixa, também a do exemplo embutido, com os bytes emprestados: o fio
/// novo tem sempre o desfecho do lançamento.
///
/// A `Carga`, a entrada do fio novo (`hospedar`) e o `carregar_a_carga`
/// são itens de dentro desta função: nenhum outro item os alcança, nem os
/// irmãos do módulo `usuario`, e quem o confere é o compilador (o achado A2
/// do adversário do lote A4). Menos o método de um `impl` de dentro, que o
/// compilador não escopa — vale onde o tipo valer —: nenhum `impl` aqui
/// dentro, e o `xtask` o confere (`carga_fora_do_lugar`, desde o lote A7).
///
/// Antes, o fio lia o arquivo sozinho, depois de nascer: o lançamento
/// respondia "lançado" para um caminho que não existia, e — com o código
/// que precisa de selo — a conferência teria de acontecer num fio que já
/// nasceu, longe de quem pediu e da resposta a ele. Lendo aqui, quem pediu
/// ouve a recusa, e o que roda é exatamente o que foi conferido: ninguém
/// relê o arquivo.
///
/// E a imagem é conferida aqui também — o ELF, os segmentos, o manifesto
/// ([`programa::conferir_a_imagem`]) —, antes de o fio nascer: a que não se
/// carrega é recusada a quem pediu, com o desfecho, e não nasce. O fio novo
/// só faz o que pede o espaço dele — criá-lo, mapear os segmentos e a pilha
/// —, e o que falha ali vai à auditoria como o desfecho do lançamento,
/// depois do nascimento, em nome de quem o gate decidiu (o #467, no lote
/// A4).
fn lancar_por(
    caminho: Option<&str>,
    autoridade: crate::autorizacao::Autoridade,
    lancador: crate::autorizacao::Lancador,
) -> Result<u64, NaoLancou> {
    // O fio novo — a carga que ele recebe, a entrada dele e a carga
    // desfeita — mora aqui dentro, e não no módulo: nenhum outro item o
    // alcança. No módulo, os três ficavam ao alcance de todo filho do
    // `usuario` — `super::hospedar`, de `elf.rs` ou de um submódulo novo,
    // com uma `Carga` dele —, que entraria num programa sem o gate, sem a
    // conferência do código, sem a última palavra, sem o trinco e sem o
    // nascimento na auditoria, sem nomear carregador nenhum (o achado A2
    // do adversário do lote A4, que tirou daqui o `hospedar` e pôs o
    // `carregar_a_carga` no módulo, ao lado da `Carga`). Quem confere o
    // alcance deles é o compilador; o `xtask`, que eles continuam aqui
    // (`fio_novo_fora_do_lancamento`) e que nenhum `impl` mora aqui dentro —
    // o método dele valeria onde o tipo valer, e levaria o fio novo a todo o
    // crate (`carga_fora_do_lugar`, o X1 do adversário do lote A6).

    /// O que o fio novo recebe: o código já lido e conferido — também como
    /// imagem —, quem o selou, e o desfecho do lançamento, para o que falhar
    /// depois do nascimento.
    struct Carga {
        /// Os bytes conferidos; emprestados, no exemplo embutido.
        imagem: alloc::borrow::Cow<'static, [u8]>,
        editor: Option<[u8; 32]>,
        /// A execução do comando que lançou — ou o kernel —, guardada no fio do
        /// comando: no fio novo, a procura pelo comando deste fio não acha nada
        /// (ver [`crate::autorizacao::DesfechoDoLancamento`]).
        desfecho: crate::autorizacao::DesfechoDoLancamento,
    }

    /// O fio novo de um lançamento: carrega a imagem que o lançamento conferiu
    /// e entra nela. Nunca volta.
    extern "C" fn hospedar(argumento: u64) -> ! {
        // A carga sai inteira antes de entrar — ver `carregar_a_carga`.
        let programa = carregar_a_carga(argumento);
        match programa::entrar(programa) {
            Ok(nunca) => match nunca {},
            // Não acontece num fio de `fios::criar_processo`, que tem a pilha
            // de kernel dele (ver `programa::entrar`); e o desfecho já saiu
            // com a carga — guardá-lo até aqui o vazaria a cada lançamento
            // que dá certo. Só o log.
            Err(falha) => {
                crate::log_error!(
                    "usuario",
                    "nao foi possivel entrar em userspace: {}",
                    falha.motivo()
                );
                crate::fios::terminar()
            }
        }
    }

    /// O primeiro passo do fio novo: reconstrói a carga, carrega a imagem e
    /// larga tudo o que veio nela — os bytes e o desfecho — antes de voltar.
    ///
    /// # Por que numa função à parte
    ///
    /// `programa::entrar` não volta quando dá certo, e `fios::terminar` não
    /// volta nunca: o que estivesse vivo no quadro de quem os chama ficaria no
    /// heap do kernel para sempre — a imagem, um `Vec` do tamanho do programa
    /// (por isso carregar e entrar são dois passos, com a imagem largada no
    /// meio), e o desfecho, com quem o gate decidiu e o recurso. Aqui a carga é
    /// consumida inteira: no caminho que dá certo, tudo sai na volta da função;
    /// no que falha, antes de `terminar`. A suíte confere pela conta dos
    /// desfechos vivos (`autorizacao::desfechos_vivos_de_teste`).
    ///
    /// # O que falha aqui
    ///
    /// Só a memória do espaço novo — criá-lo, mapear os segmentos e a pilha
    /// —: a imagem foi conferida antes do nascimento, e a conta de novo, no
    /// primeiro passo da carga, é a mesma, sobre os mesmos bytes. Quem pediu
    /// ouve `launched: true`; o desfecho vai à auditoria depois do `processo N
    /// lancado`, como o do `exec` que falha depois do ponto sem volta —
    /// `ERROR`, com o motivo, em nome de quem o gate decidiu, citando a
    /// decisão; fora de um comando, em nome do kernel —, e o processo acaba
    /// sem rodar (o #467, no lote A4).
    fn carregar_a_carga(argumento: u64) -> programa::Programa {
        let Carga {
            imagem,
            editor,
            desfecho,
        } = {
            // SAFETY: o ponteiro veio do `Box::into_raw` de `lancar_por`,
            // este fio é o único que o recebeu, e ele o reconstrói uma vez
            // só. A caixa sai ao fim deste bloco, com o que ela levava já
            // fora dela.
            let carga = unsafe { alloc::boxed::Box::from_raw(argumento as *mut Carga) };
            *carga
        };
        let carregado = programa::carregar(&imagem, editor);
        drop(imagem);
        match carregado {
            Ok(programa) => programa,
            Err(falha) => {
                desfecho.gravar(politica::Codigo::Error, falha.motivo());
                drop(desfecho);
                crate::log_error!(
                    "usuario",
                    "nao foi possivel entrar em userspace: {}",
                    falha.motivo()
                );
                crate::fios::terminar()
            }
        }
    }

    limpar_ultima_saida();

    // O recurso do lançamento na auditoria: o caminho, ou o exemplo.
    let recurso = caminho.unwrap_or("<exemplo embutido>");
    // O desfecho de um lançamento que o gate permitiu e que não acontece —
    // o código que não prova de onde veio, o arquivo que não se lê, a
    // imagem que não se carrega, a última palavra que recusa, o fio que não
    // nasce, a imagem que não se mapeia no fio novo e, dentro de um
    // comando, as recusas sobre quem pede —: como o que a execução fez da
    // decisão — o `user.run`, com o número dela —, ou, fora de um comando,
    // em nome do kernel. Um `ALLOW` não fica sem desfecho na cadeia, como no
    // `exec` (ver `executar`). Guardado aqui, no fio do comando, para valer
    // também no fio novo (ver `autorizacao::DesfechoDoLancamento`).
    let desfecho = crate::autorizacao::desfecho_do_lancamento(recurso);

    // O lançamento é o do comando — a autoridade e um dos caminhos dele —,
    // ou o do kernel por conta própria, fora de um comando, até o trinco do
    // boot: a pergunta da última palavra sobre o lançamento, feita antes de
    // tudo, sem decidir o comando de novo — isso fica para o nascimento
    // (`autorizacao::conferir_o_lancamento`). Sem ela, o lançamento que não
    // é o do comando perguntava sobre quem pede e lia o código com a
    // autoridade dele, e a leitura que falhava ia à auditoria como a
    // execução da decisão do operador, de um recurso que ela não cobriu — e,
    // com o trinco fechado, em nome do kernel —, antes de a última palavra
    // recusar (o achado 2 do adversário do lote A3 do #448). Recusado como
    // ela recusa: `ERROR`, "fora de um comando autorizado", gravado como
    // ela grava, e nada é lido.
    if let Err((codigo, motivo)) =
        crate::autorizacao::conferir_o_lancamento(lancador, autoridade, caminho)
    {
        desfecho.gravar(codigo, motivo);
        return Err(NaoLancou::Recusado(codigo, motivo));
    }

    // As perguntas do gate sobre quem pede o processo, e a cota de
    // processos do papel de quem lança: contada antes de nascer, e de novo
    // ao nascer — ver `fios::criar_processo`. Quem pediu ouve o código e o
    // motivo da recusa — a cota, a contenção, o editor, o papel —, e não um
    // texto só para todas; sem a explicação do comando, que não é ela (ver
    // `NaoLancou::PorQuemPede`).
    //
    // A recusa já está na auditoria como o gate a grava — `process.run`,
    // com quem pede —, e é ela que conta como a recusa. Dentro de um
    // comando, o `ALLOW` dele ganha também o desfecho: a execução da
    // decisão, com o mesmo código e o detalhe que o gate gravou — o editor
    // pelo nome, a contagem da cota; abreviado, como todo detalhe acima do
    // teto, quando a citação o alonga, e a recusa do gate fica inteira (ver
    // `NaoLancou::PorQuemPede`) —, como a última palavra grava as mesmas
    // perguntas feitas de novo. Antes, a cadeia ficava com o `user.run`
    // permitido sem nada que o citasse (o #466, no lote A4). Fora de um
    // comando, só a recusa do gate: não há `ALLOW` a fechar.
    #[cfg(feature = "modo-teste")]
    crate::autorizacao::gancho_do_gate_do_lancamento();
    let cota = match crate::autorizacao::permitir_processo_com_o_detalhe(autoridade, "process.run")
    {
        Ok(cota) => cota,
        Err((codigo, ouvido, gravado)) => {
            desfecho.gravar_no_comando(codigo, &gravado);
            return Err(NaoLancou::PorQuemPede(codigo, ouvido));
        }
    };

    // O código, lido e conferido antes de o fio nascer.
    let (imagem, selo): (alloc::borrow::Cow<'static, [u8]>, _) = match caminho {
        None => (alloc::borrow::Cow::Borrowed(exemplo::bytes()), None),
        Some(caminho) => match codigo::obter(caminho, autoridade) {
            Ok(c) => (alloc::borrow::Cow::Owned(c.imagem), c.selo),
            Err(recusa) => {
                // O que o código não prova, e o arquivo que não se lê, vão
                // para a auditoria como o que a execução fez da decisão —
                // ou, fora de um comando, em nome do kernel —, com o código
                // que o `exec` grava para o mesmo caso: `DENY_POLICY` na
                // procedência; `ERROR` na leitura, com o motivo dela. Antes,
                // a leitura que falhava só ia ao log, e um `user.run`
                // permitido de um caminho que não existe deixava o `ALLOW`
                // sem desfecho (o item 5 do lote A3 do #448).
                let codigo_do_desfecho = match recusa {
                    codigo::Recusa::Procedencia(..) => politica::Codigo::DenyPolicy,
                    codigo::Recusa::Leitura(_) => politica::Codigo::Error,
                };
                desfecho.gravar(codigo_do_desfecho, recusa.motivo());
                crate::log_warn!(
                    "usuario",
                    "`{}` nao foi lancado: {}",
                    caminho,
                    recusa.motivo()
                );
                return Err(NaoLancou::Codigo(recusa));
            }
        },
    };

    // A imagem, conferida antes de o fio nascer: o ELF — o cabeçalho, a
    // máquina, a tabela de segmentos e as notas, com teto, os segmentos,
    // `W^X` —, as páginas dos segmentos, que ficam no espaço do usuário,
    // não se dividem nem invadem a pilha e, somadas, cabem no espaço do
    // programa, e o manifesto. É a conta pura do
    // primeiro passo da carga (`programa::conferir_a_imagem`), sobre os
    // mesmos bytes que o fio vai carregar: ninguém relê o arquivo. Antes, só
    // o fio novo a fazia, depois do nascimento — e a imagem que não é ELF,
    // ou o manifesto que não se lê, ia à auditoria como "processo N
    // lancado", quem pediu ouvia `launched: true`, e o erro ficava só no log
    // (o #467, no lote A4). Recusada, o desfecho — `ERROR`, com o motivo,
    // como a leitura que falha e como o `exec` grava a imagem que falha
    // antes do ponto sem volta —, e quem pediu ouve o motivo. Vale também
    // para o exemplo embutido: a conta é a mesma, e pequena — sem o resumo
    // da imagem e sem memória de página.
    if let Err(motivo) = programa::conferir_a_imagem(&imagem) {
        desfecho.gravar(politica::Codigo::Error, motivo);
        crate::log_warn!("usuario", "`{}` nao foi lancado: {}", recurso, motivo);
        return Err(NaoLancou::Imagem(motivo));
    }

    // O serviço essencial do sistema que o kernel carrega por conta própria
    // — no boot, o servidor de janelas e o Terminal —: a identidade da
    // imagem, o nome do manifesto e o resumo, sem editor de fora, para a
    // reserva dos serviços (a decisão COTA-SOMA; ver
    // `fios::ServicoEssencial`). Guardada na última palavra, se o
    // nascimento passar: depois do boot, a última palavra recusa o
    // lançamento do kernel por conta própria, e nada mais se guarda.
    let essencial = (lancador == crate::autorizacao::Lancador::Kernel
        && autoridade == crate::autorizacao::Autoridade::Sistema
        && caminho.is_some()
        && selo.is_none())
    .then(|| programa::servico_essencial_da_imagem(&imagem))
    .flatten();

    let carga = alloc::boxed::Box::new(Carga {
        imagem,
        editor: selo.as_ref().map(|s| s.editor),
        desfecho: desfecho.clone(),
    });
    let argumento = alloc::boxed::Box::into_raw(carga) as u64;

    // A última palavra antes de o processo poder rodar: o comando que o
    // pediu, decidido de novo — quem pediu, a sessão, a revogação, o papel,
    // a política, a contenção e a confiança no editor de agora
    // (`autorizacao::reconfirmar`). O gate decidiu antes de o código ser
    // lido e de a pilha ser mapeada, e quem pediu pode ter sido contido no
    // meio: o processo que pede pela interface nativa, isolado ou
    // encerrado, lançaria um processo livre, com a autoridade dele.
    // Recusado, nada nasce, e a recusa vai para a auditoria como a execução
    // do comando. Sem um comando decidido, recusa também — gravada em nome
    // do kernel —, menos quando o kernel lança por conta própria, fora de
    // um comando: o servidor de janelas e o Terminal, no boot; a suíte, que
    // lança direto (ver `autorizacao::reconfirmar_o_lancamento`).
    //
    // E o lançamento amarrado ao comando: a autoridade do processo que
    // nasce é a do comando, e o caminho, um dos que o gate decidiu — o
    // exemplo embutido é o recurso vazio, que o gate nunca permite. Dentro
    // de um `user.run`, um lançamento como o sistema, com outra autoridade,
    // ou de outro caminho, era gravado como a execução da decisão do
    // operador, e nascia com outra autoridade, ou rodava o que o gate não
    // decidiu (o item 2 do lote A3 do #448). A pergunta já foi feita no
    // começo, sem o comando decidido de novo; aqui ela vale inteira.
    //
    // E a confiança no editor do código que vai rodar, se ele é de fora da
    // imagem: a conferência a perguntou antes de ler a pilha, e um
    // `policy.apply` que tira o editor do papel, ou o editor que sai do
    // registro, no meio, não parava o nascimento. A mesma regra da
    // conferência (`codigo::obter`): `autorizacao::confianca_no_editor`,
    // com o papel de quem lança, agora. Recusada, `DENY_POLICY`: a
    // auditoria leva o motivo com o editor, como a conferência o grava; quem
    // pediu ouve o motivo da falta, como nas perguntas sobre quem pede.
    //
    // Sem a ordem das gravações, que os commits tomam para decidir de novo:
    // o nascimento não grava nada no journal, e a revogação ou a contenção
    // que chega depois desta pergunta acha o processo já nascendo, como um
    // de um instante antes — cada pedido dele passa pelo gate, com o que
    // valer então.
    //
    // Passando, quem lançou o fio novo, na auditoria — é a proveniência
    // dele —, antes de ele poder rodar; com quem selou, se o código veio de
    // fora da imagem: o editor pelo nome que a pergunta de agora devolveu, e
    // não pelo da conferência — a chave que sai do registro e volta com
    // outro nome no meio aparece com o nome de agora (o item 4 do lote A3
    // do #448).
    let recusa = core::cell::Cell::new(None);
    let recusar = |codigo: politica::Codigo,
                   gravado: &str,
                   ouvido: &'static str|
     -> Result<(), &'static str> {
        desfecho.gravar(codigo, gravado);
        recusa.set(Some((codigo, ouvido)));
        Err(ouvido)
    };
    let nasce = |id: crate::fios::IdFio| {
        if let Err((codigo, motivo)) =
            crate::autorizacao::reconfirmar_o_lancamento(lancador, autoridade, caminho)
        {
            return recusar(codigo, motivo, motivo);
        }
        let editor = match &selo {
            None => None,
            Some(s) => {
                let papel = crate::autorizacao::papel_da_autoridade(autoridade);
                match crate::autorizacao::confianca_no_editor(papel.as_deref(), &s.editor) {
                    Ok(nome) => Some((nome, &s.resumo)),
                    Err((falta, motivo)) => {
                        return recusar(politica::Codigo::DenyPolicy, &motivo, falta.motivo());
                    }
                }
            }
        };
        crate::autorizacao::auditar_nascimento(
            recurso,
            id.numero(),
            editor
                .as_ref()
                .map(|(nome, resumo)| (nome.as_str(), *resumo)),
        );
        if let Some((servico, resumo)) = essencial {
            crate::fios::reconhecer_servico_essencial(servico, resumo);
        }
        Ok(())
    };
    #[cfg(feature = "modo-teste")]
    crate::autorizacao::gancho_do_nascimento_do_lancamento();
    match crate::fios::criar_processo(
        crate::fios::NOME_DO_PROCESSO,
        hospedar,
        argumento,
        autoridade,
        cota,
        &nasce,
    ) {
        Ok(id) => Ok(id.numero()),
        Err(nao) => {
            // A cota contada de novo ao nascer: a recusa dela, como o gate a
            // grava, e — dentro de um comando — o desfecho do `user.run`, com
            // o detalhe dela, abreviado acima do teto (o #466, no lote A4; ver
            // `NaoLancou::PorQuemPede`).
            let pela_cota = match nao {
                crate::fios::NaoNasceu::Cota(ocupacao) => {
                    let (codigo, detalhe) = crate::autorizacao::recusar_pela_cota(
                        autoridade,
                        "process.run",
                        ocupacao,
                        cota,
                    );
                    desfecho.gravar_no_comando(codigo, &detalhe);
                    Some(codigo)
                }
                _ => None,
            };
            // O fio não nasceu, então ninguém vai reconstruir a caixa. Largá-la
            // aqui é obrigatório: sem isto, cada lançamento recusado — e eles
            // acontecem: a tabela do escalonador tem um teto, `MAX_FIOS`, e
            // a cota do papel de quem lança, outro — deixaria a imagem
            // inteira, e o desfecho, no heap para sempre.
            //
            // SAFETY: o ponteiro veio do `into_raw` acima e não foi entregue
            // a ninguém, porque `criar` falhou.
            drop(unsafe { alloc::boxed::Box::from_raw(argumento as *mut Carga) });
            // A recusa da cota no nascimento e a da última palavra, já
            // gravadas: quem pediu ouve o código delas. A cota e quem pediu
            // que acabou são perguntas sobre quem pede, e não sobre o
            // comando: sem a explicação dele (ver `NaoLancou::PorQuemPede`).
            match (nao, recusa.get(), pela_cota) {
                (crate::fios::NaoNasceu::Cota(_), _, Some(codigo)) => {
                    Err(NaoLancou::PorQuemPede(codigo, crate::fios::COTA_ESGOTADA))
                }
                (crate::fios::NaoNasceu::Recusado(_), Some((codigo, motivo)), _) => {
                    if (codigo, motivo) == crate::contencao::PROCESSO_ENCERRADO {
                        Err(NaoLancou::PorQuemPede(codigo, motivo))
                    } else {
                        Err(NaoLancou::Recusado(codigo, motivo))
                    }
                }
                // O fio não nasceu — a vaga, a pilha, o escalonamento
                // congelado —, depois de o gate permitir: o desfecho, como o
                // do `exec` que não prepara a imagem — `ERROR`, com o motivo.
                // Antes, nada se gravava, e o `ALLOW` ficava sem desfecho (o
                // item 5 do lote A3 do #448). Os outros estados que caem aqui
                // não acontecem — a cota grava sempre a recusa dela, e a
                // última palavra, a dela —, e, se acontecessem, também não
                // ficariam sem desfecho.
                _ => {
                    let motivo = nao.motivo();
                    desfecho.gravar(politica::Codigo::Error, motivo);
                    Err(NaoLancou::Fio(motivo))
                }
            }
        }
    }
}

/// `(chamadas, recusadas, bytes escritos)`.
pub fn estatisticas() -> (u64, u64, u64) {
    (
        CHAMADAS.load(Ordering::Relaxed),
        RECUSADAS.load(Ordering::Relaxed),
        BYTES_ESCRITOS.load(Ordering::Relaxed),
    )
}

/// `(mapeamentos, páginas mapeadas)`: o que `mapear` deu, desde o boot.
pub fn estatisticas_de_memoria() -> (u64, u64) {
    (
        MAPEAMENTOS.load(Ordering::Relaxed),
        PAGINAS_MAPEADAS.load(Ordering::Relaxed),
    )
}

/// `(aberturas, leituras, bytes lidos)`.
pub fn estatisticas_de_arquivo() -> (u64, u64, u64) {
    (
        ABERTURAS.load(Ordering::Relaxed),
        LEITURAS.load(Ordering::Relaxed),
        BYTES_LIDOS.load(Ordering::Relaxed),
    )
}

/// `(bifurcacoes, trocas de imagem, saidas)`.
pub fn estatisticas_de_processo() -> (u64, u64, u64) {
    (
        BIFURCACOES.load(Ordering::Relaxed),
        TROCAS_DE_IMAGEM.load(Ordering::Relaxed),
        SAIDAS.load(Ordering::SeqCst),
    )
}

/// Só para a suíte: quantas vezes uma troca de imagem deu a vez e pediu
/// para rodar de novo, com a ordem das gravações nas mãos de outro fio —
/// ver [`executar`].
#[cfg(feature = "modo-teste")]
pub fn trocas_adiadas_de_teste() -> u64 {
    TROCAS_ADIADAS.load(Ordering::Relaxed)
}

/// O código de saída do último processo encerrado, se houve algum.
pub fn ultima_saida() -> Option<i64> {
    match ULTIMA_SAIDA.load(Ordering::SeqCst) {
        i64::MIN => None,
        codigo => Some(codigo),
    }
}

/// Esquece o último código de saída, para que um novo possa ser observado.
pub fn limpar_ultima_saida() {
    ULTIMA_SAIDA.store(i64::MIN, Ordering::SeqCst);
}
