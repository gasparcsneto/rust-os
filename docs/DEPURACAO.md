# Depuração

Este documento existe porque o ferramental de depuração de Rust é escrito para
programas que rodam **sobre** um sistema operacional, e aqui nós somos o
sistema operacional. Boa parte do que funciona lá não funciona aqui — e a
parte que funciona muitas vezes precisa de uma volta a mais.

## O que o Duke tem

Quatro ferramentas, cada uma respondendo a uma pergunta diferente.

| Pergunta | Ferramenta |
|---|---|
| O que aconteceu, e em que ordem? | `log.tail` pelo canal do agente |
| Qual é o estado do sistema agora? | `system.info`, `memory.*`, `tasks.*`, `irq.stats` |
| Onde exatamente o kernel morreu? | `traps.stats` + `cargo xtask simbolo` |
| O que o processador está fazendo neste instante? | `cargo xtask debug` (GDB/LLDB) |

As três primeiras vêm de dentro: o kernel se descreve. A quarta vem de fora,
pelo emulador, e é a única que funciona quando o kernel ainda não subiu ou
quando morreu de um jeito que ele próprio não consegue relatar.

---

## Depurador: `cargo xtask debug`

```bash
cargo xtask debug                 # x86_64, com gdb
cargo xtask debug --arch aarch64  # aarch64, com lldb
```

O comando compila, sobe o QEMU **congelado antes da primeira instrução** e
imprime a linha exata para conectar. O emulador implementa o protocolo de
depuração remota do GDB, e é isso que dá breakpoint, execução passo a passo,
pilha de chamadas, variáveis locais e registradores num kernel bare-metal.

O que se consegue com isso, na prática:

```
(lldb) breakpoint set --name lancar
(lldb) continue
(lldb) bt
* frame #0: <Executor>::lancar(self=…, tarefa=…) at executor.rs:85:25
  frame #1: duke::inicio_comum(canal_agente=true) at main.rs:160:18
  frame #2: inicio_aarch64(dtb=1140850688) at mod.rs:169:5
  frame #3: _start + 140
(lldb) frame variable
(duke::tarefas::Tarefa) tarefa = {
  id = (__0 = 1)
  nome = (data_ptr = "agent…", length = 5)
  futuro = { pointer = { pointer = 0x1000000830, vtable = 0x400b0f68 } }
}
```

A pilha vai até `_start`, o argumento do device tree aparece decodificado, e o
`Pin<Box<dyn Future>>` mostra o par ponteiro/vtable. É exatamente o tipo de
inspeção de layout que os manuais de depuração descrevem para `Vec` e `Box`,
funcionando em bare-metal.

### Por que `gdb` no x86 e `lldb` no ARM

O `gdb` das distribuições é compilado para um alvo só — o do host. Depurar
aarch64 com ele exigiria o pacote `gdb-multiarch`. O `lldb` é construído sobre
o LLVM e carrega todos os alvos no mesmo binário, então funciona para a
arquitetura cruzada sem instalar nada.

### Por que a base do kernel no x86 é fixa

O binário do kernel é um executável independente de posição, ligado a partir
do zero, e o `iniciador/` o reloca para outro lugar. Se esse lugar for escolhido
em tempo de execução, todo endereço que o kernel reporta está deslocado por
uma constante que só se descobre perguntando a ele — e um depurador conectado
*antes* do boot não tem a quem perguntar.

Por isso `protocolo::mapa::BASE_DO_KERNEL` fixa a imagem em
`0xFFFF_8000_0000_0000`, o primeiro endereço canônico da metade alta. É a
convenção de quase todo kernel de 64 bits, e não é só estética: a metade baixa
inteira fica para os processos. A constante mora em `protocolo/`, que o kernel e
o iniciador leem — o iniciador reloca para ela, e o `xtask` a usa para simbolizar.

No ARM o kernel não é relocável: o script do linker fixa os endereços finais, o
iniciador o copia exatamente para lá, e pelo `-kernel` o QEMU faz o mesmo — o
deslocamento é zero nos dois caminhos.

---

## Símbolos: `cargo xtask simbolo`

Fecha o ciclo com o canal do agente. O kernel reporta endereços crus — é a
decisão certa, porque ele não carrega a própria tabela de símbolos — e este
comando os cruza com o DWARF do binário.

```bash
$ cargo xtask agent debug.trigger '{"kind":"fatal"}'
{"result":{"scheduled":"fatal","survived":false,…}}

$ cargo xtask agent traps.stats
{"result":{"last":{"name":"page_fault","pc":18446603336221253026,…}}}

$ cargo xtask simbolo 18446603336221253026
0xffff80000000dda2
  core::ptr::write_volatile::<u64>
      …/core/src/ptr/mod.rs:2269:9
  inlinado em duke::arch::x86_64::disparar_falha_fatal
      kernel/src/arch/x86_64/mod.rs:337:14
```

A cadeia de inlining não é enfeite. Num kernel quase tudo é inlinado, e o
quadro mais interno costuma ser uma função da `core` que não diz nada: `pc`
caindo em `ptr::write_volatile` só vira informação quando se vê quem a chamou.

Aceita decimal (que é o que sai do JSON) e hexadecimal (que é o que sai de um
depurador).

O símbolo vem do ELF inteiro, em `kernel/target/<alvo>/<perfil>/duke` — o
mesmo que o depurador, o `cargo xtask asm` e o `cargo xtask elf` leem. O
kernel que vai para o slot A, o `duke.esp.elf` ao lado dele, não tem a tabela
de símbolos nem o DWARF: nada no boot os lê, e o iniciador lê o arquivo
inteiro para a memória (ver `xtask/src/kernel_do_slot.rs`). Os bytes que vão
para a memória são os mesmos nos dois — menos os três campos do cabeçalho que
descrevem a tabela de seções, que no x86_64 vão para a memória com o primeiro
`PT_LOAD` e que nada lê lá —, e é por isso que os endereços do kernel que
roda caem nos símbolos do ELF de `target/`.

O de uma máquina numa versão publicada não é o de `kernel/target`: o
`cargo xtask publicar` deixa o ELF inteiro do kernel daquela versão ao lado
da imagem do slot, com a extensão `.slot.elf`, e é ele que se passa:

```bash
cargo xtask simbolo --elf target/atualizacao/v2-x86_64.slot.elf 18446603336221253026
```

---

## Desmontagem: `cargo xtask asm`

```bash
cargo xtask asm --release consumir_pilha
```

Mostra o que o otimizador realmente produziu, com as linhas de Rust
intercaladas.

Este comando nasceu de um bug real. O teste de estouro de pilha passava em
debug e pendurava em release: a recursão era `consumir_pilha(n + 1) + n`, e o
LLVM reconhece esse formato — recursão cujo retorno entra numa operação
associativa — e o converte num laço com acumulador. Um laço não consome pilha,
então o estouro nunca acontecia e o teste esperava para sempre.

A evidência estava a um comando de distância: a versão release da função não
tinha instrução de chamada nenhuma. Depois da correção:

```
00000000000073f0 <duke::testes::consumir_pilha>:
; fn consumir_pilha(profundidade: u64) -> u64 {
    73f0:  subq  $0x18, %rsp          <- quadro de pilha de verdade
;         let eco = consumir_pilha(core::ptr::read_volatile(&bloco[0]) + 1);
    7401:  callq 0x73f0 <…consumir_pilha>   <- chamada recursiva de verdade
```

Detalhe que só a desmontagem revela: o quadro tem 0x18 bytes, não os 128 do
array declarado. O LLVM reduziu o array às duas posições efetivamente escritas.
O que faz o teste funcionar não é o tamanho do bloco — é a escrita volátil
*depois* da chamada, que obriga o quadro a sobreviver a ela.

---

## O que não funciona aqui, e por quê

Vale ser explícito, porque todas estas ferramentas são excelentes no lugar
delas e a tentação de tentar usá-las é real.

| Ferramenta | Situação |
|---|---|
| `lldb`/`gdb` direto no binário | **Não.** Não há processo para anexar. O caminho é o gdbstub do QEMU, que é o que `cargo xtask debug` faz. |
| **Miri** | **Não.** Interpreta o modelo de execução de Rust, e este kernel é quase todo assembly embutido, MMIO e registradores de sistema — coisas que Miri, por construção, não modela. |
| **ASan / TSan / LSan** | **Não.** Sanitizers são bibliotecas de runtime: dependem de `malloc` interceptável, de threads e de um SO. Nós somos o SO. |
| **Tokio / `tracing`** | **Não.** Exigem `std`. O executor em `tarefas/` cumpre o papel do runtime, e `crate::log` o de observabilidade estruturada. |
| `cargo flamegraph` / `perf` | **Não.** Dependem de contadores de performance expostos pelo SO hospedeiro ao processo. |
| **Criterion** | **Não** como está: depende de `std`. Medir dentro do kernel é possível com o timer, e é assunto de uma fase futura. |
| `cargo rustc -- --emit=asm` | **Sim**, e é útil. `cargo xtask asm` faz o equivalente sobre o binário já ligado, que é o que de fato executa. |
| **DWARF e símbolos** | **Sim.** É o que `cargo xtask simbolo` e o depurador consomem. |
| **Valgrind** | **Não.** Emula um processo de userspace. |

### A substituição honesta para o que falta

O que ASan e TSan fariam, este kernel precisa fazer por construção:

- **Estouro de pilha** → guard page nas duas arquiteturas, com teste
  automatizado que provoca o estouro de verdade.
- **Corrupção de heap** → o alocador mantém invariantes verificáveis, e
  `heap.stats` as expõe (blocos livres, maior bloco, contagem de falhas).
- **Escrita fora do mapeado** → a MMU. É o ASan do kernel, em hardware.
- **Data race** → não há segundo núcleo ainda. Quando houver, a disciplina de
  `sem_interrupcoes` deixa de bastar e as filas de `tarefas/` terão de virar
  atômicas de verdade. Está anotado onde importa.

---

## O ciclo

Os dois guias que originaram este documento convergem no mesmo ponto, e ele
vale mais que qualquer comando:

```
observação → hipótese → instrumentação → experimento → evidência
           → correção → teste de regressão
```

O que muda num kernel é só o passo da instrumentação, porque as ferramentas
são outras. O resto é idêntico — e a parte que este projeto leva a sério é a
última: **todo bug encontrado vira caso na suíte**. Foi assim com o byte
espúrio no enquadramento do canal, com o endereço não canônico em
`paging.translate`, com o vazamento de tabelas intermediárias e com o estouro
de pilha que o otimizador apagava.

### Quando o comportamento está certo e o defeito não

Nem todo defeito tem sintoma observável, e os que não têm são os que a suíte
não pega — porque uma suíte pergunta pelo resultado.

O driver de rede entregava o mesmo buffer ao dispositivo mais de uma vez, o
que perde um pacote e duplica outro. O ARP continuava indo e voltando, os
contadores continuavam batendo, e as noventa e cinco perguntas da suíte
continuavam respondidas — todas sobre o resultado, nenhuma sobre o meio.

O que expôs o defeito foi uma sonda sobre um invariante interno: quantos
descritores estão em uso. Quatro buffers deveriam gastar quatro; gastavam
oito. A contagem não é o comportamento, é a estrutura por baixo dele, e é aí
que um defeito assim aparece primeiro.

A regra que ficou: **quando o comportamento observável está certo e a
desconfiança persiste, instrumente a invariante, não a saída** — e, quando a
invariante se confirma errada, é ela que vira o caso na suíte.

### Medir a suíte pela mutação

Uma suíte verde diz que os casos passam, não que eles testam. A forma de
descobrir a diferença é quebrar a garantia de propósito e ver quem reclama —
e vale fazer isso com as garantias centrais, não só com a correção da vez.

Feito aqui, com quatro delas: quebrar o `W^X` da carga de programas, desligar
a conferência de limites das chamadas de sistema, entregar o mesmo frame duas
vezes e vazar o frame ao desmapear. As quatro foram pegas, três por um caso
com nome — a do alocador mata o kernel antes da suíte rodar, e o que se vê é
o modo post-mortem respondendo.

A quinta não foi. Removendo as três barreiras de memória de
`virtio::fila`, os casos todos passam. A reordenação contra a qual
elas defendem não acontece num emulador coerente de um núcleo só, e nenhum
caso possível a produziria. A resposta não foi inventar um teste: foi
escrever a lacuna no comentário da própria linha, onde quem for apagá-la vai
ler.

O mesmo vale para a ordem de publicação do registro de interrupção de
`virtio`: invertendo os dois passos de volta, a suíte passa inteira, porque a
janela dura duas instruções e nenhum caso consegue cair dentro dela. As duas
lacunas estão escritas no comentário da linha que as contém — é a única
defesa que sobra quando a suíte não é uma, e vale escrevê-la **na correção**,
enquanto a medição ainda está fresca.

E uma armadilha de método, porque ela quase produziu um achado falso: a
mutação precisa ser **confirmada aplicada** antes de a ausência de falhas
significar algo. Um `grep -c` que devolveu zero interrompeu um encadeamento
`&&`, a mutação nunca chegou ao arquivo, e a suíte passou por não haver nada
para pegar. Uma conclusão negativa a partir de um experimento que não rodou é
pior que nenhuma conclusão.

### A bissecção de uma regressão

Quando a CI ou a série local acha um caso que reprova, e o último verde
está alguns commits atrás, o `git bisect` acha o commit que o quebrou. Cada
passo roda só aquele caso, pelo filtro da suíte (`DUKE_CASOS`, ver
"Testes" no README), e não a suíte inteira:

```
$ printf '%s\n' 'pedir: a serie que sai da vaga, com as vagas cheias, conta como perdida e nao some sem rastro' > /tmp/caso.txt
$ git bisect start <o commit vermelho> <o último verde>
$ git bisect run env DUKE_CASOS=/tmp/caso.txt cargo xtask test --arch aarch64
```

A lista fica fora da árvore, porque o `bisect` troca o checkout a cada
passo. Cada passo é uma compilação incremental, no diretório de build da
árvore, e um caso só, mais a cauda. O código de saída do `cargo xtask test`
é o que o `bisect run` lê: `0` quando passou e `1` quando reprovou. O `125`,
que pula o commit, não sai daqui: um commit que não compila conta como
vermelho, e também um filtro que não se lê — o nome que não é o de nenhum
caso, a lista vazia. A regra dos commits compiláveis (o V1 de cada commit,
`CLAUDE.md` 7.1) é o que deixa a bissecção apontar o certo.

O nome vai inteiro, como a suíte o imprime. E o filtro existe desde o
`f941713`: um commit anterior ignora `DUKE_CASOS` e roda a suíte inteira, e
um caso que ainda não existia num commit não se filtra nele — o nome não é o
de nenhum caso, e o passo sai vermelho. O último verde do `bisect start` tem
de ser posterior ao filtro e ter o caso; um passo mais antigo se roda à mão.

Um caso que depende do tempo do hospedeiro pode reprovar num passo e passar
noutro sem o código mudar. Antes de confiar no commit que o `bisect` aponta,
roda-se o caso duas vezes nele e duas no pai dele.

### Injetar pela fronteira, e não pelo código

As mutações acima quebram o kernel por dentro. Há uma segunda família, mais
fiel, para tudo que o kernel **recebe de fora**: deixar o código intacto e
corromper a entrada.

Os dois canais por onde entra dado alheio aceitam isso sem recompilar nada:

- **O canal do agente.** Um `socket.connect` no `target/agent-<arch>.sock` e
  qualquer byte que se queira. Foi assim que apareceu o `id` que saía cru
  dentro da resposta: nove pedidos malformados, e as respostas conferidas com
  `json.loads` — o que separa "o kernel respondeu" de "o kernel respondeu
  algo legível".

- **O device tree, no ARM.** `qemu-system-aarch64 -machine virt,dumpdtb=x.dtb`
  entrega o blob que a máquina usaria; envenenar um campo de trinta e dois
  bits e devolvê-lo com `-dtb x.dtb` exercita o leitor com exatamente o que
  ele veria de um firmware corrompido. Um `nameoff` alterado bastou para o
  kernel pendurar no boot sem emitir um byte.

A vantagem sobre a mutação de código é que o experimento continua válido
depois da correção: o mesmo blob, o mesmo pedido, e o que muda é a resposta.

### O arnês também é código

Ver `cargo xtask test` dizer "todos os testes passaram" não é evidência de que
algo rodou. Antes de confiar numa rodada verde, vale conferir que o arnês
distingue as duas coisas — encerrando o kernel com sucesso **antes** da suíte,
ou desligando a máquina por um caminho que não seja o canal de resultado
(`hvc #0` com `SYSTEM_OFF` no ARM, a porta ACPI `0x604` no x86). Foi assim que
apareceu o sucesso do ARM valendo `0`, o mesmo código de qualquer saída limpa
do QEMU.

### Quando a sonda mede outra coisa

Uma sonda de tempo reprova por um número, e o número sozinho não diz para
onde o tempo foi. A da rede, na fumaça, mede se o agente de uma porta é
respondido enquanto a serial espera; na CI 527 reprovou com 2292 ms, e a
causa não estava no que ela mede. Três regras saíram dali e da revisão da
correção:

- **A janela contém só o que se mede.** O cronômetro começava na resposta
  do aperto, e o kernel termina o aperto depois dela — a auditoria, uma
  linha de log e a sessão estabelecida —; e um programa da sonda anterior,
  que ninguém esperava, escrevia no log ao mesmo tempo, porque a espera por
  ele casava uma linha igual, mais antiga. Uma espera pelo log lê só o que
  entrou no anel depois do pedido (o `total_emitted` lido antes) — toda
  espera, e não só a que falhou: na mesma fumaça, o clique do mouse e o
  confirm da árvore casavam, a cada rodada, uma linha que uma sonda de
  antes deixava — a da barra, logo antes do mouse; a do Terminal, duas
  sondas antes da árvore. Uma medida começa depois de um pedido já
  respondido, e o cronômetro sai junto com o retrato que a abre. E uma
  conferência acha o que procura: não ver uma linha na janela é também o
  que acontece quando a leitura veio recusada, curta, ou quando a linha
  mudou de redação.
- **A conferência casa a coisa inteira, e só a nova.** Um pedaço de texto
  casa outra linha: a recusa de uma ação começa com o texto da ação feita,
  e o elemento 57 começa com o 5. Com o kernel recusando o press da pessoa
  no botão da barra, a fumaça inteira passou, e duas sondas disseram que a
  pessoa tinha pressionado. O que vale para o log vale para o que mais se
  lê: a árvore inteira traz a resposta velha de outra área de texto, e as
  últimas da auditoria, a recusa velha de outra conexão. E uma leitura que
  não alcança o que a conferência ainda não leu é erro — as linhas que
  faltam podiam ser as que ela procura —, e não uma lista mais curta.
- **O pulso de cada núcleo é a régua do tempo mascarado.** Um núcleo com as
  interrupções mascaradas não conta tique, e o relógio anda pelos outros
  (`tempo::avancar`): os tiques que o núcleo dos dispositivos contou a menos
  entre dois `system.info` são o tempo em que ele não atendeu nada. Foi a
  conta que mostrou, sem instrumentar o kernel, que as linhas de log com o
  console cheio o mascaravam por centenas de milissegundos na janela — perto
  de uma tela inteira apresentada a cada uma —, e que, com o console limpo e
  as mesmas linhas, não. A régua é um piso, relativo ao núcleo que mais
  contou, e tem pontos cegos: com todos os núcleos mascarados juntos, ou com
  o hospedeiro parado, o relógio para com eles — um período em que núcleo
  nenhum tiqueia não volta — e a conta diz zero, e só a hora do hospedeiro
  entre as duas leituras mostra o atraso; o executor ocupado sem máscara —
  um tratador longo — não aparece nela, e os avanços dele dizem quantos
  foram, e não quanto levaram; e com um núcleo só não há com quem comparar.
  Uma régua diz junto onde não enxerga.

Uma medida de tempo na suíte tem a armadilha do outro lado: no emulador o
contador de ciclos anda com o relógio do hospedeiro, e o ruído dele só soma
tempo. Pela soma de poucos blocos, uma preempção decide a razão; pelo bloco
mais rápido de cada lado, só se houver um bloco limpo de cada lado — e com o
hospedeiro ocupado um bloco longo sai limpo menos vezes que um curto, e o
lado de bloco mais curto ganha a sorte. O caso da apresentação caiu nas
duas, com oito laços ocupando o hospedeiro: pela soma de blocos de duas
telas reprovou a 418% sem defeito, e pelo bloco mais rápido das mesmas duas
telas, a 327%. Em faixas de um quarto da tela, que cabem numa vez do fio no
QEMU desta máquina, alternando quem vem antes, a pior medida ficou a 187% no
x86 e a 129% no ARM, e as somas das mesmas rodadas chegaram a 798% e 559%. O
que o mínimo não tira é um lado inteiro mais lento a medida toda: os 187%
foram uma medida com os sete blocos da apresentação pelo menos uma vez e
meia acima do de costume, e um da cópia no de costume; e, sem carga, uma
medida a 91% foi o espelho, com a cópia inteira mais lenta. Mais pares
encurtam isso: um trecho lento do hospedeiro cobria às vezes os sete pares
inteiros, e com quinze o caso ficou de 113% a 135% em depuração, nesta
máquina, com e sem carga.

E o mínimo só filtra o ruído entre repetições do mesmo trabalho. Entre
partes diferentes da tela, ele escolhe também a mais barata, e uma
regressão que poupe uma parte passa por ele: o caso passou com três quartos
da tela pixel a pixel. Quando o que um juiz filtra não é só ruído, ele
precisa de outro ao lado — aqui, a mediana de cada lado, com um teto
folgado —, e o caso diz o que ainda passa. Duas coisas mais, da mesma
revisão: a referência de uma medida não pode deixar o mesmo rastro que a
coisa medida — com a cópia de referência escrevendo o mesmo padrão, a
conferência do fim não via uma apresentação que não escrevesse nada —; e o
número de uma medida é do emulador em que foi tirado: no QEMU da CI, uma
tela do ARM custa de três a mais de quatro vezes a desta máquina.

### Quando a lente não acha nada

Acontece, e o resultado é legítimo — desde que a varredura fique registrada,
ou a rodada seguinte a refaz do zero. Duas que voltaram limpas:

- **Ordenação de memória.** Cruzar, por variável atômica, as escritas `Release`
  com as leituras que as consomem: um `Release` lido com `Relaxed` não é par
  nenhum, e falha só no ARM — metade da CI passa por construção. Atenção ao
  falso positivo: em `virtio::registrar`, `isr` e `nome` são escritos
  `Relaxed` de propósito e publicados pelo `Release` de `linha`. O par existe,
  só não está na mesma variável.

- **Disciplina de travas.** Varrer todo `.lock()` que não tenha
  `sem_interrupcoes` na mesma linha nem logo acima. Todas as ocorrências são
  legítimas, e caem em quatro categorias: inicialização antes de a interrupção
  existir (`*DISCO.lock() = Some(...)` e os irmãos dele), contrato `unsafe`
  documentado que exige as interrupções já mascaradas (`fios::selecionar`),
  dentro de handler com as interrupções mascaradas pela entrada de exceção, e
  maquinaria só de teste.

  O número dessas ocorrências **não** fica escrito aqui de propósito. Ele já
  esteve: "as sete ocorrências são legítimas", numa época em que eram sete.
  Hoje são doze, e nenhuma delas é nova irregularidade — o que mudou foi o
  tamanho do kernel. Um número numa receita de varredura envelhece sozinho e
  faz parecer que algo mudou quando nada mudou; o que não envelhece são as
  categorias.
