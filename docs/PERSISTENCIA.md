# Persistência — desenho do ponto 7

> **Estado: em implementação, aprovada.** O ponto 7 entra em fases — ver
> [Fases e estado](#fases-e-estado) no fim. Os requisitos abaixo foram
> escritos antes da primeira linha, e cada fase diz quais deles já valem.

Hoje o disco é só leitura. Tudo o que muda em tempo de execução — mensagens,
`agent.register`, `policy.write`, `admin.revoke`, a revogação de pessoas e
sessões, a auditoria — vale até o próximo boot. Para mensagens isso é uma
limitação. Para a revogação de uma credencial administrativa é um **buraco
de segurança**: a credencial revogada volta com a imagem, e volta válida.

## O que o ponto 7 constrói

1. **Uma área de dados gravável**, separada da imagem: o Btrfs continua só
   leitura (a Fase 8 do README explica por quê), e o estado vai para uma
   partição própria.
2. **Um journal só de acréscimo.** Cada mudança de estado vira um registro:
   tamanho, tipo, geração, conteúdo, o hash do registro anterior e um MAC.
   Nada é reescrito no lugar.
3. **Escrita atômica e recuperação depois de queda de energia.** Um registro
   só conta depois de inteiro no disco, com o `flush` do dispositivo
   confirmado. No boot, uma cauda incompleta — o registro que a queda cortou
   no meio — é descartada. Qualquer outro defeito não é descartado: é
   recusado (ver R4).
4. **O boot repassa o journal** sobre o estado que vem da imagem, e só então
   abre as portas do agente.
5. **Confidencialidade em repouso**: o conteúdo dos registros de mensagem é
   cifrado com uma chave derivada da chave do Duke, por HKDF com rótulo
   próprio. O corpo de uma mensagem não pode ficar legível no disco.
6. **Por cima disso**, a tabela de mensagens: cada transição é um registro,
   a época aleatória do id vira uma época persistente, a janela de nonces e
   os prazos sobrevivem ao boot.

O mesmo journal serve a todo estado administrativo, e não só às mensagens.

## Requisito de segurança: a revogação administrativa sobrevive ao reboot

**Uma credencial administrativa revogada não pode reaparecer como válida
depois de uma reinicialização.** A persistência preserva também a geração
que impede o replay e a restauração de um estado administrativo anterior.

O requisito se desdobra no seguinte.

### R1. A revogação é uma lápide permanente

`admin.revoke` grava no journal uma **lápide**: a chave X25519 da
credencial e a sua chave pública Ed25519, a geração, o hash do desafio e a
versão da política sob a qual o quórum assinou.

- A lápide nunca é apagada nem compactada. Uma compactação futura do journal
  carrega todas as lápides para o journal novo.
- Não existe operação de "desrevogar". A regra de hoje fica: nenhuma
  operação de recuperação contorna o quórum.
- **A lápide vence a imagem.** O registro efetivo de administradores é o da
  imagem *menos* as lápides. Uma imagem nova que traga de novo uma chave
  revogada não a reabilita, porque a chave continua sob a lápide. A
  credencial que substitui uma revogada é uma chave nova.
- A lápide cobre a credencial nos dois papéis: ela não prova
  (desafio-resposta X25519), não assina quórum (Ed25519) e não recebe
  mensagens.

### R2. Gravar antes de responder

A ordem da revogação passa a ser: conferir o quórum → gravar a lápide no
journal com `flush` confirmado → marcar em memória → responder → auditar.

Um `admin.revoke` respondido com sucesso é, portanto, uma revogação que já
sobrevive à queda de energia. Se a gravação falhar, a credencial é marcada
revogada em memória mesmo assim, porque nunca se fica mais fraco que hoje.
A resposta diz explicitamente que a revogação **não é durável**, a
auditoria registra isso, e o kernel recusa novas operações administrativas
até conseguir gravar a lápide. Assim, quem quebra o disco não mantém uma
credencial revogada viva de propósito.

### R3. No boot, nada administrativo antes do journal

O boot carrega o registro da imagem, repassa o journal, aplica as lápides
e só então:

- conta as credenciais ativas, para a regra de "restam ao menos M";
- emite o primeiro desafio administrativo;
- abre as portas do agente e a serial administrativa.

Não há janela, por curta que seja, em que a credencial revogada da imagem
esteja ativa. Se as lápides deixarem menos de M credenciais ativas, o
quórum fica impossível, e isso é relatado no boot. Não há recuperação
automática.

### R4. Falhar fechado

Um journal que existe mas não confere — MAC errado, elo quebrado, geração
fora de sequência, um registro inteiro que não se lê — **não** faz o
kernel cair de volta no registro da imagem. Cair de volta seria
exatamente a ressurreição que o R1 proíbe.

O sistema sobe com a administração bloqueada: nenhuma operação
administrativa é aceita, a recusa diz o motivo, e o boot relata o registro
em que a conferência parou. Só a cauda incompleta do item 3 é descartada
em silêncio, e mesmo ela fica no relatório de boot.

A ausência do journal é distinguida da destruição dele. A área de dados
nasce com um registro de abertura, e uma área de dados vazia num sistema
que já tem geração registrada (ver R6) é uma restauração, e não um sistema
novo.

### R5. Uma geração administrativa monotônica

Um contador de 64 bits, a **geração**, cresce em todo registro
administrativo: lápide, `agent.register`, `policy.write`, revogação de
pessoa. Ele é persistido em cada registro, que traz também o hash do
anterior, como a cadeia da auditoria. A geração e a cadeia dão três
coisas:

- **Não há replay de registro.** Um registro só é aceito com
  `geração = anterior + 1` e o elo certo. Um registro copiado de outro ponto
  do journal, ou de outro journal, quebra a sequência.
- **A versão da política não recomeça.** Hoje ela volta a 1 a cada boot
  (`autorizacao::VERSAO_DA_POLITICA`), e o mesmo número passa a descrever
  políticas diferentes em boots diferentes. Com o journal, a versão continua
  de onde parou, e o conteúdo canônico do quórum nunca vê o mesmo número
  para dois estados.
- **A assinatura amarra o estado.** O conteúdo canônico do quórum
  (`sigilo::quorum::Conteudo`) ganha a geração, numa versão 2 do formato.
  Uma assinatura passa a dizer sob qual estado administrativo foi dada, e
  não vale sob outro.

Os desafios continuam sendo só da memória, e um boot os descarta todos. Uma
assinatura capturada antes do reboot não vale depois, porque o nonce do
desafio é novo. A geração no conteúdo fecha o caso restante: um estado
restaurado em que alguém tentasse reapresentar o mesmo conteúdo.

### R6. Restauração de um estado anterior

A geração protege contra replay **dentro** do journal. Ela sozinha não
protege contra quem troca o journal inteiro por uma cópia antiga, feita
antes da revogação. Essa cópia é consistente em si mesma: MAC certo, elos
certos, geração menor.

O kernel, olhando só para o disco, não tem como distinguir a cópia antiga
da verdadeira. Para detectar a restauração é preciso uma **âncora** fora
do alcance de quem escreve no disco. O desenho prevê duas camadas:

1. **Âncora no signatário (sempre presente).** A ferramenta de assinatura
   do administrador guarda a maior geração que já assinou e recusa assinar
   um conteúdo com geração menor. Ela também mostra a geração e o elo do
   journal antes de assinar. Quem tem a chave privada é também quem guarda a
   memória do estado: uma restauração aparece na primeira operação de
   quórum depois dela, e nenhuma operação administrativa passa sobre o
   estado restaurado. `system.info` passa a publicar a geração e a cabeça do
   journal, para que qualquer agente compare.
2. **Âncora de hardware (decidida).** Um contador monotônico no NV de um
   TPM 2.0, fora do disco. Cada gravação do journal — e não só as
   administrativas: a âncora protege o estado persistente **inteiro** —
   avança o contador, e o journal guarda o valor a que corresponde. No
   boot, antes de liberar qualquer operação administrativa, o kernel lê o
   contador e recusa um journal anterior a ele. No QEMU, o TPM é o
   `swtpm`; o driver fala TIS, a interface dos TPMs discretos, atrás de
   uma camada de transporte, e a âncora é uma interface acima dos comandos
   do TPM — um TPM físico entra sem mudar a lógica da persistência nem a
   da autorização.

As duas camadas são mecanismos distintos, e não se substituem. A geração
do R5 amarra cada assinatura ao estado administrativo sob o qual foi dada
— protege a validade e a ordem das assinaturas. O contador da âncora
amarra o disco inteiro ao TPM — protege contra a restauração de um disco
antigo. A geração não sobe a cada mensagem; o contador sobe a cada
gravação.

O que fica de fora, e convém dizer exatamente: quem tem o TPM **e** o disco
— limpa o TPM, ou o troca — faz a âncora sumir. O kernel não aceita isso
como sistema novo: um journal que diz ter sido ancorado, num TPM sem o
contador, é recusado como restauração (R4), e a administração sobe
bloqueada.

### R7. Testes que o ponto 7 terá de ter

Os testes serão escritos antes da implementação, como nas etapas
anteriores:

- **Reboot de verdade na fumaça.** Revogar por quórum, desligar, subir de
  novo sobre o mesmo disco, e conferir que a credencial não prova, não
  assina quórum, não conta para o M e não recebe mensagens. A auditoria
  mostra a lápide.
- **Imagem que traz de volta a chave revogada:** ela continua revogada.
- **Queda no meio da gravação** (o QEMU morto durante o `flush`): ou a
  revogação foi respondida e sobrevive, ou não foi respondida. Nunca
  respondida e perdida.
- **Journal adulterado** (MAC, elo, geração repetida ou pulada): a
  administração sobe bloqueada, e nenhuma credencial da imagem volta.
- **Journal antigo restaurado:** com a âncora de hardware, o boot recusa;
  sem ela, o signatário recusa a primeira assinatura.
- **Versão da política e geração contínuas** entre boots.
- **Mutações dirigidas:**
  - repassar o journal depois de abrir as portas;
  - aplicar a imagem por cima das lápides;
  - aceitar MAC errado;
  - aceitar um salto de geração;
  - zerar a versão da política no boot;
  - responder antes do `flush`;
  - cair no registro da imagem quando o journal falha;
  - o signatário aceitar uma geração menor.

  Cada uma tem de ser morta por um caso nomeado.

## Como ficou (7.0 a 7.3)

### As peças

- `kernel/src/virtio/blk.rs`: escrita e descarga (`VIRTIO_BLK_F_FLUSH`),
  numa janela fixada uma vez no boot sobre a partição de estado. Sem
  descarga, nenhuma escrita é aceita.
- `ancora/` e `kernel/src/tpm.rs`: os comandos TPM 2.0 do contador de NV, e
  o transporte TIS até o chip. O índice é `0x0180D0E0`, com senha derivada
  da chave do Duke, sem política, sem bloqueio contra força bruta.
- `diario/`: o formato do journal, a leitura que confere cada registro, o
  escritor, o julgamento contra a âncora e o relógio que não volta.
- `kernel/src/persistencia.rs`: o boot, a gravação, o portão das operações
  administrativas e a diferença que vira registro. É o único módulo que
  escreve no disco — o `cargo xtask invariantes` recusa outro.

### O boot

1. O registro da imagem, a política e as pessoas carregam.
2. O journal é lido e cada registro autêntico é reaplicado — **antes** de
   qualquer conferência de âncora, e mesmo que ela recuse: o que o journal
   diz é mais recente que a imagem, e só pode tirar o que ela dá.
3. Disco durável? TPM presente? Sem um deles, a persistência fica
   *indisponível*.
4. A âncora é aberta e julgada contra o último registro: *confere*;
   *completar* (o último registro foi gravado e o contador não andou — ele
   anda agora); *novo* (sem journal e sem âncora — ela é criada); ou
   *recusado* (disco anterior à âncora, âncora anterior ao disco, âncora
   ausente com journal, journal ausente com âncora).
5. Disponível, um registro de boot é gravado.
6. Só então as portas abrem.

### O portão

Toda operação administrativa — de uma credencial ou de quórum — exige a
persistência *disponível*. Indisponível ou recusada, **nenhuma credencial
administrativa é aceita**, nem para ler a própria caixa: sem o journal
confirmado pela âncora, o kernel não sabe quais credenciais foram
revogadas. É mais estrito do que o desenho inicial (que bloqueava só o que
muda autoridade), e foi a bancada que mostrou a razão: com o registro da
lápide estragado, a credencial revogada continuava lendo e mandando
mensagens como administradora.

Disponível, a operação acontece, e o que ela mudou — a diferença entre o
estado antes e depois, com o nome da operação — vira **um** registro,
escrito, descarregado e ancorado antes da resposta. Se a gravação falha, o
que a operação concedeu é desfeito, o que ela tirou fica, e a persistência
passa a indisponível.

### A geração

Cada registro de operação sobe a geração em um, e só ele: quem a calcula é
o escritor do journal, pelo tipo do registro, e não quem pede a gravação. O
leitor confere a mesma regra em cada registro depois do primeiro — um
registro autêntico com a geração saltada ou voltada para a leitura ali,
como um elo quebrado. Ela está em cada registro,
no `system.info`, em cada desafio de quórum, e no conteúdo que as
credenciais assinam (`sigilo::quorum`, formato 2): uma mudança de
autoridade entre o desafio e o pedido derruba as assinaturas. O signatário
do `xtask` guarda a maior geração que já assinou, e recusa uma menor.

### O relógio

O tempo lógico é o RTC com um piso: o tempo do último registro gravado.
Desde o relógio civil (ver [O tempo](../README.md#o-tempo)), o relógio de
fora é o civil — o RTC até o primeiro acordo das fontes de hora, e a hora
autenticada depois —; o piso é o mesmo.
Ele nunca fica abaixo desse piso — nem num boot com o RTC atrasado. Uma
leitura do relógio que não grava nada não sobe o piso; o que depende do
tempo e precisa sobreviver (os prazos das mensagens, na 7.4) grava o tempo
junto.

### Os testes

- **No hospedeiro:**
  - o journal cortado em cada setor de uma gravação;
  - cada bit de um journal trocado;
  - registros de outro journal e fora de ordem;
  - registros autênticos — escritos com a chave — com a sequência, a
    âncora, um reservado ou a geração fora da regra;
  - a chave errada;
  - a partição cheia;
  - o julgamento inteiro;
  - a âncora contra um TPM simulado e contra o `swtpm`;
  - o texto da política, que volta igual.
- **Na suíte do kernel:**
  - a escrita fora da janela;
  - a janela que não se redesenha;
  - o contador do TPM pelo TIS;
  - o RTC;
  - a persistência aberta e ancorada;
  - uma operação, um registro;
  - o portão sem persistência, pela serial e pelo quórum;
  - a gravação que falha;
  - a lápide que vence a imagem;
  - as entradas reaplicadas e as erradas recusadas;
  - a geração no quórum.
- **Na bancada (`cargo xtask persistencia`):**
  - a revogação que sobrevive ao corte;
  - registro, papel, política, versão e geração que sobrevivem;
  - a fotografia antiga recusada;
  - o journal adulterado recusado sem que a credencial revogada volte;
  - o journal recusado que ainda tira: o agente revogado antes do registro
    estragado continua fora;
  - sete quedas no meio da gravação;
  - o TPM limpo;
  - a máquina sem TPM;
  - o relógio que volta;
  - o signatário.

### As mutações

Cada conferência foi tirada ou invertida, uma de cada vez, e a suíte, a
bancada ou um teste do hospedeiro tem de reprovar. As que sobreviveram
ganharam um caso, e o caso foi conferido contra a mesma mutação.

| Mutação | Quem a mata |
|---|---|
| repassar o journal depois de abrir as portas | `cargo xtask invariantes` (a ordem do boot) |
| aplicar a imagem por cima das lápides | suíte: *a lápide vence a imagem* |
| a lápide do journal ignorada | suíte: *a lápide vence a imagem* |
| aceitar MAC errado, elo ignorado, AAD sem elo | hospedeiro: *lê de volta*, *fotografia antiga*, *cada bit trocado* |
| aceitar um salto de geração; a geração que não sobe ou recomeça | hospedeiro: *registro autêntico com cabeçalho errado*, *a geração conta as operações* |
| sequência, encadeamento da âncora ou reservados sem conferência | hospedeiro: *registro autêntico com cabeçalho errado* |
| a escrita fora da janela; a janela fixada duas vezes | suíte: *disco* |
| o portão só para quem muda; o portão aberto; o do quórum tirado | suíte: *sem ela nada de autoridade muda* |
| a geração do desafio não conferida | suíte: *a geração amarra o quórum* |
| a concessão não desfeita; a falha que não deixa indisponível | suíte: *a gravação que falha* |
| responder sem descarga | suíte: *cada operação, um registro*; bancada |
| o contador antes do disco | suíte: *a gravação que falha* |
| o contador que volta com outro valor, aceito | hospedeiro: *só a âncora do registro confirma* |
| o nonce fixo | suíte: *cada operação, um registro* |
| o julgamento ignorado | bancada: *fotografia antiga*, *journal adulterado* |
| o piso do relógio esquecido no boot | bancada: *o relógio lógico* |
| a política do journal ignorada | bancada: *o estado sobrevive* |
| atributos da âncora sem conferência; o avanço sem reler | hospedeiro: `ancora` |
| o texto da política sem quórum, processos ou inclusões | hospedeiro: *o texto volta igual* |
| o relógio sem piso | hospedeiro: *o relógio nunca volta* |
| o signatário aceitar uma geração menor, ou não guardar a que viu | bancada: *o signatário* |

As do 7.4:

| Mutação | Quem a mata |
|---|---|
| o envio, a entrega ou a transição por id sem ir para o journal | suíte: *cada transição é um registro*, *o journal repõe a mesma tabela* |
| sem persistência, a resposta dizer que gravou; `durable` sempre verdadeiro | suíte: *sem persistência, só em memória* |
| a ordem das gravações sem exclusão | suíte: *a ordem das gravações* |
| o journal recusado sem fechar as credenciais, ou deixando a chave de um agente | suíte: *o journal recusado fecha as credenciais* |
| a revogação sem as anulações no registro dela; a anulação sem anotar | suíte: *a revogação e as anulações no mesmo registro* |
| o coletor ou a consulta vencendo sem gravar | suíte: os casos do vencimento, com o journal conferido |
| a reposição ignorando as mensagens | suíte: *o journal repõe a mesma tabela* |
| a época da instalação ignorada | bancada: *as mensagens sobrevivem* |
| o journal recusado repondo as mensagens dele | bancada: *o journal recusado* |
| o prazo no tempo desde o boot | bancada: *o prazo é do tempo lógico* |
| a criação interrompida recusada | bancada: *a queda na criação* |
| qualquer nascimento aceito diante de um journal vazio | bancada: *a fotografia tirada na fronteira, ou na criação* |
| a reposição aceitando versão pulada, id fora de ordem, entrega dupla, volta a pendente, corpo que não é texto | hospedeiro: *repor fora de ordem é recusado* |
| os bytes de um titular ou de um estado trocados ou de tamanho errado | hospedeiro: *titulares e estados vão e voltam* |
| o nascimento sem conferir o índice, não inicializado lido como zero, ou guardado errado | hospedeiro: os casos do nascimento, e o `swtpm` |

As que só a bancada mata só se veem entre dois boots, e é para isso que ela
existe; ela roda na CI nas duas arquiteturas.

## Como ficou (7.4)

### As mensagens no journal

Cada mudança de uma mensagem vai para o journal **antes** da resposta:

- a mensagem aceita, inteira, com o corpo cifrado no registro;
- a entrega da primeira leitura;
- a confirmação, o cancelamento, o vencimento, a anulação, a purga.

A operação muda a tabela e grava o registro do que mudou com a **ordem
das gravações** na mão, e só então responde. A resposta diz
`"durable": true` quando o registro está escrito, descarregado e
ancorado: uma operação respondida assim não volta atrás num reboot. Sem a
persistência — sem TPM, journal recusado, uma gravação que falhou —, a
mensagem continua, só em memória, e a resposta diz `"durable": false` e,
em `memory_only`, por quê.

Um registro de mensagens (`MENSAGENS`) não sobe a geração: mensagem não é
autoridade. A revogação de um titular anula as mensagens dele, e as
anulações vão no registro da própria revogação — uma operação, um
registro.

O que o journal guarda são resultados: a mensagem criada e cada
transição, com a versão. O boot os repõe na ordem, e a tabela reposta é a
mesma — conferido no hospedeiro e na suíte. Ela só vale com o journal
confirmado pela âncora: com ele recusado, ou sem âncora, a tabela começa
vazia e só em memória, porque um disco antigo traria de volta como
pendente o que já foi confirmado ou anulado.

### O tempo e os ids

- **Os prazos são do tempo lógico** — o relógio civil com o piso do
  journal —, com a resolução dele, um segundo. Um prazo não volta a
  correr num boot com o RTC atrasado. O tempo desde o boot só diz ao
  coletor de quanto em quanto olhar.
- **Um vencimento dito é gravado**: o coletor e a consulta que vencem uma
  mensagem gravam o vencimento antes de dizê-lo. Uma vencida não volta a
  pendente.
- **A época dos ids é a da instalação** — os oito primeiros bytes do
  identificador sorteado na abertura do journal. Um id continua o mesmo
  depois de um boot, e o próximo continua de onde parou.
- **As janelas de nonces não vão para o journal.** São de um canal — uma
  sessão, ou os desafios de um administrador —, e nenhum canal atravessa
  um boot: um quadro de uma sessão não se repete em outra, que tem outras
  chaves, e uma operação administrativa precisa de um desafio deste boot.
  O desenho previa que a janela sobrevivesse ao boot; o que ela protege —
  nenhum pedido vale duas vezes — já não depende disso.

### As fronteiras entre o disco e o TPM

- **A ordem das gravações.** O coletor de vencimentos é um fio
  preemptivo. Quem muda o estado que vai ao journal e grava o registro faz
  as duas coisas com a ordem na mão — reentrante pelo mesmo fio, e quem
  espera cede a CPU —, e o journal tem os registros na ordem em que as
  mudanças aconteceram na memória.
- **O nascimento da âncora.** Ao lado do contador, um índice comum do TPM
  guarda o valor com que o contador nasceu. Um journal vazio diante de um
  contador que nunca passou do nascimento é uma criação interrompida — e
  é retomada; diante de um contador que passou, é um disco apagado — e é
  recusado. Antes do 7.4, uma queda entre criar a âncora e gravar a
  abertura deixava o sistema recusado para sempre.
- **O journal recusado fecha as credenciais.** Um journal recusado perdeu
  registros, e o que se perdeu pode ser a revogação de um agente da imagem
  ou de uma pessoa: com ele recusado, o ponto único de decisão não aceita
  chave de agente nem pessoa. A serial e o `sistema`, que não têm
  credencial a revogar, continuam. A persistência só indisponível — sem
  TPM, sem disco durável — não é isso, e as credenciais continuam.

### As quedas, em cada ponto

A bancada tem uma compilação do kernel com pontos de queda: um plano no
último setor da partição diz em que ponto e em que gravação a energia cai,
o kernel avisa pela serial e congela, e a bancada corta a energia. Os
pontos:

- antes de escrever;
- depois de escrever — a escrita chegou ao disco, ou se perdeu por não ter
  sido descarregada;
- depois de descarregar e antes do contador;
- depois do contador e antes da resposta;
- e, na criação da âncora, com o contador definido e nunca avançado,
  avançado sem nascimento, com o nascimento e sem a abertura.

Em todos, o boot seguinte sobe com a persistência disponível, a operação
vale exatamente quando o registro dela está no disco, e a próxima operação
grava. A fotografia tirada na fronteira — o registro no disco e o
contador ainda não avançado —, devolvida depois que o TPM andou, é
recusada; a da criação interrompida também.

## Como ficou (7.5)

### A auditoria no journal

A cadeia da auditoria — a mesma de antes, com os mesmos elos — vai ao
journal. Cada registro do journal, de qualquer tipo, leva no fim os
registros da cadeia que ainda não estão no disco, na ordem da cadeia. O
boot refaz a cadeia a partir deles — a mesma sequência e o mesmo elo —, e
ela continua de onde parou: o que o boot registrou antes de ler o journal
(a política carregada, o desfecho da abertura) é encadeado depois do que
veio do disco.

- **A execução vai no registro da mudança** (AUD-JUNTO, b3, decidida em
  30/11/2026). Uma mudança decidida pelo gate grava, **com a ordem das
  gravações na mão**, a execução que cita a decisão — o registro do que
  foi feito dela, com `; decisao <n>` no fim do detalhe — e a gravação
  exige que a execução vá **no mesmo registro** que a mudança, e nunca num
  anterior: a mudança e a execução entram juntas, ou nenhuma entra. A
  decisão do gate é a autorização: registrada antes de o handler tomar a
  ordem, ela pode ir antes, num registro só de auditoria que o coletor ou a
  gravação de outro fio levou nessa janela (a CI 509); depois da mudança,
  nunca. A gravação recusa, com erro, e nunca grava a mudança calada: a
  operação ou a atualização sem execução; a execução que já foi ao journal
  antes do registro dela — quem a registrou o fez sem a ordem —; a
  registrada antes de a ordem ser tomada, ainda que o coletor não a tenha
  levado (a cabeça da cadeia na tomada da ordem, um atômico, sem a trava da
  auditoria); a que não cabe com o conteúdo; a que saiu do anel antes do
  disco. Fazem assim o
  `device.forget`, o `key.create`, o `key.destroy` e o armazém (o lote e a
  restauração). Os caminhos que decidem de novo com a ordem na mão — as
  operações administrativas e de quórum, a troca da própria senha, a
  gravação e o desfazimento do pareamento — gravam com ela o desfecho
  executado, que traz a autorização, e é ele que vai junto; a atualização
  A/B grava o desfecho do kernel com a ordem também. O que estava pendente
  antes e não cabe junto vai antes, em registros só de auditoria.
- **Os tipos sem execução são uma lista fechada** (a I1 do adversário da
  AUD-JUNTO). A gravação exige a execução de todo tipo de registro que não
  esteja na lista dos que podem ir sem ela — `AUDITORIA`, `MENSAGENS`,
  `ABERTURA`, `BOOT`, `SELAGEM` e `ARMAZEM` (a criação e a compactação do
  volume, do kernel; o lote e a restauração recusam zero antes). A base e o
  fecho de uma compactação não passam pela gravação de um registro. Antes,
  a lista era a dos que exigem (`OPERACAO`, `ATUALIZACAO`), e um tipo de
  autoridade novo, esquecido nela, iria ao journal sem execução, calado.
  O caso `auditoria: a mudanca sem a execucao no registro dela e recusada`
  grava um tipo que nenhum código usa, sem execução, e confere a recusa.
- **A execução é registrada pela gravação, depois da selagem** (a I2 do
  adversário da AUD-JUNTO). `concluir` e `gravar_operacao` recebem quem
  registra a execução, e a gravação o chama com a ordem na mão, depois de
  as entradas estarem prontas e, numa operação que mata uma chave
  (`key.destroy`, as revogações de um titular, `key.annul`), depois da
  selagem das vivas para a geração seguinte — logo antes de copiar o anel.
  Antes, a execução era registrada antes da selagem, que sela no TPM cada
  viva (63 com a tabela cheia), e o coletor não grava nesse meio: os
  registros que a auditoria recebesse na janela a tiravam do anel antes do
  disco, a gravação a recusava, a lápide não ia ao journal, a persistência
  caía, e a chave destruída voltava no boot. Uma selagem que falha
  registra a execução também: nada foi gravado, mas a morte vale até o
  boot — nenhuma é desfeita —, e a auditoria diz o que foi feito, como
  quando é o disco que recusa a gravação; com a persistência indisponível,
  a execução não chega ao journal sem a mudança (o caso `chaves: a selagem
  que falha deixa a execucao da morte na auditoria`; sem isso, a auditoria
  dizia "autorizada, não executada" de uma chave destruída, e a anulação
  administrativa ficava sem desfecho nenhum). **A regra vale para toda
  falha antes de o registro ir ao disco** (a I3 do adversário da
  AUD-JUNTO): a selagem que falha, uma entrada do registro que não se monta
  (a diferença de `concluir`, o marcador de `gravar_operacao`) e o conteúdo
  do registro que não se monta, depois da selagem, caem no mesmo caminho
  (`falhou_antes_da_gravacao`). A persistência fica indisponível, com o
  motivo; a morte vale até o boot; a execução vai para a auditoria, no
  máximo uma vez; as entradas já montadas e os pendentes da fila das
  mensagens — o que uma operação de mensagem anotou — são tirados e
  zerados; e, em `concluir` com `desfazer`, o que a operação concedeu volta,
  em qualquer um desses erros. Com a persistência indisponível,
  `gravar_mensagens` e `confirmar_armazem` já recusam: o zeramento dos
  pendentes é a segunda rede — uma entrada de atualização A/B anotada por
  `slots::anotar_no_registro`, que ficasse na fila, iria ao disco num
  registro `MENSAGENS`, que vai sem execução, quando a persistência
  voltasse. Antes, esses erros voltavam calados, sem a persistência
  indisponível e sem a execução. O caminho só se alcança com um campo de
  mais de 64 KiB, que nenhum caminho de hoje produz: o caso `chaves: a
  montagem que falha deixa a execucao da morte na auditoria` usa um gancho
  da suíte que faz a próxima montagem falhar, uma vez, e confere, no
  `key.destroy` e no `key.revoke`, nos dois pontos, que a persistência cai,
  que a execução está na auditoria, que a fila ficou vazia e que o
  `gravar_mensagens` recusa; e, no `concluir` que concede, que o agente
  registrado sai. O `admin.revoke` por quórum tem o seu caso de enxurrada
  (`admin.revoke: a enxurrada na preparacao do quorum nao leva o
  desfecho`): a revogação de um administrador não anula chaves — só a de
  uma Pessoa e a de um agente anulam —, e por isso não há selagem; o
  gancho da suíte do fim da selagem roda também no fim da preparação de
  uma operação que não mata chave, a mesma janela, e com a enxurrada ali e
  outra depois da primeira cópia o desfecho do quórum fica no registro da
  lápide; registrado antes da gravação, é recusado. Quem não mata chave nenhuma e já
  registrou a execução com a ordem — o pareamento, a troca da própria
  senha — a passa pronta.
  **A `Recusada` não é rebaixada** (o A1 do adversário do lote seguinte):
  o journal que não confere com a âncora é o que fecha as credenciais
  (`revogacoes_desconhecidas` só o vê na recusa), e um `Indisponivel` por
  cima as reabriria sem que se saiba que revogações o disco perdeu. O
  rebaixamento a `Indisponivel` — por uma gravação que falha, por esta
  falha antes da gravação, por uma compactação ou pela geração que não
  avançou — é um auxiliar só (`rebaixar_a_indisponivel`) e parte **só de
  `Disponivel`**; a falha sob a recusa devolve o erro e registra a
  execução do mesmo jeito. Pela mesma razão o `key.destroy` confere a
  persistência (`exigir`) antes de destruir, como o `key.create` e a
  assinatura, e a lápide que o dono não consegue montar — depois de a
  chave já estar morta — cai na mesma regra
  (`falhou_a_montagem_da_operacao`), em vez de pular a gravação e perder a
  execução (o gancho da suíte ganhou o ponto da lápide). A criação desfeita
  — a gravação que falha — deixa na auditoria o registro de erro depois do
  "criada", como a administração. Os casos: `persistencia: a recusada nao e
  rebaixada por uma gravacao que falha` (a `Recusada` e o `key.destroy`), o
  da montagem que falha (a lápide, e a concessão desfeita também no
  conteúdo) e o de `chaves: sem o journal nada nasce`. O zeramento da
  memória das entradas e dos pendentes, em `falhou_antes_da_gravacao`, é
  higiene que nenhum caso cobre: a suíte não olha a memória liberada.
- **A fotografia de uma gravação.** Quando o que estava pendente antes da
  execução não cabe com ela num registro, os mais antigos vão antes, em
  registros só de auditoria — cada um um disco escrito e descarregado. As
  cópias deles e a da execução saem de uma fotografia só do anel, tirada
  uma vez, até a execução inclusive, e não de uma tomada nova a cada
  registro: o que o anel descartar enquanto eles vão ao disco vai assim
  mesmo — a regra de toda cópia, estendida às de uma gravação —, e a
  enxurrada que vier nesse meio não tira a execução do que a gravação
  leva. A auditoria gravada é a que uma cópia só, naquele instante, daria;
  o formato não muda. Sem execução — o coletor —, cada cópia continua
  tirada do anel.
- **A janela, medida** (a I2). A fonte da enxurrada é o caminho das
  chamadas de sistema (`fs.open`, `process.exec`, `terminal.attach`, a
  bifurcação): a decisão é tomada no núcleo do processo, sem o executor —
  que fica preso no `key.destroy` enquanto ele sela — e sem a taxa do
  papel, e cada uma é gravada na auditoria. O caso `chaves: a enxurrada de
  um processo na morte de uma das sessenta e quatro` põe fios do kernel
  com a autoridade de um processo de uma pessoa operadora, em todos os
  outros núcleos, chamando o `autorizar_processo` dessas chamadas sem
  parar (um `fs.open` negado), e mata uma das 64 vivas. Com o código de
  antes, na bancada de quatro núcleos: cerca de 1 430 registros por
  segundo, nas duas arquiteturas; a selagem das 63 em 320 ms; a morte
  inteira em 750 (x86) e 820 ms (ARM); e a execução a 328 (x86) e 356
  (ARM) registros da cabeça quando a gravação copiou o anel de 1 024 —
  três vezes de margem, no emulador. Num computador de verdade a decisão é
  muito mais rápida, e um TPM discreto sela mais devagar que o `swtpm`: a
  janela era alcançável. Com a correção, a execução fica a 0 (x86) e 2
  (ARM) registros da cabeça quando a gravação a fotografa — no ARM, com
  1 611 registros feitos durante a morte inteira, mais que o anel. O caso
  `chaves: a enxurrada no fim da selagem nao leva a execucao da morte` põe
  1 040 registros — mais que o anel — no fim da selagem, por um gancho da
  suíte, e outros 1 040 logo depois da primeira cópia da gravação, quando
  o pendente antes da execução não cabe com ela: com o código de antes, a
  execução ficava a 1 040 registros da cabeça, saía do anel, e a morte não
  era gravada, nas duas arquiteturas; com a correção, ela fica a 0, e a
  morte é gravada, com a lápide e a execução num registro, e o journal
  reposto não traz a chave de volta. As mutações — a lista dos que exigem
  no lugar da dos que não exigem, a execução registrada antes da selagem
  (na gravação, e no `key.destroy`) e a gravação sem a fotografia — são
  reprovadas, uma de cada vez, pelos dois casos. A anulação administrativa
  (`key.revoke`) tem o caso dela, `chaves: a enxurrada na anulacao
  administrativa nao leva o desfecho`, com as duas enxurradas: o desfecho
  executado registrado antes da gravação — a mutação do adversário — é
  reprovado por ele, e os casos do `key.destroy` não o reprovavam.
- **O que fica** (o adversário das I1 e I2). Entre o registro da execução e
  a fotografia não há E/S, mas o fio pode ser preemptado: perder a execução
  nesse meio pede um anel inteiro de registros enquanto ele espera a vez.
  Nesse caso a gravação recusa, como antes — a persistência cai, e a morte
  vale só até o boot —, e nunca grava calada.
- **A autorização e a execução persistida, distintas.** A decisão diz que
  o gate permitiu; a execução diz que a mudança entrou no disco, citando a
  decisão. Depois de uma queda entre as duas, o disco tem a decisão sem
  execução que a cite: uma mudança **autorizada e não executada**, que a
  reposição lê sem erro, e que não aconteceu. Uma mudança no disco tem
  sempre a execução no registro dela. A reposição lê também os discos de
  antes, em que a decisão ia no registro da operação, sem execução: o
  formato não mudou, e ela não exige nada da auditoria de um registro. A
  compactação leva a execução com a mudança, como levava a decisão (os
  registros com o método da operação). Uma operação de mensagem de um
  agente tem a decisão do ponto único antes do efeito, e ela vai no
  registro da mensagem; uma do administrador registra a decisão antes de
  executar, pelo mesmo motivo.
- **O que não muda estado vai depois.** Uma leitura, uma recusa: vão no
  próximo registro de qualquer tipo, ou num registro só de auditoria
  (`AUDITORIA`) que o coletor grava a cada dois segundos com algo
  pendente — antes, se meio anel está esperando. É a janela do que uma
  queda de energia leva: as decisões sem efeito dos últimos segundos.
- **O que já está no disco se sabe.** `audit.tail` diz `durable` em cada
  registro e `durable_seq` no todo; `system.info` diz quantos registros
  são só de auditoria e até onde ela está gravada. Um registro dito
  `durable` volta igual depois de um corte de energia.
- **Sem persistência, só em memória.** Sem TPM, com o journal recusado,
  depois de uma gravação que falhou: a cadeia continua em memória, e nada
  dela se diz gravado. O journal recusado não tem a auditoria adotada,
  pela mesma razão das mensagens — um disco antigo traria uma cadeia
  antiga —, e o desfecho da abertura (`persistence.open`, com o motivo)
  é o primeiro registro da cadeia nova.
- **A lacuna.** O que sai do anel da memória antes de chegar ao disco —
  mais de um anel inteiro entre duas gravações — não some em silêncio: o
  próximo registro leva uma lacuna, com a primeira e a última sequência
  perdidas e o elo da última. A cadeia refeita continua verificável depois
  dela. Uma mudança cuja execução caiu numa lacuna não vai ao journal.
- **O tempo é o lógico.** O tempo de um registro da auditoria passou a ser
  o RTC com o piso do journal, e não o tempo desde o boot, e a cadeia não
  deixa ele voltar: um registro feito antes de o piso ser lido sobe até o
  anterior.

### O que mudou por baixo

- **O journal é lido em fluxo.** `diario::percorrer` entrega um registro
  de cada vez e guarda só o último cabeçalho. Antes, o boot lia o journal
  inteiro para a memória — e o heap do kernel era de 1 MiB, para uma
  partição de 16 MiB. Com a auditoria indo ao disco, o journal cresce
  depressa, e a suíte esgotou o heap.
- **O heap do kernel tem no mínimo 8 MiB**: um dezesseis avos da memória
  utilizável, até 256 MiB — 8 MiB na máquina de 128 MiB da bancada. O
  anel da auditoria cheio é perto de
  meio MiB, e um registro de 64 KiB passa pelo heap algumas vezes; uma
  falha de alocação no kernel é pânico. Foram 4 MiB até os programas do IC,
  de uns 970 KiB, passarem inteiros por ele a cada lançamento — ver
  `kernel/src/heap.rs`.
- **Cada registro leva no máximo 16 KiB de auditoria.** O resto vai em
  registros só de auditoria antes dele, na ordem.
- **O plano de queda da bancada diz o tipo do registro**: a n-ésima
  operação, mensagem ou auditoria. O coletor grava registros de auditoria
  quando quer, e a n-ésima gravação de qualquer tipo deixaria de ser a
  mesma de uma corrida para outra.
- **O disco espera mais por uma descarga.** O teto de espera do
  virtio-blk era de cinco milhões de voltas — uns vinte milissegundos no
  ARM emulado em release, na CI. Com o journal gravando muito mais, uma
  descarga lenta do hospedeiro passou disso, e o disco foi desligado no
  meio da suíte. O teto passou a quatrocentos milhões; ainda é em voltas,
  e não em tempo.
- **O RTC do PC é lido com o índice e o valor juntos.** A auditoria lê o
  relógio a cada decisão, de qualquer fio, e um fio preemptado entre
  escolher o registrador do CMOS e lê-lo leria o valor de outro.

### As mutações do 7.5

| Mutação | Quem a mata |
|---|---|
| a reposição sem conferir a sequência, o tempo que volta ou o detalhe acima do teto | hospedeiro: *repor fora da regra é recusado* |
| a lacuna fora de sequência, ao contrário, ausente, com o elo errado, ou sem recomeçar a janela | hospedeiro: *o anel que perde deixa uma lacuna* |
| o tempo da cadeia sem piso; o boot sem continuar o que registrou | hospedeiro: *o tempo não volta*, *continuar com o que veio antes* |
| a codificação sem um campo; a leitura aceitando sobra, marca inválida ou texto que não é UTF-8 | hospedeiro: *o registro vai e volta*, *o registro estragado não se lê* |
| o percurso sem avançar o elo, ignorando a recusa, aceitando a sequência pulada; o escritor com a geração zero | hospedeiro: os casos do journal, *percorrer para no registro recusado* |
| o registro sem a auditoria; a gravada que não anda | suíte: *a decisão vai no registro da operação* |
| a decisão de uma credencial ou do quórum depois da gravação | suíte: *a decisão vai no registro da operação*, *dois de três*; bancada: *a queda em cada fronteira de uma operação* |
| a decisão de mensagem do administrador depois de executar | suíte: *o que não muda estado vai depois* |
| a decisão perdida no anel aceita; a lacuna fora do journal | suíte: *o que sai do anel é uma lacuna* |
| sem decisão, só o zero exigido; a decisão num registro anterior; sem teto por registro | suíte: *a lacuna*, *a decisão nunca vai antes* |
| o coletor sem gravar; gravar sem persistência; `durable` sempre verdadeiro | suíte: *o que não muda estado vai depois* |
| o tempo desde o boot na auditoria | suíte: *a decisão vai no registro da operação* |
| o boot ignorando a auditoria do journal, sem adotá-la, ou sem continuar o que registrou | bancada: *a auditoria sobrevive ao corte* |
| o journal recusado adotando a auditoria; a recusa sem `persistence.open` | bancada: *o journal recusado* |

Nenhuma sobreviveu. A do percurso que aceitava a sequência pulada
sobreviveu na primeira rodada — o caso do cabeçalho autêntico só tinha a
sequência repetida — e ganhou o caso que faltava.

## Como ficou (7.6)

### As duas regiões

A partição de estado tem duas regiões do mesmo tamanho e, no fim, 64
setores de reserva (o plano de queda da bancada mora no último; os dois
primeiros são, desde o B2, o selo da identidade do Duke — ver [A
identidade do Duke](#a-identidade-do-duke-b2)). O journal vive
numa delas. A outra é o journal de antes da última compactação, uma
compactação que não terminou, ou nada.

- **Qual vale.** O boot percorre as duas sem reaplicar nada. Vale a
  região **inteira** — a que começa com a abertura, ou com uma base que
  tem o fecho — de **última âncora maior**. Uma base sem fecho não é
  inteira, seja qual for o ponto em que parou. Duas inteiras com a mesma
  âncora não têm vencedora, e o boot recusa o journal.
- **A escolhida passa pela âncora como antes.** Escolher a região não
  confirma nada: a última âncora dela diante do contador do TPM decide,
  com as mesmas regras de sempre. A região antiga, com a âncora menor que
  o contador, é um disco atrasado — e é recusada se for a única que
  sobrou.
- **Nenhuma inteira, e registros no disco, é recusa.** Só o journal vazio
  em todas as regiões é um journal novo, ou uma criação a retomar.

### A base

A compactação escreve na outra região uma **base**: uma sequência de
partes (`BASE`) e um fecho (`BASE_FIM`), encadeadas como qualquer
registro, todas com a mesma âncora — a seguinte à do journal atual — e a
mesma geração. A base contém:

- **a história inteira da autoridade.** Cada registro de operação do
  journal atual, e cada parte de uma base anterior, entra com as entradas
  de autoridade dele — agentes, papéis, pessoas, credenciais, sessões,
  lápides — **e, na mesma parte, as decisões que as autorizaram**, os
  eventos da auditoria daquela operação, como `AUDITORIA_HISTORICA`. Uma
  mudança de autoridade nunca fica numa parte sem a decisão dela. As
  revogações nunca saem: são história, e a história é copiada inteira.
  Só a política é deduplicada: vai a do último registro que tinha uma.
- **as mensagens.** As lápides das mensagens que terminaram (o anel
  delas, com o mesmo teto), as vivas — a criada e, se foi entregue, a
  entrega —, e o próximo id. A tabela reposta da base é a mesma da
  memória, conferido no hospedeiro e na suíte. O corpo de uma mensagem
  copiado para a base é zerado depois de selado.
- **a auditoria.** Uma marca (`AUDITORIA_COMPACTADA`) com a sequência e o
  elo do último registro da cadeia antes dos que a base copia, e os
  registros gravados que ainda estão no anel. A cadeia reposta da base
  continua dali, com os mesmos elos, e se verifica.
- **o estado da atualização A/B** — a ativa, o piso e a candidata armada.
  Com uma candidata, a base o leva **no lugar do registro do `configure`**
  na história, numa parte só dele, selada à parte e marcada (o motivo
  `base no configure`; a C-COMPACTA-ORDEM): a confirmação compara cada
  citação do journal com a posição do `configure`, e a ordem fica — nenhum
  grupo de autoridade se parte, nenhuma lápide sai. Sem candidata, ou sem
  achar o registro dela, vai no fim, sem a marca, e a confirmação recusa.
  E a base sem a marca **continua sem ela**: a compactação seguinte só
  conta como o `configure` um registro de operação ou a parte de base
  marcada — a ordem perdida não volta a parecer íntegra (a revisão
  adversarial, A1). Uma versão de antes, que lê a base nova, ignora a marca
  e recusa também, e a base que ela recompacta fica sem a marca: a volta
  A/B falha fechada, também na ida e volta.
- **o fecho**, com a instalação, os boots e as compactações.

### A ordem

1. **Só num ponto seguro**: no boot, depois da abertura e antes do
   registro de boot; ou no coletor. Nos dois, nenhuma operação está no
   meio, nada está pendente para o journal, e a ordem das gravações está
   na mão: o que está na memória é exatamente o que está no journal.
2. A região passou de três quartos — e, se já houve uma compactação desde
   a abertura, o journal cresceu depois da base dela pelo menos metade da
   folga que ela deixou (ver [A região cheia](#a-região-cheia)).
3. O journal é lido **duas vezes** — a política que vigora e o `configure`,
   depois a história —, e as duas leituras têm de dar o mesmo, e tudo o
   que a persistência gravou: senão, a compactação falha sem fechar a base,
   e a persistência fica indisponível, como numa falha do disco (a revisão
   adversarial da C-COMPACTA-ORDEM, A2: uma leitura que para antes tiraria
   da base o fim da história, lápides e revogações incluídas).
4. As partes e o fecho são escritos na outra região, **uma descarga**, e
   **um avanço do contador** do TPM — que agora aponta para a base.
5. Só então a escrita passa para a região nova.

Uma queda em qualquer fronteira deixa valendo uma região inteira: antes do
fecho no disco, a antiga, ainda confirmada pelo contador; com o fecho no
disco e o contador sem avançar, a nova, que o boot completa como qualquer
registro escrito e não ancorado; com o contador avançado, a nova. Em
nenhum caso a antiga volta depois de o contador andar, e em nenhum caso a
geração muda.

### A região cheia

- **A base não cabe** na outra região: nada muda, a persistência continua
  disponível, a auditoria registra `persistence.compact` com o erro, e
  uma nova tentativa só depois de mais 64 registros.
- **Uma operação não cabe** na região: a gravação falha, e a operação
  também — ela não vale, a resposta diz que não ficou gravada, a
  persistência fica indisponível e nenhuma credencial administrativa
  passa. O boot seguinte, um ponto seguro, compacta, e volta. Não há
  caminho de recuperação à parte: é a mesma abertura, com as mesmas
  conferências.
- **Uma falha do disco ou do TPM** na compactação deixa a persistência
  indisponível, como numa gravação qualquer.
- **A base que cabe, mas passa de três quartos.** Compactar só adianta se
  libera espaço. Até a correção, o critério olhava só os três quartos:
  uma base acima deles, e que ainda cabia, deixava a região "passada do
  ponto" logo depois de escrita, e o coletor compactava de novo a cada
  volta, para sempre, com a máquina parada. Medido na P-HISTORIA
  (`DUKE_HISTORIA=ciclos`, base de 499 setores numa região de 561): **25
  compactações em 60 s sem nenhuma operação**, a âncora indo de 315 a
  338. Cada uma reescrevia a base inteira, avançava o contador do TPM —
  cujas escritas um TPM físico limita —, gravava um `persistence.compact`
  e segurava a ordem das gravações; as operações administrativas
  esperavam de 4 a 60 s.

  Agora a compactação guarda os setores da base que escreveu, e o coletor
  e quem toma a ordem só compactam de novo quando, além dos três
  quartos, o journal cresceu depois dessa base **metade da folga que ela
  deixou** — `usados - base >= ⌈(total - base) / 2⌉`, ou menos quando a
  folga está entre uma e duas reservas (ver o preço, abaixo) —, no mínimo
  oito setores (4 KiB).
  Com a máquina parada o journal só cresce com a auditoria — o serviço de
  hora audita cada tentativa, e o coletor a grava —, e compacta-se uma vez
  por metade da folga gravada, não a cada volta; perto do teto,
  compacta-se na metade do que resta, uma vez por metade.

  O mínimo de oito setores fecha o laço no teto. Toda compactação audita
  um `persistence.compact`, que o coletor grava num registro de um setor;
  com a folga de um ou dois setores, a metade dela era esse setor, e a
  compactação rearmava a seguinte sozinha — uma a cada volta do coletor
  (2 s), sem operação nenhuma, para sempre, o contador do TPM avançando a
  cada vez. Com o mínimo, a auditoria de uma compactação nunca basta para
  a próxima, e a máquina parada compacta no máximo uma vez a cada oito
  setores de auditoria que outros produziram. Com a folga abaixo de oito
  setores o tempo de execução não compacta mais: a região enche e falha
  fechado, e o boot compacta pelos três quartos — é o fim da história, e
  compactar ali só gastaria o contador.
  Na bancada (*a base acima de três quartos*, base de 216 setores numa
  região de 259, x86_64 em depuração): **2 compactações em 60 s parada**,
  com 124 eventos de auditoria gravados, e a âncora andando exatamente com
  elas; com operações, a compactação veio na 7ª, com o journal em 240 de
  259 setores.

  O ganho se mede no journal, e só é espaço liberado quando o anel da
  auditoria já está cheio: o anel vai inteiro na base, e enquanto ele não
  deu a volta a compactação só muda a auditoria do journal para a base.
  Uma região menor que a base com o anel cheio enche de qualquer jeito — a
  bancada viu isso com a região estreitada a 142 setores e o anel pela
  metade: a base cresceu a cada compactação até a região encher. Com as
  regiões de 8 MiB, o anel cheio é uma fração pequena delas. Com a base
  até metade da região a conta dá os três quartos de antes; entre a
  metade e os três quartos, a compactação vem um pouco depois deles, com
  pelo menos um oitavo da região ainda livre. A base de
  cada compactação vale até a próxima abertura: o boot não a conhece, e
  compacta pelos três quartos, como antes — é o que recupera a região
  cheia. Muda só **quando** se compacta: o formato, a âncora, a ordem das
  gravações, a reposição no boot, a semântica das entradas e o caminho da
  base que não cabe ficam como estavam.

  O preço: com a base acima de três quartos, a folga garantida a quem grava
  entre uma conferência e a seguinte não é mais tudo o que a base deixou —
  o laço a mantinha compactada antes de cada operação, ao custo de uma
  compactação por operação. A conferência é só na tomada da ordem, e o que
  uma tomada grava vai junto: a auditoria pendente, em quantos registros
  precisar, e o registro da operação. Por isso a compactação procura
  deixar livre, além da metade, **o maior registro** (64 KiB, 128 setores):
  com a folga da base entre uma e duas vezes ele, compacta-se quando a
  folga livre cai a ele, e não na metade — mais vezes, mas nunca mais que
  uma a cada oito setores. Numa região de 8 MiB é a base entre 98,4% e
  99,2% dela. Fora disso nada garante a folga: o que precisa caber não é
  um registro, é tudo o que uma tomada da ordem grava — a auditoria
  pendente e o registro da operação, juntos —, e uma tomada que grava mais
  que a folga livre — mais que a metade do que a base deixa, ou, na faixa
  da reserva, mais que ela: um anel inteiro de auditoria pendente passa de
  128 setores — encontra a região cheia e falha fechado, como qualquer
  gravação que não cabe. Quem produz eventos auditados depressa, sem
  autoridade nenhuma, faz a auditoria pendente crescer.
- **A recuperação do boot só vale com folga.** O boot que compacta a
  região cheia volta quando a base cabe na outra região **com folga** para
  o que ele ainda grava — o registro de boot, com a auditoria do boot. Com
  a base no teto, ela cabe, mas o registro de boot não: a persistência fica
  indisponível em **todo** boot (medido na P-HISTORIA, região de 420
  setores). É o estado permanente que a P-HISTORIA trata, ainda aberta; a
  "região cheia" desta seção é o estado transitório.

### A criação interrompida, com as regiões

A abertura vai na primeira região. Uma queda entre criar a âncora e o
primeiro registro deixa as duas vazias — ou a primeira com a abertura
cortada —, e o boot retoma a criação como no 7.4: o contador nunca passou
do nascimento. As quedas da criação continuam na bancada, agora sobre as
duas regiões.

### O que mudou por baixo

- **A âncora de uma base é a mesma em todas as partes.** O leitor confere
  a âncora seguinte de cada registro, exceto depois de uma parte, e recusa
  uma parte fora do começo da região ou um registro comum logo depois de
  uma parte.
- **O elo inicial de uma região vazia** é o do diário, e não zeros: o
  primeiro registro de uma região se encadeia a ele.
- **A abertura do boot roda inteira com a ordem das gravações na mão.**
  O coletor já roda no boot: com a persistência recém-disponível e a
  abertura ainda por gravar, ele gravava um registro só de auditoria
  antes dela — inofensivo até o 7.5, fatal com as regiões, porque uma
  região que não começa pela abertura não é inteira, e o boot seguinte
  recusava o journal. Pela mesma razão, o coletor podia compactar antes de
  as mensagens do journal serem adotadas. A bancada pegou a corrida, de
  forma intermitente, em quatro cenários.
- **O handler da serial não roda mais mascarado.** A resposta da serial
  era escrita no fio enquanto o handler executava, com a trava da serial
  na mão e as interrupções mascaradas. Uma operação administrativa pela
  serial que encontrasse a ordem das gravações com o coletor — no meio de
  uma compactação — esperava mascarada, com uma trava na mão, e o núcleo
  parava sem erro nenhum. A resposta agora é montada antes, como nas
  portas, e só a escrita no fio é mascarada; o modo post-mortem, sem heap,
  continua escrevendo direto. Esperar a ordem com as interrupções
  mascaradas é um erro na compilação de depuração.

### As mutações do 7.6

| Mutação | Quem a mata |
|---|---|
| a parte com a âncora seguinte; a base com a mesma âncora, ou subindo a geração; o fecho que confirma qualquer contador; montar aceitando a base | hospedeiro: *a base inteira vale e continua*, *a base não se monta como registro* |
| a base sem fecho inteira; qualquer primeiro registro inteiro; o fecho que não fecha (no percurso em fluxo) | hospedeiro: *a base cortada em cada setor não vale* — e o percurso em fluxo conferido contra a leitura inteira |
| a base fora do começo, ou um registro comum no meio dela | hospedeiro: *a base fora do lugar é recusada* |
| o empate escolhendo uma; a âncora menor escolhida | hospedeiro: *a escolha da região* |
| as regiões coladas, sem o limite, sem a reserva; o vazio com elo zero | hospedeiro: *as regiões dividem a partição*, *o vazio continua do começo* |
| a lápide de mensagem viva ou repetida aceita; as lápides sem teto; o próximo id que volta | hospedeiro: *a base repõe a mesma tabela* |
| a abertura sem a ordem das gravações | bancada: *o coletor não grava nada antes da abertura* |
| nenhuma região inteira, com registros, sem recusa | bancada: *a base sem fecho, sozinha no disco* |
| sempre a primeira região; o fecho sem contar a compactação | bancada: *a compactação do coletor sobrevive ao corte* |
| compactar com mudança pendente | suíte: *só num ponto seguro* |
| a base sem a decisão, sem a revogação de agente, com a primeira política, sem lápides, sem a entrega, sem o próximo id; a lápide ou o próximo id não repostos | suíte: *a região nova repõe o mesmo estado* |
| a base sem a marca da auditoria; o elo gravado que não anda | suíte: *o anel da auditoria dá a volta* |
| a base sem os eventos do anel | suíte: *a região nova repõe o mesmo estado* |
| sem a descarga antes do contador | suíte: a compactação descarrega exatamente uma vez |
| a região trocada sem conferir o contador; a falha da compactação sem fechar | suíte: *o contador trocado falha fechada* |
| a base que não cabe tratada como falha; a nova tentativa sem esperar depois de uma base que não coube | suíte: *a base que não cabe, a região que enche* |
| o boot sem compactar | bancada: *a região cheia falha fechada* |
| o coletor sem compactar; compactar só com a região cheia | suíte: *a região que enche, e o coletor* |
| sem o critério de ganho (o laço de volta) | bancada: *a base acima de três quartos* — parada, a segunda janela compacta; suíte: *a base que não cabe, a região que enche* |
| o ganho que nunca se cumpre | bancada: *a base acima de três quartos* — com operações, a região enche sem compactar |
| o ganho de um setor (sem o mínimo) | suíte: *a base no teto não se compacta em laço* |
| sem a reserva do maior registro | suíte: *a folga do maior registro* |
| `>=` trocado por `>` no ganho; a metade sem arredondar para cima; o ganho a um quarto da folga | suíte: *o ganho nas fronteiras* |
| a operação na região cheia sem fechar a persistência | suíte: *a gravação que falha*, *a região que enche* |

Nenhuma sobreviveu. A última foi **a nova tentativa logo depois de uma
base que não coube**, sem esperar mais 64 registros. O primeiro
relatório a deu como inofensiva; não é equivalente: sem a espera, o
coletor refaz a cada volta uma base que não cabe — regravando partes na
outra região — e põe na auditoria um `persistence.compact` com erro a
cada tentativa. Ganhou o caso: a suíte enche uma região até três
quartos, faz uma base que não cabe, e confere que ninguém tenta de novo
antes de mais registros, e que a compactação volta quando a base que não
coube é esquecida. A do próximo id conferido contra as vivas era
equivalente — o próximo de agora já está acima de todas, porque enviar e
restaurar o sobem —, e a conferência saiu do código.

Na primeira rodada sobreviveram nove: a abertura sem a ordem (a corrida
só aparecia por acaso), a primeira política, a marca da auditoria e o
elo gravado (o anel nunca dava a volta antes de uma compactação), a
descarga, o contador não conferido e a falha sem fechar (nenhum caso
separava o TPM do disco numa compactação), o fecho em fluxo e o teto das
lápides repostas. Cada uma ganhou o caso que faltava.

### O que fica para depois

- **A história da autoridade cresce sem fim.** A base carrega todas as
  mudanças de autoridade, com as decisões, desde a instalação — é assim
  que nenhuma revogação se perde. Só a política é deduplicada. Uma
  instalação com muitas operações acaba com uma base que não cabe na
  outra região: aí a compactação não acontece, a região enche, e a
  persistência fica indisponível — falhando fechada, mas parada. Com
  regiões de 8 MiB, são dezenas de milhares de operações. Resumir a
  história (o estado final de cada credencial, com a decisão que o fixou)
  é uma mudança de formato, e fica para quando for preciso.
- **A região cheia para tudo até o boot.** Uma operação que não cabe
  deixa a persistência indisponível até o próximo boot compactar; não há
  compactação em tempo de execução depois disso, porque a indisponível é
  justamente o estado em que nada é gravado. É o desenho conservador: o
  coletor compacta muito antes, a três quartos — ou, com uma base acima
  deles, na metade da folga que ela deixou.
- **A base no teto não tem saída.** A recuperação do boot depende de a
  base caber com folga (ver [A região cheia](#a-região-cheia)); quando a
  base cresce até a região, a persistência fica indisponível em todo boot.
  O critério de ganho tira o laço de compactações do caminho até lá, mas
  não muda o fim: a história continua crescendo. Esse fim é a P-HISTORIA,
  ainda aberta, e nada aqui a decide.
- **O TPM físico, a sessão autenticada no barramento e a proteção da
  credencial do contador** seguiram para o 7.7 — ver abaixo. A
  compactação não mudou nada disso: ela usa o mesmo contador, com o mesmo
  avanço.
- **A deduplicação depois do boot** continua como no 7.5.
- **`system.info` diz a região**, quanto dela está usado, de quantos
  setores, e quantas compactações houve.
- **O plano de queda** ganhou o ponto *depois da primeira parte*, o
  tamanho das regiões (para encher uma com poucas dezenas de operações) e
  duas bandeiras: o coletor não compacta, o boot não compacta.

## Como ficou (7.7)

### A sessão autenticada

Até o 7.6, a senha do contador ia em claro no barramento, numa sessão de
senha, a cada leitura e a cada avanço — e a resposta do TPM era aceita
como veio. Quem escutasse o barramento LPC/SPI aprendia a senha; quem
pudesse responder no lugar do TPM dizia o valor que quisesse. Agora todo
comando ao contador vai por uma **sessão HMAC salgada** (parte 1 da
especificação do TPM 2.0, capítulos 11, 19 e 21):

- **A chave de endosso.** A cada boot, o kernel cria a EK — ECC P-256, o
  modelo L-1 do TCG — na hierarquia de endosso. A área pública que volta é
  conferida byte a byte contra o modelo, e o ponto tem de estar na curva.
- **O sal.** Um par efêmero, um ECDH com a EK, e `KDFe(Z, "SECRET")`: só
  o TPM que tem a parte privada da EK chega ao mesmo sal. A chave da
  sessão é `KDFa(sal, "ATH", nonceTPM, nonceCaller)`.
- **O comando** leva `HMAC(chave da sessão ‖ senha, cpHash ‖ nonceCaller ‖
  nonceTPM ‖ atributos)`, com o `cpHash` sobre o código, os nomes das
  entidades e os parâmetros. A senha entra na chave do HMAC — sem os zeros
  do fim, como o TPM faz —, e nunca no fio.
- **A resposta** tem de trazer o HMAC do `rpHash` com o nonce novo do TPM
  e o `nonceCaller` deste comando. Uma resposta adulterada não confere;
  uma repetida de antes foi feita para outro nonce; uma forjada não tem a
  chave. Nenhuma das três vira valor.
- **A senha nova**, na definição do contador e do índice do nascimento,
  vai cifrada em AES-128-CFB (`KDFa(…, "CFB", nonces)`). Ver abaixo por
  que o CFB, que sozinho não tem integridade, está autenticado.
- **Os nomes dos índices** são calculados pelo kernel a partir dos
  atributos que eles têm de ter — inclusive o bit que o TPM liga na
  primeira escrita —, e não tirados do TPM. Um índice trocado por outro no
  mesmo número muda o nome, e o HMAC não confere.
- **Um erro fecha a sessão.** Um erro não gira os nonces, e não há como
  saber em que pé ela ficou: o comando seguinte abre outra.

**Não há autoridade nova.** A senha é a mesma do 7.4 — derivada da chave
do Duke, por um rótulo próprio —, o contador continua só um contador, e a
hierarquia do dono continua com a senha vazia, como antes. A sessão é
transporte: quem decide o que grava continua sendo o ponto de decisão, e
nada do modelo de autorização mudou.

### A senha nova cifrada, e autenticada

O CFB é só confidencialidade: um bit trocado no texto cifrado troca o
mesmo bit do que o TPM decifra. Sozinho, ele deixaria quem está no
barramento mexer, às cegas, na senha que o contador guardaria. Ele nunca
anda sozinho:

- **Cifrar e depois autenticar.** A cifra é feita antes do `cpHash`, e o
  `cpHash` é calculado sobre os parâmetros como vão no fio — o texto
  cifrado inteiro, o tamanho dele e o resto dos parâmetros (a área pública
  do índice). O HMAC do comando cobre o `cpHash` e o byte de atributos da
  sessão, onde está o bit que diz que o primeiro parâmetro vai cifrado.
  A chave do HMAC é a da sessão, salgada para a EK fixada: quem está no
  barramento não a tem.
- **O TPM confere antes de decifrar.** Um texto cifrado mexido, o bit da
  cifra tirado ou um byte da área pública trocado: o TPM responde
  `BAD_AUTH` na sessão — a falha do HMAC — e não define nada. Conferido
  contra o `swtpm`, byte a byte, em quatro lugares do comando; e, com o
  comando intacto, o mesmo TPM define e o contador funciona.
- **Nenhum par de chave e vetor se repete.** Os dois saem do `KDFa` com o
  `nonceCaller`, sorteado a cada comando, e o `nonceTPM`, que gira a cada
  resposta.
- **Um único caminho.** O módulo da cifra é privado do pacote `ancora`, e
  o único chamador é a sessão, que cifra e em seguida calcula o `cpHash`.
  Não há cifra de resposta em uso.
- **Por que não um AEAD.** O TPM 2.0 só oferece XOR e CFB para os
  parâmetros: AES-GCM ou ChaCha20-Poly1305 não são opção do protocolo. E
  não fazem falta: a integridade já vem do HMAC da sessão, numa composição
  que o próprio TPM impõe — com o HMAC sobre o texto às claras, o TPM
  recusa o comando, e a mutação que fazia isso morreu assim.

### A chave do TPM, fixada no journal

Salgar a sessão "com a EK" só protege se a EK for a do TPM certo. O
journal fixa a primeira que vê — na abertura, em todo registro de boot
(`CHAVE_DO_TPM`) e no fecho de cada base — e o boot confere a EK do TPM
com a fixada **antes de qualquer comando ao contador**. Outra EK é
recusada; um journal que fala de duas EKs, uma num registro e outra
noutro, também. Um journal de antes do 7.7 não tem EK fixada: o primeiro
boot do 7.7 a fixa.

**Isto não é identidade de hardware.** A fixação garante que o TPM é **o
mesmo** de quando o journal foi criado — e nada diz sobre se aquele
primeiro era um TPM genuíno. Nada confere a EK contra o certificado do
fabricante. Quem estiver no barramento **já no primeiro boot** pode
responder no lugar do TPM com uma chave sua, e ela fica fixada como se
fosse a do chip. A primeira confiança depende, então, de provisionamento
confiável: o primeiro boot numa máquina cujo barramento não foi mexido.
Da segunda em diante, a fixação vale.

### O TPM físico

- **TIS e CRB.** Além da FIFO do TIS — a dos TPMs discretos —, o kernel
  fala a CRB (*Command Response Buffer*), a interface dos TPMs de firmware
  (Intel PTT, AMD fTPM) e de muitos discretos novos: `cmdReady`, o
  comando no buffer, `START`, a espera, a resposta, `goIdle`. A interface
  sai do registro `INTERFACE_ID`, no mesmo endereço, `0xFED40000`. No ARM,
  a máquina `virt` só oferece o TIS.
- **`system.info`** diz a interface (`tpm_interface`) e o começo da EK
  (`tpm_ek`).
- **O prazo de cada espera.** Toda espera do driver — a localidade, a
  rajada da FIFO, o estado, a execução do comando, no TIS e na CRB — vence
  em trinta segundos de tempo, o mesmo valor do prazo dos discos, medidos
  pelo mesmo `bloco::Prazo`: o contador de ciclos, que anda com as
  interrupções mascaradas, contra a frequência que a régua do civil sabe —
  medida contra o PIT no x86, declarada pelo firmware no ARM. Antes da
  régua — só o `init`, cedo no boot — e, no boot inteiro, numa máquina
  cuja régua ficou nos tiques, em cinco milhões de voltas, como antes.
  Eram cinco milhões de voltas sempre, e a rajada da FIFO não tinha teto
  nenhum; no x86 emulado, no kernel de depuração, as cinco milhões foram
  de 2,5 a 2,7 s no boot, com um núcleo só. Na CI 471, o `swtpm` passou do
  teto do boot sem responder, no primeiro boot de um cenário da bancada, e
  a persistência abriu recusada (`o TPM nao respondeu`); parar o `swtpm`
  por quatro segundos no mesmo ponto reproduziu a falha. O cenário *o TPM
  que demora a responder* para o `swtpm` por doze segundos antes de uma
  gravação, que o encontra parado quando o journal avança o contador da
  âncora, pelo TIS e, no x86, pela CRB — e, só no x86, também no boot,
  desde a primeira linha do kernel. No boot, a máquina só atende depois
  que o TPM volta, e a persistência abre; na gravação, nada responde até
  ele voltar, e ela confirma; nos dois, a persistência segue disponível e
  o log não tem erro do TPM; e o boot depois de um corte abre com a última
  gravação de cada interface. É a parada do boot que pega o teto antigo:
  depois do boot, com os quatro núcleos ligados, a volta custa mais — a
  causa não foi medida —, e as cinco milhões passavam de dez segundos; a
  parada antes da gravação, sozinha, não o estourava.
- **O que foi testado:** o `swtpm` (a `libtpms`, a implementação de
  referência da IBM) pelo `tpm-tis` e pelo `tpm-crb` do QEMU, nas duas
  arquiteturas; o mesmo journal criado por uma interface e aberto pela
  outra. **Não houve silício.** Ver o que fica para depois.

### O boot, passo a passo

1. As duas regiões lidas; a escolhida reaplicada; a EK fixada juntada.
2. Sem TPM: com journal, **recusado** — nada confirma que o disco é o
   atual, e um disco antigo com o TPM tirado da máquina traria de volta um
   agente revogado; sem journal, só indisponível, como antes.
3. A EK criada e conferida com a fixada. *(queda: depois da chave)*
4. O contador: o índice conferido, o valor lido pela sessão.
5. A decisão — a mesma do 7.4: confere, completar um avanço, recusar,
   criar.
6. O registro de abertura ou de boot, com a EK, gravado pelo protocolo de
   todo registro.

Do passo 3 em diante, **qualquer falha do TPM é recusa**: a EK que não é
a fixada, uma resposta que não confere, um transporte que não responde.
Até o 7.6, algumas delas deixavam a persistência só indisponível.

### O avanço que não se sabe se aconteceu

Gravar é escrever, descarregar, **incrementar** e **ler de volta** —
tudo pela sessão. Uma falha no meio não diz se o contador andou: a
resposta do incremento pode ter se perdido ou chegado adulterada. Uma
leitura autenticada, por uma sessão nova, decide:

| O contador está | O que acontece |
|---|---|
| onde o registro precisa | andou: a operação vale |
| um antes | não andou: o registro é **desfeito** no disco (o setor do cabeçalho zerado e descarregado), e a operação falha de verdade |
| em outro lugar, ou a leitura também falha | incerto: a operação não se diz gravada, a persistência fica indisponível, e o boot seguinte decide pela âncora |

Sem desfazer, uma operação recusada pelo TPM — uma credencial inválida —
ficaria no disco, e o boot seguinte completaria o avanço com a senha
certa: valeria uma operação respondida como falha.

### Contador, rollback e replay

| O que o boot encontra | O que acontece |
|---|---|
| o contador mais de um passo atrás do journal (o TPM devolvido a um estado anterior) | recusado |
| o contador um passo atrás | o último registro escrito e não ancorado — uma queda entre a descarga e o incremento —: o avanço é completado pela sessão. O que vale é o registro mais novo do disco, nunca um anterior |
| o contador à frente do journal (o disco devolvido a uma cópia, ou o contador avançado por fora) | recusado, e continua recusado nos boots seguintes |
| o valor do contador que não confere com a sessão (adulterado, repetido, forjado) | recusado |
| a credencial que o TPM recusa | nada anda, nada vale |
| outra EK, ou duas no journal | recusado |
| nenhum TPM, com journal | recusado |
| o TPM limpo | recusado (como no 7.4) |

Recusado, o journal fecha todas as credenciais — de pessoa e de agente,
igualmente; só a serial e o `sistema`, que não têm credencial, continuam.

### As quedas, em cada fronteira com o TPM

A bancada derruba a energia, numa compilação própria do kernel:

- **no boot**, depois de a EK conferida e antes do contador: nada mudou,
  e o boot seguinte abre com a mesma geração e a mesma EK;
- **na criação**, depois da EK, com o contador definido e nunca avançado,
  avançado e sem nascimento, com o nascimento e sem a abertura, e dentro
  da gravação da abertura: cada uma retomada ou completada;
- **em cada registro** — uma operação, uma mensagem, um só de auditoria
  —: antes da escrita, depois da escrita (que chegou ao disco, ou se
  perdeu sem a descarga), depois da descarga, **depois do incremento e
  antes da leitura de volta**, e depois do contador. O registro só de
  auditoria, desde que deixou de avançar o contador, não tem o ponto do
  incremento — ver *A auditoria e o contador*;
- **em cada compactação**, nas mesmas fronteiras, e depois da primeira
  parte.

Em todas, a operação vale exatamente quando o registro dela está no disco,
o boot seguinte abre, e nenhuma deixa valendo um estado anterior ao último
confirmado.

### Pessoa, agente e sistema

A sessão fica abaixo do journal: toda gravação, venha de quem vier, passa
pelo mesmo protocolo, pelo mesmo contador e pela mesma sessão. Nenhum
caminho grava sem ela, e nenhum ator tem um caminho próprio.

### O que mudou por baixo

- **As primitivas** são do RustCrypto: `sha2`, `hmac`, `aes`,
  `cfb-mode`, `p256`, todas sem `std` e sem os recursos padrão. O AES vai
  no *backend* em software: o código com SSE/NEON não compila para os
  alvos do kernel, que não usam registradores de ponto flutuante. Elas
  são otimizadas mesmo no build de depuração, como as do canal seguro: o
  ECDH de cada conexão levaria segundos.
- **A EK e a sessão ocupam vagas no TPM**, e um TPM tem poucas — o
  perfil do PC pede no mínimo três objetos e três sessões carregados. A suíte, que reabre a persistência muitas vezes,
  achou o defeito: um boot recusado deixava a EK e a sessão carregadas, e
  depois de poucas recusas toda conexão falhava. A âncora conectada no boot
  agora sai do TPM em toda saída que não fica com ela, e a de uma abertura
  anterior sai antes da nova.
- **A senha que termina em zeros.** O TPM tira os zeros do fim da senha
  antes de pô-la na chave do HMAC. A senha do contador é derivada da
  chave do Duke: em uma instalação a cada 256 ela termina em zero, e sem
  tirá-los nenhum comando ao contador passaria nela. Há um
  caso contra o `swtpm` com uma senha assim.

### As mutações do 7.7

No hospedeiro (`ancora`, contra o `swtpm` com um interposto no
barramento):

| Mutação | Quem a mata |
|---|---|
| a resposta sem o HMAC conferido; a comparação que só olha o tamanho | *a resposta adulterada*, *repetida* e *forjada é recusada*; *a comparação confere tudo* |
| o nonce do TPM que não gira; o `cpHash` sem os nomes; o `rpHash` sem o código do comando; o sal com o x trocado; a cifra sem o atributo que a anuncia | o TPM recusa o HMAC: *a âncora num TPM de verdade* e todos os que falam com ele |
| o nome do índice sem o bit de escrito | *a âncora num TPM de verdade* |
| a senha com os zeros do fim na chave do HMAC | *a senha entra no HMAC sem os zeros do fim*, *a senha com zeros no fim autoriza* |
| a EK fixada não conferida | *a âncora num TPM de verdade*, *cada TPM tem a sua EK* |
| a senha nova sem cifra | *a senha não passa pelo barramento* |
| a EK de qualquer modelo; a EK fora da curva | *a chave de outro modelo é recusada*, *a EK fora da curva é recusada* |
| o índice de qualquer tipo | *um índice de outro tipo no lugar é recusado* |
| o nascimento definido e nunca escrito lido como valor | *o nascimento definido e nunca escrito se completa* |
| o incremento sem a incerteza do nome | *o primeiro avanço sem resposta não deixa o nome velho* |
| o erro que não fecha a sessão | *a resposta adulterada*, *repetida* |
| a cifra depois do HMAC (o HMAC sobre a senha às claras); o HMAC sem o bit da cifra; a cifra só de parte do parâmetro; a cifra com os nonces trocados; o `cpHash` sem os parâmetros | o TPM recusa: *a âncora num TPM de verdade* e todos os que definem o contador |

No kernel (suíte e bancada):

| Mutação | Quem a mata |
|---|---|
| a releitura que confere não decide; o contador parado vira feito; a releitura que falha vira feito | suíte: *a resposta adulterada, repetida ou perdida não vira valor*, *a credencial inválida não grava*, *o contador incerto* |
| o registro não ancorado fica no disco | suíte: *a credencial inválida não grava, e o registro não ancorado é desfeito* |
| sem TPM, com journal, só indisponível | bancada: *o TPM tirado da máquina é recusado* |
| a EK fixada não vai ao conectar; o journal de duas EKs aceito; o fecho que não fixa; a entrada que não fixa; a fixada que não zera no começo da leitura | suíte: *a EK trocada é recusada, e o journal de duas EKs também* |
| a abertura sem a EK; o boot sem a EK; o fecho sem a EK | suíte: *aberta no boot*, *a EK trocada* — cada registro que fixa a EK a tem |
| a guarda que não solta a EK e a sessão; a abertura velha que não sai do TPM | suíte: depois de poucas reaberturas, o TPM sem vagas recusa o comando |
| a CRB nunca reconhecida | bancada: *o mesmo TPM pela CRB e pelo TIS* |

As cinco da cifra mostram, contra o TPM de verdade, que o HMAC que ele
confere é o do texto cifrado: não há como, deste lado, deixar o CFB sem
autenticação e ainda definir o contador. O caso *a senha cifrada mexida no
caminho é recusada* confere o outro lado — que o TPM recusa por
`BAD_AUTH` o texto cifrado, o bit da cifra e a área pública mexidos, sem
definir nada.

Sobrou uma, **equivalente**: na releitura de conferência, o contador num
valor que não é nem o esperado nem o anterior dado como avançado
(`Incerto` trocado por `Feito(v)`). Um `Feito(v)` com `v` diferente da
âncora do registro nunca confirma nada: o `confirmar` do escritor do
journal — numa gravação e numa compactação — recusa qualquer contador
que não seja o do registro, e a persistência fica indisponível, com o
registro no disco e o boot seguinte decidindo pela âncora: o mesmo estado
que o `Incerto` deixa. Só a mensagem muda — "o contador do TPM não foi
para a âncora do registro" em vez de "o próximo boot decide". Não é
lacuna de teste: a conferência que segura o comportamento é a do
`confirmar`, e ela tem os seus casos no hospedeiro (*só a âncora do
registro confirma*) e na suíte (*o contador trocado falha fechada*).

Na primeira rodada sobreviveram mais seis. Do hospedeiro: a conferência
do `continueSession` na resposta — equivalente, e saiu do código: os
atributos da resposta estão dentro do HMAC, e uma resposta que fecha a
sessão ainda traz um valor autêntico —, e três que ganharam caso: o
nascimento definido e nunca escrito (um erro ali recusaria o journal
para sempre depois de uma queda entre definir e escrever o índice), o
primeiro avanço sem resposta (o nome velho travaria todo comando
seguinte) e a EK fora da curva. Do kernel: a abertura sem a EK (a suíte
só a conferia depois de uma compactação) e a fixada que não zera (em
produção a abertura roda uma vez por boot; a reabertura no mesmo boot
agora começa do zero, conferido).

### O que fica para depois

- **O TPM físico em silício não foi testado.** Tudo rodou contra o
  `swtpm` — a implementação de referência —, pelo TIS e pela CRB do QEMU.
  Um chip de verdade pode diferir em tempo de resposta, em localidades, em
  quantas vagas tem; o código segue a especificação e os tempos dela, mas
  isso é o que se diz de todo driver antes do primeiro chip.
- **O endereço e o início do TPM.** O kernel procura o TPM no endereço de
  sempre, `0xFED40000`, e não lê a tabela ACPI `TPM2`. A CRB com início
  por registro é a única suportada: TPMs de firmware que pedem o início
  pelo ACPI (`_DSM`, ou o *start method* de alguns AMD fTPM) não
  respondem ao `START`. Numa máquina assim, sem journal a persistência
  fica indisponível; com journal, recusada — falha fechada, e nunca um
  estado anterior.
- **A EK é confiança na primeira vez, e não identidade de hardware.** O
  kernel não confere o certificado da EK contra a cadeia do fabricante,
  nem prende a âncora aos PCRs. Quem controlar o barramento **no primeiro
  boot** pode se fazer passar pelo TPM e ter a própria chave fixada; a
  primeira confiança depende de provisionamento confiável. Depois disso,
  não. A cadeia de certificados e os PCRs ficam fora deste incremento.
- **Quem controla o barramento ainda pode negar serviço.** Perder ou
  estragar respostas deixa a persistência indisponível ou o journal
  recusado: nunca um valor falso, nunca um estado anterior, mas parada.
- **O disco e o TPM devolvidos juntos.** Um TPM físico não deixa o NV
  voltar; o emulado deixa. Uma cópia do disco e do NV do TPM do mesmo
  instante, devolvidas juntas, é um estado coerente que nada distingue do
  atual. A bancada devolve o TPM sozinho — e ele é recusado.
- **O contador um passo atrás é completado**, e não recusado: é
  exatamente o estado de uma queda entre a descarga e o incremento, e o
  que vale é o último registro do disco — o mais novo, nunca um anterior.
  Um TPM devolvido exatamente um avanço, com o disco atual, passa por esse
  caminho e não restaura nada.
- **A senha da hierarquia do dono** continua vazia: um TPM cujo dono
  tenha senha não deixa definir o contador, e a criação é recusada como
  qualquer falha do TPM no boot.
- **Os PCRs não entram.** O contador está preso a uma senha, e não ao
  estado medido do boot. Prender a âncora a um boot medido é outra
  política, e outra fase.
- **A história da autoridade cresce sem fim**, como no 7.6: fora do
  escopo do 7.7.

## A auditoria e o contador

Até o 7.7, todo registro do journal avançava o contador do TPM — também
os só de auditoria, que o coletor grava a cada dois segundos quando há
atividade. Um TPM físico aguenta um número finito de escritas no NV, e
uma máquina ativa gastava ali um avanço a cada dois segundos sem que
nenhum estado de segurança tivesse mudado.

A separação:

```
journal / auditoria = persistência e histórico
contador do TPM     = monotonicidade do estado de segurança
```

### Quem avança o contador

Quem decide é o **tipo do registro**, no pacote `diario`
(`estado::tipo::avanca_a_ancora`), e não quem grava:

| Registro | Avança | Por quê |
|---|---|---|
| `ABERTURA` | sim | cria o journal e a instalação; a âncora começa nela |
| `BOOT` | sim | fixa a EK, conta os boots e carrega o piso do relógio |
| `OPERACAO` | sim | toda mudança de autoridade, com a decisão que a autorizou |
| `MENSAGENS` | sim | estado de mensagens: criada, entregue, confirmada, vencida, anulada — voltar atrás seria repetir ou ressuscitar uma mensagem |
| `BASE` / `BASE_FIM` | sim, uma vez | o fecho troca a região que vale; a região antiga tem de ficar recusada |
| `AUDITORIA` | **não** | leituras, recusas e o que mais o coletor grava: nenhum estado protegido muda |

Os caminhos que avançam o contador no código são três: a gravação de um
registro (`gravar_um`, agora só para os que avançam), o fecho de uma
compactação, e o boot — completar um avanço interrompido, criar a âncora
e dar o primeiro valor a um contador definido e nunca avançado. Os dois
últimos não mudaram.

**O caso ambíguo** foi o registro de boot. Ele não muda autoridade, e
nenhuma decisão de segurança lê o número de boots — a época das
mensagens vem da instalação, e não dele. Mas ele fixa a EK e carrega o
piso do relógio, que protege os prazos das mensagens contra um RTC
atrasado; e é um avanço por boot, e não um a cada dois segundos. Ficou
avançando: é a escolha conservadora, e o desgaste dele é desprezível.

### Como ficou garantido

- **O escritor** monta o registro só de auditoria na âncora de agora, e
  todo outro na seguinte. Um registro que avança só se confirma com o
  valor do contador lido de volta; um só de auditoria, só sem contador.
  Nenhum caminho do kernel consegue gravar uma transição protegida sem
  avançar: a confirmação sem contador a recusa.
- **O leitor** exige, depois de abrir o registro — o cabeçalho, com a
  âncora, é autenticado junto —, a mesma âncora do anterior num registro
  só de auditoria, e a seguinte em todo outro. Uma operação com a âncora
  repetida não é lida: um disco devolvido a antes dela não passaria
  despercebido por ela ter sido gravada sem o contador.
- **O julgamento** no boot não mudou: a última âncora do journal contra o
  contador. Os registros só de auditoria repetem a última âncora, e não
  mudam a conta.

### O que o contador não protege mais

**O rabo da auditoria.** Os registros só de auditoria gravados depois do
último registro que avançou o contador não têm a proteção dele: um disco
devolvido a uma cópia de antes deles — e depois daquele registro —
confere com o contador e é aceito. Perdem-se as leituras e recusas
daquele intervalo; nenhum estado protegido volta, e a decisão de cada
mudança de autoridade continua no registro da própria mudança, protegida.
O intervalo acaba no próximo registro que avança: o encadeamento do
journal faz cada registro novo comprometer os anteriores, e o registro
de boot seguinte ao corte já o fecha. O piso do relógio, do mesmo modo,
fica protegido até o tempo do último registro que avançou.

É o que a separação pede, e está nos testes: no hospedeiro, *o contador
protege o estado e não o rabo da auditoria* confere que a cópia de antes
da auditoria é aceita e a de antes da operação é recusada.

### A fronteira: o rabo da auditoria não traz estado

A perda do rabo da auditoria é aceita. O que ela nunca pode fazer é
permitir que um estado protegido anterior seja restaurado, aceito ou
reconstruído. Conferido assim:

| Propriedade | Por que vale | Quem confere |
|---|---|---|
| Nenhum estado protegido sai de um registro só de auditoria | Um registro `AUDITORIA` só leva eventos da cadeia e lacunas (`estado::so_de_auditoria`): o escritor não monta outro, e o leitor não o entrega — para nele. As mudanças pendentes de mensagens só saem em registros `MENSAGENS` | hospedeiro: *o registro de auditoria não carrega estado*; suíte: *um registro só de auditoria não carrega estado protegido* |
| Nenhuma decisão depende de um registro que pode sumir | A cadeia da auditoria só é lida por quem a guarda, pela persistência e pelos relatórios (`audit.tail`, `audit.head`, `audit.verify`). O ponto de decisão, as cotas e os arrendamentos não a leem | `cargo xtask invariantes`: *a auditoria só é relatada* |
| Nenhuma transição protegida se confirma por haver auditoria | Um registro que avança só se confirma com o contador na âncora dele — nem com o valor que a auditoria repete, nem sem contador | hospedeiro: *nenhuma transição se confirma pela auditoria*, *cada registro se confirma pelo seu tipo* |
| A auditoria não é prova de que uma transição aconteceu | O julgamento usa a última âncora, que a auditoria só repete: com ou sem auditoria no fim, o mesmo veredito. Um registro só de auditoria depois de um protegido não confirmado vai **no lugar** dele | hospedeiro: *a auditoria não prova transição* |
| O próximo registro protegido fecha o intervalo | Cada registro se encadeia ao anterior: depois de um que avançou, um disco devolvido a qualquer ponto do rabo antes dele é recusado | hospedeiro: *o próximo protegido fecha o rabo* |
| Rollback para antes de uma transição protegida é recusado | O contador está à frente do journal devolvido | hospedeiro: *o contador protege o estado e não o rabo*; bancada: *o rabo da auditoria volta com o disco, e o estado protegido não* |
| Repetir auditoria não avança nada | Um registro selado para um lugar e um elo não abre em outro: a leitura para nele, sem mudar âncora, geração ou estado; o contador só anda por registro que avança | hospedeiro: *a auditoria repetida não entra*; suíte: seis registros só de auditoria e o contador parado |

A bancada mostra a fronteira inteira, entre boots: um agente registrado e
revogado; a foto do disco logo depois da revogação, devolvida — aceita, o
rabo da auditoria some (dezenove registros duráveis, na última corrida), e
o agente **continua revogado**; a foto de antes da revogação, devolvida —
recusada, e o agente não volta.

**O relógio.** O piso do tempo lógico, no boot, é o tempo do último
registro — que pode ser só de auditoria. Num rollback do rabo, ele volta ao
do último registro que avançou: nunca abaixo do tempo de uma transição
protegida. Nenhuma decisão de autorização usa o tempo lógico; os prazos das
mensagens usam, e uma mensagem que vencesse no intervalo perdido, sem que o
vencimento tivesse sido gravado — uma transição, que avança —, continuaria
viva até o tempo passar de novo. É o mesmo rabo: nada que tenha sido
gravado como estado volta.

### Três propriedades, separadas

1. **Integridade e monotonicidade do estado protegido** — garantia de
   segurança, do TPM: nenhum estado protegido anterior volta.
2. **Persistência do journal** — propriedade de persistência: o que foi
   gravado e descarregado sobrevive a uma queda de energia, inclusive a
   auditoria.
3. **Monotonicidade do histórico da auditoria** — limitação assumida: o
   rabo depois do último registro que avançou pode sumir num rollback do
   disco para essa âncora. O TPM não volta a gastar escritas para cobri-lo.

### Os testes

- **Hospedeiro (`diario`)**: *a auditoria não gasta o contador* (quarenta
  registros só de auditoria entre a abertura e uma operação, e o
  contador anda duas vezes; e a classificação de cada tipo), *cada
  registro se confirma pelo seu tipo*, *o leitor exige a âncora do tipo*
  (uma operação, um boot ou uma mensagem com a âncora repetida não são
  lidos; um só de auditoria com a seguinte também não), *o contador
  protege o estado e não o rabo da auditoria*.
- **Suíte**: seis leituras, gravadas em seis registros só de auditoria,
  não mexem no contador; uma mensagem, uma operação de autoridade e o
  boot seguinte avançam um cada; o journal com os registros só de
  auditoria no meio abre, e a cadeia da auditoria confere.
- **Bancada**: o coletor grava registros só de auditoria entre dois
  cortes de energia, e a âncora não se move; o boot seguinte a avança
  uma vez, e uma operação, outra. As quedas num registro só de auditoria
  — antes e depois da escrita, depois da descarga, antes da confirmação —
  continuam valendo exatamente quando o registro está no disco.

### As mutações

| Mutação | Quem a mata |
|---|---|
| nenhum registro avança o contador; a abertura, o boot, a operação ou a mensagem sem avançar | hospedeiro: *a auditoria não gasta o contador* (a classificação de cada tipo) e os casos do journal que conferem a âncora |
| todo registro sem o contador, no kernel — a transição protegida confirmada sem avançar | suíte: a confirmação sem contador recusa, e as operações falham (dezenas de casos) |
| a auditoria volta a avançar o contador (no tipo, ou no kernel) | hospedeiro: *a auditoria não gasta o contador*, *cada registro se confirma pelo seu tipo*; suíte: a gravação da auditoria falha na confirmação |
| o leitor ignorando o tipo; aceitando a mesma âncora ou a seguinte; sem conferir a âncora | hospedeiro: *o leitor exige a âncora do tipo*, *a base fora do lugar é recusada* |
| montar sempre na âncora seguinte | hospedeiro: *a auditoria não gasta o contador*, *lê de volta o que escreveu* |
| confirmar com o contador um só de auditoria; confirmar sem ele um que avança | hospedeiro: *cada registro se confirma pelo seu tipo* |
| o registro só de auditoria sem contar como auditoria, ou como registro | suíte: *o que não muda estado vai no registro seguinte*, *aberta no boot* |
| o escritor montando, ou o leitor entregando, um registro só de auditoria com estado; qualquer entrada, ou um agente, cabendo nele; o conteúdo ilegível ou a entrada sem tipo passando por auditoria | hospedeiro: *o registro de auditoria não carrega estado* |
| uma leitura da cadeia da auditoria fora da persistência e dos relatórios — em `mensagens.rs`, ou num handler que não é relatório | `cargo xtask invariantes` |

Vinte e quatro, todas mortas; nenhuma equivalente. A da entrada sem tipo
sobreviveu na primeira rodada: o leitor entregava um registro só de
auditoria com uma entrada vazia — que o kernel recusaria ao reaplicar, sem
estado nenhum sair dele, mas a regra do leitor tem de ser exata. Ganhou o
caso.


## Decisões tomadas

- **Âncora:** o TPM 2.0, com um contador monotônico de NV; o `swtpm` como
  TPM de desenvolvimento no QEMU, nas duas arquiteturas. Desde o 7.7,
  falado por uma sessão HMAC salgada com a EK, e a EK fixada no journal.
- **Sem TPM, com journal:** recusado (até o 7.6, só indisponível). Nada
  confirma que o disco é o atual, e indisponível deixaria as credenciais
  de um disco antigo valendo.
- **Relógio:** o RTC de hardware (CMOS no x86, PL031 no ARM), com um piso
  gravado no journal: o tempo lógico nunca volta atrás do último valor
  gravado. O tempo desde o boot não serve de relógio de validade.
- **Dados:** uma partição dedicada no mesmo disco, com um tipo GUID do
  Duke (`6d7a3c1e-5b2f-4e8a-9c41-d0a7e5c3f911`), de 16 MiB. A escrita do
  kernel fica restrita a ela, e só o módulo do journal escreve. A ESP e a
  raiz continuam intocáveis.
- **Persistência indisponível:** as mensagens podem continuar só em
  memória, dizendo isso; as operações que mudam o estado de autoridade
  ficam bloqueadas. Não há exceção para o `sistema`.
- **Ordem:** 7.0 → 7.1 → 7.2 → 7.3, um relatório, e então 7.4 → 7.5 →
  7.6 → 7.7.

## O armazém e o journal de estado

O armazém (ver [`ARMAZENAMENTO.md`](ARMAZENAMENTO.md)) morou no journal de
estado na fase 8, com os arquivos inteiros nos registros. Agora ele tem
uma partição própria, com um journal de metadados do mesmo pacote
`diario`, e o journal de estado guarda dele uma entrada só, de tamanho
fixo:

```text
ARMAZEM_CONFIRMADO [id do volume, setores, setores do journal dele, âncora, elo]
```

— qual registro do journal do armazém vale. Ela vai num registro do tipo
`ARMAZEM`, que avança o contador do TPM e leva junto a auditoria da
execução do comando: **é o ponto de commit** de um lote do armazém. A
base de uma compactação do estado leva essa entrada e mais nada do
armazém; as entradas de antes (`ARQUIVO_GRAVADO` e as outras da fase 8)
são recusadas como de um formato anterior.

Uma escrita que não é do journal de estado não chega à janela dele: o
driver tem uma janela por partição, fixadas no boot pela GPT, e o
`xtask` confere que só a persistência usa a de estado e só o volume a do
armazém.

A bancada ganhou um ponto de queda, `LoteNoVolume` (17): o lote inteiro
no volume — blocos e registro, descarregados — e a confirmação ainda não
começada. O cenário que cai ali confere que o boot seguinte não confirma
o lote, que os blocos voltam livres e que o próximo lote grava; o que cai
em cada fronteira da gravação de estado confere que o lote vale inteiro
exatamente quando o registro de estado está no disco; e o do volume
devolvido a uma fotografia anterior confere que ele é recusado sem
derrubar o estado de autoridade.

**A restauração de uma cópia** (B5, ver "A cópia de segurança e a
restauração" em [`ARMAZENAMENTO.md`](ARMAZENAMENTO.md)) usa a mesma
entrada e nenhuma nova: o armazém restaurado vai ao volume como uma
**base** na outra região do journal dos metadados — o mecanismo da
compactação do volume —, e um registro `ARMAZEM` com `ARMAZEM_CONFIRMADO`
apontando o fecho dela, e a auditoria da execução, é o ponto de commit.
Até ele, a região de antes é a que vale; depois, a nova — um registro só,
como um lote. A cópia não leva nada do journal de estado: restaurá-la não
volta o contador, não desfaz uma revogação nem repõe uma lápide. Os pontos
de queda dela são `CopiaNoMeio` (34), `RestauracaoConferida` (35),
`RestauracaoNaPrimeiraParte` (36), `RestauracaoNaBase` (37) e
`RestauracaoGravada` (38), mais os de dentro da gravação de estado; a
bancada `cargo xtask copia` cai em cada um e confere que o boot seguinte
tem a árvore inteira de antes ou inteira a da cópia — a da cópia
exatamente quando o registro está no disco.

## As chaves de assinatura (ICP-3)

As chaves de assinatura das identidades (ver [ICP.md](ICP.md), *A chamada
assinada*) moram no journal de estado, sem um armazenamento à parte —
o mesmo registro cifrado, a mesma âncora do TPM, a mesma compactação.
No ICP-3, em duas entradas — desde o ICP-5, a semente não vai mais ao
disco, e a entrada da criação é o objeto selado no TPM: ver [O cofre das
chaves no TPM](#o-cofre-das-chaves-no-tpm-icp-5); o que segue sobre a
lápide, a reposição estrita e o disco velho continua valendo:

```text
CHAVE_CRIADA (33) [dono, nome, domínio, criada em ms, semente (32)]
CHAVE_MORTA  (34) [dono, nome, estado (1 destruída, 2 anulada), domínio, criada em ms, pública (32)]
```

- **A criação grava antes de responder.** `key.create` vai num registro
  de operação, com a execução que cita a decisão do gate no mesmo
  registro — a decisão, junto ou antes —, e a semente
  cifrada com ele — só ali: o conteúdo é montado num vetor do tamanho
  exato, e zerado depois. Sem persistência, nenhuma chave nasce: um boot
  não a traria de volta. A gravação que falha desfaz a criação inteira,
  sem lápide — o nome não foi de chave nenhuma.
- **A lápide é permanente.** `key.destroy`, `key.revoke` e a revogação do
  dono (`person.revoke`, `agent.revoke`) gravam `CHAVE_MORTA`, sem a
  semente; nenhum registro a desfaz, e o nome não volta, nem para o dono
  registrado de novo. Na operação administrativa, a lápide de cada chave
  do dono vai **antes** da revogação, no mesmo registro: reposta, a
  revogação não acha chave viva, e não anula de novo.
- **A reposição é estrita.** No boot, cada chave viva volta com a mesma
  privada, e cada lápide volta. A criação sobre uma lápide, ou com outra
  pública, é um erro do journal.
- **A compactação larga a semente da morta.** A base leva a viva com a
  semente e a morta só como lápide: a semente de uma chave destruída não
  chega à região nova. Fica na região velha até ela ser reescrita — não
  há apagamento criptográfico por chave; a região velha continua cifrada
  com a chave do journal.
- **O disco velho não ressuscita nada.** Cada registro de chave avança o
  contador do TPM: uma fotografia de antes da destruição, devolvida ao
  disco, é recusada pela âncora, e com o journal recusado nenhuma
  credencial entra — a chave destruída não assina por ela.
- **A destruição que não ficou gravada** fica — a privada já foi apagada
  da memória — até o boot, como toda revogação que não ficou gravada, e
  a resposta diz isso; a persistência indisponível não deixa nada assinar
  até lá. Depois do boot, a chave volta viva: a destruição não foi
  respondida como feita.

Na bancada de persistência, as chaves sobrevivem ao corte de energia — a
viva assina igual, com a mesma privada; a destruída volta destruída e não
assina —, a fotografia de antes da destruição é recusada, e o disco de
agora, de volta, abre com ela destruída. A queda em cada fronteira da
gravação da criação e da lápide vale exatamente quando o registro está no
disco: a criação que não valeu deixa o nome livre, e a destruição que não
valeu deixa a chave viva, assinando igual.

## O cofre das chaves no TPM (ICP-5)

O ICP-5 tira a semente das chaves de assinatura do disco. A custódia
continua do kernel — a semente nasce do gerador dele, a privada mora na
memória dele e a assinatura sai dele, pelo gate, como no ICP-3 —; o que
muda é o repouso: o journal guarda um **objeto selado no TPM** da
máquina, que só esse TPM abre, e só enquanto a chave estiver viva.

### O objeto selado

- **O primário** é um primário de armazenamento na hierarquia do dono —
  ECC P-256 com o modelo de SRK do TCG: `fixedTPM`, `fixedParent`,
  `sensitiveDataOrigin`, `userWithAuth`, `noDA`, `restricted`, `decrypt`,
  AES-128-CFB, `unique` zerado —, recriado por `TPM2_CreatePrimary` a
  cada operação do cofre e tirado do TPM no fim dela: um TPM tem três
  vagas de objeto, e o `TPM2_Create` e o `TPM2_Load` precisam de uma além
  da EK e do primário. O mesmo TPM dá sempre o mesmo primário; o nome
  dele é anotado no boot, e cada operação confere que é o mesmo — outro é
  o TPM limpo, ou trocado, e nada se sela nem se abre nele.
- **O selado** é um *keyedhash* filho do primário, criado por
  `TPM2_Create` com a semente como dados: `fixedTPM`, `fixedParent`,
  `adminWithPolicy` e `noDA`, sem `userWithAuth` — nenhuma senha o abre
  — e com a política da geração como `authPolicy`. O journal guarda o
  bloco privado — cifrado e autenticado pelo TPM, sob a semente do
  primário —, o `unique` e a geração; o resto da parte pública é refeito
  pelo kernel.
- **A política da geração** é um `TPM2_PolicyNV` sobre o índice de
  geração (`0x0180_D0E2`): o valor do contador igual à geração em que o
  objeto foi selado. O `TPM2_Unseal` só passa numa sessão de política em
  que o `TPM2_PolicyNV` passou — e ele só passa com o índice nesse valor.
- **No barramento**, a semente nunca anda em claro: no `TPM2_Create` ela
  é o primeiro parâmetro, cifrado pela sessão salgada com a EK fixada; no
  `TPM2_Unseal` ela volta cifrada pela sessão de política, salgada
  também, e a resposta é autenticada antes de decifrada. O
  `TPM2_PolicyNV` se autoriza com a senha do índice — derivada da chave
  do Duke, como a do contador da âncora —, pela sessão HMAC da âncora.
- **`noDA` no primário e no selado:** nenhuma autorização errada neles
  conta para o bloqueio do TPM. O selado não tem senha — só a política —,
  e o primário não tem senha do dono; um TPM bloqueado por outro uso não
  trava o cofre.

### A morte de uma chave e o índice de geração

Toda morte de chave — `key.destroy`, `key.revoke`, a revogação do dono —
avança a geração em três passos, com a ordem das gravações na mão:

1. o registro da operação: a lápide, as vivas **seladas de novo para a
   geração seguinte** e `SELAGEM_PENDENTE(g+1)` — tudo num registro só,
   que a âncora confirma;
2. o índice de geração incrementado no TPM, e lido de volta;
3. o registro `SELAGEM_CONFIRMADA(g+1)`.

O índice nunca anda antes de os selados novos estarem confirmados no
journal. Depois do passo 2, todo objeto selado na geração `g` — o da
morta e os das vivas de antes — deixa de abrir, inclusive numa cópia
velha do disco: a cópia tem os selados de `g`, e o TPM está em `g+1`. Um
passo 2 ou 3 que falha deixa a persistência indisponível: o registro da
operação está no journal, e o boot seguinte completa o avanço, ou o
confirma.

Com o selo medido da identidade (R13-I4), os três passos são o A1, o A4 e
o A5 de uma ordem maior: entre o registro e o avanço, o controle de boot e a
área do selo com o S2 da identidade na geração seguinte, e depois da
confirmação a limpeza da área — e a mesma ordem vale para a confirmação, a
volta e o cancelamento de uma versão ou de uma configuração. Ver [Como
ficou (R13-I4)](#como-ficou-r13-i4-o-selo-medido-da-identidade-e-a-geração).

### O boot

Com o journal confirmado pela âncora, o boot abre o cofre: recria o
primário, define o índice de geração se ele não existe — num journal que
nunca falou de geração —, e concilia a geração que o journal diz com a
do TPM:

| journal | TPM | o boot |
|---|---|---|
| sem geração | — | segue com a do TPM |
| confirmada `C` | `C` | segue |
| confirmada `C`, pendente `C+1` | `C+1` | confirma o avanço |
| confirmada `C`, pendente `C+1` | `C` | completa o avanço |
| qualquer outra coisa | — | recusado |

Um índice que sumiu do TPM com o journal falando de geração é recusado:
um índice novo nasceria em outro valor. Depois, cada chave viva é
aberta — `TPM2_Load`, `TPM2_PolicyNV`, `TPM2_Unseal` —, e a pública que
sai da semente tem de ser a da chave. A primeira que não abre recusa o
journal, com o motivo dela; a chave fica fechada — `key.sign` responde
*a chave está selada no TPM e não foi aberta neste boot* —, e **nenhuma
semente de outro lugar** entra no lugar: nem a de uma entrada antiga,
nem a da memória, nem a de cópia nenhuma.

### O formato

```text
SELAGEM            (9)   o registro da selagem
CHAVE_SELADA       (35)  [dono, nome, domínio, criada em ms, pública (32),
                          geração (8), unique (32), bloco privado]
SELAGEM_PENDENTE   (36)  [geração]
SELAGEM_CONFIRMADA (37)  [geração]
LIMPEZA_PENDENTE   (38)  []
LIMPEZA_FEITA      (39)  []
```

`CHAVE_CRIADA` (33), a entrada com a semente, é o formato de antes: o
kernel ainda a lê, para migrar, e não a escreve mais. A compactação leva
`SELAGEM_CONFIRMADA`, a limpeza se ela ainda falta, cada viva como
`CHAVE_SELADA` e cada morta como lápide; o registro do boot leva
`SELAGEM_CONFIRMADA` também.

### A migração das chaves antigas

Um journal de antes do cofre é um com um boot completo que nunca falou de
geração. Um sem boot completo nenhum é uma criação interrompida — por
este kernel ou pelo de antes —, e não tem chave nenhuma: uma chave só
nasce depois do registro de boot. O primeiro boot sobre um journal de
antes do cofre:

1. repõe as chaves antigas com a semente da entrada antiga, e abre o
   cofre;
2. sela cada uma na geração atual, e grava um registro `SELAGEM` com
   `SELAGEM_CONFIRMADA`, as `CHAVE_SELADA` e `LIMPEZA_PENDENTE`;
3. compacta: a região nova tem só os objetos selados;
4. zera a partição de estado fora do journal de agora — a região velha,
   com as entradas antigas, e o que sobrou desta —, menos a reserva do
   fim, que é da bancada;
5. grava `LIMPEZA_FEITA`.

Uma queda em qualquer passo é retomada no boot seguinte. A entrada
antiga e o selado da mesma chave, juntos no journal, repõem a chave
**fechada** — o objeto selado é a única origem da privada —, e o cofre a
abre; a limpeza pendente é refeita até o registro do fim. Uma
compactação que não cabe deixa a limpeza pendente no journal, para o
boot seguinte.

### O que o cofre não é

O TPM é mecanismo de custódia em repouso, não autoridade: não decide
quem assina — a política decide quem pode `key.sign`, e o gate decide
cada assinatura, como no ICP-3 —, não guarda chave de assinatura nem
assina, e não aparece na política. `key.read` diz `"custody":"kernel"` e
`"seal":"tpm"` — e nada do objeto selado, da sessão ou do TPM.

### Os testes

- **No hospedeiro**, contra o swtpm com o interposto no barramento
  (`ancora/tests/swtpm.rs`, quinze novos): selar e abrir; o mesmo
  primário em dois boots; o selado que não abre noutro TPM
  (`TPM_RC_INTEGRITY`), nem no mesmo TPM depois de limpo; o mexido
  recusado, também com a geração trocada; a semente que não passa pelo
  barramento, nem no `TPM2_Create` nem no `TPM2_Unseal`; a resposta do
  `TPM2_Unseal` mexida ou repetida, recusada; a geração que anda mata os
  selados velhos (`TPM_RC_POLICY`), também depois de reiniciar; o índice
  recriado não ressuscita nada; a geração definida e nunca avançada se
  completa; a senha errada da geração não abre nem bloqueia; o bloqueio
  do TPM não trava o cofre — e, de controle, um primário sem `noDA`
  trava —; a política é a que o TPM calcula, por uma sessão de teste e o
  `TPM2_PolicyGetDigest`; os atributos do primário e do selado são os
  pedidos, bit a bit; as aberturas que falham não ocupam o TPM.
- **Na suíte**, dez casos novos, e o do journal das chaves invertido —
  nenhuma semente no journal, e o selado da viva lá, antes e depois da
  compactação: a semente não chega ao disco — em registro decifrado
  nenhum, de nenhuma região, nem em claro na partição — nem ao
  barramento; a morta não volta de uma cópia antiga do disco — a
  destruída, a anulada e a do dono revogado, cada morte avançando a
  geração uma vez —; o selado que não abre falha fechado, com o motivo; o
  primário que não é o do boot não sela nem abre; sessenta e quatro
  vivas, com a morte de uma e a revogação de um dono; tudo ao mesmo
  tempo — dois assinantes, criações e mortes, compactações —; a
  revogação do dono enquanto o boot abre as chaves; a migração das
  antigas; a antiga cujo selado não abre fica fechada, sem a semente de
  antes; e o Principal da chave selada, o mesmo depois que o cofre a
  reabre e depois que a morte de outra a sela na geração seguinte.
- **Na bancada de persistência**: as chaves seladas diante de outro TPM —
  a EK fixada recusa, e nada assina —; a queda entre os três passos de
  uma morte, em sete pontos; a queda em cada passo da migração, em dez,
  com o disco conferido depois — nenhuma semente em registro decifrado de
  região nenhuma, nem em claro, nem entrada do formato de antes, e zeros
  fora do journal —; e a queda em cada fronteira da compactação, agora
  com uma chave selada que volta e assina igual. Os cenários de antes —
  a queda na criação e na destruição de uma chave, as chaves que
  sobrevivem ao corte — passam com o cofre. A queda na criação da âncora
  achou a migração disparando numa criação interrompida (ver *A
  migração*); a CI 324 a pegou no ARM e no x86.

### As mutações

Uma de cada vez, numa worktree à parte, com o que a pega: os testes do
hospedeiro do `ancora`, a suíte do x86 só com os casos `chaves:`,
`persistencia:` e `tpm:` — e os `icp:` da chave —, e os cenários da
bancada de persistência do cofre. O controle, sem mutação, passa em
tudo. As vinte reprovam:

| forma | o que muda | quem a pega |
|---|---|---|
| a semente em claro | o `TPM2_Create` sem a cifra do parâmetro | o barramento, no hospedeiro e na suíte |
| a semente cifrada só pela chave do Duke | a criação no formato de antes, com a semente no journal | treze casos da suíte |
| sem `fixedTPM` | o selado sem o bit | o TPM recusa o `TPM2_Create` (`TPM_RC_ATTRIBUTES`): treze testes do hospedeiro; na suíte, nenhuma chave nasce |
| sem `fixedParent` | o selado sem o bit | o mesmo |
| o Unseal sem proteger a resposta | a semente volta em claro | o barramento, no hospedeiro e na suíte |
| o primário de outro TPM aceito | o cofre não confere o nome do primário do boot | o caso do primário que não é o do boot |
| sem `TPM2_PolicyNV` | o selado abre pela senha vazia, em qualquer geração | oito testes do hospedeiro; a morta que volta de uma cópia antiga |
| a geração não avança | a morte sem o passo 2 | dois cenários da bancada e sete casos da suíte |
| a geração avança antes dos selados novos | o passo 2 antes do registro | a queda antes da escrita de uma destruição: o boot recusado, todas as chaves perdidas |
| a migração sem zerar | a limpeza sem os zeros | a bancada da migração e o caso dela |
| a migração sem limpeza | nem compactação forçada, nem zeros | o mesmo |
| a compactação leva a entrada antiga | a base com a semente junto do selado | a bancada da migração e três casos |
| a semente antiga fica | a entrada do formato de antes e um selado que não abre: a privada antiga não sai | a antiga cujo selado não abre |
| a falha do Unseal ignorada | a chave fica como estava, e o boot segue | o selado que não abre, e a antiga |
| o primário sem `noDA` | o primário conta para o bloqueio | o TPM não começa os comandos (`TPM_RC_RETRY`): treze testes do hospedeiro |
| o selado sem `noDA` | o selado conta para o bloqueio | os atributos pedidos — sem senha, o selado não erra autorização nenhuma |
| `key.sign` sem o gate dele | a permissão de ler basta | quatro casos (ICP-3, ICP-4c) |
| a revogação ignorada | a revogação do dono não anula as chaves | cinco casos |
| a declaração sem âncora | a decisão de qualquer um ancora | a declaração ancorada |
| a chave de outro dono | o nome resolve fora do dono | oito casos, e cada chave é um Principal |

### As medidas

Na suíte do x86 em depuração, com o swtpm — um TPM de software: um TPM
de verdade é mais lento em cada comando —, o caso das sessenta e quatro
vivas e as operações do cofre sozinhas, dezesseis vezes cada — o x86
em duas rodadas, a suíte inteira e o caso sozinho; a compactação
depende do resto do estado da região, e o ARM a mediu depois de outros
quarenta casos:

| | x86 | ARM |
|---|---|---|
| criar 64 chaves (cada uma selada, gravada e ancorada) | 1060 a 1490 ms | 1150 ms |
| a morte de uma: 63 seladas de novo, um registro, o índice | 220 a 280 ms | 260 ms |
| a revogação de um dono: 8 mortas e 55 seladas de novo | 270 ms | 240 ms |
| a reposição inteira, com o cofre abrindo 55 | 2360 ms | 2560 ms |
| a compactação com 55 | 1030 ms | 2390 ms |
| o primário recriado (`TPM2_CreatePrimary`) | 2,5 ms | 2,5 ms |
| selar (`TPM2_Create`) | 3,8 a 5,6 ms | 3,1 ms |
| abrir (`TPM2_Load`, `TPM2_PolicyNV`, `TPM2_Unseal`) | 5,0 a 6,9 ms | 7,5 ms |

No boot, o registro que diz o cofre aberto diz quanto ele levou; na
bancada, com uma chave viva: 40 ms no x86 e 20 ms no ARM, o kernel de
depuração; sem chave nenhuma, de 0 a 30 ms. A reposição da suíte, que
refaz a região inteira, é quase toda a leitura do journal: as 55
aberturas são de 280 a 410 ms dela. O `key.sign` não muda: a privada continua na
memória do kernel, e a assinatura não fala com o TPM.

O kernel de produção (release) cresceu 58 432 bytes de código no x86
(+1,7%) e 59 300 no ARM (+2,1%); com os dados, 57 544 (+0,8%) e 63 484
(+1,6%). A imagem do x86 que o iniciador carrega passou de 4440 para
4504 KiB. Os programas não mudaram — nenhum fonte deles nem das
bibliotecas deles —, e têm exatamente o tamanho do ICP-4e; a raiz
continua com 160 MiB.

### Os riscos que ficam

- **O mesmo TPM com o disco.** Quem tem o disco — a chave do Duke está
  nele, ou, desde o B2, o selo dela, que este TPM abre — e o mesmo TPM
  satisfaz a política: o índice está na geração das vivas, e a senha dele
  deriva da chave do Duke. As vivas de agora abrem; as mortas, não. O
  cofre não mede o boot: nenhum PCR entra na política.
- **A janela do passo 2.** Se o avanço do índice falha depois do registro
  da operação, uma cópia de antes da morte ainda abriria a morta, no
  mesmo TPM, até o boot seguinte completar o avanço.
- **O custo.** Cada morte de chave sela de novo todas as vivas e gasta
  três escritas de NV — o contador da âncora duas vezes, e o índice de
  geração uma.
- **A limpeza da migração** depende de a compactação caber; enquanto não
  cabe, as entradas antigas ficam na região velha, pendentes.

## Fases e estado

| Fase | O quê | Estado |
|---|---|---|
| 7.0 | A bancada: partição de estado, TPM em toda máquina, relógio, vários boots com corte de energia, fotografia e restauração da partição | feita |
| 7.1 | Escrever no disco (só a partição de estado, com `FLUSH`), o TPM pelo TIS, o RTC | feita |
| 7.2 | O journal: registros autenticados, geração, âncora, piso do relógio | feita |
| 7.3 | O estado administrativo durável (R1–R6) | feita |
| 7.4 | Mensagens persistentes, e as fronteiras entre o disco e o TPM | feita |
| 7.5 | Auditoria persistente | feita |
| 7.6 | Compactação e disco cheio | feita |
| 7.7 | O que restar da âncora (TPM físico, sessão autenticada no barramento) | feita |
| ICP-3 | As chaves de assinatura no journal: a semente, a lápide, a compactação | feita |
| ICP-5 | A semente selada no TPM, presa ao índice de geração: a morte em três passos, a migração das antigas | feita |
| B1 | O estado da atualização A/B: a ativa, a candidata e o piso de geração, no journal | feita |
| B2 | A identidade do Duke nascida no primeiro boot, selada no TPM, antes do journal | feita |
| R13-I4 | O selo medido da identidade em dois estágios (a área v2), a geração com a identidade (A1–A6, o passo R) e a (b1) da versão e da configuração — o lote da troca, I4.3 a I5.2, com a consolidação (I4.5) | feita no lote; à espera da validação e da integração |

## A atualização A/B

O estado da atualização — a imagem **ativa**, a **candidata** se há, e o
**piso**, que é a geração da ativa — é estado protegido como os outros:
mora no journal, e a âncora o protege. Ver
[`ATUALIZACAO.md`](ATUALIZACAO.md).

```text
ATUALIZACAO        (40)  o registro de uma decisão do boot: a linha de base,
                         a confirmação, o desfazimento. Avança o contador, e
                         não a geração administrativa
ATUALIZACAO_ESTADO (41)  [ativa: slot, geração, manifesto, versão,
                          candidata: a mesma forma, ou vazia, motivo]
```

A instalação e a desistência pelo quórum `system.update` levam a entrada
`ATUALIZACAO_ESTADO` no registro da operação (`OPERACAO`), que avança a
geração administrativa como toda operação de autoridade. A última entrada
vale; a base da compactação leva a de agora.

O piso não tem índice de NV próprio. A confirmação — a candidata que vira a
ativa, e o piso que sobe com ela — é **um** registro, que avança o contador
**uma** vez: não há uma janela em que o TPM diga um piso e o journal outro.
Um disco devolvido a um journal de antes da confirmação é um journal atrás
da âncora, recusado como qualquer outro; e, sem o journal, a autoridade
não existe, para a versão velha nem para a nova.

Na bancada de persistência, o x86 boota pelo firmware, e o kernel vem do
slot A: o primeiro boot de um kernel vindo de um slot, numa máquina sem
estado de atualização, grava o registro da **linha de base**, e os
cenários que contam os registros do journal um a um contam este também.
Ele é um registro de estado, que leva a auditoria pendente — a abertura
da persistência, entre outras — se chega ao journal antes do coletor; e
quem chega antes depende do tempo. Por isso o cenário da queda num
registro só de auditoria sobe um boot comum antes do que cai: depois da
abertura, nele, só o coletor grava. No ARM a bancada boota pelo
`-kernel`, de fora de um slot, e não há linha de base.

### Os blocos medidos (R13-BOOT, I1)

Ao lado do cofre, o `ancora` tem os blocos das políticas medidas
(`ancora/src/medida.rs`): o `TPM2_PCR_Extend` pela sessão salgada, com a
resposta autenticada e conferido pela leitura do PCR (um banco não alocado
o TPM pula em silêncio); o `TPM2_PCR_Event`, pela mesma sessão, que leva o
evento e não um resumo — o TPM estende todo banco alocado, e a resposta
autenticada, um resumo por algoritmo de hash que o TPM implementa (não por
banco alocado), é conferida, com o SHA-256 do evento nela; um algoritmo
que a âncora não conhece a recusa, com o PCR já estendido, e o fecho fica
`failed` —, seguido da mesma leitura, que é o que prova o banco SHA-256
alocado; a leitura dos PCR **autenticada** — o
`TPM2_PCR_Read` com a sessão salgada como sessão de auditoria, de modo que
a resposta volta com o HMAC dela; a política calculada em software, como
função pura da seleção de PCR e dos valores esperados — o `PolicyPCR` e o
`PolicyCommandCode(Unseal)`, nesta ordem —; e selar, abrir e conferir pelo
nome, sem abrir, um objeto preso a ela, sob o mesmo primário do cofre.

São só blocos, e a seleção é um parâmetro. Na I1 nenhum selo do kernel os
usava; desde o lote da R13-I4 o selo da identidade é feito deles — os dois
estágios de `ancora/src/estagios.rs`, ver [Como ficou
(R13-I4)](#como-ficou-r13-i4-o-selo-medido-da-identidade-e-a-geração) —, e
as sementes continuam presas ao índice de geração. Os casos contra
o `swtpm` estão em `ancora/tests/medida.rs`; o registro, em
[DECISOES](DECISOES.md#i1--as-políticas-medidas-no-ancora).

### O fecho do PCR 8 (R13-BOOT, I3)

Depois da última abertura do boot — as sementes, em `persistencia::abrir` —,
o kernel estende o PCR 8 com o evento fixo `Duke fecho v1`
(`atualizacao::medicao::FECHO`), pelo `TPM2_PCR_Event` da âncora e
conferido pela leitura autenticada: o PCR 8 lido antes e depois, e o depois tem de ser o
antes estendido pelo fecho (`kernel/src/fecho.rs`). Daí até o próximo reset
do TPM, nenhuma política que espere o PCR 8 deste boot se satisfaz.

- **Em todo caminho.** Com qualquer desfecho da abertura — aberta, recusada,
  indisponível, sem identidade —, logo depois dela e antes da reconciliação
  da atualização, dos serviços, dos programas, das portas e dos canais; e no
  pânico e na falha fatal, antes de parar, reiniciar ou servir o
  post-mortem, se o boot ainda não o fez. Uma vez só por boot: o segundo
  pedido não estende de novo.
- **Pela âncora, e por nenhum outro caminho.** A da persistência aberta, com
  a EK conferida contra a fixada no journal; sem ela, uma conectada só para
  o fecho (`persistencia::com_uma_ancora`), que sai do TPM no fim. No boot e
  no fim (pânico, falha fatal), se a primeira falhar — a sessão dela fora de
  passo com o TPM, ou a falha no meio de um comando dela —, uma nova, com a
  EK conferida contra a da persistência aberta, quando ela está aberta
  (`fecho::estender_com_recuo`): dois fechos só afastam mais o PCR, e um
  barramento que mente não troca a falha por um fecho forjado.
- **Todos os bancos.** O `TPM2_PCR_Event` leva o evento, e o TPM estende
  cada banco alocado do PCR 8 — o SHA-1, o SHA-256, o SHA-384 e o SHA-512
  do `swtpm` —, e não só o SHA-256, o das políticas da âncora, como o
  `TPM2_PCR_Extend` da primeira forma do fecho. A conferência segue no
  SHA-256, com o mesmo valor de antes.
- **Sem TPM**, não se faz — não há o que fechar —, e o kernel diz isso no
  log e no `system.info` (`measured_boot.closure`: `no_tpm`).
- **Os selos.** O cofre (ICP-5) continua preso ao índice de geração, sem o
  PCR 8. Desde o lote da R13-I4, o S1 e o S2 da identidade pedem o PCR 8
  deste boot, e a abertura vem antes do fecho: depois dele, nenhum abre até
  o próximo reset do TPM. Selar não pede o PCR de agora — a área se sela
  para a previsão de cada membro do conjunto vivo —, e por isso a
  confirmação, a volta e o cancelamento selam depois do fecho (ver [Como
  ficou (R13-I4)](#como-ficou-r13-i4-o-selo-medido-da-identidade-e-a-geração)).

Depois do fecho — e só depois: o leitor do registro não é TCB enquanto um
selo medido ainda abre —, o kernel confere o registro de eventos da entrega
contra os PCR 0–15 lidos pela leitura autenticada, e o PCR 8 contra o M deste
boot (`kernel/src/registro_tcg.rs`). É informação, como um aviso: vai ao log
e ao `system.info` (`measured_boot`), e nada recusa nem rebaixa por ela. O
registro, em [DECISOES](DECISOES.md#i3--o-kernel-fecha-o-pcr-8-e-confere-o-registro-de-eventos-feito).

## A identidade do Duke (B2)

> **Desde o lote da R13-I4**, o selo desta seção — sem política, na área
> v1 — saiu do kernel: a identidade mora no selo medido em dois estágios,
> na área v2, e uma área v1 é recusada, "reinstale". O que segue é o B2
> como ele foi feito; o estado de agora está em [Como ficou
> (R13-I4)](#como-ficou-r13-i4-o-selo-medido-da-identidade-e-a-geração).

Tudo o que a persistência guarda é cifrado ou autorizado por derivações da
chave do Duke — a cifra do journal, a senha da âncora, a do índice de
geração, as do armazém. Numa máquina de produção a chave nasce no
primeiro boot, selada no TPM, e não mora no journal: o journal só abre com
ela. Ver [`kernel/src/selo.rs`](../kernel/src/selo.rs),
[`ancora/src/identidade.rs`](../ancora/src/identidade.rs) e "A identidade
do Duke" em [`OPERACAO.md`](OPERACAO.md).

- **Onde mora.** Nos dois primeiros setores da reserva do fim da partição
  de estado, uma cópia em cada: o ponto da EK em que nasceu, a pública, e
  o objeto selado — o `unique` e o bloco privado que o TPM cifrou —, com
  um SHA-256 contra o setor estragado. Fora das regiões do journal, e fora
  da limpeza do cofre, que zera só até a reserva. Só a persistência
  escreve ali, pela janela de estado, como no journal; o selo pede.
- **O objeto selado.** Sob o mesmo primário do cofre, `fixedTPM` e
  `fixedParent`, sem política e com a senha vazia: a política de geração
  não serve, porque a senha do índice deriva da própria chave. Nenhum
  índice de NV novo.
- **A ordem no boot.** A identidade é estabelecida antes de `persistencia::abrir`,
  com uma conexão própria com o TPM, que sai inteira dele antes de a
  persistência conectar a dela; o `policy.load` continua o primeiro
  registro da auditoria de um boot, e o `system.identity` — o nascimento,
  o reparo de uma cópia, a recusa — vem depois dele.
- **Sem identidade.** A persistência não abre. Com journal na partição —
  alguma região começando por um registro, pela magia, sem a chave — ela
  é **recusada**, e não só indisponível: o que o journal guarda pode ser
  uma revogação que agora não se lê, e as credenciais fecham como diante
  de qualquer journal que não se confirma. Sem journal, é indisponível.
- **Nascer.** Só numa instalação nova: nenhum selo inteiro, nenhum
  journal, e nenhum índice do Duke no TPM — a âncora, o nascimento, a
  geração. Uma identidade nova por cima de estado que dependa de outra
  seria uma máquina que não abre o próprio estado. "Nenhum índice" só se
  lê com a hierarquia do dono ligada (`TPM_PT_STARTUP_CLEAR`, o
  `shEnable`): desligada, o TPM diz "não existe" para todo índice do dono,
  e a identidade é recusada antes da decisão — o mesmo "sem identidade" de
  qualquer erro do TPM, e o nascimento, que lê o registro de eventos antes
  do fecho, não começa.
- **A ordem das descargas.** A chave só entra em uso — a âncora e o
  nascimento definidos no TPM, o primeiro registro do journal — depois de
  a primeira cópia do selo estar descarregada no disco; a segunda é
  descarregada antes de a persistência abrir. Um disco que perde o cache
  no corte não deixa os índices do Duke no TPM sem um selo que os abra:
  sem a descarga, a máquina ficaria recusada para sempre, como a de outra
  instalação. A bancada da identidade corta a energia num disco assim — o
  disco hostil, abaixo — na descarga de cada cópia e na primeira do
  journal, e o boot seguinte nasce de novo ou abre a cópia descarregada.

A abertura do selo custa, a cada boot, uma conexão a mais com o TPM — a
EK, a sessão salgada, o primário — e o `TPM2_Load` com o `TPM2_Unseal`; o
nascimento, uma vez na vida da máquina, o `TPM2_Create`, a abertura de
volta e duas escritas descarregadas. O log do boot diz quanto levou: no
x86, com o kernel de depuração e o swtpm — um TPM de verdade é mais lento
por comando —, o nascimento levou 70 ms, e a abertura, de 40 a 60 ms.

O kernel de produção (release) cresceu 33 336 bytes nos segmentos
carregáveis no x86 (+0,81%) e 26 088 no ARM (+0,75%), contra o B1
(`d48d31b`). O iniciador e os programas não mudaram — nenhum fonte deles.

### As mutações do B2

Uma de cada vez, no repositório, com o que a pega: os testes do
hospedeiro do `ancora` (e o do `provisionar`, no `xtask`), a suíte do x86
só com os casos `identidade:`, e os cenários da bancada da identidade. O
controle, sem mutação, passa em tudo. As trinta reprovam:

| forma | o que muda | quem a pega |
|---|---|---|
| a cópia sem o resumo conferido | a leitura da área não confere o SHA-256 | o bit trocado e a escrita cortada, no hospedeiro |
| os zeros depois do privado; o reservado; a versão | a leitura não confere cada um deles | o resumo refeito não salva o formato errado |
| duas cópias inteiras e diferentes abrem a primeira | sem a recusa das divergentes | a tabela inteira, e o teste delas |
| uma cópia inteira sem TPM tenta abrir | sem a recusa antes da abertura | a tabela; e a bancada, sem o TPM: o motivo que a máquina diz é outro |
| a cópia que falta não é reparada | a decisão sem o reparo | a tabela, e o teste do reparo |
| a cópia ilegível não impede o nascimento | sem a recusa do setor que o disco não lê | a tabela, e o teste dela |
| nasce por cima do journal | a decisão sem o journal | a tabela, e o teste dele |
| nasce no TPM de outra instalação | a decisão sem os índices do Duke | a tabela, e o teste deles |
| a chave em claro no `TPM2_Create` | sem a cifra do parâmetro | o barramento, no hospedeiro e na suíte |
| o `TPM2_Unseal` sem proteger a resposta | a chave volta em claro | o barramento, no hospedeiro e na suíte |
| o selado sem `fixedTPM` | o objeto sem o bit | o TPM recusa o `TPM2_Create` (`TPM_RC_ATTRIBUTES`): doze testes do hospedeiro |
| o selado sem `noDA` | o objeto sem o bit | os atributos pedidos, e mais nove testes do hospedeiro |
| o selado administrado pela senha | sem `adminWithPolicy` | ninguém troca a senha da identidade; os atributos pedidos |
| a chave aberta sem a pública conferida | o boot não confere a chave com a área | a pública trocada, na suíte |
| a cópia estragada não é reparada no boot | sem a reescrita | a suíte, e a bancada (uma cópia estragada) |
| o nascimento grava só a primeira cópia | sem a segunda escrita | a suíte (as duas cópias, a concorrência) e a bancada (o primeiro boot) |
| o nascimento não vai à auditoria | sem o registro | a bancada, o primeiro boot |
| a recusa não vai à auditoria | sem o registro | a bancada, sem o TPM e a reinstalação: a recusa lida pela serial |
| o journal não conta na decisão | `ha_journal` sempre falso | a suíte, e a bancada (as duas cópias estragadas recusam por outro motivo) |
| o TPM não conta na decisão | os índices do Duke sempre ausentes | a bancada, a reinstalação: o disco novo no TPM de antes nasceria |
| o nascimento sem a abertura de volta | o selado não é aberto e conferido antes de gravar | a suíte: o nascimento cujo `TPM2_Unseal` de volta se perde |
| a área gravada sem descarga | a escrita sem o `FLUSH` | a bancada, o cache do disco: o corte na primeira descarga — a do journal — leva as duas cópias com os índices já no TPM, e a máquina fica recusada como a de outra instalação. A suíte não a pega: o disco dela não perde o que foi escrito |
| sem identidade e com journal, a persistência só indisponível | a recusa vira indisponibilidade | a suíte, e a bancada (sem o TPM) |
| a EK da área não é conferida na abertura | a conexão aceita qualquer EK | a suíte (a EK de outro TPM, a área com outra EK) e a bancada (o disco clonado) |
| as duas cópias no mesmo setor | o setor da segunda é o da primeira | a suíte (o reparo) |
| a chave adotada por cima da que está em uso | sem a recusa da adoção | a suíte (nenhuma por cima; a concorrência) |
| a persistência abre antes da identidade | a ordem do boot trocada | a bancada, os boots seguintes: a persistência indisponível no boot do nascimento. O primeiro boot sozinho não a pega — ele confere a identidade e a auditoria, e não a persistência |
| a imagem de produção leva a chave do Duke | o `provisionar` põe a privada na raiz | o teste do hospedeiro do `provisionar` |

Três delas não tinham testemunha no primeiro commit do B2 (`c9cbb55`), e
o desenho da campanha as achou antes de ela rodar: a área gravada sem
descarga — nenhum cenário perdia o cache do disco no nascimento —, a
recusa sem auditoria — numa máquina sem identidade nenhum agente entra, e
ninguém lia o registro — e o nascimento sem a abertura de volta. As três
testemunhas entraram no `0e4e3ae`, e a campanha rodou sobre ele. A
testemunha da recusa achou um defeito: o motivo de "journal sem selo"
tinha 103 bytes, e o detalhe da auditoria guarda 96 — chegava cortado.

No ARM, contra a bancada pelo AAVMF e a suíte do aarch64, de novo as
cinco que dependem da arquitetura — o disco hostil atrás do NVMe, o
barramento do TPM pelo `tpm-tis-device`, a auditoria lida pela serial, a
reinstalação e a ordem do boot: a chave em claro no `TPM2_Create`, a
recusa sem auditoria, o TPM fora da decisão, a área sem descarga e a
persistência antes da identidade. O controle passou; as cinco reprovaram
pelos mesmos casos e cenários do x86.

## Como ficou (R13-I4): o selo medido da identidade e a geração

O lote da troca — a I4.3, a I4.4, a I5.1 e a I5.2, na C-1 (b) e na C-2 (b')
com a (e2), fechadas em 7/12/2026 (ver [a
fechada](DECISOES.md#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas)) — troca o
selo da identidade do B2, sem política (acima), por um selo **medido**, em
dois estágios, que só abre na versão e na configuração que o journal aprova,
e que se revoga pelo índice de geração do ICP-5. Esta seção é o estado
final; a história de cada incremento e as revisões adversariais estão nos
blocos dele, em [DECISOES](DECISOES.md#i43-o-nascimento-e-a-abertura-medidos-no-kernel-feitos-8122026-lote-da-troca).
O que cada classe de máquina garante com ele está em
[`PLATAFORMAS.md`](PLATAFORMAS.md).

### A área v2

O selo mora na **área v2** (`ancora/src/area.rs`), no começo da reserva do
fim da partição de estado, no lugar da v1 do B2: **duas cópias de 16
setores** (8 KiB cada), os setores `base..base+16` e `base+16..base+32`.
Cada cópia tem a magia `DUKEIDT2`, a **versão** (2), o número de entradas
(de 1 a 16), uma sequência só de diagnóstico, o ponto da EK, a pública da
identidade, as entradas de 352 bytes — o tipo (S1 ou S2), a geração (0 no
S1), a política esperada, o `unique` e o bloco privado do selado — e o
SHA-256 dos bytes de antes. O tamanho da entrada sai da versão
(`tamanho_da_entrada`): uma versão nova é uma linha da tabela, e uma versão
que a leitura não conhece é uma cópia estragada.

- **As candidatas.** As cópias inteiras se **unem** (`area::unir`): as
  entradas das duas valem, até 32. Nenhuma decide nada — só o TPM abre,
  pela política —, e por isso a cópia nova e a velha, no meio de uma
  gravação, convivem sem um estado "qual é a certa". A política da entrada
  é só um índice para a busca: o `TPM2_Load` refaz a parte pública a partir
  da política **esperada**, e uma entrada mexida não carrega.
- **A decisão** (`area::decidir`, a tabela inteira em `ancora/tests/area.rs`,
  `a_decisao_v2`): duas cópias inteiras com a EK ou a pública diferentes
  recusam; nascer, só sem área, sem journal e sem índice do Duke no TPM; e
  uma área `DUKEIDT1`, a v1, recusa antes de tudo, "reinstale" — a (e2): não
  há migração (ver [A instalação de antes do lote](OPERACAO.md#a-instalação-de-antes-do-selo-medido-a-e2)).
- **A área nunca é a fonte do conjunto vivo.** Ela é do disco: quem a
  reescreve só consegue não abrir. O que se sela vem do journal (abaixo).
- **A área não se repara no boot.** Com as cópias diferentes, ou com
  candidatas descartadas, a abertura pede o reparo; reparar é reconstruí-la
  do journal, depois de a persistência abrir (o passo R).

### Os dois estágios

As políticas e o selar e abrir de cada estágio estão em
`ancora/src/estagios.rs`, sobre os blocos medidos da I1, no banco SHA-256 e
sob o primário do cofre:

- **S1** guarda `P`, a senha do índice de geração do ICP-5 (`P = HKDF(I)`),
  preso **só à medição**: `PolicyPCR` sobre os PCR {0, 2, 4, 7, 8}
  (`selo::PCRS_DOS_SELOS`) e `PolicyCommandCode(Unseal)`. Ele não morre com
  o avanço do índice.
- **S2** guarda a identidade `I`, presa à medição **e** à geração:
  `PolicyPCR`, `PolicyNV` — o índice **igual** a `k`, autorizado por `P` —
  e `PolicyCommandCode(Unseal)`. O S2 de `k` morre quando o índice vai a
  `k+1`; o de `k+1`, selado antes do avanço, só abre depois dele — nunca os
  dois na mesma geração (`o_avanco_troca_o_s2_que_abre_e_nunca_abrem_os_dois`).
- **O índice não muda**: o nome, os atributos e a senha são os do ICP-5, e
  as sementes não perdem o fator da senha.
- **No barramento**, o `TPM2_Create`, o `TPM2_Load` e o `TPM2_Unseal` vão
  pela sessão salgada com a EK fixada, com o segredo e o bloco privado
  cifrados; `P`, `I` e os blocos nunca andam em claro
  (`a_transcricao_nao_traz_p_i_nem_os_blocos`, no hospedeiro; "identidade: o
  selo medido nasce e abre sem a identidade nem a P em claro no
  barramento", na suíte).

**A abertura** (`persistencia::abrir_o_selo_medido`): as duas cópias e a
união; a conexão com a EK da área, fixada antes da medição
(`selo::fixar_a_ek_do_boot`); o `ev(C)` deste boot estendido no PCR 8; a
medição de agora pela leitura autenticada; e a ordem das candidatas
(`area::abrir_pelas_candidatas`): cada S1 com a política de agora dá uma
`P'` e a geração `g` lida com ela; cada S2 de `g` dá uma `I'`, que só vale
se a pública confere com a da área **e** `HKDF(I') = P'`. Uma candidata
recusada descarta só a ela; um erro que não é dela — o índice apagado, o TPM
ocupado, o transporte — interrompe com ele. `P` vive só dentro da abertura,
e se apaga ao sair. Sem journal **desta** identidade na partição
(`persistencia::ha_journal_desta_identidade`), a abertura diz "aberta sem
estado anterior" — o aviso da A2 (b), que não decide nada.

**O nascimento** (`persistencia::nascer_no_selo_medido`), só numa
instalação nova: os PCR 0–7 numa segunda leitura autenticada, o gancho da
C-4 (`boot_medido::conferir_para_nascer` — a (g), a cadeia de medições do
registro lido antes do fecho só aqui; a compilação de produção só nasce com
ela, a (f1), e as de bancada pedem o mínimo e só a relatam), a fórmula do
PCR 8, o índice de geração **definido aqui**,
avançado e lido (`k₀`), o S1 e o S2 selados e abertos de volta, e a cópia 0
gravada, descarregada e relida antes da 1.

### O conjunto vivo e a previsão

`L = {M_a, M_c?} × {C_a, C_c?}` (`selo::conjunto_vivo`): as versões do
estado da atualização e as configurações aprovadas, ambos do journal. As
configurações moram no quarto campo da entrada `ATUALIZACAO_ESTADO` (41), o
`C_a` e, depois dele, o `C_c`; uma entrada de três campos se lê como antes,
e a falta do campo é a **linha de base** — o `C` medido neste boot, como a
versão deste boot é a de um journal sem estado. A área sela o S1 e o S2 de
cada membro (`selo::selados_de`).

A **previsão** de um membro (`selo::prever`) é a dos PCR 0 e 2 lidos
**agora** pela âncora; a do PCR 4 e a do PCR 7 da **plataforma prevista**
da configuração do membro, se o journal a tem, ou os lidos agora sem ela —
a linha de base —; e a do PCR 8 pela fórmula do nascimento,
`E(E(0, H(ev(M))), H(ev(C)))` (`boot_medido::pcr8_esperado`). Por isso o
passo R num boot sob a `C_c` sela os membros da `C_a` com o PCR 4 e o PCR 7
**de antes**, e o inverso. Nada prevê o PCR 0 e o 2: trocar o firmware ou
um driver tranca a identidade (a do PCR 0 é o estudo da (j); o PCR 2 não
tem janela — ver
[a regra de operação](OPERACAO.md#trocar-o-firmware-o-iniciador-ou-o-secure-boot)),
e trocar as variáveis do Secure Boot sem o `configure` que as declara
também.

**A plataforma prevista** (a C-3 (p): o PCR 4, a I6.3, e o PCR 7, a I6.4)
mora no mesmo quarto campo, lida pelo **tamanho**, sem entrada nova e sem
ordem nova:

| Tamanho | O campo |
|---|---|
| 0 | nenhum: a linha de base |
| 32 | `C_a` |
| 64 | `C_a ‖ C_c` — as duas plataformas as de agora, como antes da (p) |
| 97 | `C_a ‖ P_a` |
| 194 | `C_a ‖ P_a ‖ C_c ‖ P_c` |

Cada plataforma `P` tem 65 bytes: uma máscara (o bit 0, o PCR 4 previsto; o
bit 1, o PCR 7 previsto), o PCR 4 e o PCR 7, com zeros no que é ausente. A
forma é uma só: uma marca desconhecida e bytes num PCR ausente recusam; nas
formas com a plataforma, o PCR 4 da `C_a` está sempre presente, e, com a
candidata, o da `C_c` também — sem ele, a `C_c` de agora seria outra
grafia da plataforma da `C_a`, e a com o PCR 7 e sem o PCR 4 não se
confirmaria (o adversário da I6.6); e, com a candidata, as duas plataformas
têm o PCR 7, ou nenhuma — a `C_c` com o PCR 7 previsto e a `C_a` sem ele
deixaria o passo R, num boot sob as variáveis novas, selar a `C_a` para
elas. As duas plataformas de agora gravam a forma
de antes (32 ou 64 bytes) (`slots::Configuracoes::em_bytes`, `dos_bytes`),
e o que não se lê de volta igual não se grava
(`slots::anotar_com_as_configuracoes`). Uma versão anterior à I6.4 recusa o
bit do PCR 7 ("tem o PCR 7, que esta versao nao preve") e falha fechado,
como a anterior à I6.3 recusa os campos de 97 e 194 bytes.

- O `configure` grava as duas no G1. A configuração que **não** muda a
  plataforma — nem o iniciador, nem uma variável declarada — copia a da
  `C_a` do journal (a de agora, num journal sem ela), sem precisar do
  registro de eventos. A que muda grava, para a `C_a`, o PCR 4 lido agora
  — o que o registro deste boot, conferido depois do fecho, reproduz —, e,
  para a `C_c`, o previsto com o Authenticode novo no lugar da imagem, ou o
  de agora se o iniciador fica; e, se declara uma variável, o PCR 7 lido
  agora para a `C_a` e o previsto com as variáveis novas para a `C_c` — se
  não declara, o PCR 7 da `C_a` do journal nas duas
  (`configuracao_nova::plataformas_previstas`; ver
  [ATUALIZACAO](ATUALIZACAO.md#a-troca-do-iniciador-a-c-3-p-do-pcr-4) e
  [as variáveis](ATUALIZACAO.md#as-variáveis-do-secure-boot-a-c-3-p-do-pcr-7)).
- A confirmação grava a plataforma da `C_c` como a da `C_a` nova; o
  cancelamento, a da `C_a`.
- O G2 e o A2 selam para as configurações **do registro** (`Depois`,
  `Transicao::Crescimento`, `Proxima::configuracoes`), e o passo R para as
  do journal (`selo::medicoes_vivas`). `L` não muda com a plataforma: o
  gatilho do avanço e do crescimento continua o dos membros `(M, C)`.

O `C_a` e o `C_c` só servem às funções de selar — a previsão, a área, o
passo R. Nenhuma função do kernel, fora da suíte e de uma lista curta, lê a
medida deste boot **e** as aprovadas do journal: o `cargo xtask
invariantes` confere (`conferir_aprovadas_so_para_selar`).

### Crescer: G1–G3

A instalação de uma versão e o `configure` de uma configuração fazem
`L` crescer (`selo::cresce`), sem avançar o índice:

| Passo | O que se faz | Onde |
|---|---|---|
| G1 | o registro da operação do quórum, com o estado novo, confirmado pela âncora | o registro da `OPERACAO` |
| G2 | a área com o S1 e o S2 da geração de agora para os membros **do estado que o registro grava**, nas duas cópias relidas | `persistencia::crescer_a_area` |
| G3 | só na instalação: o controle de boot aponta para a tentativa | `slots::depois_da_gravacao` |

A área que não grava deixa a persistência indisponível, e o controle não
aponta para a tentativa: o boot seguinte, na versão de antes, refaz a área
pelo passo R.

### Encolher, e a morte de uma chave: A1–A6

A confirmação, a volta e o cancelamento — da versão ou da configuração —
encolhem `L`; a morte de uma chave (ICP-5) não muda `L`, mas avança o
índice. Toda transição que avança passa pela mesma ordem
(`persistencia::concluir_a_proxima`), sob uma `em_ordem` só, **com o A3
antes do A2**:

| Passo | O que se faz | Onde |
|---|---|---|
| A1 | o registro: a operação (a lápide, ou o estado novo da atualização), as sementes vivas seladas de novo para `k+1` e `SELAGEM_PENDENTE(k+1)`, confirmado pela âncora | `selar_para_a_proxima`; a confirmação e a volta, pelo kernel, em `slots::registrar_no_journal` → `gravar_atualizacao` |
| A3 | o controle de boot passa a dizer o estado do registro (na confirmação, "a nova"); com a vez do slot tomada **antes** da `em_ordem`; com a área por refazer, sem acrescentar uma tentativa que o controle não tem (`slots::controle_para_sem_tentativa_nova`) | `slots::controle_do_avanco` |
| A2 | a área com o S1, o S2 de `k` e o S2 de `k+1` de cada membro de `L₁`, a cópia 0 gravada, descarregada e relida, e depois a 1 | `area_da_proxima` |
| A4 | o índice avança, e o valor lido de volta é `k+1`. **A revogação vale aqui** | `avancar_a_geracao` |
| A5 | `SELAGEM_CONFIRMADA(k+1)` | o mesmo registro do ICP-5 |
| A6 | a limpeza: a área só com o S1 e o S2 de `k+1` | `limpar_a_area`; pode cair: o passo R refaz |

- **O gatilho é a transição**, e não o tipo da entrada:
  `selar_para_a_proxima` avança na lápide de uma chave, ou quando o estado
  da atualização que o registro grava encolhe `L` contra o do journal. O
  A2 sela para o `L₁` desse estado (`Proxima::vivos`), e não para o da
  memória.
- **Um pendente por vez** (`Selagem::pendente`, posto no A1 e tirado no
  A5); toda falha depois do A1 deixa a persistência indisponível, sem
  avançar, e o boot seguinte completa.
- **Por que o A3 antes do A2.** `L₁ ⊆ L₀` nas quatro transições: toda
  medição para que o controle passa a apontar ainda abre a área de antes em
  `k`. Com a área primeiro, uma queda entre os dois deixava o controle na
  versão velha com a área só da nova — na confirmação da última tentativa,
  a velha bootava e não abria mais a identidade (a M-1 da revisão da I5.1).
  Na dimensão C o A3 não muda o controle: o estado da versão é o mesmo.
- **A regra:** nenhum A4 antes de as **duas** cópias terem o S2 de `k+1`
  para todo `L₁`, gravadas, descarregadas e relidas, e de o controle dizer
  `L₁`.
- **A revogação vale no A4.** Entre o A1 e o A4, uma medição que o registro
  revogou ainda abre o S2 de `k`. O desenho a limita ao boot em que é usada:
  o passo R completa o avanço nesse boot, sem abrir as sementes e sem subir
  nada. O que sobra é um boot com `I` na memória, que só uma falha alcançável
  antes do selo ou o acesso à memória aproveitariam (o resíduo físico, em
  [`PLATAFORMAS.md`](PLATAFORMAS.md)).
- **O custo.** Cada transição sela de novo cada semente viva (um
  `TPM2_Create` por chave) e, por membro de `L₁`, o S1 e os dois S2 (três);
  e grava a área quatro vezes (8 KiB, descarregada e relida cada uma). A
  medida está no [bloco da I4.5](DECISOES.md#i45-a-consolidação-do-lote-da-troca-10122026).

### O passo R

No boot, em `abrir_a_selagem`, com o journal confirmado:

- **antes de completar um avanço** (o journal com `k` confirmado e `k+1`
  pendente, o índice em `k`; `passo_r_antes_do_avanco`): o boot fora de
  `L₁` fica anotado logo que a previsão o vê; o controle passa a dizer o
  journal (`slots::controle_do_passo_r`), sem acrescentar uma tentativa que
  ele não tem — a de uma instalação cujo G2 se perdeu espera a área, e a
  reconciliação a acrescenta depois do passo R —; a área é reconstruída de
  `L₁` e do journal — o S1 e os S2 de `k` e de `k+1` — nas duas cópias
  relidas; e só então o índice avança. Sem o controle ou sem a área, ele
  não avança, e a persistência fica indisponível neste boot; a área que
  não grava fica por refazer (`selo::area_nao_refeita`);
- **depois do avanço, ou sem nenhum** (`passo_r_depois_do_avanco`): a área
  conferida com o conjunto vivo (`a_area_confere`: as duas cópias iguais, a
  EK e a pública, e um S1 e um S2 da geração de agora por membro), e
  reconstruída se não é a que ele pede ou se a abertura pediu o reparo. Uma
  falha aqui não impede o boot;
- **a auditoria**: como `system.identity`, no registro do boot (o A5 do
  boot): a área reconstruída, o avanço completado de `k` a `k+1`, e o boot
  fora do conjunto vivo.

**O boot fora do conjunto vivo** (A4 (b)): a medição deste boot fora de
`L₁` completa o avanço **sem abrir as sementes**; a persistência fica
indisponível com o motivo `selo::FORA_DO_CONJUNTO_VIVO`, a âncora
encerrada, a cifra do journal e a chave zeradas
(`identidade::largar_a_chave`). Na dimensão da versão, a máquina
**reinicia** para o que o controle diz — já `L₁`, e sem uma tentativa
nova enquanto a área está por refazer; na da configuração, ela
**para**, com o `C` a escrever no log, na auditoria e no `system.info`
(`identity.write_configuration`, de `selo::configuracao_a_escrever`). Não há
laço: o boot seguinte está em `L₁`, ou para. O `cancel` da medição em que o
boot roda (A4 (c)) faz o mesmo depois do A5. O estado "fora" é o do log, o
da persistência (`unavailable`, com o motivo) e o do `system.info`
(`identity.outside_live_set`), distinto do journal recusado.

### As quedas, em cada ponto

`k` é o índice antes. A última coluna diz se a medição que a operação
revoga ainda abre `I`. Os números são os pontos de `kernel/src/quedas.rs`.

| A queda | O próximo boot | Tranca? | A revogada abre `I`? |
|---|---|---|---|
| no meio do A1 | o registro cortado não está no journal: nada pendente | não | — (não aconteceu) |
| entre o A1 e o A3 (49) | pendente `k+1`; abre em `k`; o R faz o A3, o A2 e o A4 — sem abrir as sementes, se o boot está fora de `L₁`, e então reinicia ou para | não | **só neste boot**, até o R avançar, e nada sobe |
| entre o A3 e o A2 (45) | abre em `k`; o R grava a área e avança | não | idem |
| no meio do A2 (46) | a união das cópias; abre em `k`; o R regrava as duas e avança | não | idem |
| entre o A2 e o A4 (18) | a área com `k` e `k+1`; abre em `k`; o R avança | não | idem |
| no meio do A4 | o TPM avançou ou não; a leitura de volta decide, e o boot abre o S2 que casa com o índice | não | não, se avançou |
| entre o A4 e o A5 (19) | abre `S2(·, k+1)`; o registro do boot confirma | não | não: `S2(·, k)` morreu |
| entre o A5 e o A6 (47), no meio do A6 (48) | abre em `k+1`; o R limpa as sobras | não | não |
| no G2 (45, 46) e entre o G2 e o G3 (49) | o controle ainda na versão de antes; o R refaz a área | não | — |
| no nascimento, antes da cópia 0 (41, 42) | o índice sem área e sem journal: recusa, "reinstale" | — (nada estava em uso) | — |
| no nascimento, com a cópia 0 (43) ou com as duas (44) | abre a cópia inteira, sem estado anterior, e pede o reparo | não | — |

O único boot numa medição fora de `L₁` depois do A4 é o de um controle ou
uma raiz reescritos por quem tem o disco: negação de serviço, que ele já
tem — a medição dele não abre nada. Os cortes de energia de verdade estão
nas bancadas: `cargo xtask identidade` (o nascimento, e a morte de uma
chave nos pontos 45, 46, 18, 19, 47 e 48) e `cargo xtask atualizacao` (a
instalação, a confirmação, a confirmação na última tentativa, o
cancelamento da versão e o da `C_c`); na suíte, "geracao: a morte de chave
com um corte em cada passo, de A1 a A6".

### A compactação

A base leva o `ATUALIZACAO_ESTADO` de agora **com** o campo das
configurações (`entrada_da_atualizacao`, com
`slots::campo_das_configuracoes`) e a `SELAGEM_CONFIRMADA` da geração de
agora; o caso "atualizacao: a compactacao leva o estado da atualizacao na
base, igual ao de agora" confere, e "plataforma prevista: a compactacao leva
a plataforma prevista da C_a", que o campo leva a plataforma sem ordem
nova. A base não guarda a **ordem** entre o
`configure` e o que o journal citou depois dele: as entradas de autoridade
vão na ordem da história, e o estado da atualização no fim. Por isso a
confirmação da configuração **recusa** quando o journal foi compactado
depois do `configure` (`Sobreposicao::configure_na_base`): "o journal foi
compactado depois do configure, e a ordem do que ele citou depois se
perdeu: cancele e configure de novo" — o `configure` novo confere o journal
inteiro. Os casos: "configuracao nova: depois da compactacao entre o
configure e a confirmacao, a confirmacao recusa: a ordem se perdeu na base"
e "configuracao nova: sem compactacao, a confirmacao com o journal lido de
novo passa". Levar o estado para o lugar do `configure` na base, numa parte
só dele, é uma ordem nova de persistência: está proposta ao dono, com a
P-HISTORIA, e **não** decidida.

### O que fica fora

- o estudo da (j) para o firmware (PCR 0), trabalho seguinte; o PCR 2 não
  tem janela; e ligar ou desligar o Secure Boot (prever as `AUTHORITY`, a
  C-c), que a (p) do PCR 7 recusa;
- a (f1) e a (g) da C-4: a compilação de produção não faz nascer
  identidade nenhuma até elas;
- a prova de origem do selado (a C-ORIGEM, A2 (d)): pendente com o dono;
- a migração de uma instalação v1 (a (e1)): não se desenvolve.

## O disco hostil

O arquivo de um disco emulado não perde nada: o que o emulador escreveu
está no cache do hospedeiro e sobrevive à morte dele. Uma gravação
confirmada antes da descarga passaria do mesmo jeito que uma confirmada
depois — e a descarga antes de avançar o contador e de confirmar é o que
separa as duas. A bancada põe atrás do NVMe da máquina um disco que se
comporta como um de verdade, e pior: um servidor NBD dela mesma
([`xtask/src/disco_hostil.rs`](../xtask/src/disco_hostil.rs)), com um
cache de escrita volátil, erros de mídia por faixa e respostas retidas.

| Cenário | O disco | O que se confere |
|---|---|---|
| o disco que perde o que não foi descarregado | cada escrita fica no cache até a descarga; o corte — numa escrita ou numa descarga exata, pelo próprio servidor — perde tudo, ou uma parte sorteada com semente fixa, como um SSD sem capacitor | doze gravações pedidas de uma vez, e a energia corta no meio: no boot seguinte a persistência abre, cada gravação confirmada está lá, cada uma sem confirmação está inteira ou não está, e a auditoria e o armazém conferem. Quatro rodadas |
| o erro de mídia no journal | toda escrita no journal volta com erro de mídia, que o NVMe conclui como falha | a gravação que precisava do registro não é confirmada, a persistência se declara indisponível com o motivo, o `disk.info` conta o erro com o último, e a máquina segue — recusando o que mudaria o estado; com o disco são, o boot seguinte abre, sem a gravação |
| o disco que para de responder | toda escrita no journal fica sem resposta, para sempre | o driver espera o prazo do disco — trinta segundos, pelo contador de ciclos — e desliga o controlador; a gravação não é confirmada, o `disk.info` diz `alive` falso e o tempo esgotado; com o disco são, o boot seguinte abre, sem a gravação |
| o cache do disco no nascimento da identidade (`cargo xtask identidade`, numa máquina de produção nova) | o corte na descarga da primeira cópia do selo, na da segunda — antes de gravar — e na primeira do journal, perdendo tudo | o arquivo fica sem cópia, com a primeira, ou com as duas; o boot seguinte nasce de novo — nada dependia da chave sorteada — ou abre a cópia descarregada e repara a outra, com a persistência de pé; nunca recusa |

Os cortes são determinísticos: o servidor corta na n-ésima escrita ou
descarga, e a parte guardada sai de uma semente escrita no cenário — a
mesma rodada perde os mesmos setores em toda execução.

E o corte é definitivo. Quando o servidor corta, a máquina ainda está
viva — a bancada a mata depois —, e o cliente NBD do emulador, ao ver a
conexão cair, abre outra sozinho no pedido seguinte. Até a investigação
da CI 359, o servidor a aceitava: a máquina cortada seguia gravando com o
disco de volta, e a rodada do corte na quarta escrita terminava com dez
das doze gravações confirmadas — pelo menos nove delas depois do corte. Nenhuma
promessa foi quebrada (toda confirmada voltou), mas o cenário conferia
uma máquina que não tinha perdido a energia. Agora o servidor fecha sem
negociar toda conexão que chega entre o corte e o `religar` da bancada,
que vem depois de ela matar o emulador; a mesma rodada termina com uma
gravação confirmada e três reconexões recusadas, e os dois cenários que
cortam pelo gatilho — este e o do nascimento da identidade — conferem que
a máquina cortada não teve o disco de volta.

E o fim do disco hostil espera a conexão em curso. O emulador que a
bancada mata deixa no socket o que já tinha mandado — uma escrita, uma
descarga —, e o servidor ainda o atende antes de ver o fim da conexão:
uma descarga ali grava o cache no arquivo. Até o #314, o fim do disco
(`DiscoHostil::drop`) só avisava o servidor e voltava, e nada garantia que
a conexão já tinha acabado: uma descarga atrasada podia cair no arquivo
depois de o cenário seguinte zerar o estado, e devolver à partição de
estado um pedaço do journal velho, diante de um TPM novo. Agora o fim
espera o fio do servidor sair, com a conexão em curso acabada e o arquivo
fechado. Quem solta o disco mata o emulador antes — a máquina, declarada
depois do disco, cai antes dele —, e a partida que sobe a máquina mas não
consegue preparar o canal dela a mata antes de devolver o erro: solta
viva, ela seguraria a conexão, e o fim esperaria para sempre. O teste do
hospedeiro (`o_fim_espera_a_conexao_em_curso`, em
[`xtask/src/disco_hostil.rs`](../xtask/src/disco_hostil.rs)) faz o papel
do emulador — uma escrita, cuja resposta lê, uma descarga, e o socket
fechado sem ler a resposta dela —, com o servidor segurando a descarga
antes de aplicá-la, e
confere que, quando o fim volta, o fio já saiu e a descarga já está no
arquivo, e que o arquivo zerado depois continua zerado. A mutação N229 —
o fim sem a espera — está em [`SDK.md`](SDK.md).

A suspeita veio da CI 439: na bancada da atualização do ARM, o cenário
seguinte ao do disco que falha ("duas instalacoes ao mesmo tempo...")
teve o journal recusado no primeiro boot, sobre um estado zerado — a
escrita do slot negada com `DENY_REVOCATION`, a decisão 34. Mas não foi
isso o que aconteceu ali: as contas que o cenário do disco imprimiu,
depois de matar o emulador e antes de soltar o disco, já tinham a conexão
encerrada (`conexoes: 1, encerradas: 1`) — o servidor só conta o fim
depois de atender tudo o que a conexão trouxe, e não há outra. O motivo
da recusa daquele boot não chegou ao log da CI: no ARM, a serial é o
canal, e o log do kernel fica no anel dele. Aqui, os dois cenários em
sequência no ARM, com o fim novo, passaram nas duas rodadas, e no x86,
na bancada inteira — ainda com o fim antigo —, também: a recusa da CI 439
não se reproduziu.

Para a próxima dizer o porquê, a bancada pergunta. Toda resposta da
máquina — pela serial ou por uma porta de agente — que diz
`DENY_REVOCATION` marca a máquina, e o fim dela — o corte de energia do
cenário (`Ligada::cortar_a_energia`), ou o `Drop` da `Ligada`, em
[`xtask/src/persistencia.rs`](../xtask/src/persistencia.rs) —, antes de
matar o emulador, pede o `system.info` pela serial e imprime o estado e o
motivo da persistência: `[persistencia]   uma resposta disse
DENY_REVOCATION; a persistencia da maquina: refused (<o motivo>)`. O
cenário da CI 439 corta a energia antes de soltar a máquina: perguntar só
no `Drop` seria perguntar a uma máquina morta — a primeira rodada daqui,
com a pergunta só no `Drop`, num cenário da persistência que também corta
a energia antes ("o journal recusado..."), imprimiu "a maquina nao
respondeu (... Broken pipe ...)". É pela serial porque ela não é
credenciada: com o journal recusado, o gate recusa toda credencial —
também o `system.info` pela porta do agente —, e a serial ainda lê. A
pergunta tem cinco segundos; a máquina que não responde, ou que já tinha
acabado, diz isso na mesma linha. O corte que a bancada do enlace faz no
meio do cenário (`Ligada::cortar`) não pergunta. Nos cenários que
provocam a recusa de propósito, a linha sai quando uma resposta deles diz
`DENY_REVOCATION` — nem todos recebem uma —, e só repete o que eles
conferem. A marca é uma só para a bancada, e as bancadas da persistência e
da atualização a esquecem no começo de cada cenário. O teste do hospedeiro
(`a_recusa_de_revogacao_pede_o_motivo`) confere que a resposta da CI 439
marca, que a recusa por permissão não marca, e que o motivo sai inteiro,
com as vírgulas dele; as mutações N230 e N231 estão em [`SDK.md`](SDK.md).

A bancada espera cada boot pelo andamento da máquina, e não por um prazo
do total: segue enquanto chega algo novo na serial humana, nos contadores
dos discos pelo QMP — bytes e operações de leitura, de escrita e de
descarga, de todos os discos — ou no canal; desiste quando nada muda por
dois minutos, e acaba no teto de cinco, andando ou não (`JANELA_SEM_ANDAR`
e `TETO_DO_BOOT`, em `xtask/src/persistencia.rs`). No boot seguinte a um
reinício, com o canal já aberto, os sinais só contam depois que o boot de
antes para de responder, e o canal não conta: o que chega nele é lido
pela pergunta que espera a resposta — no ARM, só os discos dizem que a
máquina anda, e o console do firmware desse boot não vai para a serial
do cenário. Era um prazo de
noventa segundos, e na CI 408 reprovou dois boots que andavam, num runner
sem CPU: um no iniciador, conferindo o kernel de 15,8 MB — que ele lê do
slot um mebibyte por vez, somando o resumo de cada pedaço antes de ler o
seguinte, e cada pedaço é uma leitura nova no disco; no prazo, o disco
tinha lido 16,4 MB e estava ocioso havia 0,28 s —, e outro no kernel,
antes de ligar os outros núcleos, com o disco ocioso havia 1,1 s. Uma
máquina parada, como o firmware da CI 413 — a serial muda e o disco
ocioso havia 253 segundos —, continua reprovando, em dois minutos. O
trecho mudo mais longo de um boot que anda é o do firmware antes do
console: medido aqui, com o firmware do Ubuntu 24.04 (edk2 2024.02; a CI,
no Ubuntu 26.04, usa o 2025.11), o OVMF escreve o primeiro byte na COM1
seis segundos depois de o emulador abrir o QMP, e o AAVMF, meio segundo
depois. No fim, a bancada diz o maior intervalo sem sinal novo que um boot
que atendeu teve, para a janela se refazer com o número da CI.

Um boot da bancada que não atende diz, além do fim da serial, o que o
emulador diz de si pelo QMP — se roda, onde está cada processador e se
parado num `hlt`, e quanto cada disco leu e escreveu, com há quanto tempo
está ocioso —; se o `swtpm` vive, e o fim do log dele; no x86, o fim do
log de depuração do firmware; e, sobre o disco hostil, o que o servidor
atendeu. O log do `swtpm` fica no nível 1, o dos erros: do nível 2 em
diante ele escreve cada comando e cada resposta do TPM inteiros, em
hexadecimal — medido com o 0.7.3 do Ubuntu 24.04: os bytes de um
`TPM2_GetRandom` saem nele; a CI usa o 0.10.1 —, e com eles o que o TPM
guarda para a máquina. O log de depuração do firmware é o `debugcon` da
porta 0x402, onde o EDK II escreve as mensagens de depuração. O OVMF da
CI, do Ubuntu 26.04, é uma compilação de release — `BUILD_TYPE ?=
RELEASE` no `debian/rules` do pacote, e o `DEBUG_ON_SERIAL_PORT`
comentado —, e o do Ubuntu 24.04, medido, não escreve nada nele, nem na
0xe9: com eles o log fica vazio, e o que o firmware diz sai no console,
na COM1, que já está no fim da serial; um firmware de depuração escreve
nele, e o boot que não atende mostra o fim. O ARM não tem `debugcon`: o
AAVMF escreve o console na PL011, que na bancada é o canal, e o que a
espera da partida e a da queda leem do canal antes de a máquina atender
vai para a serial do cenário. Na CI 359, o primeiro boot de uma rodada parou no iniciador,
lendo o kernel do slot, e a serial não dizia mais que isso: se o
processador esperava o disco, se o disco tinha um pedido pendurado, ou se
o emulador inteiro tinha parado. A falha não se reproduziu aqui (três
execuções inteiras do cenário, 24 boots); a próxima ocorrência diz qual
das três foi.

## O firmware parado da CI 436

Na CI 436 (`05e0383`), no job da atualização do x86, o cenário "a queda em
cada fronteira do desfazimento" reprovou num boot que não atendeu: nada
novo na serial, nos discos nem no canal por 120 segundos, e o último sinal
4 segundos depois da partida. O QMP disse `running`, o processador 0 em
`0x6c7e370`, com as interrupções ligadas e fora de um `hlt`, e os outros
três parados num `hlt` em `0x6c650d1`; os dois discos — o `ide0-hd0` e o
`disco0`, o mesmo arquivo — com 79 leituras e 152 KiB cada um, ociosos
havia 121 segundos; o `swtpm` vivo, com o log vazio; o `debugcon` vazio,
de um firmware de release. Na serial, só a abertura do console do
firmware: as limpezas de tela e as duas trocas de tamanho, 240×56 e
160×42 — os 146 bytes que um boot que anda escreve antes do `BdsDxe:
loading`.

**Que boot era.** Pelos horários do log, o primeiro boot do cenário, e não
o que segue uma queda planejada dele: cada máquina que a bancada liga
publica os programas antes (`comando_qemu` → `codigo::publicar`, as
linhas do cargo no log), e entre o fim do cenário de antes e a reprovação
houve uma só, às 05:25:53, com a reprovação 125 segundos depois — os 120 da
janela e os 4 do último sinal. Antes dele, a última máquina do cenário de
antes foi cortada (`SIGKILL` no QEMU e no `swtpm`), e o `zerar_o_estado`
zerou a partição de estado e o armazém, restaurou o slot A e o controle, e
recriou o diretório do TPM.

**O que a queda deixa, e o que o firmware lê.** Numa queda planejada, o
kernel com a feature `quedas` lê o plano no último setor da partição de
estado, avisa `{"queda":N}` no canal no ponto — numa linha só, depois de
esperar, até dez segundos, que outro núcleo termine a resposta que estiver
escrevendo na serial: os outros núcleos continuam, e um aviso escrito por
cima de uma resposta não se lê (a queda no meio da coleta da auditoria sob
carga, com a serial pedindo sem parar, o mostrou; ver *O aviso que esperava
meio segundo*, abaixo) —, e congela — ou, no ponto
antes da confirmação e com a bandeira 5 do plano, entra em pânico —; a
bancada lê o aviso e corta a energia — o `SIGKILL` no QEMU e no `swtpm` —,
apaga o plano e liga outra máquina: outro processo do QEMU, outro `swtpm`
sobre o mesmo diretório e o mesmo arquivo de disco. O firmware lê, no boot
seguinte:

- o código, só de leitura;
- as variáveis da UEFI, que são uma cópia nova do modelo a cada máquina que
  a bancada liga (`firmware_uefi`): nada passa de uma máquina para outra
  por elas — só os reinícios dentro de um mesmo processo, as tentativas da
  atualização e o `system.reboot`, as mantêm;
- o TPM, pelo TIS — o `TPM2_Startup`, os PCRs e o registro do boot medido
  —, com o NV como o `swtpm` o gravou por último; o volátil morre no corte;
- o disco, pelo IDE e — até a ordem de boot, abaixo — pelo virtio: a GPT,
  cada partição sondada pelos drivers de sistema de arquivos — a de estado
  e a do armazém também —, a FAT da ESP e o `BOOTX64.EFI`;
- o `fw_cfg`: a ordem de boot, a ACPI, o SMBIOS;
- os consoles: a COM1 e a COM2, que é o canal do agente — o aperto de mão
  da bancada escreve nela as linhas do `agent.ping` enquanto o firmware
  roda, e elas chegam ao `ConIn` dele como teclas, sem um `ESC` nem uma
  tecla de função, que levariam ao menu;
- e o gerador de números (`virtio-rng`), que o OVMF liga sempre, e a placa
  de rede, com a pilha de rede inteira do firmware por cima dela, que o
  `EfiBootManagerConnectAll` do BDS liga porque a máquina não diz uma ordem
  de boot ao firmware — até a CI 438: ver [A ordem de
  boot](#a-ordem-de-boot), abaixo.

O que um corte pode deixar num estado incomum para o firmware é só o disco
— o journal e o controle como o kernel os deixou — e o NV do TPM; as
variáveis, nunca. No boot que parou na CI 436, nem isso: o estado tinha
sido zerado e o TPM recriado antes dele.

**O aviso que esperava meio segundo.** Até 11/11/2026, a espera do aviso
pela serial era de meio segundo (desde o `5b44552`), e depois dele a trava
era solta à força. No aarch64, o canal é a PL011 emulada, e uma resposta
longa leva tempo para sair: um `audit.tail` de 128 registros — perto de
quinhentos bytes cada, uns 60 KB, o que a carga da queda no meio da coleta
pede depois de cada 40 `agent.ping` — leva de 0,31 a 0,34 s, na mediana,
com o atendimento; e o núcleo que cai, girando na espera com as
interrupções desligadas, deixa mais lento o que escreve: das 25 quedas das
rodadas com dez segundos, abaixo, 16 pegaram no meio uma resposta do
`audit.tail` — o aviso veio até 7 ms depois dela —, e 8 dessas respostas
passaram de meio segundo; a maior levou 1,09 s. Com o meio segundo esgotado
no meio de uma delas, o aviso saía embaralhado com ela — `{"quedf1a":011}`,
`lt":"al{"quedlow",a""cod:011e":"ALLO}` —, a bancada não o reconhecia, e a
carga esperava os 60 s em vão ("a carga ficou sem a resposta e sem o aviso
da queda"). Medido em rodadas locais seguidas do cenário — as do
diagnóstico e as da correção com cada linha da carga registrada com o
horário por um registro temporário da bancada, nunca commitado —: com o
meio segundo, o cenário reprovou em 5 de 7 rodadas com o kernel do B3 — uma
na bancada filtrada aos 11 cenários, 2 de 3 sozinho sem o registro e 2 de 3
com ele — e em 1 de 3 com o de antes dele, com o registro; nas três
reprovações registradas, o aviso saiu embaralhado — a espera, e não a cópia
da auditoria, era a causa —; com dez segundos, passou nas 5 de 5, com os 25
avisos inteiros. A espera só fica longa quando outro núcleo
escreve uma resposta; os dez segundos são o teto para quando a trava está
na mão do próprio processador que cai — no modo post-mortem — ou na de um
que parou com ela, e cabem nos 60 s com que a bancada espera o aviso.

**Onde estavam os processadores.** Com o firmware da CI — o `ovmf-generic`
2025.11-3ubuntu7.3, baixado do arquivo do Ubuntu — e a máquina da bancada,
o QEMU 8.2 daqui põe as imagens do DXE nos mesmos endereços que o 10.2 da
CI: os processadores estacionados param aqui também em `0x6c650d1`, que é
`CpuDxe+0xd0d1`, logo depois do `hlt` do `CpuSleep` (`hlt; ret`), com as
interrupções desligadas. E `0x6c7e370` é `Metronome+0x370`: o salto de
volta do laço que lê o relógio da ACPI (`pause; jmp`), dentro do
`gBS->Stall`. Os módulos que esperam com uma cópia própria desse laço —
o `Tcg2Dxe`, o `AtaAtapiPassThruDxe`, o `Ps2KeyboardDxe`, o `CpuDxe` e o
núcleo do DXE — teriam o processador neles: a espera pelo TPM ou pelo
disco IDE não estava ali. Os que esperam pelo `gBS->Stall` são outros: a
`VirtioLib` dos drivers virtio (o `VirtioFlush`, que espera o dispositivo
sem prazo), o `PciSioSerialDxe`, o `BdsDxe`, o `VirtioSerialDxe` e o iPXE
da placa de rede.

**Quando.** Aqui, com o firmware da CI, os dois discos chegam a 79 leituras
e 155 648 bytes aos 4,6 segundos — exatamente onde os da CI pararam —, e o
IDE lê os setores seguintes 0,26 segundo depois, antes do `BdsDxe:
loading`: o fim do `PlatformBootManagerAfterConsole` — a pilha de rede
ligada sobre a placa, as opções de boot gravadas nas variáveis, as medidas
do `Tcg2Dxe` — e o BDS antes de carregar a opção de boot.

**A causa, reproduzida.** O firmware da CI, subido sozinho até o `BdsDxe:
loading` na máquina da bancada, com os estímulos da espera da bancada — o
QMP a cada segundo, o aperto de mão na COM2 —, um TPM novo e uma cópia nova
das variáveis a cada boot: 300 boots sem parar nenhum, de 4,8 a 7,1
segundos até a opção de boot. Com a CPU disputada por quatro processos
ocupados, como num runner sem folga: o boot 27 parou como o da CI — o
processador 0 em `0x6c7e370`, os outros em `0x6c650d1`, os mesmos 146 bytes
na COM1 — e a memória e as pilhas ficaram guardadas. O diagnóstico novo,
sobre elas:

```
CPU#0 em 0x6c7e370: Metronome+0x370 (a imagem em 0x6c7e000, de 0xa00 bytes; o nome pelo arquivo do firmware); na pilha: Metronome+0x3cf, DxeCore+0x283, DxeCore+0x2ea, DxeCore+0x2ef, VirtioRngDxe+0x709, Ip4Dxe+0x94df, DxeCore+0x5a71, DxeCore+0x5bea
CPU#1, CPU#2 e CPU#3 em 0x6c650d1: CpuDxe+0xd0d1 (a imagem em 0x6c58000, de 0x16d80 bytes; o nome pelo arquivo do firmware); na pilha: CpuDxe+0x9e38
```

O `Stall` é o do `VirtioFlush` dentro do `GetRNG` do `VirtioRngDxe`
(`VirtioRngDxe+0x709`, o retorno da chamada ao `gBS->Stall` no laço que
compara o índice usado do anel com o esperado), e quem pediu os números foi
o `Ip4Dxe` (`Ip4Dxe+0x94df`): o `PseudoRandom` da pilha de rede — o
`LocateProtocol` do `EFI_RNG_PROTOCOL` e um `GetRNG` de 4 bytes por
algoritmo —, no `Start` do driver, chamado do `ConnectAll` do BDS. O anel
do gerador mostra o resto: o índice disponível e o usado valem 14 — o
dispositivo respondeu a tudo —, e o `GetRNG` de fora espera o 13 (o `r15`
dele). Um segundo `GetRNG` entrou durante a espera do primeiro — só o
`GetRNG` põe pedidos nesse anel, e no meio do `Stall` só roda a
notificação de um evento de temporizador, num TPL acima; quem chama o
gerador no firmware da CI são os drivers da pilha de rede —, usou o mesmo
descritor 0, e foi respondido; o laço do primeiro — `while
(*Ring->Used.Idx != NextAvailIdx)` — não acaba mais. É um defeito do EDK II: o
`VirtioRngGetRNG` sem proteção de TPL. O EDK II o corrigiu a partir do
`edk2-stable202602` — o `GetRNG` sobe ao `TPL_NOTIFY` em volta do pedido
—; o OVMF do Ubuntu 26.04, o da CI (2025.11-3ubuntu7.3), não tem a
correção, nem o 2024.02 daqui. A parada pede um temporizador da rede no
meio de um `GetRNG`, e o `GetRNG` espera a resposta do laço principal do
QEMU: com a CPU do hospedeiro disputada, a janela cresce. A CI 413 parou no
mesmo trecho do boot — depois do console, antes de carregar a opção de
boot, no boot que seguia um reinício pedido pelo kernel, em que o BDS liga
a pilha de rede de novo —; é provável que tenha sido o mesmo defeito.

Nem a bancada, nem o estado que uma queda deixa, nem o kernel entram nisso:
o firmware para antes do iniciador, sobre um estado zerado. A bancada
continua reprovando o boot que não atende — não há segunda tentativa, que
esconderia a falha. O que mudou, depois da segunda ocorrência, na CI 438,
foi a máquina: ela não dá mais o gatilho — ver [A ordem de
boot](#a-ordem-de-boot), abaixo.

**As rodadas aqui.** O firmware da CI sozinho: 300 boots sem a CPU
disputada, nenhum parado; 200 com ela, um parado — o boot 27, acima. O
cenário inteiro, com o firmware daqui (2024.02): três rodadas, 27 boots,
nenhum parado — e nele a parada não tem como acontecer: no OVMF 2024.02
do Ubuntu 24.04, só o `VirtioRngDxe` e o shell citam o `EFI_RNG_PROTOCOL`,
e a pilha de rede não o chama; no 2025.11 da CI, chamam o `Ip4Dxe`, o
`Ip6Dxe`, o `Udp4Dxe`, o `Udp6Dxe`, o `TcpDxe`, os dois DHCP, o DNS, o PXE,
o HTTP e o iSCSI. O QEMU e o `swtpm` daqui não são os da CI (8.2.2 e 0.7.3
aqui; 10.2.1 e 0.10.1 lá), e a parada saiu com o QEMU daqui: o defeito é do
firmware.

**O diagnóstico novo.** O boot que não atende diz agora em que módulo cada
processador está, e os valores da pilha dele que caem no código de uma
imagem ([`xtask/src/firmware.rs`](../xtask/src/firmware.rs); o que ele
imprime está no README, na serial da bancada). Conferido em máquinas
paradas de propósito pelo QMP — no meio do firmware daqui
(`AtaAtapiPassThruDxe`, lendo o disco, e o `CpuDxe` dos estacionados), no
iniciador (`iniciador.pdb`, pelo CodeView, com o `virtio-net.efidrv` do
iPXE na pilha), e no meio do firmware da CI, com os estacionados em
`CpuDxe+0xd0d1` —, e na memória da máquina que parou, acima. As mutações
N210–N220 estão em [`SDK.md`](SDK.md).

### A ordem de boot

**A segunda vez.** Na CI 438 (`9174cb8`), o mesmo job — a atualização do
x86 — reprovou do mesmo jeito, noutro cenário ("sem o TPM, ou com outro, a
tentativa nao se confirma e volta; com o TPM de volta, a velha desfaz pelo
journal"): o processador 0 em `0x6c7e370`, fora de um `hlt`, com as
interrupções ligadas; os outros três em `0x6c650d1`, num `hlt`; o `swtpm`
vivo; o último sinal 22 segundos depois da partida. O commit da CI 438 é
anterior ao diagnóstico novo, e a linha dos módulos não saiu; os endereços
dizem o lugar: com o mesmo firmware e a mesma máquina, as imagens do DXE
ficam nos mesmos lugares — o processador 0 no laço do `Stall`
(`Metronome+0x370`), e os estacionados no `CpuDxe`; quem chamou o
`Stall`, só a pilha diria, e o retrato é o da CI 436. O boot parado era o
seguinte a um reinício, como na CI 413: o kernel tinha subido sobre o
outro TPM, recusado o journal e reiniciado a máquina para o slot que o
controle diz — o `ide0-hd0` já tinha lido 16,8 MB, o kernel, pelo
iniciador —, e o firmware parou no mesmo processo do emulador.

**A máquina.** Desde então, toda máquina que o `xtask` liga pelo firmware
— as bancadas, a suíte do x86, as fumaças, a sonda do iniciador, a máquina
com o disco no NVMe e a do disco hostil, os pares — diz ao firmware por
onde ela boota: o disco do boot leva `bootindex=0`, e só ele
(`argumentos_dos_discos`, em [`xtask/src/main.rs`](../xtask/src/main.rs)).
No x86 com o disco no virtio, é o IDE, sobre o mesmo arquivo — declarado
agora por `-drive if=none` e `-device ide-hd`, no primeiro canal, como
unidade mestre, onde o `-drive` sem `if=` o punha, e com o mesmo nome,
`ide0-hd0` —; no x86 com o disco no NVMe, o NVMe; no ARM, o `disco0`, no
virtio-blk ou no NVMe. Sem firmware — o ARM pelo `-kernel` —, nenhum. E a
linha que o `comando_qemu` monta é conferida inteira antes de o emulador
existir (`conferir_o_disco_do_boot`): numa máquina que sobe pelo firmware,
um dispositivo só leva a ordem, com o valor 0, e é o disco do boot; sem
firmware, nenhum. Uma ordem a mais — numa placa de rede, para o PXE — ou a
menos não impediria a máquina de subir: o firmware bootaria de outro lugar,
ou voltaria ao `ConnectAll`, calado. A recusa diz o que achou. O que a
suíte e a sonda do iniciador acrescentam à linha depois dela — o NVMe dos
casos e a placa Intel — não leva ordem
(`os_dispositivos_da_suite_nao_levam_ordem_de_boot`). Mudar a máquina de
todas as bancadas e da suíte foi tratado como [B] (`CLAUDE.md`, 1.6): é
configuração de teste, que não muda o Gate, a Policy nem o que o Duke
garante.

Com um `bootindex`, o QEMU entrega ao firmware o arquivo `bootorder` pelo
`fw_cfg`, e o BDS do OVMF (`PlatformBdsConnectSequence`) e o do AAVMF (no
2025.11 da CI, a `PlatformBootManagerLibLight` do `ArmVirtQemu`) chamam o
`ConnectDevicesFromQemu`: ligam só os caminhos da ordem, e os filhos deles
— medido nos dois firmwares de cada arquitetura, o da CI e o daqui,
abaixo. O `EfiBootManagerConnectAll` fica para quando a ordem falta, ou
quando nenhum caminho dela se traduz. O resto continua como era: as
pontes PCI, que dão endereço a todo dispositivo; os consoles — a COM1, a
COM2, a tela, o console virtio, o teclado —; e o gerador de números, que
os dois ligam sempre. A placa de rede fica sem driver do firmware, e a
pilha de rede não sobe — e no OVMF da CI, fora dela, só o `VirtioRngDxe`
e o `RngDxe`, que produzem o `EFI_RNG_PROTOCOL`, e o shell, que não roda,
citam o protocolo. O kernel recebe a placa como o emulador a criou — como
já a recebia no ARM pelo `-kernel`, sem firmware nenhum —, e, no x86, o
disco virtio sem o firmware ter lido nada dele. O iniciador acha o disco
de onde veio pelo caminho da própria imagem (`iniciador/src/slots.rs`),
que é o que o firmware ligou. E, no x86, o CD vazio que o QEMU acrescenta
à máquina `pc` (`ide1-cd0`) sai: ele só entra quando nenhum disco é
declarado por `-device ide-hd`.

**A prova.** No firmware sozinho, parando a máquina no `BdsDxe: loading`,
com um disco virtio a mais, sem ordem, que só o `ConnectAll` lê (a placa
"intocada" é a de estado zerado no `x-query-virtio-status`: nenhum driver
a iniciou), dois boots em cada linha, com os mesmos números nos dois:

| Firmware | Sem a ordem | Com a ordem |
|---|---|---|
| OVMF da CI (2025.11), o disco no virtio | a placa de rede com `DRIVER_OK`; o `disco0` com 79 leituras e o disco a mais com 10; a opção de boot aos 4,1–4,2 s | a placa intocada; o `disco0` e o disco a mais sem nenhuma leitura; a opção de boot aos 3,2–3,3 s |
| OVMF daqui (2024.02), o disco no virtio | o mesmo; 4,4–4,6 s | o mesmo; 3,5–3,7 s |
| OVMF da CI, o disco no NVMe | a placa com `DRIVER_OK`; o disco a mais com 10 leituras; 2,8 s | a placa intocada; o disco a mais sem leitura; 2,3–2,5 s |
| AAVMF da CI (2025.11), o `disco0` no virtio-blk e no NVMe | a placa com `DRIVER_OK`; o disco a mais com 10 leituras; 6,1–6,3 s | a placa intocada; o disco a mais sem leitura; 5,9–6,1 s |
| AAVMF daqui (2024.02), o `disco0` no virtio-blk | o mesmo; 6,0 s | o mesmo; 5,8 s |

E o estresse que pegou a parada da CI 436 — o firmware da CI até a opção
de boot, com a CPU disputada por quatro processos ocupados, os estímulos
da espera da bancada, um TPM novo e uma cópia nova das variáveis a cada
boot —, com a linha nova: 400 boots, nenhum parado, e em todos, parada a
máquina no `BdsDxe: loading`, a placa de rede intocada e o `disco0` sem
leitura; a opção de boot aos 7,0 segundos em média, de 5,3 a 8,7 — sem a
ordem, eram 8,4, até 10,6, e um parado em duzentos. A contagem sozinha não
provaria: com uma parada em duzentos, quatrocentos boots sem nenhuma
aconteceriam cerca de uma vez em sete. O que prova é a placa intocada em
todos: sem driver nela, a pilha de rede não sobe, e nada chama o gerador
de dentro de um temporizador.

E as rodadas inteiras, com a máquina nova, uma de cada vez, todas
passando: a sonda do iniciador do x86 — o relatório inteiro: o controle na
cópia 0, sequência 1, o slot A lido e conferido pelo protocolo de bloco do
disco do boot, o mapa e a tela; o kernel assumindo a máquina; os quatro
kernels estragados recusados —; a fumaça do teclado USB; a suíte do x86
inteira, 910 de 910; o par de duas máquinas do x86, cada uma com a ordem
no IDE do próprio disco; a bancada da atualização do x86 inteira, os
dezoito cenários, em duas rodadas — os doze primeiros e os seis de queda;
a da persistência do x86 em quatorze cenários, escolhidos pelo que mudam
no boot — o disco do sistema no NVMe; o disco hostil por trás dele, no
cache que se perde, no erro de mídia e no disco que para de responder; a
placa Intel como a única; o reinício e o desligamento pelo comando; a
máquina de 1 GiB; o TPM pela CRB, e sem TPM; a imagem de produção; os
dois boots sobre o mesmo TPM; a partição de estado; e a queda em cada
fronteira de uma operação —; e, no ARM, a sonda do iniciador com a suíte
inteira pelo AAVMF, 908 de 908, e a bancada da atualização em quatro
cenários — o primeiro boot pelo firmware, a versão nova tentada e
confirmada, o cenário da CI 438 (sem o TPM, ou com outro) e o disco que
falha no slot inativo, com o firmware bootando do NVMe sobre o disco
hostil. Nada no kernel mudou, nem no iniciador.

As mutações N221–N228 estão em [`SDK.md`](SDK.md).

## A cópia da auditoria para o journal: a trava do gate

A trava da auditoria é a do gate: todo pedido auditado a toma, com as
interrupções mascaradas, para anexar o registro dele ao anel. O coletor
— e toda gravação que leva a auditoria pendente — montava as entradas do
journal com ela na mão: para cada registro, a codificação, a entrada e o
campo do conteúdo — quatro ou cinco alocações, e outras tantas
devoluções —, mais o vetor do conteúdo crescendo e o dos pendentes,
juntado do anel inteiro. O alocador do kernel tem uma trava só, disputada
pelos núcleos — o executor aloca a cada pedido —, e percorre a lista
livre a cada chamada. Medido em 8/11/2026, na investigação de
`nativo::atender_pendentes`: um lote de 16 KiB segurava a trava de 20 a
64 ms em depuração, e o gate esperava por ela de 21 a 51 ms; em
`release`, sob carga, de 16,7 a 28,4 ms, com o gate esperando até
12,8 ms. O tique e os dispositivos do núcleo do coletor ficavam parados
o mesmo tempo.

### A cópia

Com a trava na mão, agora, só se **copia**
(`persistencia::auditoria_que_cabe`): a lacuna, se o anel perdeu
registros depois da gravada, e os registros seguintes que cabem no
registro do journal — cada um codificado
(`politica::auditoria::codificar_em`) para dentro de um lugar reservado
antes de a trava ser tomada, com a sequência e o elo dele. Nenhum pedido
ao alocador lá dentro. Com a trava solta, as entradas são montadas pelas
mesmas funções de sempre, e o registro é gravado como antes.

Depois, com o anel de `Arc` dos leitores, a cópia passou a levar com a
trava só os ponteiros, e a compactação, a copiar numa tomada só — ver *A
cópia e a compactação por ponteiros: a codificação fora da trava*,
abaixo. O que segue descreve a cópia que codificava com a trava.

- **O formato não muda.** A codificação é uma só: `codificar` é
  `codificar_em` num vetor do tamanho certo, e as entradas são as de
  sempre. O tamanho que a cópia reserva (`tamanho_codificado`) é
  conferido contra a codificação no hospedeiro.
- **A fotografia.** A lacuna, os registros e os elos saem da mesma tomada
  da trava, e os registros são os seguidos à gravada — ou à lacuna. O que
  é anexado depois da cópia tem sequência maior que a do último copiado e
  vai na gravação seguinte; o que o anel descarta depois dela já está
  copiado, e vai assim mesmo; e, se ele descartar também o que vinha
  depois dos copiados, a gravação seguinte o diz numa lacuna, a partir do
  último gravado — como sempre disse.
- **Um escritor só.** Só quem tem a ordem das gravações copia e grava, e
  só ela anda a gravada, depois de o registro estar escrito e
  descarregado: entre a cópia e a gravação, ninguém copia a mesma faixa,
  e a gravada não anda. Na suíte, a cópia sem a ordem é um pânico.
- **A queda.** A gravada não vai ao disco: o boot a refaz do journal. Uma
  queda em qualquer ponto da coleta — com a cópia feita, no meio da
  escrita, depois da descarga e antes de a gravada andar — deixa o
  journal com o registro inteiro ou sem ele, e o boot continua a cadeia
  do último que está lá. Entre a cópia e a montagem nada vai ao disco: a
  queda ali é a de antes da escrita.
- **As duas contas.** A tomada decide o que cabe pelo tamanho que cada
  entrada vai ter (`ENVELOPE_DO_EVENTO` e o tamanho codificado, e
  `ENTRADA_DA_LACUNA`); a montagem, pelo tamanho que ela tem. Iguais, a
  montagem leva tudo o que se copiou e nada mais coube; divergindo, o
  journal sairia certo assim mesmo — a gravada segue o último montado —,
  só com registros copiados à toa com a trava do gate na mão, ou lotes
  menores, e nenhum caso o veria. Na suíte, toda gravação confere que a
  montagem ocupou exatamente o que a tomada contou
  (`coleta_de_teste::montada`), e a diferença é um pânico.
- **A compactação** copia o anel do mesmo jeito: a primeira tomada só
  mede quantos registros são e quantos pedaços de 16 KiB a cópia ocupa;
  os pedaços são reservados fora; a segunda copia. Entre as duas, o anel
  só perde registros desses, pela ponta — os que entram têm sequência
  maior que a gravada, e a gravada não anda, que a ordem das gravações é
  da compactação (na suíte, a compactação sem ela é um pânico) —, e a
  cópia cabe no que se mediu. A marca da base sai da tomada que copia: do
  primeiro copiado, e não do primeiro que a medida contou.
- **Os pedidos ao heap.** Na cópia do coletor, o pedaço é do tamanho do
  orçamento — até 16 KiB —, e as anotações dos copiados — a sequência, o
  elo e onde cada um acaba, 56 bytes por registro — são reservadas para
  231 registros, mais do que um lote de 16 KiB leva: uns 13 KiB. Na
  compactação, cada pedaço da cópia tem 16 KiB, mas as anotações são um
  pedido só, do tamanho do anel: até 56 KiB, com ele cheio de 1024. É
  menos que os 64 KiB que uma parte da base já pede ao montar, e perto dos
  48 KiB que o vetor das entradas da auditoria da base pedia antes, de uma
  vez, ao dobrar.

### O que continua com a trava

- O próprio anexar: o elo, um BLAKE2s, e, com o anel cheio, a devolução
  do registro que sai pela ponta — cinco devoluções ao alocador, com a
  trava na mão. É de cada pedido auditado, e não do coletor.
- O `audit.tail`, que copia até 128 registros para responder — até cinco
  alocações por registro, com a trava na mão —, e o `audit.verify`, que
  refaz os elos do anel inteiro com ela.

Nenhum dos três é a codificação pendente para o journal; ficam
registrados, para uma medida e uma decisão à parte. A medida e a decisão
estão em *Os leitores e o anexar: a trava do gate sem o alocador*,
abaixo: a devolução do que sai pela ponta, a cópia dos registros do
`audit.tail` — com a trava, só os ponteiros — e a conta do
`audit.verify`, fora a sem lugar para a fotografia e a do post-mortem,
saíram da trava; o elo continua nela.

### Os testes

| Onde | O que confere |
|---|---|
| hospedeiro (`politica`): *o tamanho codificado é o da codificação*, *codificar_em acrescenta o mesmo sem alocar*, *antes e depois pela posição são os do filtro* | a conta do tamanho igual à da codificação, com o corte do texto acima do teto; a codificação acrescentada igual byte a byte, sem trocar de memória com o lugar reservado; os guardados antes e depois de uma sequência, achados pela posição, iguais aos do filtro — e a lacuna, a de sempre, e nenhuma depois de `u64::MAX`, sem dar a volta |
| suíte: os casos `coleta:` | antes, o controle positivo das contas: um pedido ao alocador e uma montagem feitos de propósito com a trava na mão são contados; a cópia sem nenhum pedido ao alocador com a trava na mão — pela conta do próprio alocador — e nenhuma entrada montada com ela; cada registro copiado com a trava montado, e, em toda gravação da suíte, a montagem com o tamanho que a tomada contou; o auditado logo depois da cópia, no ponto exato, que vai na gravação seguinte; o anel que transborda no meio da coleta, com o copiado inteiro e a lacuna do resto; a gravação que falha, sem andar a gravada; produtores em vários núcleos e três coletores, sem perder, repetir ou desordenar, e o boot seguinte com a mesma cadeia; a compactação, com inteiro o que o anel tinha até a gravada na tomada da cópia, medido nela; o anel que perde registros entre as duas tomadas da compactação, por um gancho da suíte (hoje, *o anel que perde registros antes da tomada*: ver *A cópia e a compactação por ponteiros*, abaixo) — a base é a marca até o de antes do primeiro copiado e os copiados até a gravada, lida do disco, e o boot seguinte a adota; e o registro que chega ao teto: com eventos de um tamanho, medido, em que o seguinte ao último que cabe caberia sem os dois bytes do tamanho do campo, e não com eles, nenhum registro passa do teto, e ao menos um fica cheio, com um evento a menos que o teto mais um byte comporta |
| hospedeiro (`xtask`): *o anel do corte que confere*, *o visto antes do anel que não deu a volta* | os vistos de antes do começo do anel do boot novo só deixam de contar se ele deu a volta — tem o que o anel guarda, 1024; com um a menos, reprovam |
| bancada de persistência: *a queda no meio da coleta da auditoria sob carga* | a serial pedindo sem parar, e a energia cai em cada fronteira do décimo registro só de auditoria do boot; no boot seguinte, nada do que se viu gravado sumiu ou mudou — e nenhum ficou de fora do anel sem ele ter dado a volta —, o anel sem buraco nem repetição, a cadeia se verifica, e o registro do corte, se estava no disco, trouxe o que levava (uma conferência de sanidade: a exata é a do cenário *a queda em cada fronteira de um registro só de auditoria*); mais um boot confere de novo |

### A medida, antes e depois

A bancada `cargo xtask disponibilidade`, com a carga
`DUKE_CARGA=0,g2,1,2,3,2:2,0` e 3 vCPUs (um núcleo do hospedeiro livre), e
uma medida temporária, nunca commitada: o tempo de cada tomada da trava da
auditoria — a do coletor contada em volta da tomada inteira, com a espera
pela trava e a retenção; o tempo mascarado e a espera do gate, **dentro**
de `sem_interrupcoes`, do primeiro ao último passo com as interrupções
mascaradas. Os maiores da trava do coletor batem com os do tempo
mascarado, contados por dentro: não são a preempção de um tique em volta
da tomada. O código de antes é o `774522e` nos arquivos deste trabalho; o
de depois, o `5b44552` — as correções do adversário que vieram depois
dele mudam, no kernel e na `politica`, só a suíte, os comentários e um
`saturating_add` que dá o mesmo valor em toda sequência alcançável. Em
9/11/2026, o maior valor de cada
cenário da carga — sem carga, girando, um, dois e três processos pedindo, e
dois titulares —, em microssegundos:

| | a trava do coletor | as interrupções mascaradas, de quem for | o gate esperando a trava | perdidos |
|---|---|---|---|---|
| x86_64, `release` | 4 990–16 745 → 155–998 | 4 971–16 732 → 1 606–7 906 | 42–12 419 → 86–2 853 | 0 |
| aarch64, `release` | 2 749–17 249 → 194–955 | 2 731–17 170 → 1 688–8 484 | 699–14 318 → 403–1 551 | 0 |
| x86_64, depuração | 42 371–63 739 → 1 536–9 443 | 41 528–63 656 → 5 710–14 183 | 38 545–59 122 → 2 865–9 821 | 0 |
| aarch64, depuração | 38 876–103 319 → 1 382–8 515 | 38 770–101 425 → 5 588–13 857 | 9 386–84 057 → 2 843–12 710 | 0 |

Depois, quem mais segurava a trava era o `audit.tail` (ver *O que
continua com a trava*; o que mudou está em *Os leitores e o anexar: a
trava do gate sem o alocador*, abaixo) — na bancada, o do NSF, que lê a
auditoria nova de 64 em 64 registros a cada volta (`seguranca::passo`):
até 7,9 ms no x86_64 e 8,5 ms no aarch64 em `release`, e até 14,2 ms em
depuração. Em 25 dos 28 cenários das quatro configurações, o maior tempo
mascarado era o de uma chamada dele. Os registros anexados e gravados por
segundo acompanham a carga, antes e depois, e nenhum se perdeu.

O canal do agente sob carga melhora onde a trava era o que o segurava: em
depuração, no x86_64, o p99 da serial com três processos pedindo foi de
1 773 a 948 ms, e com dois titulares, de 2 046 a 844 ms; no aarch64, de
808 a 417 ms com dois titulares. Em `release`, a vez longa da tarefa
`programas` — o Trabalho A — é o que domina o canal sob carga, e a
diferença do B some no meio dela.

Os pedidos atendidos por segundo não mudaram num sentido que se repita:
+2% a +9% no aarch64 em `release`; −4% a +22% no aarch64 em depuração;
no x86_64 em `release`, −6% a −13% num par de rodadas e −4% a +8% noutro,
com o mesmo código de antes e de depois; e −2% a −14% no x86_64 em
depuração, onde a tarefa `programas` passou a ocupar menos do executor — o
canal do agente, sem a trava na frente, anda duas vezes mais: 3,9 → 7,9
avanços por segundo da serial com três processos pedindo.

Duas observações da medida:

- **Uma rodada de antes descartada.** Uma rodada do x86_64 em `release`
  com o código de antes deu a trava do coletor em 110 a 200 ms do segundo
  cenário em diante — também no último, sem carga (144 ms) —, e nos
  cenários com pedidos os pedidos por segundo caíram de 2,4 a 4,4 vezes
  (1 233 contra 3 475 com um processo pedindo), e o canal também; o
  primeiro cenário, sem carga, foi normal, e os dois filhos que só giravam
  fizeram as mesmas voltas (32 contra 33 olhadas no relógio por segundo).
  A causa não ficou provada: o hospedeiro tirando CPU de parte da máquina
  virtual, ou o heap daquele boot fragmentado, que só o código de antes
  sentiria tanto, com o alocador chamado dentro da trava. Repetida em
  seguida, com a lista livre do heap na medida — de 347 a 1 026 blocos, e
  o maior livre sempre acima de 6 MiB, sem fragmentação —, deu 5 a 17 ms,
  perto da primeira medida de antes (2,6 a 28 ms) e da investigação (16,7
  a 28,4 ms). A tabela usa a repetição.
- **O número da mensagem do `5b44552`.** "O tempo com as interrupções
  mascaradas chegou a 268 ms" saiu da medida de antes, que contava o tempo
  por fora de `sem_interrupcoes`: a preempção de um tique logo antes de
  mascarar, ou logo depois de desmascarar, entrava na conta. Contado por
  dentro, o maior tempo mascarado de antes foi de 101 ms (aarch64, depuração)
  e de 64 ms no x86_64 em depuração.

### As mutações

Em 9/11/2026, uma de cada vez, cada uma desfeita antes da seguinte,
contra o código do `1a17547`: 42 — 26 no kernel, pela suíte filtrada a
`coleta:`, `auditoria`, `persistencia:` e `compactacao` no x86_64 em
depuração: 25 no `persistencia.rs` (a cópia, a montagem, as duas contas,
a compactação e a ordem das gravações) e uma no `autorizacao.rs` (a conta
da suíte dos pedidos ao alocador com a trava na mão); 7 na `politica` e 8
na bancada, pelos testes do hospedeiro; e uma na carga da bancada — o
visto que o `audit.tail` diz não durável, anotado como gravado —, pela
própria bancada de persistência no QEMU (*a queda no meio da coleta da
auditoria sob carga*). Reprovaram 37 na primeira rodada, sete
delas num pânico da própria suíte: a cópia sem a ordem das gravações, a
compactação sem ela, e a montagem que não ocupa o que a tomada contou
(`coleta_de_teste::montada`). As cinco que passaram:

- **a cópia sem o `assert!` da ordem**: equivalente. Todo caminho que
  copia já tem a ordem das gravações; o `assert!` é a rede da suíte para
  um caminho novo que não a tenha.
- **a montagem sem a sua conta do que cabe**: equivalente enquanto a
  tomada decidir pela mesma conta — a montagem nunca recebe o que não
  cabe. A exceção é a entrada da lacuna que não cabe junto — menos de 60
  bytes livres no registro —: com a decisão ainda por gravar, o registro
  montado é descartado (`a.ate < exigir`), ou as duas versões dão o mesmo
  erro; com a decisão já gravada antes, a mutação poria a lacuna além do
  maior conteúdo, e a gravação falharia, onde o código grava o registro e
  deixa a lacuna para o seguinte. Nenhum caso monta um registro de
  operação tão perto do teto; na suíte, `coleta_de_teste::montada` o
  reprovaria.
- **`codificar` sem a capacidade reservada**: equivalente; a capacidade
  não aparece nos bytes.
- **a bancada que confere o `id` antes do aviso da queda**: equivalente
  nos casos do teste. Só uma linha misturada teria as duas coisas — o
  aviso escrito por cima de uma resposta, depois dos dez segundos de
  espera (ver *O que a queda deixa, e o que o firmware lê*).
- **a conta do que cabe sem os dois bytes do tamanho de cada campo**: um
  teste que faltava — nenhum caso chegava ao teto pela fronteira desses
  dois bytes. O caso *o registro que chega ao teto da auditoria*
  (`d443d1d`) mede o tamanho de um evento e escolhe o detalhe com que o
  evento seguinte ao último que cabe caberia sem os dois bytes, e não com
  eles; contra ele, a mutação reprovou ("um registro levou mais auditoria
  que o teto").

Na última rodada de cada uma, 38 das 42 reprovaram; as quatro que passam
são as equivalentes, explicadas acima.

## Os leitores e o anexar: a trava do gate sem o alocador

Depois da cópia para o journal, três caminhos ainda seguravam a trava da
auditoria — a do gate, tomada com as interrupções mascaradas — além da
conta do elo (ver *O que continua com a trava*, na seção da cópia para o
journal, acima):

- o `audit.tail`: com `after`, passava pela janela inteira — até 1024
  registros — atrás do primeiro depois dele, e **clonava** até 128
  registros, cinco textos cada, com a trava na mão: até 640 pedidos ao
  alocador só nos textos, fora os do vetor que crescia — e o alocador tem
  uma trava só e percorre a lista livre a cada pedido. O NSF faz até oito
  destas leituras por volta, de 64 registros cada (`seguranca::passo`);
- o `audit.verify`: refazia o elo — um BLAKE2s — de cada registro do anel,
  até 1024, com a trava na mão;
- o anexar, com o anel cheio: devolvia ao alocador, com a trava na mão, o
  registro que saía pela ponta — os textos dele.

E um quarto, achado no inventário dos que tomam a trava: o `audit.declare`
(`autorizacao::decisao_de_quem_pede`) clonava com ela o evento da decisão
que a declaração cita.

Medido em 10/11/2026 com o código de antes (`33dabef`), na bancada de
disponibilidade — com e sem carga, e com o fio de leitores da medida, que
pede `audit.tail` de 128 a partir de antes da janela, mais pesado que o de
64 do NSF medido na cópia —, em `release`: o `audit.tail` segurou a trava
até 22 ms no x86_64 e 42 ms no aarch64; o `audit.verify`, até 160 ms no
x86_64; e o gate esperou por ela até 15 ms no x86_64 e 35 ms no aarch64 —
em depuração, até 123 ms no x86_64 (ver *A medida, antes e depois*,
abaixo).

### O anel compartilha os registros

O anel guarda cada registro num `Arc`, e um registro nunca muda depois de
entrar (ver *O anel e a trava de quem o guarda*, em
`politica/src/auditoria.rs`). O formato do registro, a codificação, o
elo, a ordem, a âncora, a lacuna, a capacidade e o journal são os de
antes: o que muda é só onde a memória é pedida e devolvida.

- **Os relatórios e a declaração** copiam, com a trava, só ponteiros — o
  `audit.tail` e o `audit.verify`, para um vetor reservado antes, sem
  pedir memória; a declaração, o do registro que cita; o `audit.head` só
  lê a cabeça, a âncora e as contas — e leem os registros depois de
  soltá-la. Um registro que sai do anel no meio continua inteiro
  para quem o segura; o anel não sabe disso: ele sai na hora dele, a
  âncora é o elo dele, a lacuna é a de sempre.
- **O gate**, ao anexar, monta o registro e pede a memória dele antes da
  trava (`Preparado`); com ela, `anexar_preparado` só dá a sequência, o
  tempo que não volta, o anterior e o elo, e devolve o registro que saiu
  pela ponta, que o gate solta depois de soltar a trava — e depois de
  guardar o momento do registro novo e anunciá-lo. O lugar dos ponteiros
  do anel cheio é reservado na criação da cadeia: o anel não cresce — nem
  pede memória — com a trava na mão, nem no primeiro anel do boot.

### Cada caminho

- **`audit.tail`**: os ponteiros dos registros depois de `after` —
  achados pela posição, sem passar pela janela, como a cópia do journal
  já fazia (as sequências do anel são seguidas) — ou dos últimos `count`;
  o JSON, fora. A resposta é a mesma, campo a campo: os mesmos registros,
  na mesma ordem, o mesmo teto de 128, o mesmo `durable_seq`.
- **`audit.verify`**: a fotografia — a âncora e os ponteiros de todos os
  guardados, na mesma tomada; a conta, fora. É a conta de
  `Cadeia::verificar` — a função `verificar`, da mesma âncora, que a conta
  com a trava também usa —, sobre os mesmos registros: o mesmo `ok`, a
  mesma cabeça, o mesmo `checked`, o mesmo `failed_at` — um registro
  adulterado na memória do anel é acusado no mesmo lugar. Os anexados
  durante a conta ficam para o próximo `audit.verify`, como antes ficavam
  os anexados depois de soltar a trava. O lugar da fotografia é o do anel
  cheio — um ponteiro por registro, 8 KiB —, reservado antes da trava. Sem
  ele — o heap sem um bloco desse tamanho, ou um anel maior que o lugar,
  que faria o vetor crescer com a trava —, e no post-mortem, a conta é
  feita com a trava na mão, como antes: a resposta é a mesma, e a conta
  não pede memória. O pedido ainda pede, também no post-mortem: o
  registro que o gate anexa e o texto da cabeça na resposta — sem memória
  para eles, o pedido entra em pânico, e o post-mortem acaba. A fumaça
  confere o desvio do post-mortem no kernel de produção (ver *O
  `audit.verify` no post-mortem de verdade*, abaixo). As duas tomadas
  ficam no próprio handler: a cadeia só é lida por quem a guarda — em `autorizacao`, só nos itens que
  a declaram, a leem de novo com a política, a anexam, a emprestam, a
  adotam no boot e a destravam na falha fatal, e no leitor da declaração
  ancorada, que só o `audit.declare` chama —, pela persistência — na cópia
  para o journal e na compactação —, pela suíte e pelos relatórios —
  `audit_tail`, `audit_head` e `audit_verify`. Confere-o `cargo xtask
  invariantes`, que vê o nome `com_auditoria` — e, em `autorizacao`, a
  trava — em qualquer forma (a chamada, o turbofish, um `use` com outro
  nome, um ponteiro), fora dos comentários e dos textos, e o corpo de cada
  item do cabeçalho ao fim dele, sem nada que se chame de fora dele.
- **O anexar**: o registro preparado fora; o que sai pela ponta, solto
  fora, depois do anúncio — e devolvido ao alocador por quem o segura por
  último: o gate, ou um leitor que ainda tem o `Arc` dele.
- **`audit.declare`**: o ponteiro do registro da decisão, com a trava; a
  conferência, fora. A âncora fora da janela é recusada como antes.
- **O boot e a política**: `carregar` monta a cadeia nova fora da trava
  — e, se já havia uma, solta a nova fora dela também —, e
  `adotar_auditoria` solta fora dela a cadeia que o boot fez antes de ler
  o journal — e, desde o B4, também o que a continuação solta (ver *A
  reconstrução da auditoria no boot (B4)*, abaixo).

### O que continua com a trava

- **O elo do anexar.** O elo de um registro é o BLAKE2s do elo do
  anterior com ele: o anterior só existe quando o registro de antes
  entrou, e a conta é sequencial por construção. Tirá-la da trava pediria
  um protocolo otimista — calcular com a cabeça lida, conferir com a
  trava e repetir se outro anexou antes —, que sob disputa não tem teto
  de tentativas (a latência do gate deixaria de ter limite) e mudaria o
  protocolo de anexação; ou outra construção da cadeia, que muda o
  formato. Nenhuma das duas é uma escolha interna: é a decisão [C] C1,
  que o dono do projeto fechou em 11/11/2026 — o elo fica com a trava,
  sem protocolo otimista, sem cálculo em lotes, sem árvore de Merkle e
  sem nada equivalente. A C1 só volta a ser considerada se uma medida
  futura mostrar o cálculo do elo como gargalo relevante. O elo é o piso
  da retenção do anexar — de 64 a 128 µs no p99, em `release`, na medida
  abaixo.
- **A cópia para o journal e a compactação** (*A cópia*, acima)
  continuavam a codificar com a trava: com os ponteiros, elas também
  poderiam copiar só ponteiros e codificar fora — uma escolha interna,
  fora do escopo destes caminhos, feita depois: ver *A cópia e a
  compactação por ponteiros: a codificação fora da trava*, abaixo.
- **O `audit.verify` sem lugar para a fotografia**, com um anel maior que
  o lugar, e no post-mortem: a conta inteira com a trava, como antes.
- **O boot**: `adotar_auditoria` continua com a trava, uma vez, a cadeia
  do journal com o que o boot registrou antes dela. Até o B4, pela
  `continuar_com`, que pedia e devolvia memória ali mesmo; desde ele, só
  a conta de cada registro — a sequência, o tempo, o anterior e o elo —,
  sem pedir nem devolver memória (ver *A reconstrução da auditoria no
  boot (B4)*, abaixo).

### O que custa

- **Um pedido e uma devolução a mais por registro**: o bloco do `Arc`,
  fora da trava. Antes, o registro morava dentro do vetor do anel.
- **A disputa pela trava do alocador**: os pedidos e as devoluções que a
  trava da auditoria punha em fila passam a disputar a do alocador direto.
  Ver a medida, abaixo.
- **A memória que um leitor segura**: o registro que sai do anel enquanto
  uma fotografia ou uma cauda o segura só é devolvido quando o leitor o
  solta — no máximo um anel por `audit.verify` em curso, limitado pelos
  fios que o atendem.
- **O tempo de quem lê não cai como a retenção**: o trabalho é o mesmo,
  fora da trava, e quem lê pode ser preemptado no meio dele sem segurar
  ninguém — no x86_64 em depuração e, em parte das leituras, no aarch64
  em `release`, o `audit.tail` ficou mais lento (ver a medida, abaixo).

### Os testes

| Onde | O que confere |
|---|---|
| hospedeiro (`politica`): *o preparado e o anexado*, *os compartilhados são os do anel*, *a fotografia confere como o anel*, *segurar um registro não muda o anel*, *o anel não cresce ao anexar*, *o anel de um registro confere* | o registro preparado e anexado é o que `anexar` daria — a mesma sequência, o mesmo tempo, o mesmo anterior, o mesmo elo —, e o `Arc` dele é o que entra no anel, sem cópia; o que sai pela ponta volta a quem anexou, o mais velho, só com a referência de quem o recebeu, e a âncora é o elo dele; os ponteiros são os registros do anel, os mesmos objetos, em toda posição de `after` — antes do primeiro guardado, no meio, no último, depois dele, no fim dos números, sem nenhum guardado, depois de o anel dar a volta e de uma lacuna reposta —; a fotografia refeita fora acusa o mesmo registro que `Cadeia::verificar`, com cada parte de um registro do meio estragada na memória do anel, e a tirada antes do estrago continua conferindo; segurar um registro não muda o anel; o anel não cresce ao anexar, com as capacidades 1, 4 e 100; e o anel de um registro confere a cada anexar |
| suíte: os nove casos `trava:` da auditoria (`kernel/src/testes/trava_da_auditoria.rs`) | o `audit.tail` pelo gate com o anel cheio, em cada `after` — zero, antes do primeiro guardado, o que a própria leitura empurrou para fora, a fronteira, o meio, o fim, depois dele, `u64::MAX` — e cada `count` — 0, 1, 128, 129, `u64::MAX`, ausente —: os registros do contrato, iguais aos do anel, com o elo refeito, o anterior encadeado e o `durable` da gravada; `audit.head` e `audit.verify` da mesma hora, e o anel no limite — 1023, 1024 e 1025 registros —, em que `anexar` e `anexar_preparado` fazem a mesma cadeia, e a fotografia que acusa o adulterado; a resposta do `audit.verify` em cada ramo, e a mesma pela conta com a trava — sem memória para a fotografia (o alocador recusa de verdade uma reserva maior que o heap), com um lugar menor que o anel e no post-mortem visto só por ele —, sem pedir nem devolver memória com ela; com memória, a conta é a da fotografia — pela conta de cada caminho, só da suíte (`agent::commands::verificacao_de_teste`); a cadeia que não confere, de ponta a ponta, nos quatro caminhos: com a âncora trocada só para `audit.verify`, a conta para no primeiro guardado, e a resposta diz `ok:false` e o número dele, e nada mais, sem que o anel mude; com a trava na mão, nada pedido nem devolvido ao alocador — o anexar ao anel cheio, `audit.head`, `audit.tail` com e sem `after`, `audit.verify`, a declaração ancorada e a política lida de novo com a cadeia de pé —, pela conta do próprio alocador, com os controles: um pedido e uma devolução feitos de propósito com a trava são contados; os de fora dela, os de outro fio e os de depois da vigia, não; a âncora de uma declaração fora da janela; o registro que sai pela ponta — a âncora no elo dele, quem anexou o soltou, e o `Arc` guardado não muda o anel —; produtores em vários núcleos com um leitor que acompanha a cadeia como o NSF — sem repetir, o salto só onde o anel descartou — e outro que verifica, conferidos contra o journal: cada registro uma vez, na ordem, os de cada produtor na ordem dele; o anel dando a volta três vezes sob `audit.verify` em quatro fios, com a memória de volta ao patamar; e três coletores e uma compactação no meio |
| suíte: os casos `coleta:` e `heap:` | a cópia para o journal e a compactação, com a trava na mão, não pedem nem devolvem memória — as devoluções passaram a ser conferidas também, com o controle positivo —; e o caso do pico do heap pede de uma vez, falível, o que passa do pico: um caso de antes que deixasse o pico perto do heap inteiro o reprova, com os números, em vez de derrubar a suíte num pânico (a CI 475); e o pedido vai direto ao alocador, que o otimizador não tira, e a conta exata vale só numa tentativa em que ninguém mais — outro fio, deste núcleo ou de outro — mexeu no heap entre os dois retratos, pelas contas de alocações e de devoluções do próprio alocador — o caso antigo, um `vec!` de que só se lia o comprimento, reprovou só em `release`, nas suítes completas do x86_64 e do aarch64 da CI 476, com o pico do retrato de depois igual ao de antes (1 971 856 bytes no x86_64, 1 971 840 no aarch64): compilado com o nightly da CI (1.102.0, de 9/11), o caso não chamava o alocador nas duas arquiteturas — o otimizador tirava o `vec!` e o `Box` — desde que o gancho da suíte que conta as devoluções com a trava da auditoria entrou no `dealloc`; sem o gancho, e no código da CI 474, que passou, o mesmo caso chamava (conferido no x86_64) |
| hospedeiro (`xtask`): *os lotes seguidos conferem*, *o lote que pula, repete ou quebra o elo*, *o lote da cauda traz o prev e o gravado*, *a recusa por taxa diz quanto esperar*, *o atraso da auditoria no security.metrics*, *os vistos gravados vão até o durable_seq*, *o erro de um fio antes e depois do corte*, *a vez da carga não passa da folga* | as conferências da bancada: o lote que pula, repete, sai de ordem ou tem um `prev` que não é o `link` do anterior reprova, e diz o quê; o lote do `audit.tail` lido com o `prev` e o `durable_seq`, e a recusa por taxa gravada dentro dele não faz dele uma recusa; a espera da taxa entre 1 ms e 1 s; o atraso do journal pelo `audit_backlog`; os vistos gravados até o `durable_seq`; o erro de E/S que reprova antes da marca do corte, e não depois; e a vez da carga, com quatro fios, que nunca passa da folga de 128 sobre os alcançados |
| hospedeiro (`xtask`): *os relatórios leem*, *a leitura em qualquer forma fora dos relatórios*, *o nome nos comentários e nos textos não é leitura*, *o relatório fora do cabeçalho perde o corpo*, *o corpo acaba no item seguinte*, *o que se chama de fora tira o corpo do relatório*, *o texto cru de C não desalinha*, *quem guarda a cadeia só a toca nos donos*, *a persistência só lê na cópia e na compactação*, *o leitor da declaração só no audit.declare* | a conferência "a auditoria só é relatada": as leituras dos três relatórios são deles, e noutro arquivo os mesmos nomes não valem; um `use` com outro nome, um ponteiro, o turbofish, uma função de qualquer declaração logo depois de um relatório, um `static`, uma `macro_rules!` e um `mod` com uma função do nome de um relatório aparecem — e o controle, uma função comum —; o nome num comentário ou num texto não conta; um relatório que mude de declaração — `pub fn` — perde o corpo, e a conferência reprova em vez de ficar cega; o corpo cuja última chave não está na coluna zero acaba no item seguinte, e não o leva junto; um `impl`, um `unsafe impl` ou uma macro exportada no corpo de um relatório tiram dele o corpo — e o controle, um fecho e uma macro do corpo —; um texto cru de C não esconde o código depois dele; em `autorizacao.rs`, a cadeia só se toca nos donos, e uma decisão nova que a lesse pelo empréstimo ou pela trava aparece, como a trava que vira pública; na persistência, só a cópia e a compactação a leem, e o `AUDITORIA` de lá — o tipo do registro — não conta; e o leitor da declaração ancorada é um nome protegido, visto num `use` sem o caminho (o achado B1 do adversário do `61027e8`) |
| fumaça (`cargo xtask fumaca`), no post-mortem de verdade: *o `audit.verify` no post-mortem* | no kernel de produção, depois da falha fatal, só com comandos de produção: a resposta certa — `ok`, a cabeça igual ao elo do registro do próprio `audit.verify`, os conferidos até ele — e, pelas contas do alocador, o caminho sem a fotografia (ver *O `audit.verify` no post-mortem de verdade*, abaixo) |
| bancada de persistência: *a auditoria sob carga e leitura sobrevive ao corte* | dois produtores pelo canal do agente — um concedido, um recusado —, um leitor que acompanha a cadeia com `audit.tail` depois do último lido, pedindo até 128 de cada vez, e `audit.verify` em laço pela serial, com o anel cheio e dando a volta: cada lote seguido, sem repetir, com o `prev` de cada registro igual ao `link` do anterior; todo `audit.verify` confere; nenhum registro sai do anel antes do journal; a energia cai com todos pedindo, e o boot seguinte confere a cadeia e cada registro visto gravado que o anel dele ainda alcança — o mesmo número, o mesmo elo e o mesmo método. Uma folga atômica entre o que se pede e o que o leitor alcançou faz a conferência valer em qualquer intercalação. Passa também no código de antes (no x86_64, em depuração): as propriedades são as mesmas |

### A medida, antes e depois

A bancada `cargo xtask disponibilidade`, com 3 vCPUs (`DUKE_NUCLEOS=3`) e
a carga `DUKE_CARGA=0,3,2:2,0` — sem carga, três processos pedindo, dois
titulares com dois cada, e sem carga de novo —, e uma medida temporária,
nunca commitada: a espera e a retenção de cada tomada da trava da
auditoria — no anexar do gate e em cada leitura, pelo lugar de quem a
tomou —; o tempo com as interrupções mascaradas, contado por dentro de
`sem_interrupcoes`; o registro no gate, de `auditar` montar o evento até
ele estar no anel e o que saiu, solto; cada pedido e cada devolução ao
alocador, com a espera pela trava dele; os anexados, os gravados e os
perdidos; e um fio que chama os handlers de verdade a cada 250 ms: quatro
`audit.tail` de 128 — com `after` antes do primeiro guardado, no meio e
perto do fim, e um sem `after` — e, a cada quatro voltas, um
`audit.verify`. O anel enche no primeiro cenário e fica cheio: dali em
diante, cada registro anexado tira o mais velho pela ponta. O código de
antes é o `33dabef`; o de depois, o do `b78fee3` nos arquivos deste
trabalho — as correções que vieram depois movem as duas tomadas do
`audit.verify` para dentro do handler, acrescentam a guarda do lugar da
fotografia, as contas e os interruptores da suíte e a conta com a trava
pela função `verificar`, e soltam o que saiu pela ponta depois do anúncio:
a trava segura o mesmo. Em 10/11/2026, de cada cenário, o maior valor —
nas colunas de p99, o maior p99 das janelas de 10 s, que é o teto de um
balde de meia oitava, ou o maior da janela, quando é menor —, e a faixa
entre os cenários, em microssegundos:

| | o `audit.tail` com a trava | o `audit.verify` com a trava | o anexar com a trava, p99 | o anexar com a trava, o maior |
|---|---|---|---|---|
| x86_64, `release` | 14 697–22 068 → 66–127 | 6 453–159 906 → 135–259 | 128–256 → 64–128 | 454–7 509 → 91–469 |
| aarch64, `release` | 6 909–41 760 → 193–2 254 | 3 906–7 104 → 171–228 | 128–384 → 64 | 433–9 361 → 113–1 984 |
| x86_64, depuração | 34 978–61 732 → 204–1 159 | 104 350–122 564 → 336–588 | 512–768 → 384 | 3 322–4 159 → 1 367–6 834 |
| aarch64, depuração | 34 567–192 038 → 203–702 | 41 617–51 617 → 441–809 | 512–1 024 → 256–384 | 842–4 691 → 508–2 335 |

| | o gate esperando a trava | as interrupções mascaradas, nas tomadas da trava | o registro no gate, p99 | o registro no gate, o maior | perdidos |
|---|---|---|---|---|---|
| x86_64, `release` | 6 872–15 404 → 21–96 | 14 699–159 907 → 183–867 | 3 072–6 144 → 384–1 024 | 7 000–32 574 → 2 023–4 457 | 0 |
| aarch64, `release` | 3 640–35 171 → 34–1 754 | 6 910–41 791 → 1 292–3 820 | 1 536–6 144 → 384–2 048 | 3 741–35 340 → 663–8 882 | 0 |
| x86_64, depuração | 100 959–122 508 → 82–1 829 | 104 358–122 946 → 3 571–6 861 | 32 768–65 536 → 8 192–65 536 | 101 634–323 354 → 45 448–120 663 | 0 |
| aarch64, depuração | 28 205–58 640 → 123–917 | 46 294–192 074 → 1 358–3 393 | 16 384–49 152 → 3 072–16 384 | 33 696–166 585 → 20 404–392 696 | 0 |

- **A retenção** cai de 18 a mais de 600 vezes no `audit.tail` e no
  `audit.verify` — de uma a quase três ordens de grandeza, conforme a
  configuração —: o que fica com a trava é a cópia dos ponteiros. A do
  anexar cai no p99 — o que sai pela ponta não é mais devolvido com ela
  —, e o piso dela é o elo (ver *O que continua com a trava*, nesta
  seção).
- **A espera do gate** pela trava, de 3,6–123 ms para 21 µs–1,8 ms.
- **As interrupções mascaradas** nas tomadas da trava, de 6,9–192 ms para
  0,2–6,9 ms.
- **O maior de cada coluna** traz picos isolados, antes e depois, sem
  relação com o caminho — o anexar de 6,8 ms num cenário do x86_64 em
  depuração, com o p99 em 384 µs —: aparecem em cenários diferentes a
  cada rodada. Uma vCPU parada pelo hospedeiro com a trava na mão, no QEMU
  sem KVM, dá isso; não ficou provado. O registro no gate é outra conta:
  vai de `auditar` montar o evento até soltar o que saiu, quase todo fora
  da trava e com as interrupções ligadas, e o fio pode ser preemptado no
  meio — em depuração, o maior dele fica entre dezenas e centenas de
  milissegundos em todo cenário, antes e depois; os 393 ms de um cenário
  do aarch64 vieram com a trava na mão por 2,3 ms no máximo.
- **O tempo de quem lê** — a chamada inteira, com a resposta escrita —
  não cai como a retenção: o trabalho é o mesmo, agora fora da trava. No
  x86_64 em `release`, o `audit.verify` do fio de leitores levou 6,6–160
  ms antes — o de 160 ms, no cenário em que a conta segurou a trava 160
  ms — e 7,2–11 ms depois, e o `audit.tail` de 128 do meio, 36–79 ms
  antes e 17–50 ms depois; no x86_64 em depuração, o `audit.tail` passou
  de 116–278 para 211–391 ms, e no aarch64 em `release` o maior de três
  das quatro leituras subiu (até 346 ms), com o p50 caindo: o leitor, sem
  a trava, pode ser preemptado no meio sem segurar ninguém.
- **A latência do canal do agente** — o p99 da serial e do TCP, de ponta
  a ponta — fica na mesma faixa em `release` e cai em depuração: no
  x86_64 em `release`, 48–54 → 34–51 ms pela serial e 55–61 → 44–74 pelo
  TCP; no aarch64 em `release`, 43–55 → 19–51 e 56–76 → 26–70; em
  depuração, 118–360 → 96–174 e 107–372 → 98–253 no x86_64, e 108–226 →
  101–174 e 109–237 → 102–202 no aarch64.
- **A vazão** acompanha a carga, antes e depois — os registros anexados
  a cada 10 s, 477–3 489 → 475–3 484 no x86_64 em `release`, 489–3 406 →
  482–3 435 no aarch64 —, e nenhum registro se perdeu; todo
  `audit.verify` do fio de leitores conferiu, e nenhuma leitura dele
  voltou com erro. A ordem das caudas — sem repetir nem pular — não é da
  medida: conferem-na os casos `trava:` e a bancada de persistência (ver
  *Os testes*, acima).

O alocador — cada pedido e cada devolução, com a espera pela trava dele:

| | um pedido, p99 | um pedido, o maior | uma devolução, p99 | uma devolução, o maior |
|---|---|---|---|---|
| x86_64, `release` | 48–96 → 32–96 | 3 740–14 653 → 716–8 276 | 24–96 → 8–96 | 3 095–20 091 → 2 192–8 286 |
| aarch64, `release` | 32–96 → 32–96 | 4 205–29 593 → 3 764–30 574 | 24–96 → 24–96 | 7 661–29 575 → 7 016–10 978 |
| x86_64, depuração | 192–384 → 384–1 536 | 4 821–12 239 → 5 677–26 369 | 96–256 → 256–768 | 4 244–14 212 → 4 095–17 997 |
| aarch64, depuração | 192–384 → 128–384 | 6 983–15 244 → 5 496–24 185 | 96–256 → 96–384 | 6 408–19 725 → 6 146–16 896 |

Em `release`, o p99 não muda. No x86_64 em depuração, sobe: os pedidos
que a trava da auditoria punha em fila disputam a do alocador direto, e
cada registro custa um pedido e uma devolução a mais — o bloco do `Arc`.
Os maiores de cada cenário, de 0,7 a 31 ms, aparecem antes e depois.

**Durante a compactação.** A mesma medida, com uma compactação forçada a
cada 15 s no meio da carga — de uma a três por cenário —, mais tarde no
mesmo dia:

| | a compactação com a trava | o gate esperando a trava | as interrupções mascaradas | o `audit.tail` com a trava | o `audit.verify` com a trava | perdidos |
|---|---|---|---|---|---|---|
| x86_64, `release` | 421–707 → 439–800 | 9 848–16 929 → 18–102 | 14 765–23 607 → 826–3 087 | 6 073–22 187 → 89–1 169 | 11 405–23 606 → 160–247 | 0 |
| aarch64, `release` | 637–1 298 → 605–1 030 | 2 245–10 930 → 38–276 | 13 283–55 168 → 2 676–4 320 | 13 281–55 126 → 92–345 | 3 710–9 176 → 139–352 | 0 |
| x86_64, depuração | 13 282–27 245 → 8 094–11 282 | 117 188–147 232 → 88–4 741 | 122 009–148 649 → 8 495–11 293 | 36 330–147 434 → 210–8 488 | 121 998–148 635 → 429–613 | 0 |
| aarch64, depuração | 6 622–8 165 → 5 804–9 496 | 48 225–58 458 → 105–4 249 | 50 478–73 225 → 5 982–39 338 | 34 951–73 219 → 262–39 298 | 50 465–60 219 → 460–1 424 | 0 |

A compactação copia o anel como antes (*A cópia*, acima), em duas
tomadas da trava — a que mede e a que codifica —, e a coluna dá a mais
longa de cada cenário: a que codifica, em todos menos no primeiro cenário
do x86_64 em depuração, depois, em que a que mede chegou a 8,1 ms — o
cenário do pico do `audit.tail`. A trava dela fica na mesma ordem, e no x86_64 em
depuração mais baixa depois (8–11 contra 13–27 ms), sem causa provada; a
cópia por ponteiros, que veio depois, tira dela a codificação (ver *A
cópia e a compactação por ponteiros: a codificação fora da trava*,
abaixo). Corrigido em 11/11/2026: a primeira versão desta tabela dava na
coluna só a tomada que mede — 83–269 → 162–325 µs no x86_64 em `release`
—, porque o resumo das rodadas contava como da compactação só o lugar
dela; os números acima são das mesmas rodadas, com as duas tomadas. Os
picos de 8 a 39 ms do
`audit.tail` em depuração são isolados — um cenário no x86_64, dois no
aarch64 —, e o p99 dele ficou em 192–384 µs em todos os cenários menos
um: no aarch64, um pico levou o p99 do cenário a 9,5 ms, e o mesmo
cenário teve a cópia para o journal em 7,9 ms; nos outros cenários do
aarch64 em depuração, a cópia ficou na retenção de antes. Nenhum registro
se perdeu, e todo `audit.verify` do fio de leitores conferiu.

**Cada caminho sozinho.** Uma primeira medida, no mesmo dia, com uma
versão anterior da instrumentação (sem a trava do alocador), mediu cada
trabalho sobre o alicerce — o anel de `Arc` —, sozinho, em `release` (de
cada cenário o maior, ou o p99, e a faixa entre os cenários, em
microssegundos):

| x86_64 | o `audit.tail` | o `audit.verify` | o anexar, p99 | o gate esperando a trava |
|---|---|---|---|---|
| antes | 7 768–51 732 | 10 705–27 458 | 128–2 048 | 3 170–19 540 |
| só o alicerce | 11 621–43 668 | 11 587–144 202 | 192–384 | 5 352–17 055 |
| o alicerce e o anexar | 8 781–25 882 | 11 687–18 294 | 96–128 | 7 766–13 996 |
| o alicerce e o `audit.tail` | 61–213 | 10 387–40 785 | 192–256 | 3 053–37 882 |
| o alicerce e o `audit.verify` | 6 317–29 455 | 195–276 | 96–357 | 2 593–18 504 |
| os três | 77–614 | 201–250 | 96–128 | 61–479 |

| aarch64 | o `audit.tail` | o `audit.verify` | o anexar, p99 | o gate esperando a trava |
|---|---|---|---|---|
| antes | 5 713–21 569 | 4 709–8 190 | 128–256 | 3 603–12 908 |
| só o alicerce | 4 214–19 901 | 3 988–9 294 | 128–192 | 2 166–9 313 |
| o alicerce e o anexar | 6 581–15 829 | 4 491–9 365 | 64–96 | 1 134–8 752 |
| o alicerce e o `audit.tail` | 199–565 | 4 147–9 260 | 96–192 | 780–4 096 |
| o alicerce e o `audit.verify` | 4 615–34 695 | 207–426 | 96–384 | 2 467–21 195 |
| os três | 153–1 746 | 174–455 | 96 | 84–1 641 |

Cada trabalho tira da trava só o caminho dele, e a espera do gate só cai
às centenas de microssegundos com os três — 61–479 µs no x86_64 e 84–1 641
no aarch64 —, porque cada um dos outros dois continua a segurá-la por
milissegundos; no aarch64, o do `audit.tail` sozinho já a reduz, de
3 603–12 908 para 780–4 096 µs.

### As mutações

Em 10/11/2026, uma de cada vez, cada uma desfeita antes da seguinte,
contra o código do `61027e8` — as da conferência endurecida, contra o
`81d0bfc`, e as do caso do pico do heap, contra o `0605e25` —: 87
rodadas — 13 na `politica`, pelos testes do hospedeiro;
48 pela suíte do kernel, filtrada aos casos `trava:` no x86_64 em
depuração — entre elas 12 das 13 da `politica`, a R7 e as R10 numa
variante: a âncora no `anterior` do que saiu, e o erro de um em
`posicao_depois_de`, a R10a um depois e a R10b um antes —; 15 na
conferência "a auditoria só é relatada", 10 pelos testes do hospedeiro do
`xtask` e 5 por `cargo xtask invariantes` no código de verdade; 5 na
bancada; e 6 no caso do pico do heap, pelos casos `heap:` no x86_64 em
depuração:

- **na `politica`** (R, 13): o anel sem a reserva na criação, ou com um
  lugar a menos (R1, R2); o anexar que copia o preparado para um `Arc`
  novo, com a trava (R3); o detalhe sem o corte no teto (R4); o tempo que
  não volta acertado depois do elo, ou sem o piso (R5, R6); a âncora
  errada quando um registro sai pela ponta (R7); o mais velho tirado
  antes de ler a cabeça (R8, só no hospedeiro: o anel do kernel tem 1024
  lugares, e com mais de um o mais velho nunca é a cabeça); o que sai pela
  ponta solto dentro do anexar, com a trava (R9); a posição do primeiro
  depois de `after` um antes ou um depois (R10a, R10b); os últimos `n`
  com um a mais ou um a menos (R11a, R11b);
- **no anexar do gate e nos ganchos da suíte** (`autorizacao.rs` e
  `heap.rs`, 13): o que saiu solto ou descartado dentro do fecho, com a
  trava (N1, N2); o registro preparado dentro do fecho (N3); a devolução
  sem o gancho da suíte, a vigia que não zera as devoluções e toda
  devolução contada, com a trava ou não (N4–N6); o que saiu esquecido
  (`mem::forget`, L1), ou solto antes do anúncio, a ordem antiga (L2); a
  política lida de novo que solta com a trava a cadeia que sobra, ou que a
  cria com ela (C1, C2); e, na declaração ancorada, a âncora sem o filtro
  `r.seq == seq`, procurada depois dela, ou o registro citado copiado com
  a trava (D1–D3);
- **no `audit.tail`** (8): a posição de `after` um antes ou um depois
  (T1a, T1b); o teto de 129, ou sem o `take(n)` com `after` (T2a, T2b); o
  vetor sem a reserva (T3); a cauda ao contrário, sem e com `after` (T4a,
  T4b); um texto montado com a trava — um `format!` na cauda sem `after`
  — (T5);
- **no `audit.verify`** (15): a âncora ou o `checked` lidos noutra tomada
  da trava (V1, V2); a fotografia sem o primeiro guardado (V3); a falha
  respondida com `ok: true` (V4); o erro sem a cadeia com outro texto
  (V5); a conta da gênese, e não da âncora (V6); a fotografia sem a
  reserva, e sem a guarda do lugar (V7a, V7b); sem memória, sem resposta
  (V8); a conta sempre com a trava (V9); o post-mortem esquecido — o do
  interruptor da suíte (V10) e o de verdade (V15); a guarda que manda o
  anel cheio para a conta com a trava (`>=`, V11); a conta que devolve a
  cabeça sem refazer elo nenhum, com a trava (V12) e pela fotografia
  (V13);
- **na conferência "a auditoria só é relatada"** (15): pelos testes do
  hospedeiro, a busca pelo texto `com_auditoria(`, como antes (X1); o
  corpo de um relatório até o fim do arquivo (X2); sem tirar os
  comentários e os textos (X3); a trava não vista em `autorizacao.rs`
  (X4); o corpo que acaba só na chave da coluna zero (X5); o corpo que
  vale com um `impl` ou uma macro exportada dentro (X6), ou com um
  `unsafe impl` (X7); o texto cru de C, como antes (X8); o leitor da
  declaração fora dos nomes protegidos (X9); os donos de um arquivo
  valendo em qualquer outro (X10); e, por `cargo xtask invariantes` no
  código de verdade, um item da lista dos donos que não existe (X11), uma
  função nova de `autorizacao.rs` que lê a cadeia pelo empréstimo ou pela
  trava (X12, X13), a persistência que a lê fora da cópia e da
  compactação (X14) e o leitor da declaração trazido por um `use` noutro
  módulo (X15);
- **na bancada** (5): o lote sem a conta do pulo, sem o elo ou sem a
  repetição (B1–B3), pelos testes do hospedeiro do `xtask`; e o kernel
  com a cauda que pula um registro (B4) ou com o `audit.verify` da gênese
  (B5), pela própria bancada de persistência no QEMU (*a auditoria sob
  carga e leitura sobrevive ao corte*);
- **no caso do pico do heap** (`heap.rs`, 6): o pico que não sobe com a
  alocação (HM1); o pico atrasado, que conta o alocado de antes do pedido
  (HM2); o pico que desce com a devolução (HM3), ou que é o alocado de
  agora, e não o maior (HM6); e o pedido ou a devolução fora das contas
  de alocações e de devoluções do alocador (HM4, HM5).

Reprovaram 84: as 13 da `politica` pelos testes do hospedeiro, 45 das 48
da suíte, as 15 da conferência, as 5 da bancada e as 6 do caso do pico.
As três que passaram — a V15 reprova desde 11/11/2026, pela fumaça:

- **L2, o que saiu solto antes do anúncio**: equivalente no que o anel,
  as respostas e o journal dizem — muda só quando a memória do registro
  que saiu volta ao alocador, e o anúncio do novo fica para depois dela.
  A ordem do código encurta a janela em que o NSF pode ler um registro já
  no anel sem o momento dele guardado; a janela existe também com dois
  pedidos auditando ao mesmo tempo, e só a medida da latência perde a
  amostra (ver o comentário de `autorizacao::auditar`). Nenhum caso mede
  essa janela.
- **V2, o `checked` lido noutra tomada da trava**: equivalente com o anel
  cheio, em que os guardados são sempre 1024. Só os casos `trava:`
  conferem o `checked`, e todos depois de encher o anel, que não esvazia
  mais. Com o anel por encher e um registro anexado entre as duas
  tomadas, o `checked` contaria um registro que a fotografia não
  conferiu; nenhum caso confere o `checked` com o anel por encher.
- **V15, o post-mortem de verdade esquecido**: a suíte não entra no
  post-mortem — um caso que entrasse pararia a máquina —; o ramo dele é
  conferido pelo interruptor da suíte (`como_no_post_mortem`), e a V10, que
  o esquece, reprova. Com a V15, o `audit.verify` do post-mortem tentaria
  a fotografia, pedindo 8 KiB a um alocador que pode ter ficado sem
  memória; sem eles, a conta voltaria para a trava, e a resposta seria a
  mesma. Desde 11/11/2026 a fumaça a mata, no kernel de produção: "o
  audit.verify pede +0 ao alocador em relacao ao audit.head, e a
  diferenca dos textos hexadecimais das respostas e -1" — ver *O
  `audit.verify` no post-mortem de verdade*, abaixo.

Na última rodada de cada uma, 85 das 87 reprovaram; as duas que passam, a
L2 e a V2, são equivalentes nos estados que a suíte alcança.

### O `audit.verify` no post-mortem de verdade

A suíte não entra no post-mortem: um caso que entrasse pararia a
máquina. Ela passa pela conta com a trava por um interruptor dela
(`agent::commands::verificacao_de_teste`), e a V10, que o esquece,
reprova; mas o desvio de verdade — `traps::em_post_mortem()` — só existe
no kernel que caiu. A fumaça (`cargo xtask fumaca`) o confere no kernel
de produção, sem nada no binário que exista para ela: depois da falha
fatal de verdade — as travas abertas à força, os fios congelados, os
outros núcleos parados ou girando sem o heap —, ela pede pela serial, só
com comandos de produção,

```text
heap.stats, audit.head, heap.stats, audit.verify, heap.stats
```

e confere (`sob_falha_a_auditoria`, em `xtask/src/main.rs`):

- **a resposta**: `ok`, a cabeça igual ao elo do registro do próprio
  `audit.verify` — lido de volta pelo `audit.tail` —, e `checked` igual
  aos guardados do `audit.head` mais os dois registros que entraram
  depois dele — o do `heap.stats` do meio e o do `audit.verify` —, até a
  capacidade do anel;
- **o caminho**, pelas contas do alocador (`allocations`, nos três
  retratos): a diferença entre o que o `audit.verify` e o `audit.head`
  pedem tem de ser só a dos textos hexadecimais das respostas — o
  `audit.head` escreve dois, a cabeça e a âncora; o `audit.verify`, um, a
  cabeça —: -1. Com a fotografia, o `audit.verify` pediria também o vetor
  dela, e a diferença seria 0. No post-mortem nada mais anda entre os
  retratos — os fios estão congelados, e a resposta vai direto ao fio, sem
  um texto montado no heap —, e a sequência inteira é feita duas vezes,
  com a mesma diferença.

O que ela não prova:

- **que o post-mortem responde com o heap esgotado** — não responde. A
  conta não pede memória, mas o pedido ainda pede: o registro que o gate
  anexa e o texto da cabeça na resposta. Sem memória para eles, o pedido
  entra em pânico, e o post-mortem acaba. O que o desvio poupa é a
  fotografia, 8 KiB de uma vez;
- **que a conta do post-mortem acusa uma cadeia adulterada**: a conta é a
  mesma dos dois desvios, e a suíte a confere com a âncora trocada, pelo
  interruptor dela;
- **um anel no meio de uma mudança**: a falha fatal abre as travas à
  força e para os outros núcleos onde estiverem; um núcleo parado no
  meio de um anexar deixaria o anel no meio da mudança, e a conta o leria
  como ficou. Vale para tudo o que o post-mortem lê; a fumaça não provoca
  esse caso.

Nas rodadas locais, a fumaça passou com a sonda no x86_64, em depuração e
em `release` — a diferença foi -1, a mesma nas duas vezes, e 1024
registros conferidos até o do `audit.verify` —, e, com a V15 aplicada, a
do x86_64 de depuração reprovou. No aarch64, as rodadas locais foram de
versões anteriores da sonda — a de depuração conferia o -1 contra o
kernel vivo, e não contra os textos hexadecimais —, com a mesma diferença
e os mesmos 1024 conferidos. A versão final rodou nas duas arquiteturas
na CI 484 (`78e37c3`), nas oito fumaças — em depuração, em `release`,
com o teclado USB e na tela virtio-gpu —, sempre com -1 nas duas vezes e
1024 conferidos.

### Os casos do heap que passavam vazios em `release`

Na investigação da CI 476 (`ddd1cb8`), o kernel de teste em `release` do
`0605e25` — compilado com o nightly da CI de 9/11/2026 e desmontado no
aarch64 — mostrou dois casos antigos que não tocavam o alocador: `heap:
box aloca e libera` e `heap: reaproveita memoria liberada`. O otimizador
tirava os `Box` deles, e os dois passavam sem conferir o heap; em
depuração, chamavam o alocador. Desde 11/11/2026
(`8ecfc91` e `c9139f3`, este depois do duke-adversario), os dois provam,
também em `release`, que o pedido e a devolução aconteceram:

- **`heap: box aloca e libera`**: o endereço do `Box` tem de estar na
  faixa do heap (`heap::HEAP_INICIO` e o total) — um `Box` que o
  otimizador tirasse, ou um valor fora do heap, reprova na primeira
  tentativa —, e as contas do próprio alocador têm de ter, entre os dois
  retratos, exatamente o pedido e a devolução do caso, com o livre de
  volta ao de antes. Com outro fio no heap entre os retratos, o caso cede
  e tenta de novo, em até 64 tentativas; sem nenhuma tentativa só dele,
  reprova. O `Box` ainda passa por `core::hint::black_box`, mas o caso não
  depende dele para concluir.
- **`heap: reaproveita memoria liberada`**: blocos de 64 KiB pedidos e
  devolvidos direto ao alocador (`heap::tentar_alocar` e
  `heap::devolver`), um de cada vez, que somam quatro vezes o heap inteiro;
  um pino de 16 bytes por volta, pedido com o bloco ainda na mão e preso
  até o fim, deixa o bloco devolvido abaixo do topo — um alocador em
  pilha, que só recua quando sai o bloco do topo, também acaba no meio,
  como um que não reaproveita nada —; cada bloco é escrito inteiro e lido
  de volta no começo, no meio e no fim, e não pode cruzar o bloco de vida
  longa, preso desde antes do ciclo e conferido intacto no fim; e as
  contas do alocador têm de ter, no mínimo, o pedido do bloco e o do pino
  de cada volta e a devolução de cada bloco.

As mutações, uma de cada vez, cada uma desfeita antes da seguinte, contra
o `c9139f3`, pelos casos `heap:` (e os `travas:`) no x86_64 em `release` —
7 de 8 reprovaram:

- o bloco de 16 bytes devolvido que não volta à lista livre (HB1): "memoria
  nao voltou apos o drop";
- os blocos de 64 KiB devolvidos que não voltam à lista livre (HB2): "o
  alocador nao reaproveitou a memoria devolvida";
- cada pedido contado duas vezes (HB5), a devolução fora da conta (HB3) e
  o pedido fora dela (HB4): "o pedido e a devolucao do box nao entraram
  sozinhos nas contas do alocador em nenhuma tentativa" — nas duas
  últimas, também o do reaproveitamento;
- o caso do box sem pedido nenhum ao alocador — o que o otimizador fazia
  (TB1): "o box nao veio do heap";
- o box nunca devolvido (TB3): "o pedido e a devolucao do box nao
  entraram sozinhos nas contas...";
- o caso do box sem o `black_box` (TB2) **passou**: informativa, e o que
  se queria mostrar — com o endereço do `Box` observado, o otimizador não
  o tira, e o caso não depende do `black_box`.

No aarch64 em `release`, um subconjunto — HB2, HB5 e TB1 — reprovou com
as mesmas mensagens, e a TB2 passou.

## A cópia e a compactação por ponteiros: a codificação fora da trava

Depois dos leitores, a trava da auditoria — a do gate, tomada com as
interrupções mascaradas — ficava na mão da persistência em dois caminhos
além da conta do que cabe (ver *O que continua com a trava*, na seção dos
leitores, acima):

- a cópia para o journal (`persistencia::auditoria_que_cabe`): com a
  trava, cada registro que cabia era **codificado** — o texto dele
  copiado, campo a campo — para dentro do lugar reservado antes; até
  16 KiB por registro do journal;
- a compactação (`persistencia::compactar_sozinho`), em duas tomadas: a
  primeira só media quantos registros e quantos pedaços de 16 KiB a cópia
  ocuparia; a segunda codificava o anel até a gravada — até 1024
  registros — nos pedaços reservados entre as duas.

### O que muda

O anel guarda cada registro num `Arc`, e um registro nunca muda depois de
entrar (ver *O anel compartilha os registros*, acima). Os dois caminhos
passam a copiar com a trava só os ponteiros, como os relatórios, e a
codificar depois de soltá-la:

- **A cópia para o journal.** Com a trava: a lacuna, se houver, e o
  ponteiro de cada registro que cabe no orçamento, para um vetor reservado
  antes — um ponteiro para cada registro que pode caber, uns 1,8 KiB para
  um registro de 16 KiB. O que cabe continua decidido ali, pela mesma
  conta (`tamanho_codificado`, `ENVELOPE_DO_EVENTO`, `ENTRADA_DA_LACUNA`),
  que só soma os tamanhos dos campos; e só se copia o ponteiro do que
  cabe. Com a trava solta, cada copiado é codificado — num lugar só,
  esvaziado de um registro para o seguinte, pela mesma `codificar_em` —,
  montado pelas mesmas funções de sempre e solto logo depois.
- **A compactação, numa tomada só.** O lugar dos ponteiros é o do anel
  cheio — `CAPACIDADE_DA_AUDITORIA` ponteiros, 8 KiB —, a capacidade de
  todo anel do kernel, e não depende do tamanho dos registros, que era o
  que a primeira tomada media. Com a trava, os ponteiros do anel até a
  gravada; a marca sai do primeiro deles — a sequência dele menos um e o
  anterior dele —, ou, sem nenhum, da gravada e do elo guardado do último
  gravado; e cada copiado é codificado, posto na base e solto logo depois,
  com a trava solta. Um anel maior que o lugar faria o vetor crescer com a
  trava na mão: a cópia sairia a mesma, só mais lenta, e a suíte, que
  conta os pedidos ao alocador com ela, o veria.

**O formato não muda.** O que se grava é o mesmo, byte a byte, para o
mesmo anel: os mesmos registros em cada registro do journal — a conta do
que cabe é a mesma, com a trava —, na mesma ordem, com a mesma codificação
(`codificar` é `codificar_em` num vetor do tamanho certo) e as mesmas
entradas; a mesma lacuna; a mesma marca da base. O boot lê o que sempre
leu, e nada nele muda.

### Por que não perde, não repete e não desordena

- **A fotografia.** A lacuna e os ponteiros saem da mesma tomada, e os
  ponteiros são os seguidos à gravada — ou à lacuna —, na ordem do anel. O
  que entra depois tem sequência maior que a do último copiado, e fica
  para a gravação seguinte.
- **O anel que dá a volta entre a cópia e a codificação.** O registro que
  sai pela ponta continua inteiro, e igual, para quem segura o ponteiro
  dele: a codificação feita depois é a que seria feita com a trava. Ele
  vai ao journal — ou à base — assim mesmo; e o que saiu sem ser copiado
  vira, na gravação seguinte, a lacuna de sempre, a partir do último
  gravado.
- **Um escritor só.** A cópia, a compactação e o andar da gravada
  continuam com a ordem das gravações na mão: entre a leitura da gravada e
  a gravação — ou a base escrita —, ninguém mais copia nem grava, e a
  gravada não anda. Na compactação, entre a leitura da gravada e a tomada,
  o anel só perde registros pela ponta — primeiro os de até a gravada —: a
  cópia leva os de até a gravada que ele ainda tem, e a marca parte do
  primeiro copiado ou, sem nenhum, da gravada e do elo guardado.
- **Quem devolve a memória.** Quem solta o último ponteiro de um registro
  devolve a memória dele ao alocador: o gate, quando o registro sai pela
  ponta e ninguém mais o segura — depois de soltar a trava —; um leitor que
  ainda o segure, ao acabar; ou, se a cópia ainda o segura, a própria
  cópia, logo depois de montá-lo — ou ao desistir, se a montagem para no
  meio —, também com a trava solta. Nada se pede nem se devolve ao alocador
  com ela.

### O que continua com a trava

- Na cópia para o journal: a lacuna e, para cada registro que cabe, a
  conta do tamanho dele, a do orçamento e o ponteiro — e a do primeiro que
  não cabe, ou que já é a decisão que vai no registro da operação
  (`antes_de`), que encerra a cópia.
- Na compactação: o ponteiro de cada registro até a gravada — até 1024.
- O `audit.verify` sem lugar para a fotografia, com um anel maior que o
  lugar, e no post-mortem: a conta inteira.
- O elo do anexar, pela decisão C1, e o boot, que continua a cadeia do
  journal com o que ele mesmo registrou antes dela, com a trava, uma vez
  — só a conta de cada registro, desde o B4 (ver *A reconstrução da
  auditoria no boot (B4)*, abaixo).

### O que custa

- **A memória que a cópia segura.** Um registro que sai do anel enquanto a
  cópia segura o ponteiro dele só volta ao alocador quando ela o solta —
  cada um logo depois de montado, e a memória segurada diminui a cada um
  —: no coletor, no máximo os de um registro do journal — até 230, no
  vetor de 231 ponteiros —, todos soltos antes da escrita; na compactação,
  no máximo um anel, cada um solto assim que entra na base. Antes, a
  compactação segurava a codificação inteira — até um anel codificado, em
  pedaços de 16 KiB, e 56 KiB de anotações — da cópia ao último registro
  da auditoria na base.
- **Os pedidos ao heap**, todos fora da trava: o vetor dos ponteiros —
  1,8 KiB no coletor e 8 KiB na compactação, onde a cópia reservava uns
  29 KiB e, na compactação, um pedaço de 16 KiB por 16 KiB codificados e
  até 56 KiB de anotações — e o lugar da codificação, que cresce até o
  maior registro e serve a todos.
- **Duas contas a mais por registro**, na contagem do `Arc`: uma com a
  trava, ao copiar o ponteiro; outra sem, ao soltá-lo.

### Os testes

| Onde | O que confere |
|---|---|
| hospedeiro (`politica`): *os compartilhados são os do anel* | os compartilhados até uma sequência são, um a um, os objetos que o anel guarda até ela — conferidos contra os ponteiros dos últimos, e não contra `guardados_ate`, que passou a ser feito deles —, em toda posição, sem nenhum guardado, com a janela pela metade, depois de o anel dar a volta e depois de uma lacuna reposta |
| suíte: os casos `coleta:` | os de antes, e: no anel que transborda no meio da coleta, nada pedido nem devolvido com a trava; o primeiro copiado — que o anel deixou — devolvido depois por quem o segurava por último, a coleta: uma referência fraca não o alcança mais; e a coleta soltou o último ponteiro de cada montado. *Um registro do journal cheio de registros mínimos* (novo): 300 registros com os cinco textos vazios — o menor codificado —; o maior lote que uma cópia do coletor pode copiar, 230 num registro de 16 KiB — contado pela suíte, e não pela cópia —, cabe no lugar reservado, de 231 ponteiros, sem nada pedido nem devolvido com a trava, e o journal fica seguido, com a cadeia conferida; o que outro fio audita junto com os mínimos só deixa o lote menor se passar do mínimo, somado, em mais de 54 bytes — o que sobra num registro de 230 mínimos —, e então o caso tenta de novo — são até quatro tentativas ao todo —, e reprova sem nenhuma com o lote inteiro. *A compactação copia o anel numa tomada*: com o anel inteiro, nenhum ponteiro solto por último pela compactação — o controle —; com o anel transbordando logo depois da tomada, os copiados vão na base, lida do disco — a marca e os copiados até a gravada —, e a compactação soltou o último ponteiro de cada um. *O anel que perde registros antes da tomada* (o caso que, antes, os perdia entre as duas tomadas): a cópia começa no primeiro que o anel tinha na tomada — contado pelos anexados, sem a conta da cópia —, a base é a marca até o de antes dele e os copiados até a gravada, e o boot seguinte a adota. *A compactação sem nenhum gravado no anel* (novo): a base é só a marca, de 1 à gravada, com o elo guardado do último gravado, lida do disco com a ordem das gravações na mão, e a gravação seguinte continua dela pela lacuna, contada na auditoria perdida. *Produtores sem folga, três coletores e compactações seguidas* (novo): o anel dá a volta entre a tomada e a base — pelo gancho, com certeza —, o mais velho copiado é devolvido depois por quem o segurava, cada base inteira, sem nada pedido nem devolvido com a trava, o journal seguido da marca da última, com as lacunas do anel e os registros de cada produtor na ordem dele, e o boot seguinte com a mesma cadeia. A conta dos montados conta só o que entrou no registro ou na base: um ponteiro copiado à toa com a trava deixa os montados abaixo dos copiados, e o caso reprova |

### As rodadas

- **A suíte**, filtrada aos casos `coleta:`, `compactacao:`,
  `persistencia:`, `auditoria:` e `trava:` (e os `travas:`): x86_64 e
  aarch64, em depuração e em `release` — os 45 casos do filtro passaram
  nas quatro; o caso dos produtores sem folga com as compactações seguidas
  levou uns 18 s no x86_64 e 10 s no aarch64, em depuração — 12 s e 7 s até
  as conferências do journal, e o resto no boot seguinte que ele refaz. Com
  o caso dos registros mínimos reforçado depois (`c912f66`; ver *As
  mutações*, abaixo), a mesma suíte filtrada de novo nas quatro configurações: os 45
  casos passaram, e o lote inteiro de 230 saiu na primeira tentativa em
  todas.
- **A bancada de persistência**, filtrada aos 11 cenários da auditoria, da
  compactação, da região cheia e da queda no meio da gravação — o corte
  sob carga e leitura, a queda em cada fronteira de um registro só de
  auditoria e da compactação, a queda no meio da coleta sob carga, a
  fotografia de antes da compactação: no x86_64, os 11; no aarch64, 10:
  *a queda no meio da coleta da auditoria sob carga* reprovou — "a carga
  ficou sem a resposta e sem o aviso da queda" —, e as rodadas seguintes,
  com cada linha da carga registrada, mostraram o aviso embaralhado com uma
  resposta: um defeito da bancada, de antes do B3 (ver *O aviso que
  esperava meio segundo*, acima). Com a correção (`c7eb306`), o cenário
  passou 5 vezes seguidas no aarch64.
- **Na CI 484** (`78e37c3`, 28 de 28 jobs): a suíte inteira, em depuração
  e em `release`, nas duas arquiteturas e na tela virtio-gpu; e a bancada
  de persistência inteira — os 58 cenários, com os cortes de energia sob
  carga, as quedas planejadas em cada fronteira e o boot seguinte que
  refaz a cadeia do journal — nas duas arquiteturas.
- **O hospedeiro**: `cargo test -p politica`, o clippy do kernel nas duas
  arquiteturas com e sem `modo-teste`, o da `politica`, `cargo fmt` e
  `cargo xtask invariantes`.

### As medidas

A mesma bancada e a mesma medida temporária, nunca commitada, de *Os
leitores e o anexar* (*A medida, antes e depois*, acima): `cargo xtask
disponibilidade`, 3 vCPUs, a carga `DUKE_CARGA=0,3,2:2,0` e uma
compactação forçada a cada 15 s — de uma a três por cenário. O código de
antes é o `persistencia.rs` e o `auditoria.rs` do `b19a18d`; o de depois, o
do `78e37c3`. Em 11/11/2026, duas rodadas de cada lado — antes e depois,
com quatro horas entre elas; depois e antes de novo, em seguida, duas
horas mais tarde —, para separar o efeito do ruído. De cada cenário, o
maior valor; a faixa entre os cenários, em microssegundos; cada célula dá
a primeira rodada e, depois do ponto e vírgula, a segunda:

| | a cópia para o journal com a trava | a compactação com a trava |
|---|---|---|
| x86_64, `release` | 208–1 321 → 69–267; 177–682 → 41–465 | 721–1 012 → 96–465; 411–960 → 82–284 |
| aarch64, `release` | 238–670 → 61–432; 320–1 986 → 62–306 | 980–1 253 → 113–429; 843–1 187 → 93–429 |
| x86_64, depuração | 1 666–2 945 → 339–1 045; 1 719–3 809 → 350–836 | 6 184–12 587 → 458–990; 7 587–12 948 → 358–764 |
| aarch64, depuração | 2 055–2 957 → 331–895; 1 485–1 956 → 304–1 849 | 6 747–16 919 → 441–1 036; 5 709–8 732 → 315–675 |

| | o gate esperando a trava, o maior | as interrupções mascaradas, a tomada mais longa |
|---|---|---|
| x86_64, `release` | 32–763 → 53–611; 26–157 → 15–240 | 748–3 056 → 300–786; 716–1 483 → 466–3 891 |
| aarch64, `release` | 27–382 → 39–1 070; 126–545 → 72–450 | 1 000–1 646 → 897–4 538; 847–2 061 → 481–1 011 |
| x86_64, depuração | 195–1 306 → 49–203; 170–11 588 → 150–485 | 6 190–12 594 → 829–3 865; 7 618–12 958 → 1 706–4 920 |
| aarch64, depuração | 751–8 538 → 172–371; 949–5 320 → 74–228 | 6 769–16 932 → 1 088–4 086; 5 728–8 740 → 1 884–3 991 |

- **A retenção da trava** cai nas quatro configurações, nas duas rodadas.
  A da compactação, que codificava até 1024 registros com ela — na tomada
  que codificava, a mais longa das duas (ver a correção da tabela
  *Durante a compactação*, acima) —, vai de 0,41–1,25 ms para 0,08–0,47
  ms em `release`, e de 5,7–16,9 ms para 0,32–1,04 ms em depuração. A da
  cópia para o journal, de 0,18–2,0 ms para 0,04–0,47 ms em `release`, e
  de 1,5–3,8 ms para 0,3–1,0 ms em depuração — fora um pico de 1,8 ms num
  cenário do aarch64, na segunda rodada. O que fica com a trava é a conta
  do tamanho e o ponteiro de cada registro (*O que continua com a trava*,
  nesta seção).
- **A espera do gate e o tempo mascarado** caem em depuração, nas duas
  rodadas, onde a cópia e a compactação eram as tomadas mais longas: o
  maior tempo mascarado vai de 5,7–17 ms para 0,8–4,9 ms. Em `release`, a
  espera do gate não muda num sentido que se repita. O maior tempo
  mascarado de cada cenário era, antes, em 9 dos 16 cenários, a tomada da
  compactação ou a da cópia — a menos de 30 µs da retenção dela —, e
  passa a ser, em 13 dos 16, a de um anexar, que o B3 não toca: o piso da
  faixa cai nas quatro células — de 748 para 300, de 716 para 466, de
  1 000 para 897 e de 847 para 481 µs —, mas o topo vem de picos isolados,
  antes e depois — depois, até 3,9 ms no x86_64 e 4,5 ms no aarch64, num
  anexar, numa rodada e não na outra —, e não cai num sentido que se
  repita.
- **A vazão** acompanha a carga: os registros anexados a cada 10 s ficam
  nas mesmas faixas, antes e depois — menos na segunda rodada do x86_64
  em depuração, em que a de depois anexou menos em todos os cenários
  (422–1 265 contra 491–1 680), o que a primeira não repete (467–1 586
  contra 478–1 680) —; os pedidos dos processos por segundo, nos cenários
  com carga, variam de −27% a +44% entre antes e depois — e o mesmo
  código, até 37% de uma rodada à outra —, e só no x86_64 em `release`
  sobem nas duas rodadas (+20% e +44%; +4% e +23%). **Nenhum registro se
  perdeu**, e **todo `audit.verify`** do fio de leitores conferiu a
  cadeia, em todas as rodadas.
- **A coleta e a compactação inteiras** — com a escrita e a descarga do
  disco — não mudam num sentido que se repita: no x86_64 em `release`, a
  coleta mais longa foi de 238–418 ms para 29–186 ms na primeira rodada,
  e de 36–200 ms para 20–193 ms na segunda. O disco e o executor dominam
  as duas, e o trabalho da codificação é o mesmo, agora fora da trava.
- **A latência do canal do agente** — o maior p99 entre os cenários —
  muda num sentido que se repete em duas configurações, sem causa
  provada: no x86_64 em `release`, subiu nas duas rodadas, sempre no
  último cenário, o sem carga depois da carga — de 73 para 91 ms e de 53
  para 93 ms pela serial, de 82 para 92 ms e de 64 para 110 ms pelo TCP
  —; no x86_64 em depuração, caiu nas duas — de 197 para 163 ms e de 299
  para 297 ms pela serial, de 254 para 213 ms e de 362 para 331 ms pelo
  TCP. No aarch64, subiu numa rodada e caiu na outra.

### As mutações

Em 11/11/2026, uma de cada vez, cada uma desfeita antes da seguinte,
contra o código do `78e37c3`: 47. Pela suíte filtrada aos casos `coleta:`,
`compactacao:`, `persistencia:`, `auditoria:` e `trava:` (e os `travas:`),
no x86_64 em `release`, 42 — 41 no `persistencia.rs` e uma na `politica`
—; pelos testes do hospedeiro, 5 — quatro na `politica` e uma na
conferência das invariantes:

| Grupo | Mutações | O que fazem |
|---|---|---|
| a cópia do coletor | P1–P10 | sem copiar o ponteiro; copiar também o primeiro que não cabe; pular o primeiro depois da gravada; repetir o gravado; o vetor sem reserva, que cresce com a trava; a reserva pela metade; a reserva por uma conta de 100 bytes por registro; copiar o registro, e não o ponteiro — pedidos ao alocador a cada registro, o do `Arc` e o de cada texto não vazio, com a trava —; montar os copiados de trás para a frente; o elo do registro do journal pelo anterior do último copiado |
| a codificação fora da trava | E1–E3 | o lugar da codificação sem esvaziar de um registro para o seguinte; a sequência de cada registro mais um; o tipo da entrada trocado pelo da auditoria histórica |
| a lacuna | L1–L4 | a entrada da lacuna fora da conta do orçamento; a lacuna lida noutra tomada, depois da cópia; a lacuna com o elo do último gravado no lugar do dela; o registro sem as perdidas |
| o orçamento, com a trava | O1–O4 | a conta do que cabe sem os dois bytes do tamanho do campo; sem o envelope do evento; sem o limite do que entrou depois da decisão (`antes_de`); o vetor sem a folga de um ponteiro |
| a compactação | C1–C12 | o vetor sem reserva; a reserva um ponteiro abaixo do anel cheio; copiar os registros, e não os ponteiros; os ponteiros até o de antes da gravada; até o de depois dela; a marca até o primeiro copiado, e não até o de antes dele; a marca com o elo do primeiro, e não com o anterior dele; sem nenhum copiado, a marca com o elo zero; ou até o de antes da gravada; a marca escrita sempre, também sem nada antes; a base de trás para a frente; a base sem o primeiro copiado |
| a devolução fora da trava | D1–D4 | o coletor e a compactação soltando os copiados com a trava na mão; e sem soltá-los nunca |
| os ganchos e a conferência da ordem | G1–G3, W1 | o gancho do tamanho da cópia com zero; a conta dos montados antes de o campo entrar no registro; o gancho de antes da tomada movido para depois dela; a cópia sem a conferência da ordem das gravações |
| a `politica` | Q1–Q4 | os compartilhados até a gravada com um a menos; com um a mais; `guardados_ate` de volta à faixa pela posição, como era antes, sem passar pelos compartilhados — e estes com um a menos —; e sem o primeiro — esta pela suíte e pelo hospedeiro |
| as invariantes | X1 | uma tomada da trava da auditoria fora dos donos, numa função nova da persistência |

Reprovaram as 5 do hospedeiro e 39 das 42 da suíte — 33 num caso que
reprova, e 6 num pânico da própria suíte, em toda gravação: a montagem que
não ocupa o que a tomada contou (`coleta_de_teste::montada`) — a cópia sem
nenhum ponteiro, a que copia o que não cabe, o lugar da codificação sem
esvaziar, a lacuna fora da conta, a conta sem o envelope e a lacuna de
outra tomada. As três que passaram são equivalentes:

- **a reserva do coletor sem a folga de um ponteiro (O4)**: cada registro
  ocupa no registro do journal ao menos 71 bytes — o menor codificado, o
  envelope e os dois bytes do tamanho do campo —, e a lacuna, que não
  leva ponteiro, ocupa 60 do orçamento: num orçamento de 16 KiB cabem no
  máximo 230 registros — 229 com a lacuna —, exatamente o lugar sem o
  "+ 1". A folga não muda nada que se veja;
- **a conta dos montados antes de o campo entrar no registro (G2)**: com a
  conta da tomada e a da montagem de acordo — o que a suíte confere em
  toda gravação —, todo copiado entra no registro, e contar antes ou depois
  dá o mesmo. Ela só esconderia um ponteiro copiado à toa, que é o defeito
  da P2 — e a P2 reprova;
- **a cópia sem o `assert!` da ordem das gravações (W1)**: todo caminho que
  copia já tem a ordem; o `assert!` é a rede da suíte para um caminho novo
  que não a tenha, como na cópia de antes (*As mutações*, na seção da
  cópia para o journal, acima).

**A reserva do coletor contra o maior lote.** O caso *um registro do
journal cheio de registros mínimos* auditava registros com o agente
`kernel` — 212 num registro do journal — e não chegava ao lote para o qual
o lugar foi feito, 230 (o achado 1 do duke-revisor): uma reserva entre 212
e 229 passaria. Uma mutação nova mostrou isso — a O5, a reserva com um
byte a mais por registro, 228 ponteiros: passou contra o caso de então.
Com o caso reforçado (`c912f66`) — os cinco textos vazios, o lote inteiro
de 230, contado pela suíte —, a O5 reprova, e só nesse caso; e as três
da reserva, de novo contra ele: a P6 e a P10 reprovam, e a O4 continua
equivalente — o lote inteiro cabe, exato, no lugar sem a folga.

Na última rodada de cada uma, 45 das 48 reprovaram; as três que passam são
as equivalentes, explicadas acima.

## A reconstrução da auditoria no boot (B4)

Depois do anexar, dos leitores, da cópia para o journal e da
compactação, o boot era o último caminho que pedia e devolvia memória
com uma trava da auditoria na mão — a pendência B4 do encerramento da
contenção da auditoria, registrada em 11/11/2026 (ver *O que continua
com a trava*, nas duas seções acima); não é o B4 da troca da própria
senha (`c153c15`), nem nenhuma das decisões fechadas. É uma escolha
interna [B]: o
formato do journal, a cadeia, a âncora, as lacunas, o anel, a gravada e
os contratos de `audit.head`, `audit.tail`, `audit.verify` e
`audit.declare` não mudam, e o elo continua com a trava (a C1).

### O caminho, passo a passo

1. **A cadeia refeita nasce** (`abrir_de_fato`): `Cadeia::nova` com o
   anel inteiro reservado — 1024 ponteiros —, posta em `REPOSTA`, a trava
   da cadeia que o journal refaz. Só o boot a usa, e o gate não a vê.
2. **O journal é lido**, um registro de cada vez, e cada entrada é
   reaplicada. A cadeia vem de três entradas: `AUDITORIA_EVENTO` (um registro),
   `AUDITORIA_LACUNA` (registros perdidos antes de gravados) e
   `AUDITORIA_COMPACTADA` (a marca da base). O registro é decodificado
   fora de qualquer trava; com a da cadeia refeita, a reposição confere a
   sequência, o tempo e o teto do detalhe, dá o anterior e o elo, e o põe
   no anel. A lacuna confere a sequência, esvazia o anel, e põe a âncora
   no elo dela e a próxima sequência depois dela.
3. **A âncora é julgada** contra o último registro (ver *O boot*, acima).
   Só um journal confirmado — *confere*, *completar* ou *novo*, ou a
   criação interrompida retomada (ver *A criação interrompida, com as
   regiões*) — chega à adoção; o recusado e o indisponível voltam antes
   dela, e a cadeia que refizeram nunca vira a auditoria.
4. **A adoção** (`autorizacao::adotar_auditoria`): a cadeia refeita sai
   da `REPOSTA` e, com a trava da auditoria — a do gate —, é continuada
   com o que o boot registrou antes de ler o journal (a cadeia do boot:
   cada registro ganha a sequência, o tempo, o anterior e o elo da
   adotada), publicada no lugar da do boot, com o último número e a
   gravada.
5. **Disponível, o registro de boot é gravado** — com a auditoria do boot
   já continuada; num journal novo, o registro de abertura vai antes e já
   a leva, e uma compactação no boot a leva na base.
6. **O gate não para pela adoção.** Até ela, o que o gate anexa vai à
   cadeia do boot — num boot de verdade, só os registros do próprio
   kernel, como o `policy.load`: as portas, o NSF, os processos e os
   outros núcleos sobem depois do registro de boot (ver *O boot*, acima);
   na reabertura da suíte, também o que outros núcleos auditam. A adoção
   não abre nem fecha nada: ela troca, numa tomada da trava, a cadeia em
   que o gate anexa e que os relatórios leem. Quem pede a trava nessa
   hora espera a tomada acabar.

### O que estava com as travas

- **Com a da cadeia refeita**, a cada registro do journal — milhares num
  journal cheio, com as interrupções mascaradas em cada tomada —: o
  pedido do registro (`Cadeia::repor`, que montava o `Arc` ali), e, com o
  anel cheio, a devolução do que saía pela ponta — o `Arc` e os textos
  do evento, umas 4 devoluções por registro que saía (9 991 para os
  2 496 que saíram no s3 da medida). E, na lacuna, a devolução do anel
  inteiro (`Cadeia::pular`): até 1024 registros, umas 4 100 devoluções
  numa tomada só — a maior seção mascarada de um boot com poucos
  registros antes do journal: de 4,5 a 40,8 ms sem disputa, e de 85 a
  351 ms com três núcleos usando o alocador ao mesmo tempo (a medida,
  abaixo).
- **Com a da auditoria**, na adoção (`Cadeia::continuar_com`): cada
  registro da cadeia do boot **copiado** — um `Arc` novo e o evento
  clonado, os textos de novo: uns 4 pedidos por registro — e, com o anel
  da adotada cheio, cada um que saía pela ponta devolvido ali — umas 4
  devoluções por registro. Com a cadeia do boot cheia (1024 registros, o
  caso que a medida força), 4 098 pedidos e 4 098 devoluções numa tomada:
  de 12,9 a 16,7 ms em `release` e de 192 a 199 ms em depuração; com três
  núcleos auditando, de 31 a 46 ms e de 286 a 331 ms — o tempo que o gate
  esperava.
- **A gravada publicada antes da adoção.** `auditoria_foi_gravada` era
  chamada antes de `adotar_auditoria`: entre as duas, o `audit.head` e o
  `audit.tail` mostravam a cadeia do boot com a gravada do journal — o
  `durable_seq` adiante da cadeia, e registros do boot ditos no disco
  sem estar. Um estado intermediário visível ao gate, achado no
  mapeamento do caminho; corrigido aqui, sem mudar o contrato.

### O que muda

- **A reposição recebe o registro montado.** O `Arc` do registro é pedido
  fora da trava, com o evento que a decodificação trouxe
  (`politica::auditoria::Lido`); com ela, `Cadeia::repor_lido` faz as
  mesmas conferências, na mesma ordem e com as mesmas palavras de
  `repor`, e o mesmo anexar (`anexar_preparado`): o que sai pela ponta do
  anel cheio volta a quem repôs, e é solto depois de soltar a trava; o
  lido que a reposição recusa volta também, inteiro.
- **A lacuna troca o anel.** Um anel vazio, com o lugar da cadeia
  reservado, é pedido fora (`politica::auditoria::Anel`); com a trava,
  `Cadeia::pular_trocando` só o troca de lugar com o anel da cadeia e
  põe a âncora e a próxima sequência — o anel velho, com os registros que
  tinha, é solto depois. Um "vazio" com registros, ou sem o lugar, não
  entra: o anel é esvaziado ali, como em `pular`.
- **A cadeia refeita nasce fora da seção mascarada.** Ela já nascia antes
  de a trava ser tomada — numa atribuição, `*REPOSTA.lock() = Some(..)`, o
  Rust avalia o valor antes do lugar —, mas com as interrupções
  mascaradas; e a de antes seria solta com a trava, se houvesse uma — o
  que não acontece: toda abertura tira a cadeia refeita, na adoção ou no
  fim de `abrir_em_ordem`. Agora a criação acontece fora, e a troca
  também.
- **A adoção tira os registros da cadeia do boot em vez de copiá-los**
  (`Cadeia::continuar_tirando_de`). Um registro que ninguém mais segura
  entra na adotada como está — o mesmo `Arc`, com a sequência, o tempo,
  o anterior e o elo dela: ninguém o vê mudar (`Arc::get_mut`). O que
  alguém ainda segura — um leitor com o ponteiro dele, uma referência
  fraca — não muda: o da adotada é uma cópia, o único pedido que sobra
  com a trava, e que um boot de verdade não faz (a suíte confere zero
  copiados nas reaberturas que comparam a cadeia adotada e na que vigia
  a trava da auditoria, e exatamente os quatro no caso que segura de
  propósito). O que sai
  pela ponta da adotada, e o original copiado, vão para um vetor
  reservado antes — dois ponteiros por registro do boot, 16 KiB — e são
  soltos depois, com a cadeia do boot já vazia.
- **A gravada troca com a cadeia.** `persistencia::gravada_na_adocao`
  põe a gravada do journal na mesma tomada da trava da auditoria em que a
  cadeia troca; o elo do último gravado e o aviso ao caminho da
  auditoria, depois, como antes. O `audit.head` e o `audit.tail` leem a
  gravada na mesma tomada em que leem a cadeia: os dois mostram a cadeia
  do boot com a gravada de antes, ou a adotada com a do journal, nunca
  uma com a outra.
- `Cadeia::continuar_com`, `repor` e `pular` ficam como estavam: o kernel
  não os usa mais com a trava, e eles são a referência — o oráculo — dos
  testes do hospedeiro e da suíte.

### O que continua com a trava

- **O elo.** Cada registro reposto e cada registro continuado ganha o elo
  — o BLAKE2s do anterior com ele — com a trava, um depois do outro: a C1
  (ver *O que continua com a trava*, na seção dos leitores). Com a cadeia
  do boot cheia, a adoção calcula 1024 elos numa tomada: é o piso dela, e
  em depuração é quase toda ela. Tirar o elo dali — calcular a
  continuação numa cópia isolada e só publicá-la com a trava — mudaria
  quando o elo é calculado em relação à trava, o que a C1 fechou; fica
  como limitação.
- As conferências da reposição e da lacuna; a troca do anel; a troca da
  cadeia, o último número e a gravada, juntos.
- A cópia do registro do boot que alguém segura (acima).

### Por que não perde, não repete, não desordena, e o gate não vê pela metade

- **Uma tomada só.** A continuação, a troca da cadeia, o último número e
  a gravada acontecem na mesma tomada da trava da auditoria: quem a toma
  antes vê a cadeia do boot inteira, com a gravada de antes; quem a toma
  depois vê a adotada inteira, com a gravada do journal. Um registro que
  o gate anexa antes da tomada entra na cadeia do boot e é continuado;
  um que anexa depois entra na adotada, depois dos continuados.
- **A cadeia refeita é privada.** Até a adoção, ela só existe na
  `REPOSTA`, que o gate não lê; o journal recusado nunca a publica.
- **Um escritor só.** A abertura tem a ordem das gravações na mão do
  começo ao fim: o coletor e as gravações esperam a adoção e o registro
  de boot; a gravada só anda depois.
- **Mover não é mudar.** O registro só entra sem cópia quando ninguém
  mais o segura; a sequência, o tempo, o anterior e o elo que ele ganha
  são os da conta de antes (`continuar_com`), registro a registro, nos
  testes.

### O que custa

- **A memória.** O vetor do que a adoção solta — 16 KiB — e o anel vazio
  da lacuna — 8 KiB — são pedidos antes e soltos depois: o pico
  passageiro do boot de um registro sobe 16 KiB (de 6,2 para 21,9 KiB), e
  o dos cenários com a cadeia do boot cheia e com uma lacuna fica o mesmo,
  a menos de 1 KiB — o que sai pela ponta espera a trava solta, em vez das
  cópias que a continuação de antes pedia.
- **O tempo do boot não cai como a retenção.** As mesmas devoluções
  acontecem — fora da trava —, e o mesmo elo é calculado: o total da
  abertura ficou no ruído da medida (ver *A medida, antes e depois*,
  abaixo).

### O que o adversário achou

Nenhuma falha de segurança nem de correção no código do B4 — a C1 de pé,
o formato, a âncora, as lacunas e os contratos iguais, nenhuma segunda
autoridade, nenhum gancho da suíte na compilação de produção. Seis
achados de força de teste e de robustez, dois baixos e quatro
informativos:

1. **A gravada fora do lugar só aparecia por acaso** (baixo). Dita logo
   antes da adoção — depois do gancho da suíte —, ou trocada antes da
   tomada da trava, a gravada do journal voltava a ficar ao lado da
   cadeia do boot, e só o leitor concorrente o via, se uma leitura caísse
   na janela. Agora a suíte tem duas redes, só dela: a gravada só se diz
   gravada até onde a cadeia vai (`auditoria_foi_gravada`), e a da adoção
   só troca com a trava da auditoria e a ordem das gravações na mão
   (`gravada_na_adocao`). As duas mutações reprovam sempre (KM10, KM11).
2. **"Pela metade" mais forte no nome que na conferência** (baixo). Uma
   adoção em duas tomadas, ou em lotes, deixaria o gate ver a cadeia do
   boot esvaziada, ou sem o começo — e a conferência do leitor não via
   isso. Agora: a adoção numa tomada só é uma regra do texto, conferida
   pelo `cargo xtask invariantes` (a continuação, o último número, a
   gravada e a troca dentro de uma tomada só da trava, uma vez cada); e o
   leitor acusa o anel vazio com números e a âncora da gênese, e a mesma
   sequência com outra cabeça.
3. **O post-mortem de uma cópia sem memória** (informativo). Se a cópia
   do registro que alguém segura esgotasse a memória no meio da adoção, a
   falha fatal destravaria a cadeia do boot sem o começo do anel. No boot
   de produção ninguém segura ponteiros antes da abertura — o canal, o
   NSF e os processos sobem depois —: fica como limitação, abaixo.
4. **Os registros do boot que já saíram do anel** (informativo, de antes
   do B4). A continuação só leva o anel da cadeia do boot: mais de 1024
   decisões antes de o journal ser lido perderiam as primeiras, sem
   lacuna. Hoje o boot faz uns poucos registros antes; marcar a perda
   seria uma lacuna com o elo de outra numeração — semântica nova, uma
   decisão [C] —, e fica como limitação. Decidido em 30/11/2026 (a
   AUD-ANEL): a limitação escrita, com a medida, a margem e o aviso — ver
   *Os registros do boot antes do journal (a AUD-ANEL)*, abaixo.
5. **A conferência de contiguidade da bancada não reprovava nunca**
   (informativo): a cauda do anel é seguida por construção. Trocada por
   uma de conteúdo: tudo o que o boot seguinte tem de antes dele veio do
   journal, e se diz gravado.
6. **Duas regras da adoção que nada prendia** (informativo). Sem trocar a
   gravada, a adotada aparecia com a gravada de antes — o lado seguro, mas
   não o que esta seção promete —; agora a suíte olha o gate logo depois
   da adoção também (KM12). E o último número guardado depois da tomada
   ficaria atrás de um registro anexado no meio — a regra do texto o pega
   (KM13).

### O que fica de fora

- **O elo com a trava** (a C1). Com a cadeia do boot cheia, a adoção
  calcula 1024 elos numa tomada; em depuração, é quase toda ela. Calcular
  a continuação numa cópia isolada, fora da trava, e só publicá-la com
  ela mudaria quando o elo é calculado em relação à trava — o que a C1
  fechou.
- **A cópia do registro segurado**, com a trava: rara — só a suíte a faz —
  e uma por registro segurado.
- **A gravada lida na mesma tomada pelo `audit.head` e pelo `audit.tail`**
  não tem uma mutação que a suíte pegue sempre: lida fora dela, a janela
  seria a de duas leituras seguidas, e só um relatório que caísse entre
  elas na hora da adoção a veria. Fica conferida pelo código e pela
  revisão adversarial.
- Os achados 3 e 4 do adversário, acima.

### Os testes

| Onde | O que confere |
|---|---|
| hospedeiro (`politica`): *continuar tirando é a conta de continuar com*, *o registro que alguém segura é copiado e não muda*, *soltar sem lugar não cresce*, *repor lido é a conta de repor*, *pular trocando é a conta de pular* | contra a conta de antes — `continuar_com`, `repor` e `pular` —, registro a registro (a sequência, o evento, o anterior, o elo), a âncora, a cabeça, a próxima sequência e o tempo: em toda combinação do anel da adotada — vazio, com um, pela metade, cheio, que já deu a volta, depois de uma lacuna — com a cadeia do boot — vazia, com um, pela metade, cheia, que deu a volta —, com o tempo do boot abaixo e acima do do journal; o que sai pela ponta vai para `soltar`, na ordem, e se encadeia com a janela desde a âncora de antes; cada registro do boot que ninguém segurava é o mesmo `Arc`; o segurado — forte ou fraco — não muda, é copiado e solto depois; `soltar` sem lugar não cresce; a reposição com eventos de todos os tamanhos, o anel dando a volta, e cada recusa — fora de sequência, o tempo voltando, o detalhe acima do teto, e juntas — com a mesma palavra, sem mudar a cadeia, o lido de volta inteiro; a lacuna, com o anel em cada estado, a fora de sequência recusada, e o "vazio" que não serve |
| suíte: os seis casos `adocao:` (`kernel/src/testes/adocao.rs`) | a cadeia adotada é a da conta de antes — a do journal refeita direto do disco, continuada com o que a cadeia do boot tinha logo antes da adoção —, registro a registro: com o anel do journal pela metade e cheio, depois de uma compactação, com uma lacuna, com o boot de um registro e com o boot cheio, e no boot seguinte, depois de gravar e de novo; a adotada do journal vazio do primeiro boot começa na gênese, no registro 1, se verifica e é a que o journal tem; os setores que o journal tinha antes do boot continuam os mesmos, byte a byte, e o que o boot gravou é a cadeia continuada; nada pedido nem devolvido ao alocador com a trava da auditoria na adoção, nem com a da cadeia refeita na reposição — com o anel cheio, a lacuna que o esvazia e o boot cheio —, pela conta do próprio alocador, com os controles das duas travas; o registro do boot que alguém segura não muda, e o da adotada é uma cópia; o `audit.head` e o `audit.tail` logo antes da adoção mostram a cadeia do boot com a gravada de antes, e logo depois — antes de o boot seguir — a adotada com a do journal, nunca com a de antes; produtores nos três núcleos secundários, em rajada na hora da adoção, e um leitor num deles (com 4 vCPUs, o do primeiro produtor), nessa reabertura e na seguinte: nada se perde, nada se repete, a ordem de cada produtor fica — os da cadeia do boot antes dos da rajada —, o journal não tem lacuna, e o leitor — que refaz a cadeia a cada 16 leituras — nunca vê a cadeia que não se verifica, a esvaziada, a que muda sem andar, nem a gravada adiante dela. E duas redes da suíte, em toda gravação dela: só se diz gravado o que a cadeia tem, e a gravada da adoção só troca com a trava da auditoria e a ordem das gravações na mão |
| hospedeiro (`xtask`): *a adoção numa tomada só passa*, *a adoção fora de uma tomada só reprova*; e `cargo xtask invariantes` | a continuação, o último número, a gravada e a troca, em `adotar_auditoria`, dentro de uma tomada só da trava, uma vez cada; e reprova duas tomadas — a continuação numa e a troca noutra; a ordem inversa, pela mesma contagem das tomadas (a KM1, nas mutações) —, a continuação fora da trava, a gravada e o último número fora da tomada, a gravada que some e a adoção que some |
| bancada de persistência: *a queda em cada fronteira do registro de boot* | a energia cai seis vezes, nas cinco fronteiras do registro de boot — antes da escrita; depois da escrita, que chegou ao disco, e que se perdeu sem a descarga; depois da descarga, antes do contador; depois do incremento, antes da leitura de volta; e depois do contador, antes da resposta —: a cadeia que o boot continuou vale exatamente quando o registro de boot está no disco — o `policy.load` dele está na cadeia do boot seguinte, gravado, ou não está —; o gravado antes volta igual — o mesmo número, o mesmo elo, o mesmo método —; tudo o que o boot seguinte tem de antes dele se diz gravado; a cadeia se verifica; e continua, com uma operação nova gravada e conferida no boot depois |

### As mutações

Uma de cada vez, sempre restauradas — pela cópia guardada antes de cada
uma; os resumos dos arquivos e o `git status` conferidos a cada lote. As
do hospedeiro (HM), contra os testes de `politica`; as do kernel (KM),
contra os seis casos `adocao:` da suíte, no x86_64, em depuração — as
KM1 a KM4, a KM6 e a KM7 contra o `d6602b4`, e as outras — a KM5, que
não compilou na primeira rodada, a KM7b e as KM9 a KM13 — contra o
`5a0fcd6`, com as redes da suíte; o reforço só acrescentou conferências,
e o código que as da primeira rodada mudam é o mesmo —; e as cinco que
mexem na tomada da adoção (KM1, KM2, KM11, KM12, KM13), também contra o
`cargo xtask invariantes`.

| Mutação | O comportamento que ela quebra | Reprovada por |
|---|---|---|
| HM1 — a lacuna não põe a âncora no elo dela | a âncora: depois de uma lacuna, o primeiro registro se encadeia no elo dela | *pular trocando é a conta de pular* ("a âncora") |
| HM2 — a reposição aceita a sequência errada | a numeração: cada registro reposto é o seguinte | *repor lido é a conta de repor* ("fora de sequência") |
| HM3 — a reposição aceita o tempo que volta | o tempo que não volta, numa cadeia que atravessa boots | o mesmo caso ("o tempo voltando") |
| HM4 — a reposição aceita o detalhe acima do teto | o teto do detalhe: um registro autêntico nunca passa dele, e consertá-lo daria outro elo | o mesmo caso ("detalhe maior que o teto") |
| HM5 — a continuação sem o vínculo: o registro do boot entra com a sequência, o anterior e o elo que tinha | o vínculo: cada registro continuado se encadeia no anterior da adotada | *continuar tirando é a conta de continuar com*, *o registro que alguém segura…*, *soltar sem lugar…* ("a janela") |
| HM6 — a lacuna pula um a menos | a sequência depois de uma lacuna | *pular trocando…* ("a última") |
| HM7 — a lacuna não esvazia o anel | a janela depois de uma lacuna: só o que vem depois dela | *pular trocando…* ("o anel que voltou") |
| HM8 — a continuação perde o último registro do boot | nada se perde na publicação | os três da continuação ("a janela") |
| HM9 — a continuação pula o registro que alguém segura | nada se perde, mesmo o que um leitor segura | *o registro que alguém segura…*, *soltar sem lugar…* |
| HM10 — a continuação põe duas vezes o registro copiado | nada se repete | os mesmos dois |
| HM11 — `soltar` cresce sem o lugar reservado | nada pedido com a trava | *soltar sem lugar não cresce* |
| HM12 — a lacuna aceita um anel vazio sem o lugar da cadeia | o anel da cadeia refeita não cresce depois de uma lacuna | *pular trocando…* ("sem lugar: o vazio voltou mudado") |
| KM1 — a adoção em duas tomadas: publica a cadeia do journal e continua a do boot depois | só o estado inteiro é publicado | *produtores em rajada…* ("um produtor perdeu, repetiu ou desordenou um registro"); e o `xtask invariantes` (*o registro do boot que alguém segura…* também falha, mas só porque a mutação deixa de contar os copiados) |
| KM2 — a adoção solta a trava antes de a cadeia estar pronta: tira a do boot e a continua fora | a trava só se solta com o estado pronto | o mesmo, e pelo mesmo motivo o do segurado; e o `xtask invariantes` |
| KM3 — a gravada do journal publicada antes da adoção, como antes do B4 | nenhum estado intermediário visível ao gate | *a gravada troca com a cadeia…* ("no meio da abertura, o gate mostrou a gravada do journal com a cadeia do boot") e o leitor de *produtores em rajada…* ("a gravada adiante") |
| KM4 — a adoção sem o lugar reservado para o que solta | nada devolvido com a trava da auditoria | *nada pedido nem devolvido…* ("a adoção pediu ou devolveu memória") |
| KM5 — o que sai pela ponta do anel cheio, solto com a trava da cadeia refeita | nada devolvido com a trava da cadeia refeita | *nada pedido nem devolvido…* ("a reposição pediu ou devolveu memória") |
| KM6 — a lacuna esvazia o anel com a trava da cadeia refeita (`pular`) | o mesmo | *nada pedido nem devolvido…* ("a reposição pediu ou devolveu memória") |
| KM7 — a cadeia refeita criada como antes do B4, `*REPOSTA.lock() = Some(Cadeia::nova(..))` | — | **passa: equivalente quanto à trava** — o Rust avalia o valor de uma atribuição antes do lugar, e a cadeia já nascia antes de a trava ser tomada, só com as interrupções mascaradas; e a velha, que seria solta com a trava, não existe nas reaberturas em que a suíte vigia a trava: a adoção de antes a tirou. A forma que de fato cria a cadeia com a trava na mão é a KM7b |
| KM7b — a cadeia refeita criada com a trava já tomada, e a velha solta com ela | nada pedido com a trava da cadeia refeita | *nada pedido nem devolvido…* ("a reposição pediu ou devolveu memória") |
| KM9 — o registro de boot gravado antes da adoção | nenhuma gravação antes de a reconstrução acabar | os seis casos `adocao:` — o registro de boot leva a cadeia do boot com a numeração dela, e o boot seguinte acha o journal fora de sequência ("registro da auditoria fora de sequência", "a reabertura deixou a persistência indisponível") |
| KM10 — a gravada do journal dita logo antes da adoção, depois do gancho da suíte (o achado 1 do adversário) | a gravada nunca passa da cadeia | a rede da suíte em `auditoria_foi_gravada`: o kernel para ("a gravada passou da cadeia da auditoria") na primeira reabertura |
| KM11 — a gravada da adoção trocada antes da tomada da trava (o achado 1) | a gravada troca com a cadeia | a rede da suíte em `gravada_na_adocao`: o kernel para ("a gravada da adoção fora da tomada da cadeia") já no boot da suíte; e o `xtask invariantes` |
| KM12 — a adoção sem trocar a gravada (o achado 6) | a adotada nunca aparece com a gravada de antes | *a gravada troca com a cadeia…* ("logo depois da adoção, o gate mostrou a adotada com a gravada de antes"); e o `xtask invariantes` |
| KM13 — o último número guardado depois da tomada (o achado 6) | o número do último registro não volta | o `xtask invariantes` — **só ele**: os casos `adocao:` e `travas:` passam (a rodada filtrada imprime 973 de 973, e os de fora do filtro contam como passados); o número só ficaria atrás de um registro que o gate anexasse entre a tomada e a escrita dele, e só até o registro seguinte — e quem o lê (o despertador do tecido de segurança, o atraso do caminho da auditoria, o pedido de parar a máquina, a captura da rede) o veria atrás nesse intervalo |

Na última rodada de cada uma: as 12 do hospedeiro e 12 das 13 do kernel
reprovaram — a KM13 só pela regra do texto, como devia —; a que passa,
a KM7, é equivalente, explicada na tabela. A KM8 do roteiro — o
`audit.head` lendo a gravada fora da tomada — foi tirada antes de rodar:
nenhum teste a pegaria sempre (ver *O que fica de fora*, acima).

### A medida, antes e depois

A mesma instrumentação temporária dos dois lados — nunca commitada —, no
código de antes (o `bcfa014`) e no do B4, só com os pontos de medida no
lugar novo de cada coisa: um caso da suíte reabre a persistência em sete
cenários — logo depois do boot (s0), depois de uma compactação (s1), com
500 e com 3 000 registros a mais no journal (s2, s3), com uma lacuna (s4),
com a cadeia do boot cheia, de 1024 registros (s5), e com ela cheia e três
núcleos auditando sem parar durante a reabertura (s6) —, e mede a mesma
carga sem reabertura (s7), para comparar a espera do gate. O boot da própria
suíte entra também: um journal vazio, com a cadeia do boot de um registro.
Cada seção conta o tempo com a trava na mão, com as interrupções
mascaradas e esperando a trava, e os pedidos e as devoluções ao alocador
do núcleo, dentro e fora dela. No QEMU com TCG, 4 vCPUs num hospedeiro de
4 CPUs: o tempo de uma seção inclui o que o hospedeiro tirou da vCPU, e
os maiores valores oscilam de uma rodada para outra; as contas de pedidos
e devoluções são exatas.

**A trava da auditoria na adoção** — a do gate:

| | x86_64, depuração | x86_64, `release` | aarch64, depuração | aarch64, `release` |
|---|---|---|---|---|
| retida, boot de 5 registros, maior (s0–s4) | 1,22 ms → 764 µs | 167 µs → 139 µs | 1,13 ms → 516 µs | 184 µs → 106 µs |
| retida, boot cheio (s5) | 199,3 ms → 59,4 ms | 16,7 ms → 9,89 ms | 192,2 ms → 42,6 ms | 12,9 ms → 3,50 ms |
| retida, boot cheio com 3 núcleos auditando (s6) | 331,2 ms → 83,2 ms | 45,8 ms → 10,9 ms | 285,9 ms → 42,1 ms | 31,4 ms → 5,12 ms |
| mascarada, boot cheio (s5) | 199,8 ms → 59,7 ms | 16,7 ms → 9,92 ms | 192,4 ms → 42,9 ms | 12,9 ms → 3,51 ms |
| mascarada, boot cheio com 3 núcleos (s6) | 331,6 ms → 83,6 ms | 45,9 ms → 11,0 ms | 286,3 ms → 42,5 ms | 31,5 ms → 5,12 ms |
| pedidos/devoluções com ela, boot cheio (s5) | 4098/4098 → 0/0 | 4098/4098 → 0/0 | 4098/4098 → 0/0 | 4098/4098 → 0/0 |
| espera da adoção pela trava (s6) | 7 µs → 58 µs | 1 µs → 1 µs | 5 µs → 5 µs | 1 µs → 1 µs |
| o resto, fora da trava (s5) | 69,9 ms → 42,0 ms | 3,74 ms → 3,66 ms | 40,0 ms → 38,6 ms | 3,68 ms → 9,87 ms |
| pedidos/devoluções fora (s5) | 0/4099 → 1/4100 | 0/4099 → 1/4100 | 0/4099 → 1/4100 | 0/4099 → 1/4100 |

**A espera do gate pela trava**, com três núcleos auditando sem parar:

| | x86_64, depuração | x86_64, `release` | aarch64, depuração | aarch64, `release` |
|---|---|---|---|---|
| maior, durante a reabertura (s6) | 333,9 ms → 83,0 ms | 45,9 ms → 10,9 ms | 286,1 ms → 41,9 ms | 31,4 ms → 9,31 ms |
| acima de 1 ms, durante a reabertura (s6) | 326 de 83328 → 290 de 83578 | 55 de 67032 → 63 de 83336 | 156 de 54572 → 135 de 58850 | 20 de 32012 → 36 de 33733 |
| maior, sem reabertura (s7) | 6,36 ms → 2,03 ms | 1,91 ms → 1,66 ms | 2,45 ms → 4,13 ms | 1,30 ms → 421 µs |

**A trava da cadeia refeita**, na reposição:

| | x86_64, depuração | x86_64, `release` | aarch64, depuração | aarch64, `release` |
|---|---|---|---|---|
| registro reposto, mascarada, maior (s0–s5) | 2,46 ms → 2,40 ms | 226 µs → 324 µs | 4,33 ms → 1,88 ms | 220 µs → 235 µs |
| registro reposto, mascarada, maior (s6) | 4,37 ms → 2,80 ms | 4,42 ms → 1,01 ms | 5,21 ms → 6,66 ms | 19,5 ms → 2,04 ms |
| registros repostos acima de 50 µs (s0–s6) | 18726/18726 → 18726/18726 | 3234/18726 → 46/18726 | 18712/18712 → 18712/18712 | 2304/18712 → 34/18712 |
| a lacuna, mascarada (s4) | 40,8 ms → 648 µs | 4,51 ms → 275 µs | 40,1 ms → 497 µs | 16,1 ms → 313 µs |
| a lacuna, mascarada (s6) | 338,4 ms → 31 µs | 169,0 ms → 7 µs | 351,0 ms → 32 µs | 85,5 ms → 9 µs |
| pedidos/devoluções com ela, reposição (s4) | 4549/10011 → 0/0 | 4549/10011 → 0/0 | 4547/10002 → 0/0 | 4547/10002 → 0/0 |
| pedidos/devoluções com ela, lacuna (s4) | 0/4098 → 0/0 | 0/4098 → 0/0 | 0/4098 → 0/0 | 0/4098 → 0/0 |
| a cadeia refeita nasce, mascarada (s5) | 85 µs → 21 µs | 20 µs → 5 µs | 111 µs → 19 µs | 15 µs → 15 µs |

**O tempo e a memória da abertura** — a primeira rodada; a segunda, das configurações `release`, logo abaixo:

| | x86_64, depuração | x86_64, `release` | aarch64, depuração | aarch64, `release` |
|---|---|---|---|---|
| o journal lido e reposto (s5) | 3075,0 ms → 3025,3 ms | 184,8 ms → 209,8 ms | 2502,1 ms → 2354,7 ms | 139,1 ms → 301,0 ms |
| a adoção inteira, dentro e fora (s5) | 269,8 ms → 102,1 ms | 20,6 ms → 13,7 ms | 232,6 ms → 81,7 ms | 16,7 ms → 13,6 ms |
| a abertura inteira (s5) | 6775,1 ms → 6054,2 ms | 478,9 ms → 508,5 ms | 5124,3 ms → 4574,0 ms | 275,4 ms → 488,2 ms |
| a abertura inteira (s6) | 10248,8 ms → 9514,0 ms | 2057,7 ms → 1728,2 ms | 8172,4 ms → 7485,3 ms | 1230,6 ms → 1116,3 ms |
| o pico passageiro do heap, acima do começo e do fim (s4) | 42,2 KiB → 42,2 KiB | 42,2 KiB → 42,2 KiB | 42,2 KiB → 42,2 KiB | 42,2 KiB → 42,2 KiB |
| o pico passageiro do heap, acima do começo e do fim (s5) | 384,5 KiB → 384,5 KiB | 384,5 KiB → 384,5 KiB | 384,5 KiB → 384,5 KiB | 384,5 KiB → 384,5 KiB |
| o pico passageiro do heap, acima do começo e do fim (s6) | 384,9 KiB → 384,6 KiB | 384,9 KiB → 384,9 KiB | 385,2 KiB → 385,0 KiB | 384,6 KiB → 384,9 KiB |

**A segunda rodada**, nas configurações `release` — a mesma
instrumentação, de novo, dos dois lados (a primeira e a segunda, em cada
célula):

| | x86_64: antes, 1ª e 2ª | x86_64: depois, 1ª e 2ª | aarch64: antes, 1ª e 2ª | aarch64: depois, 1ª e 2ª |
|---|---|---|---|---|
| adoção, retida (s5) | 16,7 ms; 18,7 ms | 9,89 ms; 6,34 ms | 12,9 ms; 15,4 ms | 3,50 ms; 3,34 ms |
| adoção, retida (s6) | 45,8 ms; 47,1 ms | 10,9 ms; 8,86 ms | 31,4 ms; 31,1 ms | 5,12 ms; 3,71 ms |
| espera do gate, maior (s6) | 45,9 ms; 44,3 ms | 10,9 ms; 9,35 ms | 31,4 ms; 31,2 ms | 9,31 ms; 3,69 ms |
| a lacuna, mascarada (s4) | 4,51 ms; 3,52 ms | 275 µs; 260 µs | 16,1 ms; 4,81 ms | 313 µs; 246 µs |
| a lacuna, mascarada (s6) | 169,0 ms; 131,1 ms | 7 µs; 8 µs | 85,5 ms; 89,4 ms | 9 µs; 7 µs |
| registro reposto, mascarada, maior (s6) | 4,42 ms; 3,23 ms | 1,01 ms; 113 µs | 19,5 ms; 3,26 ms | 2,04 ms; 1,63 ms |
| a abertura inteira (s5) | 478,9 ms; 287,8 ms | 508,5 ms; 498,3 ms | 275,4 ms; 293,2 ms | 488,2 ms; 327,0 ms |
| a abertura inteira (s6) | 2057,7 ms; 1663,7 ms | 1728,2 ms; 1808,8 ms | 1230,6 ms; 1212,4 ms | 1116,3 ms; 1011,3 ms |

**O tempo da abertura só com as marcas.** A instrumentação de cima mede
cada seção, e no "depois" ela mede três por registro reposto — a
preparação, a trava e o que se solta depois — em vez de duas: no TCG,
isso pesa na reposição de um journal grande. Para comparar o tempo total
sem esse peso, a mesma medida só com as marcas de tempo — nenhum
contador por seção, nenhum gancho no alocador —, dos dois lados, duas
rodadas de cada, alternadas:

*x86_64, `release`* — em ms; antes (1ª; 2ª) → depois (1ª; 2ª):

| | a reposição do journal | a adoção, dentro e fora | a abertura inteira |
|---|---|---|---|
| s3 | 92; 103 → 95; 93 | 0; 0 → 0; 0 | 347; 386 → 341; 339 |
| s4 | 186; 177 → 176; 180 | 0; 0 → 0; 0 | 438; 427 → 454; 431 |
| s5 | 169; 175 → 171; 172 | 17; 17 → 10; 9 | 452; 507 → 455; 446 |
| s6 | 1220; 1199 → 1002; 1097 | 103; 176 → 149; 148 | 1732; 1874 → 1589; 1730 |

*aarch64, `release`* — em ms; antes (1ª; 2ª) → depois (1ª; 2ª):

| | a reposição do journal | a adoção, dentro e fora | a abertura inteira |
|---|---|---|---|
| s3 | 83; 98 → 76; 95 | 0; 0 → 0; 0 | 153; 169 → 143; 161 |
| s4 | 121; 132 → 114; 118 | 0; 0 → 0; 0 | 197; 215 → 188; 192 |
| s5 | 114; 109 → 109; 114 | 15; 15 → 7; 7 | 233; 222 → 212; 234 |
| s6 | 795; 726 → 705; 835 | 118; 139 → 125; 187 | 1166; 1105 → 1077; 1286 |

**O que a medida mostra.**

- **Nada pedido nem devolvido com as travas**, nas quatro configurações:
  na adoção com a cadeia do boot cheia, 4 098 pedidos e 4 098 devoluções
  viraram nenhum; na reposição de um journal com uma lacuna, 4 549
  pedidos e 10 011 devoluções no x86_64 (4 547 e 10 002 no aarch64)
  viraram nenhum, e a lacuna, que devolvia o anel inteiro, também.
- **A retenção da adoção caiu ao elo.** Com a cadeia do boot cheia, a
  trava da auditoria foi de 199 para 59 ms (x86_64, depuração), de 16,7
  para 9,9 ms (x86_64, `release`), de 192 para 43 ms (aarch64,
  depuração) e de 12,9 para 3,5 ms (aarch64, `release`); com três núcleos
  auditando, de 331 para 83, de 45,8 para 10,9, de 286 para 42 e de 31,4
  para 5,1 ms — e, na segunda rodada de `release`, de 18,7 para 6,3 e de
  15,4 para 3,3 ms, e de 47,1 para 8,9 e de 31,1 para 3,7 ms. O que sobra
  é o BLAKE2s de 1024 registros, um depois do outro — a C1 —, e é o
  piso: em depuração, ele é quase toda a tomada.
- **A espera do gate durante a reabertura** acompanhou: a maior foi de
  334 para 83 ms, de 45,9 para 10,9, de 286 para 42 e de 31,4 para 9,3
  ms (na segunda rodada de `release`, de 44,3 para 9,4 e de 31,2 para 3,7
  ms). Sem reabertura, a maior espera da mesma carga fica entre 0,4 e
  6,4 ms nos dois lados: o ruído do TCG.
- **A seção mascarada da lacuna** foi de 4,5 a 40,8 ms para 0,28 a 0,65 ms
  (s4) — e, com três núcleos usando o alocador, de 85 a 351 ms para 7 a
  32 µs (s6): ela só troca o anel. Cada registro reposto, em `release`,
  passou de 3 234 (x86_64) e 2 304 (aarch64) seções acima de 50 µs, em
  cerca de 18 700, para 46 e 34; em depuração, todas continuam acima de
  50 µs — o elo em depuração custa de 50 a 100 µs.
- **A cadeia que um boot de verdade adota** — a do boot da suíte, com um
  registro — segura a trava menos tempo também (1,47 → 1,05 ms em
  depuração e 0,44 → 0,29 ms em `release` no x86_64; 1,52 → 1,05 ms e
  0,48 → 0,25 ms no aarch64),
  mas aí a conta é pequena dos dois lados: o que domina é a primeira vez
  que o TCG traduz o código.

**O que ela não mostra.**

- **O tempo total não cai como a retenção.** As mesmas devoluções
  acontecem, fora da trava, e o mesmo elo é calculado: a reposição do
  journal custa o mesmo trabalho, e, só com as marcas, ela mede o mesmo
  dos dois lados (s5: 169 e 175 → 171 e 172 ms no x86_64; 114 e 109 →
  109 e 114 ms no aarch64). A adoção inteira, dentro e fora da trava,
  ficou mais curta — sem as cópias: de 17 para 9–10 ms e de 15 para 7 ms
  no s5 —, e a abertura inteira ficou no ruído (s5: 452 e 507 → 455 e
  446 ms; 233 e 222 → 212 e 234 ms). Com a instrumentação inteira, as
  rodadas pareciam dizer outra coisa — a abertura do s5 no aarch64 em
  `release` de 275 para 488 ms numa rodada, com a do s4, que tem
  praticamente o mesmo journal, de 353 para 233 —: era o peso da medida
  por seção, somado ao ruído das fases que o B4 não toca — o TPM e o
  disco, antes da leitura e depois da adoção, que no x86_64 em `release`
  levaram 149 ms numa rodada e 26 ms na outra, com o mesmo código. Em
  depuração, a abertura inteira foi de −18 % a +4 % (s0 a s6), com a
  instrumentação inteira.
- **A memória.** O pico passageiro é o mesmo nos cenários com a cadeia do
  boot cheia e com a lacuna (384,5 e 42,2 KiB, a menos de 1 KiB); no boot
  de um registro, sobe 16 KiB (de 6,2 para 21,9 KiB) — o vetor do que a
  adoção solta, reservado para um anel inteiro.

### O estado: concluído

O B4 está concluído desde 13/11/2026, sem nada dele em aberto. Os commits
são os de 13/11: `7405810` (a reconstrução), `d6602b4` e `5a0fcd6` (os
testes), `fc00aab` (a adoção numa tomada só, conferida também pelo `cargo
xtask invariantes`) e `42ea951` (esta seção). A validação final é a CI 494,
verde inteira — os 28 jobs — no `5999520`, que leva também a correção da
pilha da rodada da hora (`c872aa0`, `fad75aa`, `fc79567` e `5999520`; ver o
README, *A pilha*): a CI 490 a achou enquanto validava o B4, e ela não era
dele. O B4 não reabriu a C1 — o elo continua com a trava —, o formato do
journal, a cadeia em BLAKE2s, o Gate, a Policy, a identidade nem a
semântica da persistência.

O que fica não é pendência do B4: o que *O que fica de fora* lista, acima
— o elo com a trava, pela C1; a cópia do registro segurado, com a trava; a
gravada lida na mesma tomada sem uma mutação que a suíte pegue sempre; e os
achados 3 e 4 do adversário. O travamento da CI 492, na bancada da
atualização do x86, também não é do B4: ele está no caminho do pânico, e
não toca a auditoria — ver *O pânico que parava na primeira linha (CI
492)*, abaixo.

### Os registros do boot antes do journal (a AUD-ANEL)

A limitação do achado 4, acima, decidida pelo dono em 30/11/2026 (a
[AUD-ANEL](DECISOES.md#aud-anel-fechada), a alternativa (b)): o limite fica,
como limitação escrita, **com** a medida, uma margem e a detecção da
aproximação no boot — e não depois da perda. Nenhum registro de auditoria
novo, nenhuma numeração nova: a cadeia, o journal e a adoção não mudam.

- **A medida.** A adoção (`autorizacao::adotar_auditoria`) conta, na
  tomada que ela já faz, quantos registros a cadeia do boot tinha no anel,
  e, fora dela, quantos o boot fez antes de o journal ser lido — a próxima
  sequência da cadeia do boot, que a continuação não apaga. Medido em
  1/12/2026, com quatro núcleos: o boot da suíte e o da fumaça — os
  maiores da bancada, com 4 agentes, 1 pessoa, 9 papéis e 3 fontes de hora
  no disco — fazem **1 registro** antes do journal, nas duas arquiteturas
  (o `policy.load` da política do disco; a fumaça do x86 diz no log o
  mesmo número nos dois boots dela, e a do ARM não traz o log do kernel na
  saída, com o mesmo caminho de boot da suíte). O número não cresce com a
  configuração: as pessoas, os agentes e os dispositivos são carregados
  sem registro de auditoria. A reabertura da suíte
  (`com_a_persistencia_fechada`) faz 2 — a política da imagem de volta —,
  e os casos que reabrem de propósito com o anel cheio passam dele, e o
  log diz quantos saíram, como deve.
- **A margem.** `autorizacao::MARGEM_DO_BOOT_NO_ANEL` é a metade do
  anel: 512 de 1024. O boot de hoje fica 512 vezes abaixo dela, e o que
  poria registros antes do journal — um carregamento que audite por
  pessoa, por agente ou por dispositivo do disco — teria de crescer
  centenas de vezes para chegar a ela; a metade deixa a outra metade do
  anel entre o aviso e a primeira perda.
- **A detecção, em produção.** A adoção diz no log, fora da trava, a conta
  e a margem (`auditoria: o boot fez N registro(s) antes do journal:
  margem de 512 no anel de 1024`); acima da margem, um aviso (`warn`:
  `... acima da margem ...: perto de perder os primeiros`); acima do anel,
  um erro com quantos saíram sem lacuna. Passar da margem é o sinal de que
  a alternativa (a) — a lacuna marcada, uma [C] — voltou ao dono.
- **A detecção, na suíte.** O caso `adocao: o boot de verdade fez poucos
  registros antes do journal, dentro da margem do anel, e a adocao acima
  da margem avisa no log` reprova quando o boot da suíte — o da primeira
  adoção — passa da margem, ou não registra nada (a conta cega); confere a
  regra da ocupação nas bordas (a margem, uma acima, o anel, o anel e
  cinco); e, pela reabertura da suíte, que a adoção com o boot na margem
  não avisa e a com um a mais avisa, uma vez, no log.

## O pânico que parava na primeira linha (CI 492)

Na CI 492 (`fad75aa`, o job da atualização do x86), o cenário `a versao
nova que entra em panico na tentativa` reprovou num boot de tentativa que
não andou: a serial com o último passo do kernel — `[   65]     4460ms
info  smp      4 de 4 nucleo(s) ligado(s)` —, uma linha em branco, e nada
mais por 120 segundos. O QMP disse `running`: a CPU#0 em
`ffff8000002a7c9f`, com as interrupções desligadas, fora de um `hlt`,
RFL=0x97 (CF, PF, AF e SF); as outras três num `hlt` em
`ffff8000003d869d`, com as interrupções desligadas, RFL=0x86. A linha em
branco é a primeira do handler de pânico (`kernel/src/main.rs`, `fn
panic`); a segunda — `!!! PANICO NO KERNEL !!!` — não saiu, e a tentativa
não reiniciou. A CI 493 e a 494 passaram nesse cenário, e oito rodadas
locais dele — 24 pânicos — também.

**O que não se sabia.** O ELF daquela execução não existia mais fora do
runner, e o diagnóstico só tinha os endereços. Uma compilação local põe as
funções noutros lugares — o mesmo `0x3d869d`, aqui, caía num `int3` de
enchimento —, e o `nightly` sem data do `rust-toolchain.toml`, os caminhos
do runner nas localizações de pânico do `.rodata` (que vem antes do
`.text`) e a falta de um build-id tiravam a esperança de reconstruí-lo.

### O incidente: o estado das CPUs com o ELF da execução

Daqui em diante, a bancada guarda o incidente de toda máquina que deixa de
andar — menos a de disco cortado da bancada da identidade, que pode não
atender por desenho —; ver `xtask/src/incidente.rs`, e o resumo dele no
README. Num diretório de `target/incidentes/`, com o cenário e o motivo:
cada CPU —
os registradores inteiros, o endereço, a base de carga do kernel e o
endereço no ELF, a função e a linha, as interrupções, o `hlt`, os retornos
na pilha e, no x86, os quadros de interrupção, com o lugar interrompido e
a pilha dele —; o ELF do kernel, achado entre os que este processo
compilou pela conferência na memória da máquina parada — o código igual
ao do arquivo, com as relocações aplicadas, e, no x86, o cabeçalho e os
cabeçalhos de programa na base —, o SHA-256 dele, uma cópia, e o `rustc
-Vv`; os estáticos das travas, das marcas e dos contadores do caminho que
imprime e que para; pelo monitor, no x86, o APIC de cada CPU, o PIC e as
UARTs — no ARM, as interrupções e o registrador de marcas da PL011 —; e a
etapa do boot e os últimos bytes da serial. A CI sobe `target/incidentes/`
como artefato do job que reprova ou é cancelado, e o cenário `o incidente
de uma maquina parada`, da bancada de persistência, confere a captura de
ponta a ponta nas duas arquiteturas, com as ferramentas do runner, numa
máquina de pé que ela para e solta.

**A procura das imagens do firmware matava o emulador do ARM.** A procura
que a CI 436 trouxe (ver *O firmware parado da CI 436*) segue os endereços
da pilha, e as tabelas de páginas mapeiam os dispositivos também: no
primeiro ensaio do cenário no ARM, um valor da pilha da CPU#0 levou a
procura a `0x7ff1000..0x8001000` — o fim da flash e o começo do
distribuidor do GIC, no `virt` —, e o emulador morreu nesse pedido, sem uma
linha no erro, levando o resto do diagnóstico junto. A procura agora só lê
a RAM e a flash da máquina — nenhum dispositivo (`firmware::SoNaRam`) —, e
o incidente do kernel é guardado antes dela.

### As hipóteses

Três especialistas leram o caminho, cada um por um lado — o pânico, os
núcleos e a parada, a serial e a bancada —, sem rodar nada:

- **A UART, descartada.** A COM1 da bancada vai para um arquivo regular, e
  o 16550 do QEMU (lido no fonte do 8.2.2 e do 10.2.0) só deixa o THRE
  apagado se a escrita no chardev devolver `EAGAIN`, o que um arquivo
  regular nunca faz; a espera do kernel pela FIFO tem orçamento — de 5 a
  10 s por chamada, estimados —, e depois dele o relato seguiria e a
  tentativa reiniciaria; e as flags do laço da UART são outras (0x93 no
  `inb`, CF=0 no `pause`).
- **A trava da serial tomada por um núcleo que não parou, descartada.** Os
  três estavam no `hlt` com as interrupções desligadas, e um núcleo que não
  parasse estaria girando, ou num `hlt` com elas ligadas.
- **Um pânico aninhado, uma falha, um laço sem fim no desenho,
  descartados.** Os três escreveriam alguma coisa, ou reiniciariam; os laços
  do desenho têm teto, e, na escrita do console e no tique, o compositor
  toma a trava dele só por `try_lock` — o tamanho da tela do virtio-gpu,
  que ia pela trava do dispositivo, o adversário achou depois (ver *O que
  o adversário achou*, abaixo), e a máquina da bancada desenha pelo
  adaptador linear, sem ele.
- **A que sobrou: um tique no meio do relato.** O handler de pânico rodava
  com as interrupções como o fio as deixou — ligadas, num pânico de fio —,
  e cada `serial_println!` só as mascara por dentro. A primeira linha do
  relato custa centenas de milissegundos em depuração — ela rola o console
  e reapresenta a tela —, e o tique do APIC (o vetor 48) fica pendente; no
  `sti` do fim dela, ele entra. Na CPU#0, o núcleo dos dispositivos, o
  tique toma a trava dos dormentes (`tarefas::relogio::tique`), e, para
  acordar um fio vencido, a do escalonador (`fios::acordar`, que não olha
  se o escalonador foi congelado). Se a NMI de parada pegou um dos outros
  núcleos no meio da seção crítica de uma delas, ele não a solta nunca: a
  CPU#0 gira no `lock` dela para sempre, com as interrupções desligadas — o
  tique entra por um portão de interrupção —, sem escrever nada. As flags
  do giro, num `lock` em depuração, são as do `cmp` do painel com a senha:
  com o painel uma senha atrás, exatamente 0x97; e o `pause` do TCG deixa o
  RIP no `jmp` de `lock+0x4f` — um endereço que termina em `f`, como o da
  CI 492 (`0x2a7c9f − 0x4f` é múltiplo de 16, como o começo de toda
  `lock`). E o RFL dos outros três é o do laço de parada de `atender_nmi`:
  estavam dentro do handler da NMI.

O `traps::fatal` não tinha o problema: ele entra por um portão de
exceção, que já mascara as interrupções.

### A causa, demonstrada

Uma bandeira nova do plano das quedas (a 6, com a 5 — ver
`kernel/src/quedas.rs`) põe, antes do pânico do ponto da confirmação, um
fio fixo no núcleo 1 segurando a trava dos dormentes, com as interrupções
mascaradas — soltando-a por um instante a cada poucas centenas de
microssegundos, para o tique da CPU#0 passar —, e a segura de vez quando o
pânico reivindica o fim: no x86, a NMI o para, quase sempre, com ela na
mão (ver *O alcance da injeção*, em *O que fica*). É a sequência da
hipótese, sem depender de a NMI cair ali por acaso. E o cenário novo da
bancada da atualização, `o panico na tentativa com um nucleo parado
segurando a trava do relogio`, a exige em toda tentativa.

Sem correção nenhuma, no x86, a primeira tentativa parou como a CI 492, e o
incidente — o primeiro de verdade da captura — disse o resto:

| O que se viu | A CI 492 | A reprodução por injeção |
|---|---|---|
| a serial | o último passo, uma linha em branco, nada mais | o mesmo (o último passo é o aviso do segurador) |
| a CPU#0 | `…2a7c9f`, interrupções desligadas, fora de `hlt`, RFL=0x97 | `<trava::Mutex<[Option<relogio::Espera>; 16]>>::lock+0x4f` (`trava.rs:116`, no kernel da reprodução), interrupções desligadas, fora de `hlt`, RFL=0x97 |
| a pilha da CPU#0 | — | `relogio::tique` (`relogio.rs:220`), num quadro de interrupção que interrompeu `interrupts::enable` — o `sti` do fim de `serial::_print` —, com as interrupções ligadas, dentro do handler de pânico, chamado por `quedas::antes_da_confirmacao` |
| o APIC da CPU#0 | — | o vetor 48 no ISR: dentro do tique, antes do EOI |
| a trava dos dormentes | — | a próxima senha 0x27c, o painel 0x27a: a CPU#0 espera a senha seguinte à do dono |
| as outras CPUs | `…3d869d`, num `hlt`, interrupções desligadas, RFL=0x86 | `x86_64::instructions::hlt`, chamada por `atender_nmi` (`smp.rs:614`), RFL=0x82; o quadro da NMI da CPU#1 interrompeu `segurar_ate_o_fim`, com a trava na mão |
| a COM1 | — | LSR=0x60: o transmissor vazio |
| a parada | — | `PARADOS` e `FIM_PARADOS` = 0b1110, `FIM_SEM_RESPOSTA` = 0, `CONGELADO` = 1 |

O RFL dos parados difere só no PF: a última conta antes do `hlt` é o
epílogo de um `fetch_or`, que soma ao ponteiro da pilha, e a paridade do
byte baixo muda com o endereço dela.

**O que a CI 492 não diz.** Qual trava: a dos dormentes ou a do
escalonador — o ELF daquela execução não existe, e as duas dão a mesma
assinatura. A correção vale para as duas.

**Por que raro, e por que só no x86.** Precisa de um núcleo dentro de uma
dessas seções críticas no instante da NMI, numa janela que depende do
tempo do hospedeiro — e a subida dos núcleos, logo antes do pânico desta
bancada, é, pelo código, quando se espera que eles mais as tomem. No ARM
a parada é uma SGI, que um núcleo com as interrupções mascaradas não ouve:
como as duas travas do tique são tomadas sempre mascaradas — e, desde o
lote B4 do #448, sem o `nomem` na máscara, o compilador também não as tira
de dentro dela —, nenhum núcleo para no meio delas.

### A correção

O handler de pânico mascara as interrupções do núcleo antes de tudo, e
para sempre (`arch::mascarar_as_interrupcoes`), como a falha fatal roda.
Nada no relato depende delas: a serial é por varredura, e a tela, num
pânico do núcleo dos dispositivos, se desenha ali mesmo — o de outro
núcleo fica na serial, ver *O que fica*. Depois do relato, numa
tentativa, ele destrava a paginação — que o reinício do x86 toma, ver *O
que o adversário achou*, abaixo — e a máquina reinicia; fora dela, o
`halt_forever` fica parado — antes, com as interrupções ligadas, o kernel
morto ainda atendia tiques.

No ARM, onde a NMI não existe, a correção vale do mesmo jeito: o segurador
da bandeira 6, mascarado, não ouve a SGI de parada, e fica com a trava na
mão sem parar — o núcleo que não responde, de `nucleos::parada_do_fim` —;
sem a correção, o tique do núcleo que relata a tomaria. Mascarado, o núcleo
que entra em pânico também não ouve a SGI de outro que entre junto: ele
para no `reivindicar_o_fim`, e o dono o conta como sem resposta depois de
um quarto de segundo — como na falha fatal, que a exceção mascara.

### Os testes e as mutações

- **A bancada da atualização**, nas duas arquiteturas: os cenários novos,
  `o panico na tentativa com um nucleo parado segurando a trava do
  relogio` e, no x86, `... segurando a trava da paginacao` — as três
  tentativas, cada uma reiniciada pelo próprio pânico, e a volta; no x86,
  a serial com o segurador armado, o cartaz e o reinício de cada uma (no
  ARM, a serial do cenário são amostras do canal: o que a máquina escreve
  sem a bancada conectada se perde, e o que vale são os boots) —, e os de
  antes, `a versao nova que entra em panico na tentativa` e o da imagem de
  produção que entra em pânico na tentativa. Com as duas correções, os
  quatro passaram no x86 — nas rodadas locais, em 179, 198, 200 e 230 s;
  na CI 495, em 124, 125, 124 e 149 s —, e os três que se aplicam no ARM
  — em 149, 148 e 173 s; na CI 495, em 126, 127 e 154 s.
- **A suíte**: o caso `video: o tamanho da tela nao espera pela trava do
  video`, com o virtio-gpu — o job `video` da CI, nas duas arquiteturas.
- **A bancada de persistência**: `o incidente de uma maquina parada`, nas
  duas arquiteturas — a captura na máquina de pé, o kernel desta execução
  achado na memória, cada CPU simbolizada, e a máquina solta respondendo.
- **Os testes do hospedeiro** do `xtask`: a leitura do ELF e das
  relocações, a conferência na memória (o mesmo kernel relocado aceito; um
  byte, a relocação sem aplicar, a base vazia e outro cabeçalho recusados),
  os registradores do x86 e do ARM, a tabela do `llvm-nm`, a listagem do
  `llvm-objdump`, as chamadas antes de um retorno, os quadros de
  interrupção, a etapa do boot, os últimos bytes, a UART, os caminhos do
  DWARF, o incidente sem kernel desta execução, a pilha lida só nas
  páginas da RAM, pela tradução da CPU, e a procura das imagens só na RAM e
  na flash.

As mutações, uma de cada vez, restauradas:

| | a mutação | o resultado |
|---|---|---|
| M-a | o pânico sem a máscara — o handler de antes (a M19 de `ATUALIZACAO.md`) | reprovada nas duas: no x86, a CPU#0 no `lock` da trava dos dormentes (`trava.rs:122`), com RFL=0x97, dentro do tique que entrou no `sti` do fim da primeira linha, e o segurador na CPU#1 parado pela NMI dentro de `segurar_ate_o_fim`, com ela na mão; no ARM, a CPU#0 no `lock` dela, dentro do tique (`relogio.rs:220`, pelo `gic::tratar`), o segurador na CPU#1 ainda com ela — mascarado, não ouviu a SGI —, e as outras duas paradas pela SGI |
| M-b | a máscara depois de `reivindicar_o_fim` (a M21) | sobreviveu à bancada do x86 — o cenário passou, em 194 s; no ARM, não rodou —, e o `cargo xtask invariantes` a reprova (abaixo) |
| M-c | o reinício do pânico sem destravar a paginação (a M20) | reprovada no x86: o relato inteiro, o "reiniciando", e a CPU#0 no `lock` da trava das tabelas de páginas, chamada por `paginacao::traduzir` — ver *O que o adversário achou*, abaixo |
| M-d | o tamanho da tela do virtio-gpu pela trava do dispositivo — o código de antes | reprovada pela suíte, no x86 com o virtio-gpu: o caso novo esperou por si mesmo, e a suíte encerrou a máquina depois de 600 s sem um caso terminar |

As quatro valem pela última rodada, todas com o segurador em
`trava::Mutex::segurar_ate_o_fim` e o código do pânico deste commit; a
M-a também reprovou antes, no x86, no kernel da reprodução (a tabela
acima).

A M-b não é equivalente: no x86, a janela dela é a espera da parada — de
microssegundos a um milissegundo, contra um tique de 10 ms —, e um tique
ali, com um núcleo ainda não parado segurando uma das travas, travaria do
mesmo jeito; mas o tique que a bancada provoca é o do fim da primeira
linha, centenas de milissegundos depois. No ARM ela não rodou: lá, o
segurador mascarado não responde à SGI, e a espera da parada dura o
quarto de segundo inteiro — pelo código, com a M-b, um tique dela tomaria
a trava presa. O teste ganhou o reforço que a bancada do x86 não dá: o
`cargo xtask invariantes` confere que a primeira
instrução de todo handler de pânico é a máscara
(`conferir_o_panico_mascarado`, com os testes dela — a máscara que some,
que vai para depois da parada ou para um comentário, o handler que some
ou muda de nome, e um segundo handler sem ela).

### O que o adversário achou

O adversário leu a captura, a injeção e a correção, sem rodar nada:
nenhum segundo Gate, Policy, identidade ou cadeia de autoridade; nada da
captura no kernel nem numa imagem; a injeção só com `quedas`; nenhuma
decisão fechada reaberta. E achou:

- **O reinício do pânico tomava a trava da paginação (alto).** No x86, o
  reinício acha o registrador de reinício pela ACPI, e a ACPI traduz
  endereços pela tabela de páginas, com a trava dela
  (`paginacao::traduzir`); o pânico não a destravava, e a falha fatal,
  sim. Um núcleo parado com ela na mão — ou o próprio, se o pânico vier de
  dentro dela, como o `descartar_nos_outros` que entra em pânico com ela
  tomada — deixava a tentativa parada depois do "reiniciando": a mesma
  classe da CI 492, uma linha adiante. **Demonstrado** com a bandeira 7 do
  plano (o segurador com a trava das tabelas de páginas, só no x86 — o
  reinício do ARM, pela PSCI, não passa por ela) e o cenário `o panico na
  tentativa com um nucleo parado segurando a trava da paginacao`: o relato
  inteiro, o "reiniciando", e a CPU#0 no `lock` da trava das tabelas de
  páginas, chamada por `paginacao::traduzir`, com RFL=0x97. **Corrigido**
  como a falha fatal faz: o pânico destrava a paginação antes de
  reiniciar. O cenário passou nas três tentativas.
- **O tamanho da tela do virtio-gpu esperava pela trava do dispositivo
  (médio).** A apresentação da tela vai por `try_lock`, de propósito — o
  compositor apresenta de dentro de qualquer escrita no console, inclusive
  da que um comando do driver faz com a trava na mão —, mas o tamanho da
  tela, perguntado antes, ia pela trava, e esperava por si mesmo, ou pelo
  núcleo parado que a segurasse no relato de um pânico. O modo da tela só
  é lido no `init`: o tamanho passou a ser guardado ali, num atômico, e
  lido sem trava nenhuma. O caso da suíte `video: o tamanho da tela nao
  espera pela trava do video` pergunta o tamanho com a trava na mão (a
  M-d, acima).
- **Baixos, corrigidos:** a pilha da captura, que podia ler um dispositivo
  por um ponteiro estragado, só se lê nas páginas que caem na RAM, pela
  tradução da própria CPU (o `gva2gpa` do monitor); o QMP que estoura o
  prazo não é mais perguntado — as respostas não têm número, e a atrasada
  seria lida como a do pedido seguinte; o kernel achado na memória sem CPU
  nenhuma nele é dito como o de um boot que pode ser anterior, e os
  estáticos dele não se leem; a contagem do cenário no x86 é por linhas
  inteiras — a falha fatal registra o mesmo "reiniciando", pelo log; a CI
  sobe os incidentes também do job que estoura o teto, e limpa
  `target/incidentes` em vez de mudar o caminho do cache (o que trocaria a
  versão de todos os caches); a bancada da identidade,
  que sobe uma máquina de disco cortado que pode não atender, não gera
  incidente dela; a procura das imagens do firmware volta a ler a flash,
  que não tem efeito na leitura; e a máscara do ARM é também uma barreira
  para o compilador.
- **Informativos, que ficam:** o `registradores.txt` é o `info registers
  -a` inteiro, e a `serial.txt`, a serial inteira — de máquinas efêmeras
  da bancada, com as chaves da bancada, e não de um Duke de verdade; e, no
  ARM, um segundo núcleo que entre em pânico junto, já mascarado, não ouve
  a SGI e é contado sem resposta depois de um quarto de segundo, como na
  falha fatal.

Uma segunda leitura, das correções e da captura já corrigidas, não achou
nada crítico, alto ou médio. Três informativos dela viraram correção: o
`cargo xtask invariantes` confere todo `#[panic_handler]`, e não só o
primeiro — dois, cada um sob o `cfg` de uma arquitetura, passariam com a
máscara num só —; o diagnóstico abre uma conexão nova com o QMP quando o
`stop` estoura o prazo, porque a resposta atrasada seria lida como a do
pedido seguinte; e a CI limpa `target/incidentes` num passo próprio, logo
depois do cache, para que um passo que reprove antes da bancada não suba
os incidentes de outra rodada. Os baixos dela, sem uma falha demonstrada,
ficam — ver *O que fica*.

### A reprodução natural

O cenário de antes, `a versao nova que entra em panico na tentativa`, no
kernel sem a correção, repetido em condições que deveriam favorecer a
coincidência — cada rodada são três pânicos:

| as condições | rodadas | pânicos | travamentos |
|---|---|---|---|
| a bancada como na CI, antes da captura | 8 | 24 | 0 |
| as vCPUs num fio só do hospedeiro, em rodízio (`-accel tcg,thread=single`, por um invólucro do QEMU no `PATH`) | 2 | 6 | 0 |
| oito núcleos (`DUKE_NUCLEOS=8`) | 1 | 3 | 0 |
| o emulador, a bancada e o TPM num núcleo só do hospedeiro (`taskset -c 0`) | 1 | 3 | 0 |
| quatro laços girando no hospedeiro, um por CPU | 1 | 3 | 0 |

E a CI 493 e a 494 passaram na bancada inteira. As oito primeiras rodadas
são de antes da captura; as outras cinco, com ela — e ela só age depois de
a bancada desistir da máquina, sem mudar nada antes. As condições da serial
não variaram: com a COM1 num arquivo regular, como na CI, o hospedeiro não
tem como segurá-la (ver *As hipóteses*), e no incidente da reprodução por
injeção o LSR dela dizia o transmissor vazio.

O incidente fica **não reproduzido** naturalmente: a injeção mostrou que
basta um núcleo dentro da seção crítica dos dormentes no instante da NMI —
a do escalonador, pelo caminho do código, pede também um fio que vença o
sono durante o relato, porque o tique só a toma para acordá-lo —, e o que
não se repetiu foi esse instante. A correção vem da causa demonstrada, e
não de o travamento não ter voltado.

### O que fica

- **A trava da CI 492.** A dos dormentes ou a do escalonador: sem o ELF
  daquela execução, não se sabe. As duas dão a mesma assinatura, e a
  correção atua sobre o mecanismo comum — o tique que entrava no relato —,
  e não sobre uma delas.
- **O gatilho natural** — um núcleo dentro de uma dessas seções no instante
  da NMI — não se repetiu em nenhuma rodada local, nem nas condições que o
  favorecem (ver *A reprodução natural*). A causa está demonstrada pela
  injeção, com a assinatura técnica da CI 492; a coincidência que a
  disparou lá, não.
- **O que os especialistas acharam no caminho e não é a causa** — nenhum
  com uma falha demonstrada, e por isso nenhum mudado agora:
  - no x86, `serial::SAIDA_TRAVADA` e `BYTES_DE_SAIDA_PERDIDOS` são das
    duas UARTs juntas: com a COM2 parada (um cliente do canal que não lê),
    cada byte da COM1 religa o orçamento dela, e cada escrita no canal gira
    de novo o orçamento inteiro com as interrupções mascaradas;
  - o `init` do `uart_16550` espera o TEMT sem teto, e o kernel o chama de
    novo na COM2 no boot, com a trava do canal na mão: com um cliente que
    não lê, o boot pararia ali;
  - se o pânico vier de um núcleo secundário, a tela fica com o núcleo dos
    dispositivos, parado — só ele apresenta a tela —, e o relato só chega
    à serial, que no ARM não é o console de uma pessoa;
  - no x86, `parar_os_outros` manda a NMI uma vez e não confere o envio; um
    núcleo ainda em `Partindo` não é parado; e a espera dele, de cem
    milhões de voltas, dura dezenas de segundos em depuração no TCG;
  - o comentário da serial fala em 115 200 baud, e a porta está em 9 600.
- **O que a segunda leitura do adversário achou e fica** — baixos, sem uma
  falha demonstrada, e por isso nada mudado no handler de pânico:
  - um comando do virtio-gpu que estoura a espera no meio do relato —
    numa máquina cuja tela é dele, o que a bancada não usa — registra o
    erro no log, e o registro toma a trava do anel do log e a do eco do
    interpretador, que o pânico não destrava (a falha fatal destrava): um
    núcleo parado no meio de um eco com elas pararia o relato;
  - no x86, um registrador de reinício na memória — a FADT do QEMU o põe
    numa porta, a `0xCF9` — faz o reinício mapear uma página, com a trava
    dos frames, que o pânico não destrava;
  - no ARM, `sem_interrupcoes` mascarava com `nomem` — de antes deste
    trabalho —, e o contrato do `asm!` deixava o compilador passar a
    tomada de uma trava para fora da máscara. O código gerado não o fazia,
    e o lote B4 do #448 tirou o `nomem` de toda escrita do `DAIF` —
    `mascarar_irqs`, `restaurar_irqs`, `ligar_interrupcoes`, o fim de
    `init_interrupcoes` e `smp::parar_este_nucleo` — e do `svc` de
    `ceder_cpu`: a máscara é uma barreira para o compilador, como a do
    pânico (ver *O que o adversário achou*, acima).
- **O alcance da injeção.** No x86, a NMI pode pegar o segurador no
  instante entre soltar a trava e tomá-la de novo — poucas instruções,
  contra mil voltas com ela na mão —, e aquela tentativa passaria sem a
  trava presa; as três de um cenário, só com a mesma coincidência três
  vezes. No ARM, o cenário não confere
  que o segurador se armou — a serial dele são amostras do canal —: um
  segurador que não subisse passaria sem a injeção. A M-a do ARM foi
  reprovada (o incidente mostrou o segurador na CPU#1 com a trava), e é ela
  que mostra que ele sobe.

### O estado: encerrado

A investigação da CI 492 está encerrada desde 15/11/2026, e a referência
final dela é o `6fc5312`: a CI 495 rodou nele e ficou verde inteira — os
28 jobs —, com os cenários do pânico da bancada da atualização nas duas
arquiteturas, o cenário do incidente da bancada de persistência nas duas
e o caso novo da suíte com o virtio-gpu nas duas. Cada coisa fica com o
peso que tem:

- **O incidente original: o gatilho natural não foi reproduzido.** Um
  núcleo dentro da seção crítica de uma das travas do tique no instante
  da NMI não se repetiu nas treze rodadas locais do kernel sem a correção,
  nem na CI 493 e na 494 (ver *A reprodução natural*). A investigação não
  o dá por reproduzido.
- **A causa raiz: demonstrada por injeção controlada, que reproduz a
  assinatura técnica do travamento.** No x86, o segurador da bandeira 6
  reproduziu a da CI 492 — a CPU#0 girando no `lock` de dentro do tique,
  com RFL=0x97, num quadro que interrompeu o `sti` do fim da primeira
  linha do relato, e os outros núcleos parados pela NMI. No ARM, o mesmo
  mecanismo: a CPU#0 no `lock` dos dormentes, dentro do tique, e o
  segurador — mascarado, sem ouvir a SGI — ainda com a trava. Que foi esse
  o mecanismo da CI 492 é a leitura da assinatura e do caminho do código;
  a coincidência que o disparou lá não foi vista.
- **A trava exata da CI 492: não determinada.** A dos dormentes ou a do
  escalonador: sem o ELF daquela execução, não há como dizer, e as duas
  dão a mesma assinatura. A correção não depende dessa resposta: ela
  atua sobre o mecanismo comum que permitia o travamento — o tique que
  entrava no relato de um pânico que rodava com as interrupções ligadas
  —, e não sobre uma das travas.
- **A correção: implementada e validada no x86_64 e no aarch64.** A
  máscara na primeira instrução do handler de pânico e o tamanho da tela
  do virtio-gpu lido sem a trava do dispositivo, nas duas; a paginação
  destravada antes do reinício de uma tentativa, no x86 — o reinício do
  ARM, pela PSCI, não a toma, e o cenário dela não se aplica lá. Nos
  binários de produção — `release`, sem feature nenhuma —, a máscara é a
  primeira instrução do handler depois do prólogo, nas duas arquiteturas;
  no x86, o destravamento da paginação vem antes da chamada do reinício; e
  nada da injeção nem do auxiliar da suíte está neles.
- **A CI 495: 28 de 28 jobs verdes**, no `6fc5312`.
- **A CI 497: 28 de 28 jobs verdes**, no `9e85e0f`, a ponta depois do
  encerramento: desde o `6fc5312` mudaram só a documentação e dois testes
  do `xtask`, e o kernel é o mesmo. A 496, no `260420c`, reprovou nos
  lints com o código igual — o nightly sem data trouxe outro Clippy, que
  passou a acusar o `unnecessary_to_owned` em dois testes do `xtask` —, e
  foi isso que levou o compilador a ter data: ver "O compilador", no
  `CLAUDE.md`.

Na conferência do encerramento, as quatro mutações rodaram de novo no
`6fc5312`, uma de cada vez e restauradas: a M-a reprovada no x86 e no
ARM, com a mesma assinatura; a M-b, pelo `cargo xtask invariantes`; a
M-c, no x86; e a M-d, pela suíte. E o adversário, na leitura final, não
achou nada crítico, alto, médio ou baixo. Dois informativos ficam: depois
de um `stop` que estourou o prazo, a conexão nova com o QMP não o reenvia
— se o QEMU tiver descartado o pedido da conexão largada, o incidente
leria uma máquina ainda andando, sem dizer —; e o invariante lê a fonte
do `main.rs`: um segundo handler sob `cfg_attr`, ou fora do `main.rs`,
escaparia dele, o que só uma evasão deliberada faz.

A captura dos incidentes fica, como ferramenta das bancadas: é ela que
dará o ELF, as CPUs e as travas de um próximo travamento parecido, se ele
vier. E o que *O que fica* lista, acima, continua como limitação, sem
mudança — nenhum daqueles achados tem uma falha demonstrada.
