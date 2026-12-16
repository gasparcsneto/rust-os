# O handoff entre dois Dukes da Pessoa (R15-HANDOFF)

Este documento é o **desenho** do primeiro marco do handoff, antes da
implementação: o que ele faz, com que mensagens, em que programas, com que
testes e em que ordem se constrói. A implementação segue os incrementos,
e o estado de cada um está [no fim](#o-estado).

As decisões são as do dono, de 30/11/2026 ([a
fechada](DECISOES.md#r15-handoff-fechada); a proposta, com as evidências,
em [R15-HANDOFF](DECISOES.md#r15-handoff)):

- **DH-1(a)** — um protocolo de programas sobre a malha que existe: o
  programa da origem manda o estado ao do destino por um fluxo; **só o
  estado viaja**; e, **na dúvida, a origem não solta**;
- **DH-2(a)** — o **acolhedor da Pessoa**: um programa dela no destino, que
  oferece a intenção do handoff; o **aceite só pela entrada dela**; o
  kernel não lança nada por pedido remoto;
- **DH-3(a)** — para onde: **o nome que a Pessoa deu no pareamento**, sem
  lista neste marco — **revista pela I-4a** (7/12/2026): o nome serve para a
  Pessoa escolher, e a operação fica presa à **chave do dispositivo** e à
  **relação de pareamento** daquele momento; o nome não a redireciona (ver
  [Para onde](#para-onde-o-nome-do-pareamento-e-o-dispositivo-fixado)).

E as condições do dono, que são os critérios de aceitação deste marco:
transferir estado, nunca identidade, autoridade, credenciais, chaves,
sessões nem decisões de autorização; reautorizar as operações no destino,
com o estado recebido como entrada não confiável; usar o caminho seguro da
Pessoa (a [DT-1](DECISOES.md#dt-1-fechada)) para o aceite confiável, já no
primeiro marco; validar o replay, a duplicação, a interrupção da conexão, a
perda da confirmação e a revogação concorrente; restringir o primeiro marco
às atividades cujo estado se transfere com segurança; não prometer a
execução exatamente uma vez; e preservar as dependências da
[M-EXEC](DECISOES.md#m-exec-fechada) e da DT-1.

O caminho, de ponta a ponta:

```
Pessoa em A (teclado de A): "continuar em <nome>"
  → programa da atividade em A: fabric.discover no dispositivo:<nome> → acolhedor de B
  → stream.open (fabric.stream intencao:handoff.continuar + fabric.remote dispositivo:<nome>, gate de A)
  → [enlace, Noise IK, quadro 9 → gate de B como o dispositivo: Pessoa ∩ relação ∩ remoto]
  → acolhedor em B (processo da Pessoa, lançado por ela): OFERTA — só a atividade, sem estado
  → Pessoa em B (teclado de B): o código que A mostra → ACEITO
  → A confere o código → ESTADO → acolhedor: fork + exec do programa da atividade (process.run, gate de B, como a Pessoa)
  → programa retomado: fluxo local handoff.retomar → TOMA → ASSUMI
  → acolhedor → CONTINUADO → A solta (a janela fecha); na dúvida, A fica
```

**O handoff não é autoridade.** Nenhum passo dele concede nada: cada
operação é uma decisão do gate de sempre, pela política de sempre, de cada
lado. O que viaja são bytes de um programa para outro programa da mesma
Pessoa, lidos como entrada não confiável:

```
estado → bytes → acolhedor (confere) → programa retomado (confere) → Gate de B → operação
```

e nunca `estado → autorização`.

## O escopo do primeiro marco

### O que se transfere

Uma atividade entra no primeiro marco quando o estado dela é **dado do
programa e da Pessoa, e nada mais**: texto que ela vê e edita, que não
nomeia recurso nenhum do Duke, que não carrega sessão, arrendamento,
conexão, chave nem decisão, e que o programa do outro lado sabe conferir
como entrada não confiável. As duas atividades, que já existem:

| Atividade | O programa | O estado que viaja | O que **não** viaja |
|---|---|---|---|
| a conversa | [`conversa`](../programas/src/bin/conversa.rs) | as últimas `LINHAS` (6) linhas mostradas, como texto, e o rascunho do campo | o fluxo com a outra conversa, o endpoint, o `PAR`, quem é a outra ponta, o que está na fila para mandar |
| o formulário | [`formulario`](../programas/src/bin/formulario.rs) | o texto dos dois campos (nome e sobrenome) | o arrendamento de quem edita, a versão e o `revision` da coordenação |

A conversa retomada em B começa sem fluxo: a primeira mensagem que a Pessoa
mandar dali acha a outra conversa como sempre — a descoberta de B, com a
autoridade dela em B. O formulário é a segunda atividade porque o estado
dele tem outra forma (os campos do toolkit, que a árvore também edita), e
assim o acolhedor fica genérico desde o começo; ele é o último incremento,
e pode sair do marco sem mexer no resto.

O **teto do estado** é 8 KiB — acima do maior estado das duas (6 linhas de
até 512 bytes e um rascunho de até 512) —, e o estado vai inteiro numa
mensagem.

### O que fica de fora, e por quê

| Fica de fora | Por quê |
|---|---|
| o Terminal e o console | o estado deles é uma **sessão**: a Pessoa entrada, o pseudo-terminal, o login. Sessão não viaja (condição do dono; D1, D2) |
| o login, a senha, o pareamento, qualquer linha de credencial | credencial não viaja; as linhas são da Pessoa no console (DT-1 3(a)) |
| a carteira, o ICP, as chaves de `key.*` | chave não sai (custódia); a assinatura é do Duke que a tem |
| a página, os cookies, o TLS, o HTTP | uma sessão com um servidor é credencial dele; uma conexão aberta é da máquina |
| o copiador no meio de uma cópia, e qualquer fluxo, endpoint, entrega ou conexão aberta | um objeto da malha é do processo e da máquina; o `exec` e o fim o encerram (M-EXEC). O programa retomado abre os dele, pelo gate de B |
| um caminho do armazém, um descritor, um arquivo aberto | um caminho é um pedido a um recurso; o armazém de B é outro. Fica para um marco que o decida |
| um arrendamento (`ui.claim`), uma edição a caminho, o foco | são da coordenação e da tela desta máquina |
| o gestor, o instalador, o que é do administrador | operam a máquina, e não são atividade da Pessoa |
| um programa de fora da imagem | a tabela do acolhedor é fechada, e o programa retomado é o da imagem de B (abaixo) |

E, de propósito, fora do marco: a lista dos dispositivos (DH-3(b)); a
presença, a continuidade, os recursos remotos e os pacotes (os marcos
seguintes, cada um com a decisão dele); a retomada de um fluxo; o handoff
de um processo, de um endpoint ou de uma sessão (DH-1(b), não adotada); o
armazenamento-e-envio (D5: os dois Dukes de pé); a propagação da revogação
(D6); e a persistência do handoff — tudo é volátil, como a malha.

## O protocolo

### Os papéis

- **A origem** — o programa da atividade em A (a `conversa`, o
  `formulario`): tem o estado, abre o fluxo, mostra o código, manda o estado
  e solta.
- **O acolhedor** — o programa `acolhedor` em B, da Pessoa: oferece
  `handoff.continuar`, aceita o fluxo, pergunta à Pessoa, lança o programa
  da atividade e entrega o estado a ele.
- **O retomado** — o programa da atividade lançado em B pelo acolhedor:
  pede o estado ao acolhedor por um fluxo local, `handoff.retomar`, confere
  e o assume.

Dois domínios, cada um num fluxo, cada fluxo um diálogo (o
[`programas::quadro`](../programas/src/quadro.rs): 4 bytes de comprimento e
o corpo; sem subcanais):

- `handoff.continuar` — entre A e B, pelo enlace;
- `handoff.retomar` — dentro de B, entre o retomado e o acolhedor.

### As mensagens

O primeiro byte do corpo é o tipo; os campos seguem em tamanho fixo, o
texto com o comprimento antes. Conjunto **fechado**: um tipo desconhecido,
uma mensagem fora de ordem, um id que não é o do handoff em curso, um campo
acima do teto ou uma segunda `OFERTA` no mesmo fluxo encerram o fluxo, com
`protocolo` no log do programa — e, do lado de A, deixam a atividade onde
está.

| Tipo | Nome | De → para | Campos | Quando |
|---|---|---|---|---|
| 1 | `OFERTA` | A → B | versão (1), id (16 bytes), atividade (1 byte) | a primeira, logo depois da abertura |
| 2 | `ACEITO` | B → A | id, código (6 dígitos ASCII) | a Pessoa digitou o código em B |
| 3 | `RECUSADO` | B → A | id, motivo (1 byte) | a Pessoa recusou, o prazo, ocupado, repetido, atividade desconhecida, versão, estado inválido, o retomado falhou |
| 4 | `CODIGO_ERRADO` | A → B | id, tentativas restantes | o código não confere |
| 5 | `ESTADO` | A → B | id, estado (até 8 KiB) | o código conferiu |
| 6 | `CONTINUADO` | B → A | id | o retomado assumiu |
| 7 | `DESISTO` | A → B | id | a Pessoa desistiu em A, antes do `ESTADO` |
| 8 | `CONSULTA` | A → B | id | num fluxo novo, depois de uma dúvida |
| 9 | `DESCONHECIDO` | B → A | id | resposta à `CONSULTA`: este id não continuou aqui |
| 10 | `SOLTO` | A → B | id | A soltou — só informa |
| 21 | `PEDIR` | retomado → acolhedor | atividade | o retomado começou |
| 22 | `TOMA` | acolhedor → retomado | estado | há um estado aceito para ele |
| 23 | `NADA` | acolhedor → retomado | — | não há |
| 24 | `ASSUMI` | retomado → acolhedor | — | conferiu e mostrou o estado |
| 25 | `NAO_ASSUMI` | retomado → acolhedor | — | o estado não confere |

A **atividade** é um número de uma tabela fechada — 1 a conversa, 2 o
formulário —, e não um nome, um caminho ou um resumo: quem pede não escolhe
o que se lança.

### A ordem

1. **A Pessoa em A** pede "continuar em" e digita o nome do outro Duke
   (DH-3). O programa da atividade procura, **no dispositivo dela com esse
   nome**, quem oferece `handoff.continuar`
   (`malha::Par(d).descobrir_fixando`), e fica com o candidato de programa
   `acolhedor` e sem editor — o da imagem de B, como o kernel de B o
   conferiu — e com **quem respondeu**: a chave do dispositivo e a relação
   (o `key` e o `relation` da resposta; a I-4a). Nenhum candidato: "nenhum
   acolhedor em `<nome>`", e nada mais.
2. **A** abre o fluxo fixado na chave e na relação da escolha
   (`fluxo::abrir_no_par_fixado_avisando`), tira do
   `random.read` o **id** do handoff (16 bytes) e o **código** (6 dígitos,
   por rejeição, sem viés), mostra o código na janela da atividade —
   "digite 482913 no `<nome>`" — e manda a `OFERTA`. O código **não vai**
   na `OFERTA`, nem em mensagem nenhuma de A: ele sai de A só pela tela, e
   chega a B só pelo teclado. A Pessoa continua editando em A.
3. **B**: o acolhedor aceita o fluxo pelo aviso `PEDIDO` — a abertura
   efetiva da malha, com as duas decisões reconfirmadas, e não o aceite do
   handoff —, lê a `OFERTA` e confere: a versão, o id que não viu, a
   atividade da tabela, nenhum handoff em curso (senão `RECUSADO`,
   ocupado). Então mostra o pedido na janela dele: "continuar a
   **conversa**, vinda de **`dispositivo:<nome>`** — digite o código que
   aparece no outro Duke". O nome é o que o registro de B dá a A (o
   `from.device` do `stream.accept`), e a atividade é da tabela de B:
   **nenhum texto de A aparece**.
4. **A Pessoa em B** clica na janela do acolhedor e digita o código; o
   Enter manda o `ACEITO` com ele (ver [O aceite](#o-aceite-pela-entrada-da-pessoa)).
   Recusar — o botão Recusar, a caixa de fechar, ou deixar passar o prazo —
   manda o `RECUSADO`.
5. **A** confere o código, em tempo constante. Errado: `CODIGO_ERRADO`,
   com as tentativas que restam — três ao todo —, e B pergunta de novo;
   na terceira, A acaba o fluxo e fica com a atividade. Certo: A tira a
   **fotografia** do estado naquele instante, congela a edição ("continuando
   em `<nome>`…") e manda o `ESTADO`. Só então o estado sai de A: uma
   recusa nunca o leva.
6. **B** confere o estado — o tamanho, o texto válido, a forma da atividade
   — e **lança** o programa da atividade: `bifurcar` e `executar` o caminho
   da tabela dele (`/programas/<arquitetura>/conversa`), pelo gate de B, com
   a autoridade da Pessoa (o `process.run` sobre o caminho, decidido e
   reconfirmado no ponto sem volta da troca). O caminho nunca vem da
   mensagem.
7. **O retomado** começa como sempre — e, antes de abrir a janela, procura
   localmente quem oferece `handoff.retomar`, fica com o candidato
   `acolhedor` sem editor, abre um fluxo e manda `PEDIR` com a atividade
   dele. O acolhedor confere quem abriu — o programa que o kernel de B
   conferiu (o `from.program` do `stream.accept`) é o da atividade, e sem
   editor (sem o `from.publisher`, que o kernel já escreve e o
   `fluxo::Origem` do runtime passa a ler) — e responde
   `TOMA` com o estado, **uma vez**: o estado sai da memória do acolhedor
   ali. Sem acolhedor, ou com `NADA`, o programa começa vazio, como hoje.
8. **O retomado** confere o estado como entrada não confiável, mostra-o e
   responde `ASSUMI` (ou `NAO_ASSUMI`, e começa vazio). Com o `ASSUMI`, o
   acolhedor grava o id como continuado na tabela dele e manda
   `CONTINUADO` a A.
9. **A**, com o `CONTINUADO` do id, **solta**: esquece o estado, fecha a
   janela e sai, dizendo `continuada em <nome>`; manda o `SOLTO`, que é só
   informação, e fecha o fluxo.

### Os prazos

| Onde | Prazo | Depois dele |
|---|---|---|
| B, a pergunta à Pessoa | 60 s | `RECUSADO` (prazo) |
| B, o `ESTADO` depois do `ACEITO` | 30 s | o fluxo acaba; nada se lança |
| B, o `PEDIR` do retomado, e o `ASSUMI` | 10 s cada | `RECUSADO` (o retomado falhou); o estado é esquecido |
| A, do `OFERTA` ao `ACEITO` | 90 s | A acaba o fluxo e fica com a atividade |
| A, do `ESTADO` ao `CONTINUADO` | 40 s | **dúvida** (abaixo) |

Todos ficam abaixo da inatividade do fluxo (120 s), e o acolhedor aceita o
fluxo pelo aviso, bem dentro do prazo do aceite da malha (30 s).

Os prazos vencem **no prazo**, e não no acordar seguinte: o acolhedor e a
origem — a `conversa` e o `formulario` — armam, antes de dormir no laço, o
temporizador do processo (`time.wake`, a HO-D1, com a permissão `time.read`)
no prazo mais próximo que a máquina tem pendente, e o kernel os acorda com um
evento `RELOGIO`; ao acordar, o programa lê o relógio e a máquina vence o que
passou, como sempre. A resolução é a do tique do kernel (10 ms): um prazo vence
no primeiro tique depois dele, nunca antes. Ver [Os prazos, com o
temporizador](#os-prazos-com-o-temporizador-a-ho-d1).

### O que viaja, e o que nunca viaja

Viajam: o id e a atividade na `OFERTA`; o código no `ACEITO`, de B para A;
e o estado no `ESTADO` e no `TOMA`. **Nunca viajam**: identidade — o
titular de cada processo é a Pessoa **daquele** Duke, e o de A não é
nomeado em mensagem nenhuma —; autoridade — nenhum papel, permissão,
recurso ou decisão; credenciais — nenhuma senha, código de pareamento ou
linha de credencial; chaves — o id e o código vêm do `random.read`, não são
chaves e não derivam da chave do Duke; sessões — nem a do console, nem a do
enlace, nem a de um servidor; decisões de autorização — o `ACEITO` e o
`CONTINUADO` são mensagens de um programa a outro, e o que cada lado faz
depois delas passa pelo gate dele.

### Na dúvida, a origem não solta

A origem só solta com o `CONTINUADO` **do id em curso**, pelo fluxo que ela
abriu ao acolhedor. Qualquer outra coisa a deixa com a atividade:

| O que acontece | A | B |
|---|---|---|
| a Pessoa recusa em B, o prazo, o código errado três vezes | fica, e volta a editar ("não continuou: `<motivo>`") | nada se lança |
| a Pessoa desiste em A antes do `ESTADO` (`DESISTO`) | fica | a pergunta some |
| a conexão cai, ou a relação é revogada, **antes** do `ESTADO` | fica | nada se lança |
| a conexão cai **depois** do `ESTADO` e antes do `TOMA` | **dúvida** | o estado é esquecido: B só lança e entrega com o fluxo vivo |
| a conexão cai **depois** do `TOMA` (o `CONTINUADO` se perde) | **dúvida** | o retomado tem o estado: **a atividade fica nos dois** |
| o retomado responde `NAO_ASSUMI`, ou morre | fica (`RECUSADO`) | começa vazio, ou não está |
| o acolhedor morre no meio | fica (dúvida, se já tinha mandado o `ESTADO`) | o estado morre com ele, antes do `TOMA` |

Na **dúvida**, a janela de A diz "não sei se continuou em `<nome>`", volta
a editar e oferece **Conferir** e **Continuar aqui**. Conferir abre um
fluxo novo e manda a `CONSULTA` do id: o acolhedor responde `CONTINUADO` se
o id está continuado na tabela dele, `DESCONHECIDO` se não, e nada se o id
ainda está em curso nele (o `TOMA` saiu e o `ASSUMI` não veio, por
exemplo): A segue na dúvida, e a próxima `CONSULTA` ouve o desfecho — e A solta
com o `CONTINUADO` **só se nada mudou desde a fotografia**; se a Pessoa
editou em A, as duas cópias já são diferentes, e A fica e diz isso.
Continuar aqui esquece o handoff: se ele tinha continuado, a Pessoa tem as
duas, e fecha a que quiser.

### O replay e a duplicação

- **Na rede**, não há o que repetir: o fluxo entre Dukes vai no Noise IK
  com a chave de cada Duke e o prólogo do fluxo; uma mensagem repetida não
  decifra, e só A abre uma sessão como A (DF-4, DF-5).
- **No protocolo**, o id é novo a cada handoff, e o acolhedor lembra os
  últimos 32 (voláteis): uma `OFERTA` com um id já visto é `RECUSADO`
  (repetido), e nada se lança — nem com o código de antes, que vale para
  um id só e só contra a conferência de A.
- **O código** vale uma vez, para o id dele, e só A o confere; três
  tentativas por handoff dão uma chance de acertar por palpite de 3 em um
  milhão.
- **A `CONSULTA`** não repete nada: ela só pergunta, e a resposta só faz A
  soltar o que é dele.
- **A duplicação** que resta é a da dúvida: o `CONTINUADO` perdido deixa a
  atividade nos dois, e a `CONSULTA` a desfaz enquanto o acolhedor estiver
  no ar com a tabela. Depois de um reboot de B, ou de o acolhedor ser
  fechado, a tabela se foi, a resposta é `DESCONHECIDO`, e a Pessoa
  escolhe.
- **O `TOMA`** é de uma vez: um segundo retomado, ou um programa que a
  Pessoa lançou à mão, ouve `NADA`.

### A revogação concorrente

Nada novo: os ganchos de sempre acabam o fluxo na hora, com o motivo — a
relação esquecida (`device.forget`) ou revogada, o dispositivo suspenso, a
Pessoa revogada de qualquer lado, a política que tirou a intenção, o
`fabric.stream` ou o `fabric.remote`, a morte, o `exec`, o desligamento —,
e cada escrita e cada leitura de A decide de novo `fabric.stream` e
`fabric.remote`, e cada `dados` que chega a B decide de novo a composição
Pessoa ∩ relação ∩ `remoto` ([FLUXOS, A autoridade](FLUXOS.md#a-autoridade)).
O handoff só lê o fim do fluxo, e ele cai numa das linhas da tabela acima:
**antes do `ESTADO`, A fica e nada se lança; depois, a dúvida**. O
`process.run` do lançamento em B é decidido de novo no ponto sem volta da
troca de imagem, como todo `executar`.

O que **já continuou** em B não se desfaz com uma revogação depois: o
retomado é um processo da Pessoa em B, com a autoridade dela **em B**, e
não da relação. A revogação da relação tira de A o caminho até B; não
apaga em B o que a Pessoa aceitou ali. Não há propagação da revogação entre
Dukes (D6).

### Por que não se promete exatamente uma vez

Porque nenhum protocolo entre duas máquinas que podem cair e perder
mensagens o garante: a última confirmação pode sempre se perder, e quem a
esperava não distingue "o outro não fez" de "o outro fez e a resposta não
chegou". Prometer exatamente uma vez pediria um terceiro que os dois
consultam, ou um registro durável e combinado entre os dois — uma nuvem,
uma conta central, armazenamento-e-envio ou uma autoridade partilhada —, e
nada disso existe nem foi decidido (D5; R15-CONTINUIDADE). O que o
protocolo promete é a escolha da DH-1(a): **pelo menos em um lugar, e na
dúvida nos dois**. A atividade nunca some por causa do handoff — A só
solta depois de o retomado a ter —; ela pode ficar duplicada, e a Pessoa vê
isso e decide. O handoff também não a torna mais durável do que era: um
reboot de B depois do `CONTINUADO` a leva, como levaria em A.

## O destino: o acolhedor da Pessoa

**O que ele é.** Um programa da imagem, `acolhedor`, com um manifesto
enumerado: `fabric.offer` e `fabric.stream` (as intenções
`handoff.continuar` e `handoff.retomar`), `process.run` e as permissões da
janela. Não declara `fabric.send`: não procura ninguém, nem manda
entregas — e descarta as que chegam ao endpoint dele. **Não** declara `system.listen`: não escuta nome do sistema, e por
isso não ganha o foco ao abrir (DT-1 2(f)). (O implementado declara também
`fabric.accepted` — a de usar o fluxo que A abriu, desde a HO-I1; antes,
`fabric.remote` — e `time.read`, que era `system.read` até a HO-RELOGIO:
ver [o incremento 3](#o-que-o-incremento-3-fez) e
[a HO-I1](#a-ho-i1-o-acolhedor-sem-fabricremote).) **Não** declara
`fabric.remote`: não abre fluxo a Duke nenhum.

**Quem o lança.** A Pessoa, em B, na sessão dela — no Terminal, como
qualquer programa dela (`user.run`). Sem ele no ar, a descoberta de A não
acha ninguém e a atividade fica em A. O kernel **não** o lança: nem no
boot, nem por pedido remoto, nem por pedido da malha. O boot também não: um
programa do boot roda como o `sistema`, e o acolhedor tem de ser do mesmo
titular que a relação (a Pessoa), senão o fluxo nem chega a ele.

**Com que autoridade.** A da Pessoa em B, pela sessão que o lançou, e nada
mais. Ele aceita o fluxo pela composição que o gate de B decide; lança o
retomado com a autoridade dela (o filho do `bifurcar` herda a autoridade, e
o `executar` é decidido pelo gate); e o retomado faz cada operação pelo
gate de B, como a Pessoa. O pedido remoto **não lança nada**: a `OFERTA` só
põe uma pergunta na tela, e o lançamento é efeito do aceite dela, num
programa dela, pelo gate.

**A tabela do acolhedor** — a atividade, o programa e o caminho — é fechada
e está no código dele. Ela **só restringe**: o acolhedor recusa o que não
está nela, e o que está nela ainda passa pelo gate. Não é política: não
permite nada que o papel da Pessoa não permita.

**O estado como entrada não confiável**, nas duas pontas de B:

- o acolhedor confere o tamanho (até 8 KiB), a forma da atividade (o número
  de linhas, o tamanho de cada campo) e que o texto é UTF-8 sem caracteres
  de controle — e recusa o que não confere, sem lançar;
- o retomado confere de novo, pelo próprio formato, antes de mostrar: os
  tetos dele (`LINHAS`, `MAIOR_MENSAGEM`, o tamanho do campo), e só o que é
  texto aparece;
- nenhum dos dois escreve o texto recebido no log como veio: o log diz o
  id (os 8 primeiros hex), a atividade e os tamanhos. O texto de um
  processo no log é o caminho que a DT-1 deixou como residual no eco do
  console.

**O filho do acolhedor.** O `bifurcar` copia a tabela de descritores, mas o
canal de eventos e a superfície continuam do fio que os criou: o filho não
lê o canal do acolhedor nem desenha na janela dele (`eventos`,
`superficies`), e o `executar` encerra os endpoints e os fluxos da imagem
anterior (M-EXEC). O retomado começa sem nada do acolhedor, e pede o estado
por um fluxo novo — o caminho da M-EXEC, e não um atalho em volta dela.

## O aceite pela entrada da Pessoa

### A regra

O acolhedor só manda o `ACEITO` com o código montado **das teclas que o
kernel entrega à janela dele** — os eventos `TECLA`, que só o caminho do
teclado publica, com o foco na janela —, e só depois de um clique dela na
janela (`PONTEIRO`). Ele **ignora**:

- a `ACAO` da árvore — `press`, `confirm`, `cancel` —, de um agente ou não:
  nem aceita, nem recusa, nem fecha;
- o `valor` de um campo, que o `set_value` de um agente muda: o acolhedor
  não descreve campo editável nenhum, e a árvore vê o pedido só em rótulos;
- qualquer entrega na intenção: ele as descarta.

E A só solta com o código **que ela mesma mostrou**: o `ACEITO` de B diz o
que a Pessoa digitou em B, e A confere contra o que só a tela de A mostrou.
O aceite prova, de ponta a ponta, que alguém **olhou a tela de A e digitou
no teclado de B** — a Pessoa nos dois.

### O que a DT-1 já garante a esse aceite

- **A tecla é da máquina.** Um `TECLA` só nasce no caminho do teclado do
  kernel; nenhum programa, agente, canal, pseudo-terminal ou pedido remoto
  publica num canal de eventos (só o kernel publica). A sequência de
  atenção e o console também não se sintetizam (2(d)).
- **O foco é da Pessoa.** Ele muda pelo clique dela e para a janela que
  acaba de abrir só com o `system.listen` (2(a), 2(b), 2(f)): o pedido do
  acolhedor não toma o foco de quem digita noutra janela, e nenhuma janela
  de outro principal o toma do acolhedor enquanto ela digita o código.
- **Um agente não digita por ela.** O `press`, o `confirm` e o `set_value`
  chegam como `ACAO` ou como edição da coordenação — e o acolhedor não os
  lê para aceitar. O `ui.claim` de um agente na janela, se houvesse campo,
  só recusaria as teclas dela: negação, que deixa a atividade em A.
- **O console de verdade.** Quem aperta Ctrl+Alt+Del vê só o console; as
  janelas somem (2(d)). Não serve ao aceite na janela, mas é o que torna
  possível a alternativa (b) da DH-4, sem kernel novo (abaixo).

### O que falta

O aceite **não é uma linha de credencial** (a 2(b) e a 3(a) não o
cobrem), e uma janela que **imita** o pedido do acolhedor continua
possível — o resíduo que a proposta da R15-HANDOFF e a DT-1 já escreveram
(DECISOES.md, a ordem recomendada, item 2). Com o código que cruza de A para
B, a imitação **não aceita no lugar da Pessoa** — o código que ela digitar
numa janela falsa não chega a A por fluxo nenhum, porque só o acolhedor tem
o fluxo de A, e só o acolhedor da imagem é escolhido por A —, e não faz A
soltar. O que ela ainda faz é **enganar**: a Pessoa acha que aceitou, e não
aceitou (A fica com a atividade e diz "não continuou"); ou uma janela
qualquer cobre o acolhedor e recebe o clique e o código (negação). O
efeito é sempre para o lado seguro — **a atividade fica em A** —, mas não é
"uma pergunta que nenhum processo imita".

Fechar a imitação de vez pede o console de verdade, e isso, no desenho de
hoje, é uma escolha de semântica de segurança: é a **DH-4**, abaixo.

### A decisão que espera: a DH-4 [C]

**O problema.** A condição do dono pede o caminho seguro da Pessoa (a
DT-1) "para o aceite confiável, já no primeiro marco". O aceite pela janela
(acima) usa as garantias da DT-1 que existem — a tecla da máquina e o foco
da Pessoa —, e deixa a imitação como resíduo de negação. A proposta da
R15-HANDOFF dizia que a DH-2 decidiria "se pede o aceite [no console], ou
se fica com a imitação como resíduo escrito"; a fechada não diz qual das
duas leituras é a do dono. Escolher entre elas é semântica de segurança
nova no caminho da Pessoa (5.3): [C].

**As evidências.** A DT-1 2(d) dá um console que nenhuma janela cobre, mas
não pergunta nada que não seja credencial ("Não é exigida antes de
credencial nenhuma"); o aceite e a confirmação "não são linhas de
credencial, e uma janela que os imita a DT-1 não impede — a DH-2 e o
R13-CONSENT decidem isso" (DECISOES.md, a ordem recomendada, item 2); e o
R13-CONSENT, aberto, tem a mesma pergunta para a confirmação de um agente.
E um achado deste desenho: uma **entrega mandada pela sessão da Pessoa**
— o `fabric.send` digitado no console por ela — chega ao programa com o
remetente nulo ("mandada pela sessão do titular, sem programa"), e nenhum
programa e nenhum agente a forjam: o comando confirmado por um agente na
linha do console roda como o agente (`interpretador`, `QuemPediu::Agente`
— a conferir por caso, se a (b) for a escolhida), e um agente não alcança o
endpoint de outro titular.

**As alternativas.**

- **(a) O aceite na janela** — o desenho acima: o código das `TECLA` da
  janela do acolhedor, a `ACAO` e o `valor` ignorados, e a imitação escrita
  como resíduo de negação. Kernel: nada.
- **(b) O aceite no console, pelo que já existe** — a Pessoa aperta
  Ctrl+Alt+Del em B e digita no console físico o `fabric.send` do código
  ao endpoint do acolhedor, na intenção `handoff.continuar`; o acolhedor só
  aceita o código de uma entrega **local e de remetente nulo** — e passa a
  ler as entregas da intenção, em vez de descartá-las. Kernel: nada; a
  entrega, o remetente e o console já são assim. A janela do acolhedor só
  diz que há um pedido, e onde o aceitar.
- **(c) Uma pergunta do kernel no console** — o acolhedor pede ao kernel
  que pergunte; o kernel mostra, com o console por cima, a atividade e o
  dispositivo, e devolve a resposta. Kernel: um serviço novo no caminho
  seguro — o mesmo mecanismo que a R13-CONSENT (a) pediria.
- **(d) (a) e (b) juntas** — a janela para todo dia, o console para quem
  aperta a sequência, como a DT-1 faz com a senha.

**As vantagens e os riscos.**

- (a) é o mais simples para a Pessoa e não toca o kernel; a imitação fica
  como negação e engano, escritos.
- (b) não se imita para quem aperta a sequência, e não toca o kernel; mas
  digitar um `fabric.send` com o id do endpoint é penoso, e um atalho no
  console seria um comando novo do kernel (fora deste marco). E ensina a
  copiar para o console o que uma janela mostra: uma janela falsa pode
  mostrar outro comando. O texto do pedido tem de dizer que o comando é
  sempre o mesmo, e que nenhum outro se digita ali.
- (c) é a forma certa de uma pergunta que nada imita, mas é semântica nova
  no kernel e no console — o texto de um programa no console é o residual
  que a DT-1 deixou —, e vale para o consentimento também: decidi-la só
  para o handoff faria dois mecanismos.
- (d) dá as duas proteções, e duas formas de aceitar a testar e a
  explicar.

**O impacto.** Em todas, o protocolo, a origem, o retomado, os prazos e as
regras da dúvida são os mesmos: muda só **de onde vem o código** no
acolhedor — uma função dele. (a) e (b) são só programa; (c) é kernel, com
a DT-1 e o R13-CONSENT.

**A recomendação.** **(a)** para o primeiro marco, com o resíduo escrito,
e a **(c)** decidida junto com o R13-CONSENT, para que o handoff e o
consentimento tenham uma pergunta só no console. A (b) fica como a
alternativa sem kernel, se o dono quiser o console já. Com o código que
cruza de A para B, a imitação não aceita nem faz soltar; o que ela faz é
negar, para o lado seguro.

**O plano de validação.** Para (a): os casos HO01, HO04 e HO14 da suíte
(abaixo) e a mutação M2. Para (b): o caso do `fabric.send` da Pessoa no
console aceito; o mesmo corpo por um programa dela, por um agente pela
linha do console e por outro Duke, recusados (remetente não nulo, outro
titular, `device`). Para (c): o plano da R13-CONSENT. Em todas, a bancada
NB07 nos quatro pares.

**O que espera e o que não espera.** Esperam a DH-4 só a **fonte do
código** no acolhedor (o incremento 3, a parte do aceite) e o aceite do
marco como um todo. Não esperam: o protocolo e os testes do hospedeiro
(incremento 1), a política (2), o resto do acolhedor (3), a origem e o
retomado (4), e a bancada sem o passo do aceite (5).

## Para onde: o nome do pareamento, e o dispositivo fixado

A Pessoa digita, na janela da atividade em A, o nome que ela deu ao outro
Duke no pareamento; o programa faz dele `dispositivo:<nome>`, e o gate de A
o resolve **no espaço dela** (`fabric.remote`): o nome que não existe e o
dispositivo de outra Pessoa são a mesma recusa (`DENY_RESOURCE`); o
suspenso, `DENY_CREDENTIAL`. Não há lista, nem descoberta de dispositivos,
nem sugestão (D7; DH-3(a)): quem tem muitos Dukes lembra os nomes. Do outro
lado, o acolhedor mostra A pelo nome que o registro **de B** dá a ele, que
pode ser outro.

### A revisão pontual da DH-3 (a I-4a)

O residual da DH-3(a) era este: o nome se resolvia de novo a cada abertura.
A abertura do handoff, logo depois da descoberta, e cada `CONSULTA` da
dúvida — que pode vir minutos depois, pelo botão Conferir — abriam por
`dispositivo:<nome>` (`continuacao.rs`, `Continuacao::iniciar` e
`Continuacao::conferir`): se, nesse meio-tempo, a relação fosse desfeita e o
nome pareado de novo com outro Duke, a `CONSULTA` — com o id do handoff —
iria a ele, e um `CONTINUADO` dele faria A soltar. E na tabela do enlace, a
resposta que chegou do dispositivo de antes, ainda não lida, era entregue à
pergunta seguinte pelo mesmo nome. A I-4a (7/12/2026) não aceita o residual
como solução definitiva, e o fecha **só para isto**, com os identificadores
que já existem — nenhuma identidade nova, nenhum mecanismo de confiança novo:

- **Na escolha, o que se fixa.** A resposta de um pedido a outro dispositivo
  traz, além do `remote`, a **chave do dispositivo** que respondeu (`key`) — a
  que o Noise IK do enlace provou — e o **identificador inteiro da relação**
  por onde ela veio (`relation`), os que o gate de A decidiu
  (`enlace::escrever_desfecho`). A origem do handoff guarda os dois
  (`malha::Fixo`, no campo `fixo` da `Continuacao`).
- **Toda abertura seguinte confere os dois.** O `stream.open` com `device`
  ganhou `expect_key` e `expect_relation` — parâmetros opcionais, crescimento
  do contrato v2 (DS-2) —: depois de o gate decidir pelo nome, como sempre,
  e com a decisão reconfirmada, o kernel de A só abre o fluxo se o nome
  ainda resolve **naquela chave e naquela relação**; senão `CONFLICT`
  (`fluxo::Falha::OutroDispositivo`), antes de a tabela e o par saberem do
  pedido. A abertura do handoff e a de cada `CONSULTA` vão assim
  (`fluxo::abrir_no_par_fixado_avisando`). O dispositivo revogado ou a
  relação desfeita: o gate recusa (`DENY_RESOURCE`), como antes; o nome
  pareado de novo com outra chave, ou com a mesma chave por um pareamento
  novo (outra relação): `CONFLICT`. A origem fica na dúvida, com a recusa
  na janela ("nao abri: CONFLICT"), e a Pessoa escolhe — Conferir de novo,
  ou Continuar aqui. O id do handoff não sai para quem tomou o nome.
- **As mensagens e as respostas** só vêm pelos fluxos assim abertos, que o
  kernel prende àquela chave e àquela relação (a `Ponta::Remota` do fluxo, o
  aperto do fluxo com a chave fixada pela relação) e acaba quando a relação
  sai: outro dispositivo, mesmo no endereço do par, não lê o aperto, e nada
  do que ele mandasse chega à origem.
- **As consultas pendentes no enlace.** A tabela da origem
  (`politica::enlace`) só devolve a resposta à pergunta do mesmo
  dispositivo **e** da mesma relação do pedido; se o nome passou a outro
  entre a resposta e a leitura, a leitura ouve `CONFLICT`
  (`OUTRO_DISPOSITIVO`), a resposta sai da tabela sem ser lida, e a pergunta
  seguinte vai ao de agora.
- **A perda da conexão** não muda nada disso: a `CONSULTA` seguinte vai ao
  mesmo dispositivo, pela mesma relação, e a volta dele continua valendo.

O que **não** muda: o gate decide cada operação pelo nome, como antes — a
chave e a relação fixadas só **restringem**, como o `expect_version` da
malha, e não concedem nada; o `fabric.remote` continua a autorização; o
nome continua o que a Pessoa digita, sem lista (D7); o pareamento, a
relação e a revogação são os de sempre (DN-1, D8, D6); nada migra, nada se
clona (D1, D2). A chave de um dispositivo não é segredo — a Pessoa a vê no
pareamento —, e a relação é o identificador que o registro já tem.

## A autoridade

| Quem | O que faz | A decisão |
|---|---|---|
| a origem (processo da Pessoa em A) | descobre no par, abre, escreve, lê | `fabric.send` (a descoberta) e `fabric.stream` sobre `intencao:handoff.continuar`, e `fabric.remote` sobre `dispositivo:<nome>`, no papel dela e no manifesto do programa — a cada operação |
| A, como dispositivo, em B | o `abrir` e cada `dados` | Pessoa ∩ relação ∩ `remoto` sobre `intencao:handoff.continuar`, no gate de B (DF-5) |
| o acolhedor (processo da Pessoa em B) | oferece, aceita, lê, escreve; lança | `fabric.offer` e `fabric.stream` sobre as duas intenções; `fabric.accepted` sobre o dispositivo, a cada leitura e escrita do fluxo de A (a HO-I1 — sem `fabric.remote`, não abre fluxo a outro Duke); `process.run` sobre o caminho da tabela, no papel dela |
| o retomado (processo da Pessoa em B) | descobre e abre `handoff.retomar`; depois, tudo o que ele faz | `fabric.send` (a descoberta) e `fabric.stream` sobre `intencao:handoff.retomar`; o papel dela em B, e o manifesto dele |
| o kernel | nada do handoff: aplica cada decisão e grava | — |

A política enumera as duas intenções — e só elas —, nas linhas que já
existem (`politica/src/lib.rs`):

| Linha | `handoff.continuar` | `handoff.retomar` |
|---|---|---|
| `recurso operador fabric.offer` e o teto do `administrador` | sim — o acolhedor oferece | sim — o acolhedor oferece |
| `recurso operador fabric.send` e o teto do `administrador` | sim — a descoberta no par, que é decidida como o `fabric.send` | sim — a descoberta local do retomado |
| `recurso operador fabric.stream` e o teto do `administrador` | sim | sim |
| `recurso dispositivo` e `recurso remoto`, `fabric.send` e `fabric.stream` | sim — A, como o dispositivo, descobre e abre em B | **não**: outro Duke não alcança o fluxo local que entrega o estado |
| o `sistema` | não | não |

Nenhum `ALLOW(*)`, nenhum papel novo. O
`fabric.send` em `handoff.continuar` deixaria A mandar uma entrega ao
acolhedor; ele as descarta, e o handoff não usa entregas. A única
permissão nova é a da HO-I1, `fabric.accepted`, enumerada, com o alcance
dos dispositivos da Pessoa no `operador` e no teto do `administrador` —
ver [a HO-I1](#a-ho-i1-o-acolhedor-sem-fabricremote).

## Auditoria e proveniência

Nenhum registro novo: o handoff é a soma das decisões de sempre, gravadas
pelo gate de cada lado — a descoberta, a abertura e cada escrita e leitura
em A; a abertura como o dispositivo (`pela relacao <R>, atestado <P>`), o
aceite e cada operação em B; o `process.run` do lançamento, em nome da
Pessoa, com o filho registrado como criado pelo acolhedor; a abertura
local do `handoff.retomar`. Os programas dizem no log o id (8 hex), a
atividade e o desfecho — `acolhedor: continuado <id>`, `conversa:
continuada em <nome>` —, e o log não é auditoria. Um tipo de registro
próprio do handoff seria semântica nova da auditoria, e não é deste marco.

## Os incrementos

Em ordem; cada um passa pela suíte e pela CI antes do seguinte. Os nomes
dos casos (`HO`) e das mutações (`M`) são os deste desenho.

### 1. O protocolo, puro — `protocolo/src/handoff.rs`

- **O quê.** As mensagens (codificar e decodificar, os tetos, o conjunto
  fechado), o estado das duas atividades (codificar e conferir), e as duas
  máquinas de estado — a da origem e a do acolhedor —, puras, com o tempo
  como parâmetro: o código e a conferência em tempo constante, a tabela dos
  32 ids, os prazos, a dúvida e a fotografia.
- **Os testes, no hospedeiro** (`cargo test -p protocolo`): ida e volta de
  cada mensagem; cada recusa — tipo desconhecido, fora de ordem, id
  trocado, campo acima do teto, UTF-8 inválido, controle no texto,
  versão, atividade desconhecida, segunda `OFERTA` —; o código errado três
  vezes; o id repetido; cada prazo; a dúvida com e sem edição depois da
  fotografia; o `TOMA` de uma vez.
- **As mutações.** A origem que solta sem o `CONTINUADO` (M1); a
  conferência do código que aceita qualquer um (M4); a tabela que não
  lembra o id (M3); o teto do estado tirado (M7); a dúvida que solta com
  edição (M9).
- **Fora do contrato.** O módulo não entra no `sdk/contrato.txt`: é do
  protocolo entre programas, como o `quadro`, e não do kernel (DS-2).

### 2. A política

- **O quê.** As duas intenções nas linhas de `politica/src/lib.rs` (as duas
  embutidas) e no exemplo de produção, como em [A
  autoridade](#a-autoridade).
- **Os testes, no hospedeiro** (`cargo test -p politica`): o `operador`
  oferece, descobre e abre `handoff.continuar` e `handoff.retomar`; o
  `remoto` e o `dispositivo` só descobrem e abrem a primeira; o
  `observador` e o `sistema`, nenhuma; nenhuma linha com curinga.
- **A mutação.** `handoff.retomar` no `remoto` (M12): o teste e o HO09
  reprovam.
- **O risco.** Uma máquina provisionada antes tem a política gravada na
  raiz sem as intenções: o handoff falha fechado ali (`DENY_RESOURCE`), até
  a política mudar — o caso da [POL-RAIZ](DECISOES.md#pol-raiz), aberta, e
  não deste marco.

### 3. O acolhedor — `programas/src/bin/acolhedor.rs`, `programas/src/handoff.rs`

- **O quê.** O programa e o lado dele do runtime (`programas::handoff`): o
  laço com o endpoint, a janela e os fluxos; a `OFERTA` conferida; a
  pergunta; o lançamento pela tabela; o `handoff.retomar`; o `CONTINUADO`;
  a `CONSULTA`. A fonte do código é uma função só — a que a DH-4 decide. O
  `fluxo::Origem` do runtime passa a ler o `publisher` que o
  `stream.accept` já devolve (nenhuma mudança no kernel nem no contrato).
- **Os casos da suíte** (`kernel/src/testes/handoff.rs`, com o Duke de lá
  da suíte, o `DeLa` dos fluxos entre dois Dukes, fazendo A):
  - **HO01** o caminho feliz: a Pessoa clica e digita o código pelos
    eventos do teclado; o `ACEITO` leva o código; o `process.run` do
    lançamento é da Pessoa; o retomado mostra o estado (pela árvore); o
    `CONTINUADO` sai depois do `ASSUMI`.
  - **HO02** a Pessoa recusa (o clique em Recusar, a caixa de fechar):
    `RECUSADO`, e nenhum `process.run` na auditoria.
  - **HO03** o prazo: `RECUSADO`, nada lançado.
  - **HO04** o agente: `press`, `confirm`, `set_value` e `ui.claim` na
    janela do acolhedor — nenhum `ACEITO`; o claim só nega.
  - **HO05** o replay: a mesma `OFERTA`, numa sessão nova — `RECUSADO`
    (repetido), nada lançado; a `CONSULTA` do id continuado responde
    `CONTINUADO`, e a de um id que não continuou, `DESCONHECIDO`.
  - **HO06** a duplicação no fluxo: a segunda `OFERTA` acaba o fluxo.
  - **HO07** as mensagens ruins: fora de ordem, tipo desconhecido, `ESTADO`
    antes do `ACEITO`, estado acima do teto, texto inválido, atividade
    desconhecida, versão — recusadas, nada lançado.
  - **HO08** a queda da conexão: antes do `ESTADO`, no meio dele e depois
    do `TOMA` — nada lançado nos dois primeiros; no terceiro, o retomado
    fica, e a `CONSULTA` seguinte responde `CONTINUADO`.
  - **HO09** a revogação concorrente — `device.forget`, `device.revoke`,
    `device.suspend`, a Pessoa revogada, a política sem a intenção — em
    cada fase: na pergunta, entre o `ACEITO` e o `ESTADO`, entre o `ESTADO`
    e o `TOMA`; nada lançado, a não ser depois do `ASSUMI`.
  - **HO10** o de outro titular: um processo de um agente, ou de outra
    Pessoa, oferecendo `handoff.continuar` — o fluxo não chega a ele, e a
    descoberta de A não o mostra.
  - **HO11** o retomado que responde `NAO_ASSUMI`, ou morre: `RECUSADO`, e
    o estado esquecido.
  - **HO12** o filho do acolhedor não lê o canal nem desenha na janela dele.
  - **HO13** ocupado: a segunda `OFERTA`, de outro fluxo, com um handoff em
    curso — `RECUSADO` (ocupado), ou a recusa da cota da relação antes.
  - **HO14** o foco: o acolhedor não ganha o foco ao abrir a pergunta, e a
    janela que abre durante a pergunta não o tira dele.
- **As mutações.** O aceite pela `ACAO` ou pelo `valor` (M2, HO04); o
  lançamento na `OFERTA` (M6, HO02); o `CONTINUADO` antes do `ASSUMI` (M5,
  HO11); o lançamento com o fluxo já acabado (M10, HO08); a atividade
  desconhecida tratada como a conversa (M8, HO07); o `TOMA` de novo (M11,
  HO30).

### 4. A origem e o retomado, na conversa

- **O quê.** Na `conversa`: o botão "Continuar em", o campo do nome, o
  código na janela, a edição congelada, a dúvida com Conferir e Continuar
  aqui, e o soltar (a janela fecha, e o processo sai com um código
  próprio); e, no começo, o `handoff.retomar`. O manifesto ganha
  `random.read` e `system.read` (o relógio dos prazos: ver
  [O que o incremento 4 fez](#o-que-o-incremento-4-fez)).
- **Os casos da suíte** (com o par que aceita da suíte, o `ParQueAceita`,
  fazendo B):
  - **HO20** o caminho feliz: A solta só depois do `CONTINUADO`; congelada,
    nem a caixa de fechar a fecha.
  - **HO21** o código errado três vezes: A acaba e fica.
  - **HO22** o `RECUSADO`: A fica, e volta a editar.
  - **HO23** o `CONTINUADO` perdido: a dúvida — uma vez pelo prazo, que
    vence na tecla da Pessoa com a edição congelada, outra pela queda —; a
    `CONSULTA` com `CONTINUADO` solta; com `DESCONHECIDO`, fica.
  - **HO24** a dúvida com edição depois da fotografia: o `CONTINUADO` da
    `CONSULTA` não solta.
  - **HO25** o `CONTINUADO` de outro id, ou antes do `ESTADO`: protocolo, e
    A fica.
  - **HO26** a revogação em A — sem `fabric.remote`, a relação esquecida —
    no meio: A fica.
  - **HO27** a morte e o `exec` da origem no meio (M-EXEC): os fluxos
    acabam; B esquece o estado, se não o tinha inteiro.
  - **HO28** o nome que não existe e o dispositivo de outra Pessoa: a mesma
    recusa, e A fica.
  - **HO29** a relação ocupada — um fluxo já aberto nela, o teto de um por
    relação (DF-6): a abertura é recusada pela cota, e A fica, e diz por
    quê.
  - **HO30** o retomado sem estado esperando: `NADA`, e começa vazio; o
    segundo retomado do mesmo estado: `NADA`.
  - **HO31** outro programa pedindo o estado da conversa: `NADA`.
  - Os que o desenho não numerava, do incremento 4: **HO32** desistir antes
    do `ESTADO` (o `DESISTO`); **HO33** a escolha do acolhedor — o nome e a
    imagem atestada, sem editor —; **HO34** o `CONTINUADO` depois do prazo
    não solta — com o temporizador (HO-D1), a origem acorda sozinha no prazo;
    e **sem** ele, com o teto do titular cheio e o `time.wake` recusado, a
    leitura do relógio antes de cada mensagem é que vence o prazo (o caso
    `o CONTINUADO tardio sem o temporizador`, ML-3) —; **HO35** o agente na janela: o `set_value` com direção e
    largura zero, e a edição congelada.
- **As mutações.** A origem que solta no `ACEITO` ou ao mandar o `ESTADO`
  (M1, HO20 e HO23); o código mandado na `OFERTA` (M13: o caso confere que
  nenhuma mensagem de A o leva).

### 5. A bancada de duas máquinas — `cargo xtask sdk`

- **O quê.** O caso **NB07** na bancada do SDK, que já põe a conversa nas
  duas máquinas com a Pessoa no teclado: a conversa em A com linhas; a
  Pessoa lança o acolhedor em B pelo Terminal; em A, digita "continuar em"
  e o nome do par; a bancada lê o código na árvore de A e o digita no
  teclado de B, depois de clicar na janela do acolhedor; a conversa de B
  mostra as linhas (pela árvore), e a de A sai com `continuada em`. E as
  recusas: **NB07b** a Pessoa recusa em B, e A fica; **NB07c** o
  `device.forget` em B durante a pergunta, e A fica; **NB07d** a máquina B
  para depois do `TOMA` (a confirmação perdida), e A fica na dúvida.
- **Onde.** Nos quatro pares — x86↔x86, aarch64↔aarch64 e os dois cruzados
  —, em depuração e em release, como o resto da bancada.
- **A auditoria dos dois lados**, conferida pela bancada: as decisões do
  fluxo em A; as como o dispositivo e o `process.run` da Pessoa em B.

### 6. O formulário

- **O quê.** O `formulario` como a segunda atividade: a origem e o
  retomado, com os dois campos. Os casos HO20, HO22 e HO30 de novo, com ele,
  e o estado que a árvore editou antes do handoff (é dado; viaja como está).
- Pode sair do marco sem mexer no resto.
- **Feito**: ver [o que o incremento 6 fez](#o-que-o-incremento-6-fez).

### 7. O adversário e a validação

Um adversário (Opus) — o handoff toca a autoridade entre dispositivos —
com o alvo:

- **tomar a atividade**: um programa de outro titular, um da Pessoa com o
  nome `acolhedor` selado de fora, um agente, um processo que oferece a
  intenção antes do acolhedor; o retomado falso que pede o estado;
- **aceitar no lugar da Pessoa**: a `ACAO`, o `set_value`, o `ui.claim`, o
  foco tomado, uma janela por cima, o pseudo-terminal, um evento
  publicado, o pedido remoto;
- **fazer A soltar sem continuar**: o `CONTINUADO` forjado, de outro id,
  fora de ordem, numa sessão repetida;
- **fazer B lançar o que não devia**: a atividade fora da tabela, o caminho
  na mensagem, o lançamento antes do aceite, o lançamento depois do fluxo
  acabado;
- **o estado hostil**: o maior, o malformado, o controle no texto, o texto
  que chega ao log ou ao console;
- **as corridas**: a revogação em cada fase, a morte e o `exec` de cada
  ponta, dois handoffs ao mesmo tempo, a `CONSULTA` contra uma `OFERTA` em
  curso;
- **o kernel**: que nada no kernel conhece o handoff, e que nenhum caminho
  novo lança um processo a pedido de outro Duke.

E a validação final da política (1.11): as mutações, uma de cada vez, no
relatório do marco; a CI completa, verde.

## As invariantes

- **Nenhuma ABI do Linux.** O handoff usa o contrato do Duke (v2) e o
  runtime; nada mais.
- **A Pessoa como identidade durável.** Em A e em B ela é a Pessoa de cada
  Duke, ligadas pela relação que ela criou no pareamento. Nada dela viaja:
  nem o id, nem a sessão, nem o papel.
- **A autoridade carregada pelo processo.** O retomado tem a autoridade da
  Pessoa **em B**, herdada do acolhedor que ela lançou e decidida pelo gate
  de B no `executar`; nunca a de A, nem a da relação.
- **O system/root sem curinga; as permissões enumeradas.** Duas intenções
  novas, nomeadas inteiras nas linhas que existem; nenhuma permissão, papel
  ou `ALLOW(*)` novo.
- **Um Gate só; nenhuma autorização paralela.** Cada passo — descobrir,
  abrir, aceitar, ler, escrever, lançar — é uma decisão do gate de sempre,
  de cada lado. O `ACEITO`, o `CONTINUADO`, a tabela do acolhedor e o código
  não autorizam nada: eles só fazem um programa **restringir** o que faz com
  os próprios dados — mandar ou não o estado, soltá-lo ou não, lançar ou
  não um programa que o gate ainda decide.
- **A Policy como fonte da decisão.** A política decide quem abre o fluxo,
  quem o aceita e quem lança. A tabela do acolhedor não é política: só tira.
- **A auditoria e a proveniência.** As de sempre, sem registro novo; o
  atestado do programa de A vai à auditoria de B, e **não é critério** (D4):
  o acolhedor não o usa para nada.
- **A Fabric como infraestrutura; os fluxos não concedem.** O fluxo leva os
  bytes; o aviso só sinaliza (DS-1); o que cada lado faz com o que lê passa
  pelo gate dele.
- **O Noise não substitui a autorização.** Ele autentica os Dukes; quem
  autoriza é o gate de B, pela composição.
- **A identidade própria de cada dispositivo.** Nada migra: o processo de A
  acaba; o retomado é um processo novo de B, com a imagem de B. É o que a
  DH-1(b) (um objeto do kernel levando o endpoint ou a sessão) faria, e não
  foi adotada.
- **A custódia das chaves.** Nenhuma chave sai, e nenhuma é criada: o id e
  o código são aleatórios, e não derivam da chave do Duke.
- **Nenhum segundo Gate, Policy, identidade ou cadeia.** O acolhedor é um
  programa da Pessoa, sem permissão que ela não tenha; o kernel não muda
  para o handoff — a I-4a deu ao enlace e ao `stream.open` o que serve a
  qualquer programa (a chave e a relação com a resposta, e o `expect_key` e
  o `expect_relation`, que só restringem); o `cargo xtask invariantes` pode
  conferir que o kernel, fora da suíte (`kernel/src/testes*`), não cita o
  handoff.
- **As fechadas.** D1, D2 (nada migra); D4 e DF-5 (a composição no destino,
  o atestado que não é critério); D5 (os dois de pé, sem armazenamento-e-
  envio); D6 (a revogação local, sem propagação); D7 e D8 (o nome, sem
  descoberta de dispositivos); DN-1 (o pareamento como está); DF-1 a DF-6
  (o fluxo como transporte, os tetos — o de um por relação inclusive);
  DS-1 e DS-2 (o aviso, o contrato sem mudança); a M-EXEC (o `exec`
  encerra; o estado cruza por um fluxo novo); a DT-1 (usada, não mudada).

## O que fica de fora

O handoff de qualquer atividade que não seja a conversa e o formulário; o
de sessões, credenciais, chaves, objetos da malha, conexões, arrendamentos
e caminhos do armazém; a lista dos dispositivos e a presença; a
continuidade; a retomada automática; a persistência do handoff e da tabela
do acolhedor; a garantia de exatamente uma vez; um registro próprio na
auditoria; o acolhedor lançado pelo boot ou pelo kernel; o atalho do
aceite no console; e a pergunta do kernel no console (DH-4 (c), com o
R13-CONSENT).

## Os riscos residuais

O que este desenho não fecha, e não alega:

- **A imitação do pedido** (a DH-4): uma janela que imita o acolhedor
  engana a Pessoa e nega o handoff; não aceita por ela, nem faz A soltar.
- **A duplicata.** A confirmação perdida deixa a atividade nos dois; a
  `CONSULTA` a resolve só enquanto o acolhedor estiver no ar.
- **A perda depois do `CONTINUADO`.** Um reboot de B leva a atividade, como
  levaria em A: o handoff não a torna durável.
- **A confiança no acolhedor de B.** A solta com a palavra dele: um
  acolhedor com defeito que mandasse o `CONTINUADO` sem o retomado faria A
  soltar. Ele é um programa da imagem de B, escolhido por A pelo nome e
  pela falta de editor, como o kernel de B o conferiu.
- **Um programa da Pessoa que pede a mesma atividade.** O `TOMA` vai ao
  primeiro programa da atividade que pedir, da imagem e da Pessoa — o
  retomado, ou uma conversa que ela lançou no mesmo instante. É a mesma
  Pessoa e o mesmo programa; o outro ouve `NADA`.
- **A relação ocupada.** Com um fluxo da conversa já aberto na relação, o
  teto de um por relação (DF-6) recusa o handoff; a Pessoa fecha o outro
  fluxo ou espera.
- **O mesmo dispositivo, o mesmo identificador de relação.** O fixado é a
  chave e o identificador da relação, e não a instância do registro: se a
  relação é desfeita e o **mesmo** dispositivo — a mesma chave — é
  relacionado de novo com o **mesmo** identificador (quem registra primeiro
  o sorteia, e um registro administrativo o escolhe), a `CONSULTA` vai a ele.
  É o dispositivo e a relação da escolha, e não outro; um pareamento novo
  sorteia outro identificador.
- **A máquina provisionada antes.** A política gravada sem as intenções
  recusa o handoff, fechada, até mudar (POL-RAIZ). A gravada sem
  `fabric.accepted` também: o acolhedor aceita o fluxo de A e a primeira
  leitura é `DENY_PERMISSION` — nada concede a nova a quem tinha
  `fabric.remote` (a POL-RAIZ (1)).
- ~~**O acolhedor abre fluxos.**~~ Fechado pela HO-I1, a (a): o acolhedor
  precisava do `fabric.remote` para ler o fluxo aceito, e com ele um
  acolhedor comprometido abriria fluxos a outros Duke da Pessoa. Agora ele
  declara só `fabric.accepted`, que não abre — ver
  [a HO-I1](#a-ho-i1-o-acolhedor-sem-fabricremote).
- **A negação por um agente.** Um agente que fecha o acolhedor pelo gate,
  ou toma o foco pela Pessoa — o que a DT-1 já deixa como residual —,
  nega o handoff; a atividade fica em A.

## O estado

| Incremento | Estado |
|---|---|
| 1. O protocolo, puro | **feito** — [`protocolo/src/handoff.rs`](../protocolo/src/handoff.rs) |
| 2. A política | **feito** — as duas intenções nas linhas de [`politica/src/lib.rs`](../politica/src/lib.rs) e no exemplo de produção |
| 3. O acolhedor, sem a fonte do código | **feito** — [`programas/src/bin/acolhedor.rs`](../programas/src/bin/acolhedor.rs) e [`programas/src/handoff.rs`](../programas/src/handoff.rs); a **fonte do código** do aceite e os casos que pedem um aceite esperam a DH-4 — o filtro decidido em 15/12/2026, a [C-ACEITE-CONSOLE](DECISOES.md#c-aceite-console-fechada) (B); o macro-lote ML-4 |
| 4. A origem e o retomado, na conversa | **feito** — [`programas/src/continuacao.rs`](../programas/src/continuacao.rs) e [`programas/src/bin/conversa.rs`](../programas/src/bin/conversa.rs), com os casos HO20 a HO36 em [`kernel/src/testes/handoff_origem.rs`](../kernel/src/testes/handoff_origem.rs); o aceite em B, que não depende da origem, espera a DH-4. A **I-4a** (a origem fixada na chave e na relação da escolha) está implementada, com os casos HO45 a HO47 e o do enlace — ver [abaixo](#a-i-4a-o-dispositivo-fixado) —, as mutações I1 a I10 mortas e o adversário sem crítico nem alto (15/12/2026); a suíte inteira, as bancadas e a CI são o V3 e o V5 do lote |
| 5. A bancada de duas máquinas | não começou |
| 6. O formulário | **feito** — [`programas/src/bin/formulario.rs`](../programas/src/bin/formulario.rs) e [`programas/src/passagem.rs`](../programas/src/passagem.rs), com os casos HO37 a HO44 em [`kernel/src/testes/handoff_origem/formulario.rs`](../kernel/src/testes/handoff_origem/formulario.rs); como no 4, o aceite em B espera a DH-4 |
| 7. O adversário e a validação | não começou |

### O que os incrementos 1 e 2 fizeram

- **As mensagens.** Os dois domínios são dois tipos, `Continuar` e
  `Retomar`, cada um com o conjunto fechado dele: um tipo do outro domínio
  é desconhecido. A `OFERTA` tem 19 bytes; a versão e a atividade vão como
  vieram, para B as recusar com o motivo e o id. O estado vai com o
  comprimento em 2 bytes antes, e o teto recusa pelo comprimento, antes de
  olhar os bytes. O maior corpo, o `ESTADO` no teto, tem 8211 bytes: é o
  teto do leitor de quadros de quem lê.
- **O estado.** A conversa: o número de linhas (até 6), cada linha e o
  rascunho com o comprimento antes; o formulário: o nome e o sobrenome.
  Cada texto até 512 bytes, UTF-8, sem caractere de controle (nem tabulação,
  nem quebra de linha), e nada depois do último campo. A origem ajusta o
  que mostra antes da fotografia (`handoff::ajustar`): uma linha recebida
  pela conversa pode ter controle, ou passar de 512 bytes — o prefixo
  `> `/`< ` e a troca do UTF-8 inválido a alongam.
- **O código.** Sorteado por rejeição sobre um `u32` (o maior múltiplo de
  10⁶ que cabe), conferido em tempo constante, e o `Debug` não mostra os
  dígitos. A origem manda o `CODIGO_ERRADO` com 2 e depois com 1; no
  terceiro erro acaba o fluxo sem mensagem. O acolhedor só aceita a contagem
  que corresponde aos aceites que mandou.
- **A tabela.** Lembra o id da `OFERTA` que começou um handoff — a
  recusada pela versão, pela atividade ou por ocupado não entra, e assim
  uma rajada de ofertas recusadas não tira da tabela o id em curso.
- **Os prazos.** Os do desenho, em milissegundos, contados de: a `OFERTA`
  (A, 90 s, também durante os códigos errados); a pergunta (B, 60 s — de
  novo a cada pergunta, depois de um código errado); o `ACEITO` (B, 30 s);
  o `ESTADO` aceito (B, 10 s até o `PEDIR`) e o `TOMA` (B, 10 s até o
  `ASSUMI`); o `ESTADO` mandado (A, 40 s). A resposta à `CONSULTA` tem o
  prazo do `CONTINUADO`, 40 s, que o desenho não numerava; sem ela, a
  dúvida continua.
- **A origem.** Antes do `ESTADO`, o fim do fluxo, o prazo, o `RECUSADO` e
  qualquer erro deixam a atividade em A; depois, só o `CONTINUADO` do id
  solta, o `RECUSADO` do estado ou do retomado deixa a atividade em A, e o
  resto é a dúvida. Na `CONSULTA`, solta só com os bytes do estado de agora
  iguais aos da fotografia.
- **O acolhedor.** Um handoff de cada vez; o fluxo do handoff que cai antes
  do `TOMA` esquece o estado (o retomado lançado ouve `NADA`); depois do
  `TOMA`, o `ASSUMI` ainda grava o id como continuado, para a `CONSULTA`.
  Depois do `CONTINUADO`, ele espera o `SOLTO` (ou o fim) naquele fluxo, e já
  aceita outro handoff. O `TOMA` vai só a quem o runtime diz ser o programa
  da atividade (o `from.program` conferido, sem editor).
- **A política.** `handoff.continuar` e `handoff.retomar` no fim das linhas
  `fabric.offer`, `fabric.send` e `fabric.stream` do `operador` e do teto do
  `administrador` (nas duas embutidas); só `handoff.continuar` nas
  `fabric.send` e `fabric.stream` do `dispositivo` e do `remoto`; nada no
  `sistema`. O teste `o_sistema_e_maximo_e_enumerado` passa a contar as
  intenções do handoff entre o que é da Pessoa, como o `fabric.remote` e o
  `device.pair`.
- **Os testes.** No hospedeiro: `cargo test -p protocolo --features alloc`
  (26 do handoff) e `cargo test -p politica` (`as_intencoes_do_handoff`).
  As mutações M1, M3, M4, M7, M9 e M12, uma de cada vez, cada uma reprovada.

### O que o incremento 3 fez

O programa e o laço dele, sem a fonte do código do aceite — que espera a
DH-4 [C], do dono — e sem nenhuma das quatro alternativas (a) a (d): nada
monta código das teclas, lê uma entrega de remetente nulo ou pergunta no
console, e nenhuma porta da suíte aceita no lugar da Pessoa.

- **O programa** (`acolhedor`). Escuta o laço e oferece `handoff.continuar` e
  `handoff.retomar`, com o aviso. **Não abre janela ao começar**: a janela é
  a pergunta, abre com a `OFERTA` conferida e some com o fim do handoff. O
  manifesto é `fabric.offer`, `fabric.stream`, `fabric.remote`,
  `process.run` e `system.read`. Duas permissões não estavam no desenho:
  `system.read`, porque o relógio dos prazos é `system.uptime` (desde a
  HO-RELOGIO, o ML-3, é `time.read`, no lugar do `system.read`); e
  `fabric.remote`, porque o gate a decide a cada leitura e escrita de um
  fluxo cujo par é outro Duke — também o **aceito** (`dispositivo_do_pedido`,
  `kernel/src/fluxo.rs`) —, com o manifesto de quem lê: sem ela, a primeira
  leitura é `DENY_PERMISSION`. Ambas o `operador` já tem. O programa não abre
  fluxo a dispositivo nenhum. (Desde a [HO-I1](#a-ho-i1-o-acolhedor-sem-fabricremote), o manifesto
  declara `fabric.accepted` no lugar de `fabric.remote`: a do fluxo aceito,
  que não abre.) **Sem** `fabric.send` e `system.listen`.
- **A pergunta.** Seis rótulos — o título, a atividade da tabela
  ("continuar a conversa"), o nome que o registro de B dá a A ("vinda de
  dispositivo:par": o `from.device`, sem controle nem caractere de direção, até
  44 caracteres — o prefixo e o maior nome do registro: o nome inteiro), a
  instrução, o campo do código (`______`) e as tentativas que restam
  ("tentativas: 3") — e o botão Recusar. Não há campo editável: a árvore vê o pedido só em rótulos. O
  **clique** da Pessoa no botão, ou na caixa de fechar, recusa. A `TECLA`, a
  `ACAO` da árvore — `press`, `confirm`, `cancel` e `set_value`, de um agente ou
  não — e o resto **não são lidos**: nem aceitam, nem recusam, nem fecham. A
  janela não pede o foco ao abrir: a Pessoa clica nela.
- **A fonte do código** é `codigo_do_aceite()` no programa, uma função só, sem
  argumento — nenhuma alternativa da DH-4 tem a forma dela escolhida — e
  `None` sempre: "sem código". A pergunta nunca se completa, e a atividade
  fica em A até a recusa, o prazo ou o fim do fluxo.
- **Os fluxos.** Só um fluxo de `handoff.continuar` com **dispositivo** é
  guardado; um aberto por um programa local é fechado — o handoff é entre dois
  Dukes. O de `handoff.retomar` guarda a atividade de quem abriu: o nome do
  programa que o kernel conferiu, da tabela, **sem** `from.publisher` (o
  `fluxo::Origem` do runtime passa a lê-lo; nenhuma mudança no kernel nem no
  contrato) e sem dispositivo. As entregas que chegam aos endpoints são
  descartadas.
- **Os prazos.** Antes de cada mensagem e de cada evento o laço lê o relógio e
  deixa a máquina vencer o que passou. Antes da HO-D1, **o laço do runtime não
  tinha temporizador**: o prazo de B vencia ao acordar seguinte — uma mensagem
  de A, o fim do fluxo, o clique —, e não sozinho, e a pergunta de 60 s podia
  durar, no pior caso, até uns 180 s. Hoje o acolhedor arma o temporizador do
  processo (`time.wake`) no prazo mais próximo da máquina — 60 s na pergunta,
  30 s no `ESTADO`, 10 s no `PEDIR` e no `ASSUMI` —, e o prazo vence sozinho,
  com o laço parado: o pior caso deixou de existir (ver [Os prazos, com o
  temporizador](#os-prazos-com-o-temporizador-a-ho-d1)).
- **O lançamento.** `caminho(atividade)` é a tabela fechada
  (`/programas/<arquitetura>/conversa` e `/formulario`); `lancar` é
  `bifurcar` e `executar` nela, e o filho não faz mais nada. O pai não espera o
  filho (`esperar` bloqueia, e o laço não pode): o retomado que sai fica
  zumbi, na cota de processos da Pessoa, até o acolhedor sair. Um
  `executar` que falha não chega ao pai: o `PEDIR` não vem, e o prazo (10 s)
  só vence quando algo acordar o acolhedor — o fim do fluxo de A ou a
  inatividade do fluxo local (120 s) —; então a máquina diz `RECUSADO`
  (retomado).
- **O log.** O id (8 hex), a atividade, o tipo e o tamanho de cada mensagem,
  o motivo de cada recusa, e do fluxo, a origem que o registro de B dá a A
  (`aceitei`, `pergunta`, `lancei`). Nunca o texto do estado, o código ou texto de A —
  nem o motivo que A põe no `fechar` do fluxo: o kernel o devolve na leitura
  como `par: <texto>`, e o log diz só `par`.

**Os casos** (`kernel/src/testes/handoff.rs`, com o `DeLa` fazendo A, o
acolhedor de verdade lançado como a Pessoa e a pergunta lida pela árvore): HO02,
HO03, HO04 (o `ui.claim` que nega, e a árvore que não decide), HO05, HO06, HO07,
HO08 (antes do `ESTADO`), HO09 (na pergunta), HO10, HO13 e HO14 — e o HO15, que
o desenho não numerava: o fluxo de `handoff.continuar` aberto por um programa
local é fechado, sem pergunta. Do adversário do incremento 3, o HO16 — nada
do que A escolhe chega ao log do acolhedor: nem o texto de um `ESTADO` fora de
hora, nem o motivo do `fechar` dele; e a entrega ao endpoint é descartada,
confirmada sem resposta — e o HO17 — a pergunta mostra o nome do dispositivo
inteiro, também o de 32 bytes. O HO13 passa pelo teto de um fluxo por relação
(`DENY_POLICY`), e aceita também o `RECUSADO` (ocupado) da máquina; que a
relação não alcance esse `RECUSADO`, nem a `CONSULTA` do id em curso, é a
conta do teto, e não do caso.

**O que espera a DH-4**, e não está na suíte: o HO01 (o caminho feliz); o HO04
na parte de que a `ACAO` não aceita; o HO08 depois do `ACEITO`; o HO09 depois
da pergunta; o HO11 (o retomado que falha); e o HO12 (o filho do acolhedor:
sem aceite não há lançamento, e o filho não existe).

### O adversário dos incrementos 1 e 2 (1/12/2026, sobre `17f8188`)

Não fez a origem soltar sem continuar. Atacou o `CONTINUADO` forjado, o de
outro id, o fora de ordem, o repetido, o tardio e o que vem depois do
`RECUSADO` ou de três erros, e injetou `SOLTO` e `ASSUMI` na origem. Mais:
- **Fuzz.** 400 mil corpos contra os decodificadores, sem pânico, estouro ou
  alocação sem teto.
- **Sondas.** 20 mil rodadas das duas máquinas ligadas ao acaso.
- **Mutações.** 39 novas: 34 no protocolo e 5 na política.

Os achados:
- **Médio, um teste que faltava.** A `CONSULTA` respondida com "o id foi
  visto" no lugar de "o id continuou" sobrevivia à suíte, e faria A soltar um
  id que B viu e não continuou. O código estava certo; agora três casos novos
  matam essa mutação e as outras duas que sobreviviam, o `TOMA` que clona o
  estado e o fluxo em curso sem o `vivo`.
  - Duas sobreviventes são equivalentes: a conferência com saída antecipada,
    porque o tempo constante não se vê num teste funcional, e um contador
    cujo caminho o decodificador já recusa.
- **Baixo, uma resposta falsa.** A `CONSULTA` do id ainda em curso em B ouvia
  `DESCONHECIDO`, e A dizia "não continuou" enquanto o retomado assumia.
  Agora o acolhedor fecha o fluxo sem resposta, e A segue na dúvida, como em
  [Na dúvida, a origem não solta](#na-dúvida-a-origem-não-solta).
- **Para o incremento 4:**
  - os textos do estado aceitam os caracteres de direção, os de largura zero,
    U+2028/2029 e U+FEFF: o leitor e o `ajustar` só recusam o controle. A
    janela que mostra o estado recusa ou neutraliza esses caracteres;
  - o programa chama `tempo()` antes de cada `receber`, para que um
    `CONTINUADO` tardio não valha;
  - o `sortear` não termina com uma fonte que devolve sempre o mesmo valor
    alto. O programa limita as tentativas e falha fechado;
  - o código e o estado não são zerados na memória ao fim;
  - nenhum teste compara as linhas do handoff do exemplo de produção com as
    da política embutida. Hoje elas são iguais.

### O que o incremento 4 fez

A origem e o retomado, na `conversa`, sem tocar no kernel, no contrato, na
política nem no Gate, e sem a fonte do código do aceite em B, que espera a
DH-4: a origem gera e mostra o código, e quem o digita em B é da DH-4. Nenhuma
alternativa dela foi escolhida, e nada do programa aceita no lugar da Pessoa.

- **O módulo** `programas::continuacao` (`programas/src/continuacao.rs`) é o
  runtime da origem e do retomado, sobre as máquinas puras de
  `protocolo::handoff` — e serve ao `formulario` do incremento 6, que só põe a
  janela dele em cima. A máquina `Origem` decide cada passo; o módulo descobre o
  acolhedor, abre o fluxo, escreve, lê e fecha, e lhe diz o que aconteceu.
- **A conversa.** Depois do botão "Enviar", a janela ganha a situação do
  handoff (quatro linhas de 34 caracteres, sempre da mesma altura), o campo do
  nome do outro Duke e os botões "Continuar em", "Conferir" e "Continuar aqui".
  - **"Continuar em"** (ou o Enter no campo): o nome tem de ser um nome de
    dispositivo como o registro o escreve — de 1 a 32 letras minúsculas,
    dígitos, `-`, `_` e `.`; qualquer outro nem chega ao gate —, e o resto é o
    gate: o nome que não existe e o dispositivo de outra Pessoa dão a mesma
    recusa, `DENY_RESOURCE`, na janela. A conversa descobre no dispositivo,
    tira do `random.read` o id e os números do código, abre o fluxo com o aviso
    e deixa a `OFERTA` na fila — ela sai com o aviso da abertura. A janela diz
    "digite 482913 no `<nome>`" e as tentativas que restam; a Pessoa continua
    editando.
  - **Congelada** a edição, do código que conferiu até o `CONTINUADO`, o prazo
    ou o fim do fluxo: a tecla não é lida, o `set_value` de um agente é
    descartado — o texto dele espera no kernel, e a conversa o tira —, o
    `cancel` dele não esvazia o campo, e as linhas que chegam do fluxo com a
    outra conversa esperam, e aparecem quando a edição volta. A fotografia é
    a das linhas e do rascunho **de agora**, e é o que o `ESTADO` leva. A
    tecla ignorada, o `set_value` e o `cancel` descartados ainda **acordam os
    prazos**: depois dos 40 s, a dúvida aparece no evento seguinte da Pessoa,
    e não só no clique ou no ocioso. E a **caixa de fechar espera** — também o
    `press` de um agente na moldura —: o estado está a caminho de B, que o
    esquece se o fluxo acaba antes do `TOMA`, e fechar agora perderia a
    atividade nos dois Dukes; o log diz `conversa: fechar espera o handoff`.
    O `ENCERRAR` do sistema continua valendo.
  - **Soltar** é só com o `CONTINUADO` do id, ou, na dúvida, o da `CONSULTA`
    com o estado igual ao da fotografia: a conversa manda o `SOLTO`, diz
    `continuada em <nome>` no log, esquece o estado e sai com o código 60.
  - **A dúvida**: a situação diz "nao sei se continuou em `<nome>`", a edição
    volta, **Conferir** abre um fluxo novo ao **mesmo endpoint** do acolhedor
    do handoff — e não ao que a descoberta de agora mostrar — e manda a
    `CONSULTA`, e **Continuar aqui** esquece o handoff. O mesmo botão, antes
    do `ESTADO`, desiste: o `DESISTO`, e a conversa fica.
  - **O retomado.** No começo, antes da janela, a conversa procura
    `handoff.retomar` localmente e, se há o acolhedor da imagem, manda o
    `PEDIR`; com o `TOMA` ela confere o estado como entrada não confiável,
    mostra as linhas e o rascunho — sem o controle, a direção e a largura zero
    — e só depois diz `ASSUMI`; com `NADA`, sem acolhedor ou com qualquer erro,
    começa vazia, como sempre; com um estado que não confere, `NAO_ASSUMI` e
    vazia. Espera no máximo uns 8 s (o acolhedor dá 10).
- **O manifesto** ganha `random.read` — o id e o código — e `system.read` — o
  relógio dos prazos (`system.uptime`). A segunda não está na lista da
  especificação; é a mesma que o acolhedor ganhou no incremento 3, o
  `operador` já a tem, e sem ela a origem não tem prazo — a máquina pura os
  mede por `agora`, e o laço não tem outro relógio. O relógio só é lido quando
  um handoff está em curso, e não a cada movimento do ponteiro.
- **A escolha do acolhedor** (I-4 do adversário do incremento 3) cabe sem
  kernel nem contrato: é o candidato de nome `acolhedor` e **da imagem** — sem
  `publisher`, o código do disco dos programas de lá, que o kernel de B atestou
  —; havendo mais de um, têm de ter o mesmo resumo (os dois iguais dão o
  primeiro), e de imagens diferentes não há acolhedor. O que a origem **não**
  tem é o resumo "certo" do acolhedor de outro Duke: uma tabela de resumos
  conhecidos seria uma âncora de confiança nova, e é [C] (a proposta está no
  relatório do incremento). O retomado faz a mesma escolha, no Duke dele.
- **As cinco pendências do adversário**:
  - a janela **neutraliza** — não recusa — os caracteres de controle, as marcas
    de direção, os de largura zero, o U+2028/2029 e o U+FEFF — e, desde o I-2
    do adversário do incremento 4, os que não reordenam nada mas não se veem: o
    juntador de grafemas, os preenchimentos do hangul, as vogais inerentes do
    khmer, os seletores mongóis, os seletores de variação (o U+FE0F do emoji
    também: o emoji fica, com um `?` ao lado) e os controles de formato dos
    hieróglifos, da taquigrafia e da música
    (`protocolo::handoff::para_a_tela`): cada um vira `?`, nas linhas que chegam,
    no rascunho e no estado que o retomado recebe; o estado em si continua a
    aceitá-los, como texto da Pessoa;
  - o `tempo()` roda antes de cada mensagem dada à máquina: um `CONTINUADO`
    depois dos 40 s já encontra a dúvida, e o fluxo fechado;
  - o código sai de `id_e_codigo_do_acaso`: um só `random.read` de 80 bytes, e
    no máximo 16 números por rejeição; uma fonte constante, de bytes iguais, ou
    que só dá o que a rejeição descarta, não dá código — a conversa diz "sem
    acaso", e não há handoff;
  - o código é zerado na máquina assim que confere (e quando o handoff acaba), a
    fotografia quando a origem solta ou fica, o `ESTADO` codificado e o quadro
    depois de entrar na fila, a fila de escrita depois de escoar, e, na saída, as
    linhas, o rascunho e a situação — com `write_volatile` e uma barreira
    (`protocolo::handoff::zerar`), e a janela é sobrescrita com espaços antes. É o
    melhor que o Rust deixa: uma cópia que o `format!` fez, uma resposta do
    kernel que ainda está num buffer, ou um registrador não se alcançam. O
    `Debug` da máquina da origem não mostra o código nem o estado;
  - um teste do `politica` compara as linhas do handoff do exemplo de produção
    com as da política embutida, uma a uma.

**Os casos** (`kernel/src/testes/handoff_origem.rs`): a conversa de verdade, lançada
como a Pessoa; a janela lida pela árvore; o clique e as teclas, pelo ponteiro e
pelo teclado; **B é o `ParQueAceita`** e a descoberta de A no outro Duke é
respondida pelo `ParQueResponde` do enlace. A suíte lê o código na janela de A,
como um agente que a Pessoa deixa ler, e o devolve no `ACEITO`. HO20 a HO29,
HO31, e os HO32 a HO35 acima. No HO20 o código não está em mensagem nenhuma de A,
nem em linha de log, nem o rascunho; a conversa **não sai** com o `ACEITO` nem
com o `ESTADO`, e só sai com o `CONTINUADO`.

Onde o caso difere do desenho:
- **HO27**: a morte da origem (`ENCERRAR`) antes do `ACEITO` e depois do
  `ESTADO` acaba o fluxo para B, que vê o fim. O `exec` da conversa não se
  provoca da suíte, e o fim do fluxo por um `exec` é o do fim do processo, dos
  casos do fluxo; o estado que B esquece é do acolhedor (HO08 e o hospedeiro).
- **HO29**: o teto que a origem encontra ao abrir é o de **dois** fluxos daqui a
  outros dispositivos (`REMOTOS_QUE_SAEM`): o de **um por relação**
  (`REMOTOS_POR_RELACAO`) é dos fluxos que o outro Duke abre para cá. O caso
  enche os dois, com o `fluxos`, e a abertura do handoff é `DENY_POLICY`: a
  janela diz "nao abri em `<nome>`" e o código.
- **HO30**: o retomado só corre até o `NADA`. O acolhedor de verdade só tem
  estado depois do aceite — a DH-4 —, e a suíte não consegue oferecer o nome
  `acolhedor` por um processo simulado, porque a descoberta só mostra quem tem
  dono vivo. O `TOMA` — conferir, mostrar sem a direção, `ASSUMI` depois de
  mostrar, `NAO_ASSUMI` — fica para a bancada de duas máquinas (o incremento 5,
  com a DH-4); o que é puro está no hospedeiro. Pelo mesmo motivo o **HO31** diz
  `NADA` a quem pede sem ter estado; que o acolhedor só entrega ao programa da
  atividade e sem editor é da máquina (`o_toma_de_uma_vez`).
  O **HO36** cobre o lado da conversa sem porta nenhuma: no processo do
  acolhedor de verdade, a suíte troca o endpoint de `handoff.retomar` por um
  sem aviso (retirado e oferecido de novo, como o processo dele) e responde por
  ele — o `TOMA` com a direção e a largura zero é mostrado com `?` e o `ASSUMI`
  só chega com a janela já mostrando; o `TOMA` que não confere ouve
  `NAO_ASSUMI`, e a conversa começa vazia; e um programa da Pessoa que não é
  o acolhedor (o `fluxos`) oferecendo `handoff.retomar` não recebe pedido
  nenhum.
- **HO34** leva 41 s, e o caso sem o temporizador, outros 41 s: é o prazo de verdade.

**As mutações** (uma de cada vez, a árvore restaurada e o SHA-256 conferido, em
`x86_64`): ver o relatório do incremento.

Os limites que ficam: os prazos de A (90 s e 40 s) vencem no acordar
seguinte quando o temporizador do processo não se arma (o gate recusou, o teto
do titular chegou) — um evento da Pessoa, uma mensagem, o fim do fluxo, a
inatividade dele (120 s); com o temporizador armado, vencem no prazo (a HO-D1,
abaixo). Uma linha que chega à conversa entre a fotografia e o
`CONTINUADO` espera e, se a origem solta, vai-se com ela — a outra conversa vê
"a outra saiu".

### O que o incremento 6 fez

O `formulario` como a segunda atividade — a origem e o retomado, com os dois
campos —, sem tocar no kernel, no contrato, na política nem no Gate, e sem a
fonte do código do aceite em B, que espera a DH-4. O que a janela da
`conversa` tem de comum com a do `formulario` saiu do programa dela para um
módulo, e a conversa **não mudou de comportamento**.

- **O que foi fatorado.** `programas::passagem` (`programas/src/passagem.rs`)
  é a origem na **janela** da atividade: o handoff em curso, o texto da
  situação — trocado sem deixar o código antigo na janela —, o campo do nome
  do outro Duke, "Continuar em", "Conferir" e "Continuar aqui", o tempo e os
  avisos do fluxo, e o que a origem pede de volta ao programa: a fotografia —
  que ele tira por uma função `atual`, que dá o estado de agora em bytes — e a
  saída com o `CONTINUADO`. A atividade só faz o que é dela: **congelar a
  edição** enquanto `Passagem::congelada`, dizer o estado, e mostrar o que
  esperou. A `conversa` passou a usá-lo (as linhas que chegam durante o
  congelamento, o único resto dela, ficam no programa). O `programas::continuacao`
  só ganhou o prefixo do log pelo nome da atividade — `conversa: handoff …`,
  `formulario: handoff …` —; para a conversa, as linhas são as mesmas.
- **O formulário.** Depois dos botões OK e Limpar, a janela ganha a situação
  (quatro linhas de 34 caracteres), o campo do nome do outro Duke e os três
  botões, na mesma ordem da conversa — os campos continuam os de índice 2 e 3
  da árvore, que a suíte do toolkit lê assim. O estado é
  `Estado::Formulario { nome, sobrenome }` com o texto dos dois campos
  **como a árvore os tem**: o que a Pessoa digitou e o que um agente pôs com o
  `set_value` antes do handoff — é dado, e viaja como está, com `?` no lugar
  da direção e da largura zero, como na conversa, e sem controle. Nada do
  arrendamento nem da versão da coordenação viaja.
  - **Congelada** a edição (do código que conferiu até o `CONTINUADO`, o prazo
    ou o fim do fluxo): a tecla não é lida, o `set_value` é descartado — o
    texto dele espera no kernel, e o formulário o tira —, o `cancel` não
    esvazia o campo, e os três ainda **acordam os prazos**. A caixa de fechar
    — também o `press` de um agente na moldura — espera, e o log diz
    `formulario: fechar espera o handoff`; o `ENCERRAR` do sistema continua
    valendo. O clique da Pessoa num campo move o cursor e o foco, e não muda o
    texto.
  - **A dúvida** e **soltar** são os da conversa. A comparação do estado de agora
    com a fotografia — o que decide se o `CONTINUADO` da `CONSULTA` solta — é
    a dos dois campos. Quem solta sai com o código **72** (o fim pedido pela
    suíte continua o **71**), depois de sobrescrever e esvaziar os campos.
  - **O retomado.** No começo, antes da janela, o formulário pergunta ao
    acolhedor local pelo estado da atividade `formulario`; com o `TOMA` confere
    como entrada não confiável, **preenche os dois campos antes de a janela
    aparecer** e só então diz `ASSUMI` (`formulario: assumi`); com `NADA`, sem
    acolhedor ou com qualquer erro, abre vazio, como sempre; com um estado que
    não confere, `NAO_ASSUMI` e vazio.
  - **O formulário de hoje não mudou**: o `CODIGO` 71, o canal
    `teste-formulario`, a `SONDAR` e as linhas `formulario: …` são os mesmos —
    inclusive `agora [..] [..]` e `acionado N [..] [..]`, que dizem os valores
    dos campos: é a instrumentação da suíte do toolkit. **Durante um handoff
    em curso** (`Passagem::em_curso`) esses valores saem do log
    (`formulario: agora`, `formulario: acionado N`): o estado a caminho de B
    não vai ao log; e **o retomado** nunca os diz. Os valores digitados antes
    do handoff, que a suíte do toolkit lê desse log, ficaram nele. O canal
    `teste-formulario` é o do formulário quando está livre; tomado — outro
    formulário aberto, de qualquer principal —, ele escuta um canal só dele
    (`laco-<id>`), como a conversa (HO44).
- **O manifesto** passa de nenhuma permissão a `fabric.send` (a descoberta, no
  outro Duke e a local do retomado), `fabric.stream`, `fabric.remote`,
  `random.read` e `system.read` — as da origem da conversa, menos a `fabric.offer`,
  a `fabric.accepted` (desde a HO-I1: o formulário só abre) e a `fs.read`, que o
  formulário não usa. Nenhuma permissão nova no sistema,
  nenhum papel novo: a permissão efetiva continua sendo a interseção do papel de
  quem o lançou com o manifesto, e o `operador` as tem; o formulário de um
  agente sem elas não consegue pedir o estado nem abrir o handoff — e abre vazio.
  O programa passa a escutar o canal `teste-formulario` pelo laço
  (`Laco::com_nome`), o que lhe dá os avisos do fluxo.

**Os casos** (`kernel/src/testes/handoff_origem/formulario.rs`, HO37 a HO44), o
formulário de verdade lançado como a Pessoa, com o par B da suíte — os mesmos
auxiliares dos casos da conversa, com `Atv` descrevendo o programa:
- **HO37** o caminho feliz, de **HO20** — com o estado que a árvore editou: o
  `nome` digitado, o `sobrenome` posto por um agente; a edição congelada (a
  tecla, o `set_value`, o `cancel`), a caixa de fechar que espera, o soltar só
  com o `CONTINUADO` e nenhum código nem estado no log depois do começo;
- **HO38** o `RECUSADO` de **HO22** — da Pessoa e do retomado: A fica, os campos
  voltam a ser editados e o estado seguinte leva a edição;
- **HO39** e **HO40** a dúvida de **HO23** e **HO24**: o prazo que vence na tecla
  congelada, `DESCONHECIDO`, `CONTINUADO` na `CONSULTA` com os campos iguais, e
  com um campo mudado — pela Pessoa e pelo agente — que não solta;
- **HO41** o agente na janela, de **HO35**: o texto hostil de cada campo
  chega a B como a janela o mostra, e o `set_value` e o `cancel` congelados não
  mudam nenhum dos dois;
- **HO42** e **HO43** o retomado, de **HO30** e **HO36**: sem acolhedor e com o
  acolhedor de verdade — `PEDIR` da atividade `formulario` e `NADA` —; e, com o
  endpoint de `handoff.retomar` trocado pela suíte, o `TOMA` mostra os **dois**
  campos antes do `ASSUMI`, o que não confere ouve `NAO_ASSUMI`, e um programa
  que não é o acolhedor não recebe o pedido. Depois do `ASSUMI`, um gesto que
  redesenha um campo não leva ao log o estado recebido: **o retomado nunca diz
  os valores** (`formulario: agora`, `formulario: acionado N`), como o
  acolhedor, que não escreve o texto recebido no log.
- **HO44** o retomado com o **canal tomado** (do adversário do incremento): o
  canal do formulário é um nome fixo, o da suíte, e um nome é do primeiro
  processo que o escuta, de qualquer principal, sem decisão; com ele tomado —
  outro formulário aberto em B, o da Pessoa ou o de outro principal —, o
  retomado saía com 1 antes do `PEDIR`, e o handoff do formulário para esse
  Duke acabava sempre no `RECUSADO` do prazo do retomado. Agora, com o nome
  tomado, o formulário escuta um canal só dele (`laco-<id>`) e sobe; o caso
  toma o nome pela suíte e confere o `PEDIR` ao acolhedor de verdade.

**As mutações** (uma de cada vez, a árvore restaurada e o SHA-256 conferido, em
`x86_64`), cada uma morta por um caso: o formulário que manda o sobrenome
velho em vez do da árvore (HO37, HO38, HO40, HO41); a tecla, o `set_value` e o
`cancel` que não congelam — três mutações — (HO37; HO37 e HO41; HO41); o
retomado que não restaura o sobrenome (HO43); a caixa de fechar que fecha
congelada (HO37); a tecla congelada que não acorda os prazos (HO39); o texto
dos campos que viaja sem neutralizar a direção (HO41); e o log que diz os
valores durante o handoff (HO37).

Os limites que ficam: os de HO20 a HO36, que são os mesmos. O formulário de
A repete, para o texto digitado **antes** do handoff, o que o log dele sempre
fez; e o campo do nome do outro Duke, onde a Pessoa digita antes de clicar em
"Continuar em", também está nele nesse trecho — é a instrumentação da suíte do
toolkit, e só muda se ela mudar.

### A I-4a: o dispositivo fixado

O que mudou (ver [a revisão pontual da DH-3](#a-revisão-pontual-da-dh-3-a-i-4a)):

- `politica/src/enlace.rs`: `Enlace::pedir` só devolve a resposta terminada
  ao pedido do mesmo dispositivo e da mesma relação; senão
  `Pronto(Err(CONFLICT, OUTRO_DISPOSITIVO))`, e a resposta sai sem ser lida.
- `kernel/src/enlace.rs`: `escrever_desfecho` escreve `key` e `relation`
  (inteira) com a resposta do par.
- `kernel/src/agent/commands.rs` e `kernel/src/fluxo.rs`: `stream.open` com
  `expect_key` e `expect_relation` (`fixado_do_pedido`, `abrir_no_par`,
  `Falha::OutroDispositivo`); `sdk/contrato.txt` com os dois parâmetros.
- `programas/src/malha.rs` (`Fixo`, `Par::descobrir_fixando`),
  `programas/src/fluxo.rs` (`abrir_no_par_fixado_avisando`) e
  `programas/src/continuacao.rs` (o campo `fixo`; a abertura do handoff e a
  da `CONSULTA` fixadas; a linha `handoff <id> consulta recusada: <codigo>`).

**Os casos** — mensagens ASCII, nos `CASOS` de `kernel/src/testes.rs`:

- **HO45** `handoff origem: o stream.open fixado no dispositivo (I-4a)`: a
  chave e a relação de agora abrem; outra chave com a mesma relação, e a
  mesma chave com outra relação, `CONFLICT`, sem nada na tabela; um só dos
  dois, a chave curta, a chave em maiúsculas ou com um `+` (só a forma que
  o kernel escreve), o começo da relação (o `from.relation`) e o par sem
  `device`, `INVALID_ARGUMENT`, cada um gravado na auditoria.
- **HO46** `handoff origem: a CONSULTA nao muda de dispositivo (I-4a)`: na
  dúvida, a conexão caída e a `CONSULTA` ao mesmo dispositivo (a volta
  dele continua valendo); a relação desfeita (`DENY_RESOURCE`); o nome com
  outra chave e a mesma relação (`CONFLICT`); o nome com a mesma chave por
  um pareamento novo (`CONFLICT`) — em nenhuma das recusas abre um fluxo de
  consulta —; e "Continuar aqui". A nunca solta.
- **HO47** `handoff origem: a resposta de outro dispositivo (I-4a)`: a
  sessão da `CONSULTA` respondida por outra chave, no endereço do par, não
  passa do aperto; A segue na dúvida; a `CONSULTA` nova ao dispositivo da
  escolha, com o `CONTINUADO`, solta.
- `enlace: a resposta e de quem o pedido foi (I-4a)`
  (`kernel/src/testes/enlace.rs`): a resposta lida traz a chave e a relação
  de quem respondeu; respondida e não lida, com a relação desfeita e o nome
  registrado com outra chave, a releitura ouve `CONFLICT` sem `remote`, e a
  pergunta seguinte vai ao dispositivo de agora. E no hospedeiro,
  `politica::enlace`, `a_resposta_do_dispositivo_de_antes_nao_e_a_de_agora`,
  também com nonce: o reenvio com o mesmo nonce depois da troca é replay,
  e o nonce do enlace da relação de antes nunca vai à de agora (o achado
  médio do adversário da integração).

**As mutações** que cada caso deve matar: a
conferência do fixado tirada do kernel (HO45, HO46); a que compara só a
chave (HO45, HO46 no passo 4); a que compara só a relação (HO45, HO46 no
passo 3); o par aceito com um só dos dois (HO45); a `CONSULTA` aberta pelo
nome, sem o fixado (HO46); a tabela do enlace que devolve a resposta sem
conferir o dispositivo e a relação (o caso do enlace e o do hospedeiro); a
resposta sem `key` ou sem `relation` (o caso do enlace; HO20 e todos os que
começam um handoff, que falham fechados com `RESPOSTA`). O HO47 demonstra o
que o enlace já garante — o aperto com a chave fixada pela relação —, e
mata a origem que soltasse no fim da consulta sem o `CONTINUADO`.

**Demonstrado (15/12/2026):**
- **A revisão adversarial:** nenhum achado crítico nem alto. O médio, o
  `nonce` de uma relação levado à outra, foi corrigido.
- **As mutações**, uma de cada vez, sobre o código final, todas mortas:
  - I1 a I4 e I9 por HO45;
  - I5 por HO46;
  - I6 pelo caso do enlace e pelo do hospedeiro;
  - I7 pelo caminho feliz;
  - I8, o `nonce` de outra relação, pelo hospedeiro;
  - I10, a recusa da forma errada sem auditoria, por HO45.
- **Falta:** a suíte inteira nas duas arquiteturas, as bancadas de
  dispositivos e a CI, que são o V3 e o V5 do lote.

### A HO-I1: o acolhedor sem `fabric.remote`

**Decidida** em 7/12/2026 — a (a), no lugar da (b) recomendada ([a
R15-HANDOFF](DECISOES.md#r15-handoff-a-dh-4-e-o-que-se-decide-com-ela-fechadas)).
**Implementada.** As mutações H1 a H6 e H9 morreram (15/12/2026; ver
[FLUXOS](FLUXOS.md#as-mutações-da-ho-i1)). A H7 e a H8 são equivalentes.
A suíte inteira, as bancadas de dispositivos e a CI são o V3 e o V5 do
lote.

- **O residual que fecha.** O acolhedor declarava `fabric.remote` porque o
  gate o decidia em cada leitura e escrita de um fluxo cujo par é outro
  Duke — também o aceito (`dispositivo_do_pedido`, `kernel/src/fluxo.rs`).
  Com o `fabric.stream` que ele já tem, a mesma permissão deixava abrir
  fluxos (`stream.open` com `device`) a qualquer Duke da Pessoa no alcance
  dela: um acolhedor comprometido saía de B para os outros Dukes dela.
- **A separação.** Uma permissão nova do vocabulário fechado,
  `fabric.accepted`, sobre `dispositivo:<nome>`, enumerada como a
  `fabric.remote`, sensível e não administrativa: a segunda decisão de cada
  escrita e leitura do fluxo que o par abriu e a ponta daqui aceitou. A
  `fabric.remote` fica com o que é de iniciar: o `stream.open` com
  `device`, o fluxo que a ponta daqui abriu, e o enlace. Uma não traz a
  outra; nenhum comando exige a nova; o lado vem da tabela de fluxos, e a
  reconfirmação decide de novo a mesma. Ver [FLUXOS](FLUXOS.md#usar-o-que-se-aceitou-não-é-abrir-a-ho-i1).
- **A política.** O `operador` e o teto do `administrador` (nas duas
  embutidas) têm `fabric.accepted` com o alcance de `fabric.remote`
  (`dispositivo:par dispositivo:par-2`); o `sistema`, o `dispositivo`, o
  `remoto` e o `enlace`, não. O exemplo de produção não tem nenhuma das
  duas, e não mudou.
- **Os manifestos.** O acolhedor troca `fabric.remote` por
  `fabric.accepted`. A origem (a `conversa`, o `formulario`) continua com
  `fabric.remote`; a `conversa`, que também aceita a conversa de outro
  Duke, declara as duas.
- **A migração.** Numa máquina com a política gravada antes, o
  administrador acrescenta ao `operador` (e ao teto do `administrador`) a
  linha de `fabric.accepted` com o mesmo alcance da `fabric.remote`, por
  `policy.write`; até lá, o acolhedor não lê a `OFERTA`.
- **O aceite não decide a nova.** O `stream.accept` do pedido do par
  continua só com `fabric.stream` (a (a) separa a leitura e a escrita): quem
  não tem `fabric.accepted` aceita, o par ouve o aceito, e a primeira
  leitura recusa e fecha o fluxo (o FS29). Exigir a nova no aceite seria
  semântica nova — um [C] —, e não se fez.
- **A compatibilidade.** A política gravada antes, sem a linha, continua
  valendo sem ela: o handoff numa máquina assim para no acolhedor, fechado
  (a POL-RAIZ (1): nada se concede sozinho).
- **Os testes.** O caso `fluxo: usar o fluxo aceito do par nao e abrir para
  ele` (FS29); o HO17 decide a leitura do acolhedor pela linha de
  `fabric.accepted`; no hospedeiro, `o_fluxo_aceito` e
  `o_fluxo_aceito_na_padrao`. O plano de validação da proposta: a ponta que
  aceita sem o `fabric.remote` lê e não abre (o FS29 e os HO do acolhedor);
  a mutação que junta as duas (a H1 e a H3 de [FLUXOS](FLUXOS.md#as-mutações-da-ho-i1)).

### Os prazos, com o temporizador (a HO-D1)

O laço do runtime só acordava por evento, e os prazos do handoff venciam no
acordar seguinte: a pergunta de 60 s, no pior caso, em uns 180 s; o `PEDIR` de
10 s só quando algo acordava o acolhedor, até a inatividade do fluxo (120 s).
A HO-D1, alternativa (t1), com a HO-RELOGIO (r2), aprovadas pelo dono em
7/12/2026, deu ao processo o que faltava — o `time.wake`, o temporizador de
**um tiro por processo** ([SDK](SDK.md#o-temporizador-do-processo-ho-d1)):

- **O acolhedor** arma, antes de cada espera no laço, o prazo mais próximo da
  máquina (`Acolhedor::proximo_prazo`, em `protocolo::handoff`): 60 s na
  pergunta, 30 s no `ESTADO` depois do `ACEITO`, 10 s no `PEDIR` e no `ASSUMI`.
  Sem handoff, ou sem prazo pendente, o temporizador se desarma. Ao receber o
  `Relogio`, o acolhedor roda o `tempo()` da máquina — que lê o relógio e vence
  o que passou: o evento só acorda, e quem vence o prazo é a máquina, como
  antes.
- **A origem** — a `conversa` e o `formulario`, pela `Passagem` — faz o mesmo
  com os prazos dela (`Origem::proximo_prazo`): 90 s da `OFERTA` até o
  `ESTADO` sair (o `ACEITO` e a fotografia), 40 s do `ESTADO` ao `CONTINUADO`, 40 s da `CONSULTA`. Na dúvida e depois de
  acabar não há prazo, e o temporizador se desarma. O relógio dos prazos da
  origem anda também no `Relogio`, e continua sem andar com o ponteiro que
  passeia.
- **Os prazos não mudaram:** 60, 30, 10, 90 e 40 s são os do desenho, nas
  mesmas máquinas, com as mesmas fronteiras — o `proximo_prazo` é o que o
  `tempo` vence, e um teste do hospedeiro o confere em cada fase. O que mudou é
  **quando** o programa acorda para vencê-los.
- **O pior caso de 180 s deixou de existir** — a pergunta vence aos 60 s, mais
  o tique de 10 ms, com o laço parado —, e a leitura do relógio antes de cada
  mensagem continua: o `CONTINUADO` tardio nunca vale, com o temporizador
  armado ou não.
- **A falha é aberta.** O programa que não consegue armar — o gate recusou, o
  teto do titular chegou, a taxa do papel estourou — fica como era: acorda por
  evento, e o prazo vence no acordar seguinte.
- **O que não mudou:** nenhuma autoridade. O temporizador é do processo, avisa
  só o canal dele e não decide nada; cada ação depois do aviso — responder,
  fechar, lançar — passa pelo gate, com o manifesto do programa. A
  permissão é `time.read`, a do relógio dos prazos, que o acolhedor, a
  `conversa` e o `formulario` já tinham no lugar do `system.read` (a
  HO-RELOGIO).
- **A resolução** é a do tique (10 ms), a do `system.uptime`: o temporizador não
  dá uma régua mais fina do que o relógio que um programa com `time.read` já
  tem.
- **Os casos da suíte.** `handoff: o prazo da pergunta` vence os 60 s **sem**
  nenhuma outra mensagem de A — antes, ele acordava o acolhedor com um
  `DESISTO` depois do prazo —, com o mínimo conferido com rigor (nunca antes de
  60 s) e o máximo com folga; `handoff origem: o CONTINUADO perdido e a
  CONSULTA`, `o CONTINUADO tardio` e `handoff formulario: a duvida e a
  CONSULTA` vencem os 40 s sem a tecla que acordava o laço. Os prazos de 30 s e de 10 s, e o `PEDIR`, são do
  acolhedor que aceitou — e o aceite espera a DH-4: o acolhedor de verdade não
  chega a eles na suíte, e o `Acolhedor::proximo_prazo` os confere no hospedeiro
  (`o_proximo_prazo_do_acolhedor_e_o_que_o_tempo_vence`).
