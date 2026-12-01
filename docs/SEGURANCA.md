# Tecido nativo de segurança (NSF)

> **Estado: em implementação.** Este texto foi escrito antes da primeira
> linha, a partir do que o kernel já é, e diz os contratos que o código
> cumpre. Ver [Incrementos e estado](#incrementos-e-estado) no fim.

## O que é

O NSF observa, correlaciona e interpreta o que acontece no Duke: pessoas,
agentes, credenciais, processos e os filhos deles, a rede, o firewall, o
armazenamento, o TPM, a política. Ele monta a cadeia causal do que viu,
avalia o risco, detecta padrões de ataque, abre incidentes com evidência
verificável e **pede** respostas. Ele não decide nada sobre acesso.

A cadeia de autoridade continua uma só:

```text
identidade → autoridade → política → gate → recurso
```

e o NSF entra nela como entra qualquer outro principal: com uma
identidade própria, um papel que a política enumera, e cada leitura e cada
ação pedidas ao gate, gravadas na auditoria, recusáveis.

## A regra de ouro

```text
O gate decide.
A auditoria registra.
O NSF observa, correlaciona, interpreta, detecta, avalia o risco e abre
  incidentes.
O motor de resposta pede ações.
O gate decide se a resposta pode acontecer.
A auditoria registra a resposta.
O NSF observa o resultado.
```

Nenhum componente do NSF:

- passa ao lado do gate, nem cria uma segunda autorização;
- trata o `sistema` como curinga — o papel dele continua enumerado;
- muda permissões, papéis ou a política;
- lê um recurso protegido sem uma permissão escrita na política;
- tem exceção por ser "de segurança", nem dá exceção a agentes de IA;
- transforma detecção ou risco em autorização;
- usa o DNS, o firewall ou a si mesmo para escapar do gate;
- depois de uma recusa do gate, procura outro caminho para o mesmo efeito.

## O NSF como principal

| | O que é | Onde mora |
|---|---|---|
| **Identidade** | o serviço `nsf` — um nome de um vocabulário fechado, como as permissões | `politica::arquivo::SERVICOS` |
| **Autoridade** | `Autoridade::Servico(Servico::Nsf)`: a de um fio do kernel que nasce com ela, e que nenhum processo, agente ou pessoa recebe | `autorizacao::Autoridade` |
| **Papel** | o da linha `servico nsf <papel>` da política — na imagem, `seguranca` | a política |
| **Permissões** | as que o papel enumera, nada além: `audit.read`, `net.observe` e `net.block`, com o alcance de cada uma escrito | a política |
| **Titular na auditoria** | `service`, identificador `nsf` | `politica::auditoria::Titular::Servico` |
| **Taxa** | um balde próprio, pela linha `taxa` do papel — o de cada serviço, e não um para todos: o serviço de hora tem o dele | `autorizacao::Principal::Servico` |

A linha `servico` só vem da imagem (um `policy.write` não a escreve), e a
política que a tem só vigora se o papel do serviço **não** for o da serial,
o da autoridade local ou um teto de administrador: o NSF não herda o
`sistema` nem o que um administrador delega. Sem a linha, o NSF não tem
papel, e o gate recusa cada pedido dele (`DENY_ROLE`, gravado): ele fica
cego e inerte, e não "com tudo" — falha fechado.

Os pedidos do NSF chegam ao gate como os de um processo:
`Chamador::Processo { fio, autoridade: Servico, programa: Kernel }`, pelo
mesmo `nativo::responder_como` que atende os programas — a validação dos
parâmetros, a decisão, o envelope e a auditoria são os mesmos. Os comandos
"só do canal" (`admin.*`, `debug.trigger`) recusam o NSF como recusam um
processo: ele não tem prova de administrador, e não tem como ter.

## Como o NSF observa

Só por leituras decididas pelo gate, com o papel dele:

| Leitura | Permissão | O que traz |
|---|---|---|
| `audit.tail {after, count}` | `audit.read` | os registros da cadeia depois de `after`, com o elo de cada um |
| `net.observe {to, after, max}` | `net.observe`, alcance: destinos enumerados | os datagramas trocados com o destino `to` — o conteúdo —, de associações de qualquer titular |

Não há gancho no funil da auditoria, nem cópia dos registros por fora: o
NSF lê a auditoria pelo mesmo comando que uma pessoa usa, e cada leitura
dele é um registro da cadeia (`service nsf audit.tail ALLOW`). Tirar
`audit.read` do papel `seguranca` deixa o NSF cego, e a recusa fica
gravada.

O único sinal que o NSF recebe fora do gate é um **contador**: o número do
último registro da auditoria, que o fio dele olha para saber se há o que
ler — um despertador, sem conteúdo, que não decide nada. É o que deixa a
auditoria quieta quando nada acontece: o NSF só lê quando a cabeça passou
da última leitura dele, e a leitura dele é o último registro.

A cada volta, a auditoria primeiro, a captura depois. O servidor de DNS
que o NSF observa ele aprende pela auditoria — o `net.connect` que alguém
fez a ele, e o gate deixou —, e um programa rápido abre a associação,
resolve e conecta antes de uma volta: lida a captura antes, a resposta
daquele servidor ficaria para trás. Por isso a captura vem depois, e a
regra do DNS liga a resolução à conexão nas duas ordens — a conexão
procura a resolução que a precedeu, e a resolução, lida depois, procura as
conexões que ela precedeu. A captura só se dá por vista quando a leitura
da auditoria alcançou a cabeça de antes dela: um servidor que a volta
ainda não conhecia é lido na seguinte.

O que a auditoria não tinha e o NSF precisa entra **na auditoria**, nos
pontos onde acontece — não num canal paralelo:

- o processo que nasceu: o `user.run` grava, como execução da decisão
  dele, o fio do filho (`processo N lancado; decisao D`), e o `bifurcar`
  grava o filho (`process.fork`) em nome do pai — os dois **antes de o
  filho poder rodar**, para que o primeiro pedido dele nunca chegue antes
  do registro que diz quem o criou. Só o lançamento do comando se grava
  assim — com a autoridade dele e um dos caminhos que o gate decidiu —:
  outro, de dentro do mesmo `user.run`, é recusado (`ERROR`, "fora de um
  comando autorizado") — já no começo do lançamento, antes de o código ser
  lido —, gravado como a execução da decisão, e não nasce, e
  o NSF não atribui a quem pediu um processo de outra autoridade. A
  amarração é pela autoridade e pelo caminho, e não pela contagem: dois
  lançamentos assim, no mesmo `user.run`, nasceriam os dois, citando a
  mesma decisão; o handler lança uma vez. No código de fora da imagem, o
  nascimento diz também o resumo e o editor — pelo nome que a última
  palavra perguntou, e não pelo da conferência. E o `user.run` permitido
  que não lança — o arquivo que não se lê, a imagem que não se carrega,
  o fio que não nasce — grava o desfecho como execução da decisão,
  `ERROR` com o motivo, como o `exec`; fora de um comando, em nome do
  kernel (a recusa no começo do lançamento, o editor pelo nome que a
  última palavra perguntou e esse desfecho, desde o lote A3 do #448; a
  imagem — o que não é um ELF64 deste processador, um segmento fora do
  lugar, o manifesto que não se lê —, conferida antes de o fio nascer,
  desde o lote A4, e com teto desde o lote A5: a tabela de segmentos de
  até 64 entradas, as notas de até 4 KiB, somadas, e as páginas de todo
  segmento dentro do espaço do usuário; e, desde o lote A6, as páginas
  dos segmentos, somadas, até 64 MiB, o espaço do programa no mapa do
  usuário: a carga do `exec`, que roda dentro da chamada, com as
  interrupções mascaradas, zerava o que a imagem pedisse). A imagem que
  não se mapeia no
  fio novo, depois do
  nascimento — a memória do espaço novo, dos segmentos, da pilha —,
  grava o mesmo desfecho depois do `processo N lancado`, em nome de quem
  o gate decidiu e citando a decisão, como o `exec` que falha depois do
  ponto sem volta (fora de um comando, em nome do kernel), e o processo
  acaba sem rodar. Quem grava de lá é o
  `autorizacao::DesfechoDoLancamento`, guardado no fio do comando no
  começo do lançamento: não autoriza nada — grava, na mesma cadeia, em
  nome de quem o gate já decidiu —, é o único caminho por que a execução
  de um comando se grava fora do fio dele — no fio novo, que não espera a
  resposta e em geral grava depois dela —, e só o lançamento o nomeia
  (`NOMES_PROTEGIDOS`, no `xtask`). Ele grava só o lançamento que não
  acontece: com um código que permite, não grava nada, diz no log do
  kernel e devolve zero, nas duas compilações — até o lote A6, só a
  compilação de depuração o conferia, e em release um `ALLOW` dali, com um
  `processo N lancado`, seria um nascimento forjado para o NSF (o lote
  A7) —, e o fio novo que o leva — a `Carga`, o `hospedar` e o
  `carregar_a_carga` — mora dentro de `usuario::lancar_por`, em itens que
  nenhum outro item alcança (o lote A5), sem `impl` nenhum ali dentro, que
  o compilador não escopa — o método valeria onde o tipo valer (o lote
  A7) —, sem macro de fora da lista do `xtask`, que escreveria ali o `impl`
  ou o `#[no_mangle]` sem a palavra, e sem montador nem ligador nos
  arquivos da carga, que dariam a uma entrada de dentro um símbolo que
  qualquer arquivo declara (o lote A8) — e os três registros do log, entre
  as macros da lista, com o corpo que o `xtask` confere, token a token, e o
  `core` e o `alloc` que as macros da lista chamam, os de verdade (o lote
  A9) — nenhuma dependência direta do kernel com a biblioteca de outro
  nome que o do pacote (o lote A10) —; e o `cargo xtask` que roda as
  guardas na CI, o compilado da árvore do commit — sem artefato do commit
  numa pasta `target`, que o cargo tomaria pelo que compilou: desde o lote
  A17, em qualquer nível, e sem o `workspace` de um pacote, que levava a
  raiz do workspace e o `target/` dela para outra pasta, por onde um rlib
  do commit chegou ao `xtask` das invariantes (o A1 do adversário do lote
  A16). A raiz da confiança é a definição da CI — os
  workflows e as ações —, e quem a protege é a revisão; abaixo dela, a ação
  que confere o compilador recusa, antes de todo `cargo` que compila ou
  roda, um executor ou um apelido do cargo que o trocassem (o lote A9), e,
  desde o lote A10, o ambiente do job fora de uma lista fechada, o PATH com
  entrada relativa ou do repositório, as casas do cargo e do rustup dentro
  dele, um `rust-toolchain` fora dos dois oficiais ou com `path`, um
  manifesto com `cargo-features` ou um perfil com `rustflags` ou
  `codegen-backend`, um arquivo do commit num diretório de saída —
  desde o lote A17, numa pasta `target` em qualquer nível, e o `workspace`
  de um pacote — e,
  desde o lote A12, um link no commit ou no caminho de um diretório de
  saída, por onde os arquivos do commit chegavam a um `target` sem a regra
  os ver, e, desde o lote A13, um submódulo no commit ou o que não é pasta
  nesse caminho, que o `git` lista, desde o lote A14, sem o ambiente do
  job —, e o config de um diretório de build fora da lista — na
  raiz, outro que o apelido —;
  roda todo `cargo` dela no toolchain fixado pelo canal — uma exceção à
  letra do 4.1 do `CLAUDE.md`, que proíbe o `RUSTUP_TOOLCHAIN` no projeto,
  proposta ao dono do projeto: se ele preferir a letra, a fixação sai, e a
  guarda fica nos `rust-toolchain` que o passo do ambiente confere —; e
  roda as invariantes, no job de lints, antes do cache e de todo outro
  `cargo` — e, desde o lote A15, os dois primeiros passos de cada job
  oficial são o checkout e ela: nenhum outro passo do job roda antes. Desde
  o lote A11, o `cargo xtask
  invariantes` confere também que o passo dela, em todo workflow oficial,
  não tem `if:` nem `continue-on-error:`, que a deixariam sem rodar ou o
  job seguir com ela reprovada, e que a entrada das invariantes está no
  `with:` do passo do job de lints; e o `xtask` aceita na raiz só o
  apelido, como ela. Desde o lote A12, a leitura desse passo falha
  fechada — uma linha dele que ela não lê, como um escape na chave que o
  YAML lê como `if:`, reprova —, e o comentário do fim de uma linha sai do
  valor que ela compara; e, desde o lote A13 — com o que o lote A14
  acrescentou, abaixo —, a leitura reprova, no arquivo inteiro, em todo
  workflow e ação — desde o lote A16, cada `.yml` e `.yaml` de
  `.github/workflows/` e de `.github/actions/` que o git lista, pelo
  caminho como ele é —, as quebras de linha que só o YAML vê — pelos
  caracteres — e, fora do conteúdo dos blocos, as formas que ela não lê —
  desde o lote A17, também o texto entre aspas duplas com uma `\`: o `\n`
  que o YAML lê nele é uma quebra de linha, que ela não via; e a linha que
  começa por `#`, ela a toma por comentário, também no conteúdo de um
  bloco —, e os
  passos da própria ação só têm as chaves que ela lê neles, sem `if:`,
  `continue-on-error:` nem `env:` a mais. Desde o lote A14, a leitura
  reprova também os espaços que o YAML não toma por espaço,
  os caracteres que ele não imprime e um segundo documento; o passo que
  liga as invariantes é um item do `steps:` do job de lints; a ação tem a
  forma que o runner lê, e cada passo dela é o item de `runs.steps` com o
  `id` dele — uma cópia como o texto de um bloco não conta —; e, nos
  workflows oficiais, nenhum job tem `container:`, o `env:` do workflow e o
  dos jobs só têm os nomes de uma lista fechada, nenhuma linha cita o
  `GITHUB_ENV`, e o checkout só tem o `uses:` e o `name:`. O lote A14
  dizia "nenhum passo escreve no `GITHUB_ENV`, e o checkout é só o do
  commit", e o adversário da rodada 7 mostrou o que a regra não via: os
  comandos `set-env` e `add-path` do runner, ligados pelo `env:` de um
  passo, e um passo que clona ou troca a pasta da ação antes dela. Desde o
  lote A15, também: nenhuma linha cita o `ACTIONS_ALLOW_UNSECURE_COMMANDS`
  nem os dois comandos, nas formas que o runner lê; nenhum job tem
  `services:`; as ações permitidas só nas versões de uma lista; os dois
  primeiros passos de cada job são o checkout e a ação; e, na ação, o nome
  `canal`, fora da expansão, só aparece em linhas iguais à que o lê do
  `rust-toolchain.toml` ou à que escreve a saída, e só esta cita o
  `GITHUB_OUTPUT`. A rodada 8 do adversário achou o que essas regras não
  viam, e o lote A16 as estendeu: a leitura de cada workflow e ação pelo
  caminho como o git o tem — um nome com acento, que o git cita, ficava
  fora dela —; as versões das ações também no canário, que grava no cache
  do ramo, que os jobs da CI restauram; a CI e o canário achados pelo
  nome — a falta de cada um reprova —; os gatilhos do canário numa lista
  fechada, o agendamento e o disparo manual; a expressão do canal na chave
  de cache, lida do passo da ação, que tem o `id: compilador`; e, no
  passo `conferir`, a linha da leitura uma vez, a da saída por último,
  nenhuma função, apelido nem `enable`, e as linhas de comentário lidas
  também — num texto em várias linhas, o bash as roda. A rodada 9 achou o
  que essas regras não viam, e o lote A17 as estendeu: o passo do ambiente
  da ação recusa o arquivo do commit em toda pasta `target`, em qualquer
  nível, e o `workspace` de um pacote; a leitura reprova a raiz do
  documento fora da coluna zero e o texto entre aspas duplas com uma `\`;
  a chave de todo cache tem a expressão do canal, na forma canônica, entre
  as que o leitor de modelos do GitHub acha no valor que o YAML lê — o
  texto dela num literal de outra expressão não conta —; o `on:` da CI tem
  o `push`, sem filtro; e o canário tem o `cache-mode: none` na raiz, sem
  outro num job, e o `path:` da publicação dele é só a pasta dos registros,
  na forma canônica. Essas são as
  regras da guarda, uma a
  uma no inventário do README; a definição da CI é a raiz da confiança, e
  uma mudança que escapa delas — um nome montado em pedaços, uma linha que
  a leitura toma por comentário, um passo depois da ação, o script da ação
  — é da revisão, e não da guarda. O que
  as guardas de texto do
  `xtask` não fecham — quem escreve no kernel para contorná-las de
  propósito — e a definição da CI ficam com a revisão ([README](../README.md#as-guardas-de-texto-o-que-elas-cobrem)).
  E as recusas das perguntas sobre quem
  pede — o journal recusado, quem pede encerrado ou contido, o editor, o
  papel, a cota,
  também a contada de novo no nascimento — continuam gravadas como o
  gate as grava (`process.run`, com quem pede, sem citar a decisão);
  dentro de um comando, o `ALLOW` do `user.run` ganha o desfecho delas,
  a execução da decisão com o mesmo código e o detalhe que o gate gravou
  — o editor pelo nome, a contagem da cota —, abreviado como todo
  detalhe acima do teto quando a citação da decisão o alonga: a recusa
  do gate, sem a citação, tem mais lugar, e, quando só um dos dois
  registros os guarda inteiros, é ela (o I1 do adversário do lote A4);
  fora de um comando — o kernel, o `fork` —, só a do gate (o lote A4).
  No NSF, a recusa conta uma vez —
  no risco, nos contadores e no perfil, que só contam decisões: o
  desfecho é uma execução. O `process.fork` é um fato, não uma decisão:
  bifurcar não é
  permissão (o filho herda a autoridade do pai, e conta na cota dela), e
  tudo o que o filho pedir passa pelo gate;
- a conexão derrubada por um bloqueio, como execução do `net.block`;
- o pedido de rede recusado pelo firewall, como execução da decisão que o
  gate tinha permitido;
- a morte de um processo por uma falha selecionada — a leitura de um
  contador ou uma instrução privilegiada, as sondagens do que o kernel
  guarda para si (a AUD-FALHA, a alternativa (c), decidida em 30/11/2026)
  —: `process.fault`, em nome de quem lançou o processo — o mesmo `Quem`
  de uma decisão dele, com `pelo processo N (programa)` no detalhe; se a
  sessão da pessoa acabou antes de o coletor gravar, o titular é o da
  hora do registro, anônimo, e o agente, a pessoa que a tabela ainda
  lembra (`pessoas::dona_da_encerrada`) —, com
  a categoria no recurso (`contador` ou `instrucao-privilegiada`), o
  código `ERROR` e `morto em pc=P`. O tratador da exceção só põe a morte
  no fio; o coletor a grava depois, fora de toda trava, e com limite: por
  principal, uma rajada de 8 e uma por segundo, e de todos, 32 e quatro por
  segundo (`autorizacao::MORTES_POR_PRINCIPAL` e `MORTES_NO_TODO`). O
  excedente é contado, por principal e categoria, e vai num resumo
  (`process.fault` com o recurso `suprimidas`: `N mortes por falha
  suprimidas: C contador, P instrucao-privilegiada`), em nome do mesmo
  principal, sem processo — ou do kernel, para as de quem não achou vaga
  —: toda morte selecionada é um registro ou uma unidade de um resumo,
  uma vez só. As outras mortes por falha — a falha de página, a divisão,
  o `ud2`, o `brk`, o ponto flutuante — ficam no log e na contabilidade
  das falhas, sem registro. O registro não é uma decisão: nada é
  permitido nem negado por ele, e o NSF o lê como lê os outros — uma
  `Decisao` de código `ERROR`, que não conta como recusa —, sem regra
  nova; o sinal fica disponível para uma regra, que seria outro
  incremento. O nome não é reservado: um pedido com o método
  `process.fault`, de quem for, fica como o `INVALID_ARGUMENT` de quem
  pediu (`metodo nao encontrado`), sem recurso; uma regra reconhece a
  morte pelo método **e** pelo `ERROR`.

O NSF reconhece o nascimento do `user.run` e o bloqueio do firewall pelo
texto do detalhe, que o teto de 96 bytes corta pelo fim. Por isso ele os
lê também cortados (lote B2 do #448, `seguranca::evento`):
- o nascimento, `processo N ?`, enquanto os dígitos do filho, do fio e da
  decisão somam até 33, no pior caso — o processo de fora com o nome e o
  editor longos;
- o bloqueio do firewall: a execução de `net.connect`, `net.send` ou
  `net.recv` com `DENY_POLICY` e a decisão citada, com o texto cortado no
  começo de `bloqueado pelo firewall, regra `, ou só a marca. É o
  bloqueio sem o número da regra. O firewall é a única recusa da política
  depois do gate nesses métodos (`agent::commands::barrado`); uma recusa
  nova ali seria lida como bloqueio quando o texto viesse todo cortado.

O conteúdo de um datagrama nunca vai para a auditoria (ela guarda resumos,
não corpos): vai para o anel de captura, que só `net.observe` lê, e só
para destinos que a política diz observáveis — um destino entra no anel se
algum papel tem `net.observe` com ele no alcance.

## O caminho

```text
observação → correlação → detecção → investigação → risco → incidente
           → resposta → verificação
```

| Etapa | O que faz | Onde |
|---|---|---|
| Observação | lê a auditoria e a captura pelo gate; refaz cada elo da cadeia | `kernel::seguranca` (o fio), `seguranca::evento` |
| Modelo de evento | um registro → um evento de segurança, com proveniência | `seguranca::evento` |
| Correlação | eventos → cadeias causais, por identificador de correlação | `seguranca::correlacao` |
| Grafo causal | pessoas, agentes, credenciais, sessões, processos, filhos, programas, recursos, destinos, nomes, decisões, incidentes | `seguranca::grafo` |
| UEBA | perfil de comportamento de cada principal, determinístico | `seguranca::ueba` |
| Risco | pontuação explicável por principal | `seguranca::risco` |
| Detecção | regras nomeadas sobre a sequência; e o monitor de invariantes | `seguranca::regras`, `seguranca::invariantes` |
| Incidente | atores, eventos, recursos, evidência, risco, detecções, estado, ações | `seguranca::incidente` |
| Evidência | cofre com cadeia de resumos própria, ligada aos elos da auditoria | `seguranca::evidencia` |
| Resposta | planeja pedidos; nunca executa | `seguranca::resposta` |
| Execução | pede ao gate, com a identidade do NSF, e grava o desfecho no incidente | `kernel::seguranca` |
| Verificação | o resultado volta pela auditoria e fecha o ciclo | `seguranca::resposta` |

O motor (`seguranca`, um pacote `no_std` testado no hospedeiro) é uma
função da sequência de eventos: o tempo vem dos registros (`ts_ms`), nunca
de um relógio, e a mesma auditoria dá os mesmos incidentes. É isso que faz
a reprodução: no boot, o NSF lê a janela da auditoria que o journal repôs
— a do boot anterior incluída — e refaz o estado, sem pedir resposta
nenhuma para o que é história.

### O modelo de evento

| Campo | De onde vem |
|---|---|
| identidade do ator | `holder`, `agent`, `key`, `person_session` do registro |
| identidade do processo | o prefixo `pelo processo N (programa resumo)` do detalhe |
| criador | o grafo: a aresta `lançou` ou `bifurcou` que chega ao processo |
| autoridade | o titular e a sessão: agente pela chave, pessoa pela sessão, sistema, serial, serviço |
| credencial | a chave do agente, a pessoa, a prova do administrador, ou nenhuma |
| operação, recurso | `method`, `resource` |
| escopo | o papel (`role`) |
| decisão do gate, resultado | `code` e `result`; `decisao D` no detalhe de uma execução |
| tempo | `ts_ms` — o tempo lógico da persistência |
| correlação | a raiz da cadeia causal do ator |
| proveniência | a cadeia de criadores até a raiz |
| severidade | a da regra que o envolveu; `info` sem nenhuma |
| referência de evidência | a sequência e o elo do registro; o item do cofre |

As entidades de um boot não se confundem com as de outro: o `policy.load`
do kernel abre uma época, e um processo é `(época, fio)`.

Cada texto do registro se lê com um teto. O de um campo é de 256 bytes —
o kernel grava no máximo 32 no papel, 128 no método e no recurso e 96 no
detalhe —; o do identificador de quem agiu (`agent`) é o da auditoria,
`politica::auditoria::MAIOR_AGENTE`, 527 bytes: o desfecho de um quórum
vai à auditoria em nome de todas as credenciais que assinaram
(`adm-1+adm-2`), e o maior grupo, de 16, com nomes de 32 bytes, chega a
ele. O kernel confere, ao compilar, que o identificador do maior quórum
cabe nesse teto (`agent::administracao`). Com o teto de um campo no
identificador, o registro de um quórum de 8 credenciais com o maior nome
já não se lia: o lote inteiro da cauda voltava com erro, e o NSF parava
nele, cego para o que viesse depois até o registro sair do anel. Um
registro que o NSF não lê — um texto acima do teto, um titular ou um
código que ele não conhece — não leva mais o lote junto
(`seguranca::evento::lote`): os outros entram, o kernel diz no log, numa
linha por lote — e não uma por registro —, quantos não se leram, entre
que números, quantos sem o número e o motivo do primeiro (um só: o
número e o motivo dele; `seguranca::evento::resumo_dos_ilegiveis`, desde
o lote A4 — antes, uma janela de 512 registros que não se leem dava 512
linhas por volta, mais do que o anel do log guarda, e o caso dela levava
72 s no x86 em depuração), e o buraco é a lacuna de sempre (`audit-gap`),
que o monitor de invariantes vê no registro seguinte que se lê. A leitura
passa por eles pelo número (`seguranca::Motor::ler_lote`): um lote
inteiro que não se lê — 64 seguidos — não para a volta, que segue até a
cabeça ou o teto de leituras dela; até o lote A3 do #448, a volta parava
ali, o `LIDO` não andava, e a seguinte pedia o mesmo lote até os
registros saírem do anel. E o que não se lê e é o primeiro que o motor
alcança, sem nenhum lido antes — no boot, o mais velho da janela que o
journal repôs —, também vira a lacuna, pelo número
(`seguranca::invariantes::Monitor::nao_lido`), vista no primeiro registro
que se lê; antes, dele ficava só o aviso do log. Só um lote inteiro dos
que não dizem o número ainda para a leitura ali, como antes; o kernel
grava o número em todo registro.

Acima do teto do detalhe (96 bytes), a auditoria abrevia a descrição do
programa — `pelo processo N (? <resumo>)` no da imagem; no código de
fora, `(? <resumo> de <editor>)`, depois `(? <resumo> de ?)` — antes de
cortar o texto, com citação ou sem; e o texto que ainda
não cabe perde as últimas palavras inteiras, com ` ?` no lugar do que
saiu: o pedaço de um nome é o nome de outro editor, e o de um número, o de
outro processo (ver `politica::auditoria::detalhe_composto`). O processo
é o fio, e o resumo diz o programa: no grafo, a abreviada é o mesmo
programa quando tem o mesmo resumo, a mesma forma do `de` (o código de
fora com ele, o da imagem sem) e, quando as duas dizem o editor, o mesmo
editor (`seguranca::grafo::o_mesmo_programa`); a de outro programa é uma
troca, e a inteira que chega depois, do mesmo programa, não é outra
troca. O resumo tem 64 bits — os 16 dígitos hexadecimais do começo do
BLAKE2s, desde o A9-RESUMO; eram 8, e as descrições de 8 que o journal
guarda continuam legíveis —: só ele não separa o código de fora de um da
imagem com o mesmo começo do resumo (o achado 3 do adversário do passo
1), e o `de` e o editor separam. O editor omitido (`?`) casa com qualquer um — a troca
para o código de outro editor com o mesmo começo do resumo não aparece
enquanto os registros do programa novo vierem sem o editor —, e a
primeira decisão que permite os separa: ela tem o texto vazio, e acima
do teto abrevia só o nome, nunca o editor (o achado 4 do adversário do
passo 1b). Com o mesmo nome, o mesmo editor e o mesmo começo do
resumo, dois executáveis têm a mesma descrição — com 8 dígitos, uma
segunda pré-imagem de uns 2^32 (o achado 9); com 16, de uns 2^64. O
resumo de 16 dígitos entrou no lote B do #448, como [B] — um reforço,
com a mesma semântica (ver a A9-RESUMO em
[`DECISOES.md`](DECISOES.md#a9-resumo)): dois resumos do mesmo tamanho
se comparam inteiros, e um de 8, de uma descrição gravada antes, com um
de 16 pelos 8 do começo — é o que o de 8 diz
(`seguranca::grafo::o_mesmo_resumo`) —, e duas descrições inteiras de
larguras diferentes do mesmo programa não são uma troca: o processo fica
com a de 16, sem aresta (o lote B2). Um processo nasce uma vez só
na época — um segundo nascimento do mesmo fio não muda o criador nem a
autoridade —, e um `filho N` com N até o fio do pai não é nascimento: é o
pedaço do número de outro processo, num registro cortado. E o `processo N
lancado` só é nascimento num `ALLOW`, inteiro ou cortado: um `ERROR` ou uma
recusa que o diga — o desfecho de um lançamento que não aconteceu — é uma
execução, ou uma decisão, e não dá o filho a quem a gravou (o lote A6); e o
`filho N` do `process.fork` também só num `ALLOW`, que é como o kernel grava
toda bifurcação (o lote A7). E a
execução que
cita uma decisão mais velha que o registro que pôs o programa de agora no
processo não o troca, nem liga aresta
(`seguranca::grafo::Grafo::executa_no_registro`, o lote A5): o desfecho
tardio do `user.run` pedido pela interface nativa, gravado pelo fio novo
depois de quem pediu trocar de imagem, diz o programa de quando o gate
decidiu, e voltava o processo a ele na proveniência. O registro não muda;
muda a leitura do grafo. Na
proveniência, a regra do firewall de uma conexão casa pelo fio, e não
pelo programa; cada fluxo barrado diz `firewall_blocked`, e o
`firewall_rule` só quando algum registro do fluxo guardou o número — nulo
quando nenhum guardou.

### Risco e UEBA

O risco de um principal é uma soma de fatores com teto, cada um com o
motivo — as recusas da janela, as tentativas fora do alcance, as permissões
sondadas, as falhas de autenticação, as detecções abertas, a anomalia do
perfil. O perfil de comportamento (UEBA) é contado em aritmética inteira:
os métodos, a proporção de recusas, os recursos distintos, a taxa contra a
linha de base. O tempo das contas é o dos registros: o relógio lógico da
auditoria, de um segundo — uma duração ganha uma resolução, porque dez
pedidos com o mesmo carimbo cabem num segundo, e não num milissegundo; e
a taxa da linha de base espera trinta segundos de história, porque a
rajada dos primeiros pedidos de quem acabou de chegar não é o ritmo dele.
Os dois são **contexto**: aparecem no incidente, ordenam o
que um humano olha, e a única coisa que mudam é o que o NSF *pede* — e o
gate decide o pedido como decidiria o de qualquer um. Um aprendizado de
máquina que entre um dia no lugar da conta inteira entra no mesmo lugar, e
continua sem autoridade.

### As regras

Cada uma tem nome, severidade e explicação, e aponta os eventos que a
dispararam:

| Regra | Dispara com |
|---|---|
| `privilege-probing` | recusas por permissão — do papel — em métodos distintos, do mesmo ator, numa janela |
| `outside-manifest` | um programa pediu o que o manifesto dele não declara: o papel de quem o lançou tem a permissão, e a atenuação recusou — um sinal do programa, médio, que não conta como sondagem de quem o lançou. Também o de nome longo: acima do teto do detalhe, a descrição do programa encolhe antes do motivo, e `o manifesto nao declara` chega inteiro — o corte do fim o levava, e as recusas viravam `privilege-probing`, alta |
| `credential-abuse` | recusas de autenticação da mesma identidade: chave revogada, sessão que acabou, login recusado — a revogação, pela palavra no texto do detalhe, sem o `pelo processo N (…)` de quem pediu: o nome do programa não a dispara (o lote A5) |
| `out-of-scope` | recusas de recurso repetidas do mesmo ator |
| `policy-change` | mudança de política ou de papel executada; recusas de mudança repetidas |
| `anomalous-behavior` | o perfil do ator saiu da linha de base — para pessoas e agentes de IA, pela mesma conta |
| `firewall-evasion` | pedidos recusados pelo firewall repetidos, ou insistência num destino bloqueado |
| `dns-against-policy` | um nome resolvido para um endereço que o gate recusa a quem resolveu |
| `process-chain` | processos lançados em profundidade ou em rajada a partir do mesmo ator |
| `ceiling-exercised` | tentativa de exercer o papel de teto de um administrador — pelo texto do detalhe, sem o `pelo`: o programa `arquiteto` não a dispara (o lote A5) |
| `egress-after-probing` | quem tem um incidente alto aberto usa a rede |
| `code-tampered` | o código de fora da imagem cujo selo não confere com ele — os bytes mudaram depois de selados, ou o selo é forjado: basta uma vez, mas quem pediu pode ser a vítima, e a confiança é média; o NSF não planeja contenção por ela — alerta, e a contenção fica com quem tem a autoridade. O código sem selo e o editor em quem o papel não confia são política, e não disparam nada. Reconhece o motivo também quando o detalhe passa do teto: a descrição do programa que pediu encolhe antes dele (`? <resumo> de ?`), e o motivo cortado — numa palavra inteira, com ` ?` no lugar do que saiu — ainda diz a falta enquanto guarda o começo essencial dela — um nome longo não apaga o alerta |
| `clock-jump` | o relógio civil saltou dentro do envelope da incerteza, ou na primeira sincronização — a gravidade pelo tamanho, a confiança baixa: é o relógio sendo corrigido |
| `clock-jump-beyond-envelope` | o salto que a incerteza não explica: o contador derivou, ou as fontes se moveram juntas |
| `clock-jump-pending` | o salto acima do teto, ou para trás fora do envelope, que só uma pessoa confirma: recomenda `time.confirm {round}` com a rodada dele |
| `time-source-divergent` | uma fonte fora do acordo da rodada, com os vereditos dela como evidência |
| `time-source-bad-signature` | uma resposta que a chave fixada da fonte não fecha — forjada, ou a chave trocada —, uma vez por fonte até ela ser aceita de novo |
| `time-unauthenticated` | a hora autenticada venceu; ou três rodadas de um boot sem hora autenticada, como observação |
| `logical-clock-stopped` | o tempo lógico parado à frente do civil, uma vez por parada |
| `declared-verification-failed` | um programa declarou que uma verificação dele falhou — `unverified`, `unverified_<motivo>` —: uma alegação, observada com confiança baixa, que não abre incidente (ver [A declaração](#a-declaração-icp-1-e-icp-3)) |
| `dead-key-used` | uma assinatura pedida com uma chave destruída ou anulada, que o gate deixou e o kernel recusou: baixa na primeira — a corrida de quem assinava quando a chave morreu —, média na terceira da janela; só observa |

As de tempo leem os registros de `time.sync` e `time.confirm` (ver [O
tempo](#o-tempo-t73-a-t75)); o principal delas é o relógio, `clock`, e não o
serviço de hora.

E o **monitor de invariantes** — a segunda camada, sobre o que as regras
não olham: o elo de cada registro lido refaz a conta da cadeia; a
sequência não tem buraco não declarado; o tempo não volta; e toda ação do
próprio NSF que a auditoria mostra corresponde a um pedido que o motor
planejou. Uma ação do NSF sem plano é uma detecção crítica. As violações
são `audit-tampered`, `audit-gap`, `time-goes-back` e
`unplanned-nsf-action`.

### O incidente

Atores, eventos, registros da auditoria, recursos afetados, evidência,
risco, detecções, estado (`aberto`, `contido`, `encerrado`), e as ações —
cada uma com o pedido, o nível, a decisão do gate (a sequência e o código)
e a identidade que a autorizou. Uma ação que um humano faz pelo próprio
papel — um `net.block` da serial sobre um destino do incidente — entra no
incidente como ação dele.

### O cofre de evidências

Uma cadeia de resumos própria, como a da auditoria e com outro rótulo:

```text
elo(n) = BLAKE2s("Duke evidencia v1" || elo(n-1) || codificacao(n))
```

Cada item aponta o que prova: um registro da auditoria (a sequência e o
**elo dela** — o cofre se amarra à cadeia que o gate escreveu), um
datagrama capturado (o resumo dos bytes e o tamanho), uma detecção, uma
ação. `security.verify` refaz a cadeia. O cofre complementa a auditoria;
não a substitui, e não guarda nada que ela devesse guardar.

## A resposta

| Nível | O que é | Quem autoriza |
|---|---|---|
| 0 — Observar | o NSF registra e correlaciona | — |
| 1 — Alertar | o incidente aparece em `security.incidents`, com a recomendação | — |
| 2 — Resposta autorizada | quem tem a permissão executa a recomendação pelo próprio papel (`net.block` pela serial, por exemplo) | o gate, sobre o papel de quem pede |
| 3 — Contenção automática pré-autorizada | o NSF executa a contenção sozinho | o gate, sobre o papel `seguranca` — o que a política deixou o NSF fazer, e só isso |

A pré-autorização é a política: o NSF só **consegue** bloquear um destino
que o alcance de `net.block` do papel dele enumera. Ele pede; uma recusa
fica gravada no incidente com o código, e o objetivo daquela ação é
encerrado — o motor não planeja outra ação para o mesmo efeito, nem com
outro comando, nem com outro alvo. O que só um administrador faz com prova
— revogar uma credencial, encerrar a sessão de um agente — o NSF
**recomenda** (nível 1): ele não tem prova, e o caminho até a operação
exige uma.

## O firewall nativo

```text
gate → operação de rede → firewall → rede
```

O firewall é controle de tráfego, não uma segunda política: não tem regra
que permita. Um pacote só sai se o gate decidiu a conexão dele **e** o
firewall não o barra; um destino que o gate recusa não chega a ter tráfego
para o firewall olhar. Nenhum conflito entre os dois abre passagem: ou os
dois deixam, ou não passa.

- **Estrutural.** Cada quadro que a pilha manda pertence a uma conexão da
  tabela — a mesma que o gate decidiu —, ou ao DHCP da própria placa; o
  resto não sai. Cada quadro que chega vai a uma porta local de uma
  conexão do mesmo protocolo (no TCP, com a quádrupla inteira), ao DHCP,
  ou — só o SYN — à escuta do canal do agente; o resto é descartado antes
  da pilha — sem RST, sem eco ICMP. A escuta só responde com o SYN-ACK ou
  o RST. O ARP passa.
  Contado em `net.rules`, em cada sentido: sem fluxo, de fluxo barrado, de
  protocolo que não passa.
- **Regras.** `net.block {to, owner?}` barra um destino — para todos, ou só
  para um agente (pela chave), uma pessoa (pela sessão) ou um processo
  (pelo fio). É um comando do registro: o gate o decide pela permissão
  `net.block` e pelo alcance enumerado dela, e grava. As conexões vivas que
  a regra alcança são derrubadas, cada uma gravada como execução do
  bloqueio — e nem o aviso delas sai (o RST de uma conexão TCP derrubada
  é um quadro do fluxo barrado: o destino contido não fica sabendo pela
  rede); `net.connect` e `net.send` num fluxo barrado são recusados com
  o número da regra, gravados como execução da decisão que o gate tinha
  permitido. `net.unblock` tira a regra — e o gate continua decidindo cada
  pedido, como antes dela.
- **O número da conexão cortada.** A conexão que a regra derrubou some da
  rede, mas o número dela continua do dono, cortado, até ele o fechar ou
  acabar: o pedido seguinte sobre ele — um `net.send`, um `net.recv`, o
  que acordou de uma espera — é decidido pelo gate como qualquer outro (a
  autoridade, a contenção e a revogação de quem pede vêm primeiro), e a
  execução ouve a regra que cortou: `FIREWALL_BLOCKED`, com a regra,
  gravado como execução da decisão `ALLOW`. Antes, o número sumia junto,
  e o pedido seguinte ouvia `DENY_RESOURCE` — a recusa da política para
  um recurso que não é de quem pede — quando quem barrou foi o firewall.
  O HTTP pegou (ver abaixo). O número cortado conta no teto do dono, como
  uma conexão que o outro lado fechou; o `net.close` o solta, e o coletor
  o esquece quando o dono acaba, sem registro novo — o corte já foi
  gravado.

Na tabela da pilha, ao lado dos fluxos que controlam; as regras não vão ao
journal (ver [limitações](#limitações-deliberadas)).

## O DNS (9.4)

O DNS é um **programa** sobre a associação UDP do 9.3: monta a pergunta,
manda pela associação com o servidor (`udp:<servidor>:53`, que o gate
decide), lê a resposta e a entende — `protocolo::dns`, o mesmo codec que o
agente de fora usa. O kernel não resolve nomes: não há `net.resolve`, e um
nome não é recurso da política.

Uma resposta de DNS não dá acesso a nada. O endereço que ela traz é só um
número na mão do programa; para conversar com ele, o programa pede
`net.connect` com o destino inteiro, e o gate decide esse destino como
decidiria se o número tivesse sido digitado. Um nome que resolve para um
destino fora do alcance dá `DENY_RESOURCE`, como o destino daria.

A recusa no meio do DNS também é do gate, com o código dele. A associação,
a pergunta e a leitura da resposta são pedidos como os outros, e o
programa contido, revogado ou sem sessão ouve `DENY_CONTAINED`,
`DENY_ROLE` ou `DENY_NOT_AUTHENTICATED` — e não `DENY_POLICY` sempre, nem
"o DNS não respondeu", como a primeira versão dizia quando a recusa vinha
na pergunta ou na leitura. O HTTP pegou: a cadeia inteira começa pelo
DNS, e a revogação no meio dela chegava como um servidor mudo.

O NSF vê o DNS pela captura (`net.observe` sobre o servidor): entende a
resposta com o mesmo codec — num lugar só, o fio dele — e liga o nome ao
endereço, o endereço à conexão pedida em seguida pelo mesmo dono, e a
conexão à decisão do gate. É o que responde "que resolução precedeu esta
conexão, e o endereço passou de novo pelo gate?".

"Precedeu" é a ordem da auditoria, e não a do relógio, que é de um
segundo: cada datagrama guardado leva o número do último registro da
auditoria naquele instante (`after_record` no `net.observe`), e uma
resolução precedeu a decisão de número maior que esse. Sem conteúdo — um
número —, e exato onde o relógio não separaria as duas.

A captura de cada servidor é lida de onde parou, em lotes de 16, e a
volta segue lendo enquanto o lote vem cheio — até o anel inteiro: o fim de
uma rajada não espera outro datagrama, que talvez não venha. A primeira
versão lia um lote por volta, e o resto só quando um datagrama novo
chegasse; o programa que resolve muitos nomes de uma vez deixava as
últimas respostas sem ninguém ler até alguém usar o DNS de novo. O HTTP
pegou: os casos dele enchem o anel antes dos do DNS. O NSF que começa do
agora — o da suíte, entre um caso e outro — também não lê a captura de
antes dele: o servidor que ele passa a observar começa de onde o agora
começou, e não do começo do anel, que guarda a conversa de outros donos,
com números que um processo de agora pode ter de novo.

A bancada da suíte tem um servidor de DNS determinístico, dentro da
máquina, num endereço que o emulador não tem (`10.0.2.53`): uma tabela que
o caso escreve, e modos para mentir de propósito — responder de outro
endereço, com bytes que não são DNS, ou não responder. O que vai para ele
fica nele: não sai pela placa.

## O TLS (9.5)

O TLS também é **programa**: o pacote `tls` — o `rustls` sem `std`, com um
provedor de cifra próprio — roda dentro do processo, sobre a interface
nativa (`programas::tls`). O kernel não tem TLS: não depende do pacote, e o
`xtask` confere que não passa a depender.

Um certificado não autoriza nada, e o nome do servidor não é recurso:

- **O destino é decidido antes do primeiro byte do TLS.** `net.connect`
  com o destino inteiro, pelo gate, como qualquer conexão; fora do
  alcance, a recusa é do gate (`DENY_RESOURCE`), e o `ClientHello` nem é
  montado. O nome que o programa quer provar vai no aperto, e não passa
  pelo gate: o mesmo destino, decidido uma vez pela política, pode servir
  um nome que o programa aceita e outros que ele recusa — a bancada tem
  quatro.
- **Provar o nome é do programa, pelas âncoras dele.** A âncora é um
  arquivo que o programa lê por `fs.read`, pelo gate — os da imagem, em
  `/dados/tls`, que ninguém escreve em execução: o único sistema de
  arquivos gravável é o armazém, e trocar uma raiz é uma imagem nova (ver
  [O TLS de um programa](../README.md#o-tls-de-um-programa)) —; a semente de cada
  conexão vem do `random.read`, e a hora da validade, do objeto `time` do
  `system.info` — o civil autenticado, ou o tempo lógico sem ele, e nunca o
  RTC cru —, os dois pelo gate. A verificação não tem atalho: o `xtask`
  confere que nenhum código chama a API `dangerous()` do `rustls` nem
  escreve um verificador próprio, nem monta à mão o do `rustls` ou outra
  configuração das raízes, que o `Ancoras` do pacote `tls` só se monta
  pelo `de_pem` — com o campo privado, e sem nada que o mude depois dele
  —, e que cada programa lê as âncoras de um arquivo de `/dados/tls`
  escrito nele — o `gestor`, as do pedido que o leitor dele leu, que só as
  aceita de lá —; e, em execução, o `tls::ancoras` recusa, antes de
  qualquer `fs.read`, o caminho que não é um arquivo direto de
  `/dados/tls` (`TLS_ANCHORS_OUTSIDE_IMAGE`), pela mesma regra do leitor
  do pedido: a leitura pelo `tls::ancoras` que o texto não mostrasse para
  ali. A conferência é uma guarda contra o engano, e não contra o código
  escrito para se esconder dela — o `Ancoras::de_pem`, público no pacote
  `tls`, chamado por fora de propósito, não passa pela guarda em execução,
  e a leitura do texto só o vê nas formas que ela lê —; o limite de
  verdade é o do processo: o que um programa lê, o gate decide.
- **A sessão não autoriza o que vem depois do aperto.** Cada `net.send` e
  cada `net.recv` é decidido de novo: a política que tira o destino, o
  processo isolado e a regra do firewall valem no pedido seguinte, no meio
  da sessão cifrada.

As falhas não se misturam. A recusa do gate e a do firewall passam pelo
TLS com o código delas — `DENY_RESOURCE`, `DENY_CONTAINED`,
`FIREWALL_BLOCKED`, `RATE_LIMIT`, `NETWORK_UNAVAILABLE` —, sem virar um
código do TLS; as do TLS têm os seus — `TLS_UNTRUSTED`,
`TLS_NAME_MISMATCH`, `TLS_EXPIRED`, `TLS_NOT_YET_VALID`,
`TLS_HANDSHAKE_FAILED`, `TLS_TAMPERED`, `TLS_INTERRUPTED`; e as locais —
sem entropia, sem relógio, um pedido malformado, as âncoras que não se leem
ou que não são da imagem — os seus (`ENTROPY_UNAVAILABLE`,
`CLOCK_UNAVAILABLE`, `INVALID_REQUEST`, `TLS_ANCHORS_INVALID`,
`TLS_ANCHORS_OUTSIDE_IMAGE`, `TECHNICAL_ERROR`). Uma sessão que falhou fica
quebrada com a falha que a quebrou: o registro que não saiu já gastou o
número dele, e a seguinte mentiria.

O NSF vê do TLS o que vê de qualquer conexão: as decisões do gate — a
conexão, cada envio e cada leitura, com o destino —, e nada de dentro
(ver [limitações](#limitações-deliberadas)).

A bancada é o **OpenSSL**, pelo módulo `ssl` do Python do hospedeiro —
outra implementação inteira do protocolo —, que o emulador roda a cada
conexão a `10.0.2.100:443` (`xtask/src/tls.rs`). A PKI é gerada a cada
máquina, fora do repositório; a chave da raiz nem chega ao disco.

## O canal do agente por TCP (9.6)

O canal do agente ganhou um transporte: as sessões 5 a 8, uma por conexão
aceita na porta 7070. A conexão não traz autoridade, e o canal não tem
política própria: o aperto é o mesmo das portas (o IK do Noise, a chave no
registro), cada pedido passa pelo gate com o papel da chave, e a taxa, a
contenção, a revogação e a janela de apertos são as mesmas. O endereço do
par vai para a auditoria, ao lado da chave — como o que se sabe de por
onde veio —, e não entra em decisão nenhuma.

- **A chave só vale confirmada.** A primeira mensagem do IK pode ser
  repetida por quem a capturou; pela rede, a sessão de quem repete
  seguraria uma vaga, e diria que o dono da chave estava conectado. No
  TCP, o aperto só termina no primeiro quadro que abre: é só então que ele
  vai à auditoria como completo, que o agente conta como conectado e que a
  conexão é dele para o firewall. A sessão que acaba antes — o prazo de dez
  segundos, um quadro que não abre, a conexão que cai, a revogação — vai à
  auditoria como um aperto recusado, com a chave alegada e o par.
- **O firewall alcança o canal.** A conexão aceita é um fluxo da tabela,
  do agente que confirmou a chave: a regra que barra o par dela, para o
  agente dela, a derruba e encerra a sessão, gravada como execução do
  bloqueio em nome de quem pôs a regra. A escuta não protege ninguém.
- **O NSF observa pela auditoria.** Os apertos recusados pela rede — a
  chave fora do registro, a revogada, a suspensa, o quadro que não é um
  aperto, o prazo vencido — são registros `session.open` como os das
  portas, com o par no detalhe; as regras de credencial os leem como leem
  os outros. O NSF não pede nada ao gate por quem não se autenticou, e não
  há um sensor do TCP fora do gate.
- **A administração é a de sempre.** `admin.challenge` e `admin.execute`
  pela sessão TCP, com a prova amarrada ao número dela: o administrador
  recupera o sistema por qualquer canal, e por nenhum sem a prova.
- **O que a conexão leva quando cai, e o que não.** A sessão, as conexões
  de rede que o agente abriu por ela e os arrendamentos dele — gravados em
  nome dele —; quem conecta depois na mesma vaga, mesmo com a mesma chave,
  não herda nada. O processo que ele lançou pela rede age pela chave, e
  não pela conexão: continua o agente depois que ela cai, e perde a
  autoridade na hora em que a chave é revogada.

## O HTTP (Fase 12)

O HTTP/1.1 também é **programa**: o pacote `http` — o cliente, puro, sem
dependência nenhuma — roda dentro do processo, sobre a conexão do gate,
direto no TCP ou com o TLS no meio (`programas::http`), com o nome
resolvido pelo DNS do próprio programa. O kernel não tem HTTP: não depende
do pacote, nenhum comando do registro e nenhuma permissão da política é do
HTTP, e o `xtask` confere as três coisas.

Não há uma segunda política para o protocolo, nem autorização paralela:

- **O que o gate decide é o destino.** Cada conexão é um `net.connect`
  com o destino inteiro — o endereço que o DNS deu, decidido como se
  tivesse sido digitado —, e cada envio e cada leitura são decididos de
  novo, com a autoridade de quem lançou o processo — a pessoa pela sessão,
  o agente pela chave —, e gravados com ela. O método, o caminho, o
  `Host`, os cabeçalhos, o status, o corpo, o redirecionamento e o
  *keep-alive* não chegam ao gate: não viram permissão, recurso nem regra.
- **Nada no caminho autoriza.** O DNS dá um endereço, e o endereço fora do
  alcance é recusado como o número digitado. O TLS prova o nome ao
  programa, e a sessão cifrada não autoriza o que vem depois do aperto. A
  conexão mantida não leva autorização de um pedido ao seguinte: a
  política nova, a revogação, a contenção e o fim da sessão valem no
  próximo `net.send` ou `net.recv` — no meio de uma resposta, inclusive: a
  resposta que chega depois de a chave ser revogada não é entregue.
- **Um 3xx não é seguido sozinho.** Volta a quem chama com o `Location`;
  ir até lá é outro pedido — outro nome no DNS, outro destino no gate.
- **A compressão é do programa.** O pedido diz o que o cliente decodifica
  (`Accept-Encoding`), e o corpo em `gzip` ou `deflate` é decodificado no
  processo, pelo pacote `http`, com um teto que quem pede fixa antes de
  descomprimir — a bomba custa o teto, e para. O gate decide a conexão,
  cada envio e cada leitura pelos bytes que passam, comprimidos ou não, e
  nenhuma decisão depende do algoritmo: a mesma página como é e
  comprimida passa pelas mesmas decisões, e só o número de leituras muda.
  O kernel e a política não falam de codificação de conteúdo, e o `xtask`
  confere.
- **Os cookies são do programa, e não são credencial.** Um cookie é o
  estado que um servidor pede para o programa guardar e mandar de volta:
  prova alguma coisa ao servidor, e nada ao Duke. Ele vive num pote na
  memória do processo (`http::Pote`), com as regras da RFC 6265 e da
  6265bis — domínio, caminho, `Secure`, `HttpOnly`, `SameSite`, validade
  e tetos —, e não é identidade de ninguém: quem pede é o processo, com a
  autoridade de quem o lançou, e o registro diz essa pessoa ou esse
  agente, nunca um cookie. Um servidor não muda a autoridade de nada com
  um `Set-Cookie`: o pote é estado do programa, e o gate não o lê. A
  revogação, a contenção e o firewall valem no pedido seguinte, leve ele
  a sessão ou não — e, liberado, o processo segue com a sessão dele, que
  lá fora nunca deixou de valer para o servidor. Um processo não vê o
  pote de outro: a memória de cada um é dele, e a página que o kernel dá
  chega zerada; duas pessoas, ou uma pessoa e um agente, têm cada um o
  seu, e dois processos da mesma pessoa também. Nada se guarda além do
  processo. O relógio da validade é o `system.info`, pelo gate, uma vez
  por troca e só quando um cookie com validade está em jogo; sem ele, o
  que tem validade não vai — a resposta diz quantos ficaram. Essa leitura
  é do caminho de controle, e gasta a taxa de quem lançou o programa — a
  sessão da pessoa, ou a chave do agente: uma rajada de trocas com
  cookies de validade a esgota, e até ela voltar os de validade ficam no
  pote, e os outros pedidos de controle dos programas dele — o relógio de
  uma conexão TLS nova inclusive — ouvem `RATE_LIMIT`. A segurança não
  cede; cede a conversa. O kernel e a política não falam de cookie, e o
  `xtask` confere.
- **O HTTP/2 é do programa, e multiplexa pedidos, e não autoridade.** O
  cliente do pacote `http` fala HTTP/2 (RFC 9113, com o HPACK da RFC 7541)
  pelo TLS, quando o ALPN o escolhe, ou no claro, com conhecimento prévio.
  Várias correntes numa conexão são vários pedidos de um processo só: a
  conexão é um `net.connect` decidido pelo destino, cada envio e cada
  leitura dela são decididos de novo, com a autoridade de quem lançou o
  processo, e uma corrente não é uma conexão, um titular nem uma decisão —
  o gate não sabe que elas existem. A revogação, a contenção e o firewall
  no meio das correntes acabam com a conexão inteira, e cada corrente que
  esperava ouve o código como veio: nem um erro do HTTP/2 no lugar da
  recusa, nem metade de uma resposta. O servidor que reinicia ou recusa uma
  corrente falha só ela; o que quebra o protocolo — o *push* que o cliente
  desligou, o bloco de cabeça que não se decodifica, a enxurrada de
  quadros sem progresso, o `GOAWAY` com erro — acaba com a conexão, e isso
  é do programa e do servidor, não do gate. A memória de uma conexão tem
  teto: as correntes que ela guarda, a janela de cada uma, a cabeça antes
  e depois de decodificada; além dele, o programa ouve o código do limite.
  O kernel e a política não falam de HTTP/2 — nem do h2c, do ALPN, do
  HPACK ou dos quadros —, e o `xtask` confere.

As falhas não se misturam. Cada uma sobe com o código de quem falhou, e a
família dela (`http::categoria`) só o nomeia:

| Família | Códigos | Quem falhou |
|---|---|---|
| `denied` | `DENY_*` (menos o da contenção), `RATE_LIMIT` | o gate |
| `contained` | `DENY_CONTAINED` | o gate, pela contenção |
| `firewall` | `FIREWALL_BLOCKED` | o firewall, depois do gate |
| `dns` | `DNS_UNAVAILABLE`, `DNS_NAME_NOT_FOUND` | o DNS |
| `transport` | `NETWORK_UNAVAILABLE`, `RESOURCE_LIMIT`, `CONNECTION_REFUSED`, `CONNECTION_RESET` | a rede, o teto, o outro lado |
| `timeout` | `NETWORK_TIMEOUT` | o outro lado, que não respondeu no prazo |
| `tls` | `TLS_*` (menos o fecho) | o TLS |
| `closed` | `HTTP_CLOSED`, `TLS_INTERRUPTED`, `HTTP_CONNECTION_SPENT`, `HTTP_STREAM_RESET`, `HTTP_STREAM_REFUSED`, `HTTP_CONNECTION_ENDED` | a conversa que acabou antes da hora — no HTTP/2, a corrente que o servidor reiniciou ou recusou, ou a conexão que ele encerrou com erro |
| `protocol` | `HTTP_MALFORMED`, `HTTP_UNACCEPTED_ENCODING`, `HTTP_CORRUPT_CONTENT` | o servidor, que não falou HTTP/1.1 nem HTTP/2 — ou não escolheu o HTTP/2 que o programa exigiu —, mandou uma codificação que o pedido não aceitou, ou um comprimido que não se decodifica |
| `limit` | `HTTP_TOO_LARGE`, `HTTP_TOO_MANY_STREAMS`, `HTTP_TOO_MANY_FRAMES` | a resposta, maior que os limites de quem pediu — o corpo como veio, ou o decodificado —; no HTTP/2, as correntes que a conexão guarda, e os quadros sem progresso |
| `request` | `INVALID_REQUEST` | o pedido, que não se escreve |
| `local` | o resto | o programa |

Um código que nenhuma camada dá é `local`: nada que não se reconhece vira
recusa de alguém, nem permissão.

O NSF vê do HTTP o que vê de qualquer conexão: as decisões do gate — a
associação com o DNS, a conexão, cada envio e cada leitura, com o destino
— e o nome que o sensor do DNS ligou ao endereço (`security.explain`).
Nada do protocolo: não há regra do NSF sobre HTTP, nem leitura do que vai
dentro — e, no `https`, nem os bytes. O uso normal não abre incidente: a
suíte confere que a cadeia inteira não leva o NSF a pedir nada.

## O tempo (T7.3 a T7.5)

O relógio civil autenticado não dá ao NSF autoridade nenhuma sobre ele. O
serviço de hora é um principal como o NSF —
`Autoridade::Servico(Servico::Hora)`, o papel `tempo`, o balde dele —, e o
que o NSF faz com o tempo é ler:

- **O tempo vem dos registros, nunca de um relógio.** `seguranca::tempo`
  lê os registros de execução de `time.sync` — o veredito de cada
  resposta, com o código da classe: `ALLOW`, `DENY_CREDENTIAL` (a
  assinatura ou a delegação que a chave fixada não fecha), `DENY_REPLAY`
  (o nonce ou o pedido de outro), `INVALID_ARGUMENT` (a forma, o raio),
  `ERROR` (sem resposta, vencida) —, o desfecho de cada rodada (o civil e
  o lógico antes e depois, o estado, as marcas `pendente`, `divergente`,
  `adiantado`) e os `time.confirm` executados. O `security.status` diz o
  estado da última rodada, as marcas e as contagens.
- **As regras de tempo registram e recomendam** (T7.5): o salto, o salto
  além do envelope, o pendente, a fonte divergente, a assinatura que a
  chave fixada não fecha, a hora vencida ou nunca autenticada, o lógico
  parado — cada uma uma vez por acontecimento, com o relógio (`clock`) como
  principal. O NSF não ajusta o relógio, não confirma salto — recomenda o
  `time.confirm` da rodada a quem tem a prova —, não bloqueia fonte e não
  cria autorização emergencial; nenhuma regra de tempo é da categoria que
  sustenta contenção, e as invariantes conferem quem chama o que move o
  civil.
- **Com o lógico parado, a contenção por taxa fica suspensa.** O NSF sabe
  da parada pela marca `adiantado` no fechamento de uma rodada, ou pela
  confirmação que deixa o lógico à frente do civil, e da volta pelo
  primeiro carimbo maior. As detecções das regras de janela continuam
  registradas, marcadas, e abrem o incidente; a contenção que só uma janela
  sustenta vira recomendação, com o motivo, e a janela contada parada não a
  sustenta nem depois que o lógico volta a andar. O que não é janela
  contém parado ou não. O `security.status` diz `logical_stopped`,
  `stopped_at_ms` e `rate_containment`.
- **O serviço de hora é observado e nunca alvo.** Nenhuma regra nem perfil
  o conta, e nenhuma resposta do NSF chega a ele nem às fontes dele: quem
  injeta respostas ruins no caminho não faz o NSF cortar a fonte legítima.
- **Nenhuma decisão lê o tempo.** O gate decide pelo relógio do kernel; o
  estado do civil não concede nem nega nada. A validade dos certificados e
  a dos cookies é dos programas, pela hora do `system.info` (ver o README,
  *Os consumidores da hora*), e o cookie não é identidade, credencial,
  autoridade nem permissão.

## A declaração (ICP-1 e ICP-3)

Um programa que quer deixar um fato dele na auditoria o declara com
`audit.declare` — ver o README, *A política*. O NSF lê a declaração como o
que ela é: uma **alegação** de quem pediu, ao lado dos fatos do kernel.

- **As duas partes não se misturam.** A alegação — o evento, o assunto e o
  desfecho — está no recurso do registro, como o programa a escreveu, e o
  kernel só confere a forma dela. O detalhe é do kernel: o processo e o
  programa, a âncora — a conexão em que a declaração se ancorou e o
  destino real dela, pela tabela da pilha; ou, desde o ICP-3, uma decisão
  `ALLOW` do mesmo processo e o método dela (`ancorada em <n> <método>`) —
  e a decisão. O NSF lê a alegação do recurso e a âncora do detalhe, na
  forma estrita que o kernel escreve; o que um programa escreve não faz
  nascimento, queda de conexão nem corte do firewall, nem com as palavras
  deles.
- **O tipo e a correlação.** Um registro de execução de `audit.declare`
  que passou é do tipo `declaration` no `security.events`, com as duas
  partes separadas — `claimed` e `anchor` —; o grafo liga quem declarou à
  declaração, e a declaração ao destino da âncora — ou à decisão dela —,
  e o `security.provenance` de um processo lista as declarações dele, com
  a âncora: `{"connection":N,"to":"<destino>"}` ou
  `{"decision":N,"method":"<método>"}`. A correlação sai daí: identidade →
  processo → a decisão que ele exerceu → o que ele alega → o desfecho que
  ele alega. A alegação não vira nó de destino nem de recurso: só a
  âncora, que é do kernel.
- **A verificação que falhou é observada.** Um desfecho `unverified`, ou
  `unverified_<motivo>` — uma convenção do NSF, e de nenhum protocolo:
  qualquer programa que confere o que recebeu a usa —, dispara
  `declared-verification-failed`: média, confiança baixa, no primeiro
  degrau na primeira e no segundo na terceira da janela. É da categoria
  `risky`, que não sustenta contenção; não abre incidente sozinha, e o
  motor não planeja nem recomenda nada por ela — nem com a confiança que
  fosse. O NSF não corta o destino, não isola o programa e não suspende
  quem o lançou por uma alegação. A explicação diz a âncora — `pela
  conexao N a <destino>`, `pela decisao N (key.sign)`.
- **A chave morta usada (ICP-3).** A execução de um `key.sign` que o gate
  deixou e o kernel recusou porque a chave foi destruída ou anulada — o
  motivo que o kernel escreve, e não uma alegação — dispara
  `dead-key-used`: baixa na primeira, que é a corrida de quem assinava
  quando a chave morreu; média na terceira da janela, que é quem continua
  tentando com uma chave que lhe tiraram. Da categoria `risky`, só
  observa: a chave já não assina nada, e a recusa foi do kernel.
- **Nenhuma decisão lê uma declaração.** Nem o gate, nem o firewall, nem
  as cotas, nem a contenção: a declaração não autoriza, não nega e não
  muda nada além do registro.

## As consultas

Todas pelo gate, com a permissão `security.read` (sensível: diz o que os
outros fizeram):

| Comando | O que diz |
|---|---|
| `security.status` | o NSF: identidade, papel, o que leu, o que perdeu, incidentes |
| `security.incidents` | os incidentes; com `id`, um inteiro |
| `security.events` | a linha do tempo: de um ator, de um incidente, ou toda |
| `security.explain` | a interpretação de uma decisão gravada — nunca uma segunda decisão |
| `security.provenance` | a cadeia de um processo até a raiz, com a rede dele e o que ele declarou |
| `security.risk` | o risco e o perfil de um principal, com os motivos, e o raio de alcance do que ele já tocou |
| `security.verify` | refaz o cofre de evidências |
| `net.rules` | as regras do firewall e os descartes |

## O que não se mistura

| Conceito | Mora em | O NSF |
|---|---|---|
| Autorização | o gate | pede a ele, e é recusado por ele |
| Alcance de caminho e de destino | a decisão do gate | não alarga, não interpreta como permissão |
| Arrendamento | `coordenacao` | observa pela auditoria |
| Versão | o armazém, a árvore | observa pela auditoria |
| Persistência | o journal | não grava nada nele |
| Auditoria | a cadeia | lê pelo gate, refaz os elos, nunca escreve fora do funil |
| Segurança | o NSF | interpreta e pede |

## As decisões consolidadas

Nenhuma muda. O que o NSF acrescenta é extensão do que já existe, pela
mesma regra:

- o principal novo (`Autoridade::Servico`) decide pela mesma conta dos
  outros: papel da política, permissão, alcance, taxa, auditoria — como a
  pessoa entrou ao lado do agente;
- as três permissões novas entram no vocabulário fechado, como entraram
  `net.connect` e `message.*`, com alcance enumerado onde há recurso;
- o `sistema` ganha `security.read` e `net.block` **escritas na linha
  dele**, com o alcance enumerado — continua sem curinga;
- o DNS é o caminho 1 aprovado: programa sobre o UDP, sem `net.resolve`,
  sem nome na política;
- o TLS segue o mesmo caminho: programa sobre o TCP, sem TLS no kernel; o
  certificado prova o nome ao programa, e não autoriza nada no gate;
- o HTTP também: programa sobre o TCP ou o TLS, sem HTTP no kernel, sem
  comando nem permissão dele; o gate decide o destino, e o protocolo é do
  programa — a compressão do corpo inclusive, decodificada no processo,
  os cookies, num pote do processo que o gate não lê, e o HTTP/2, com o
  ALPN no TLS: as correntes numa conexão que o gate decidiu pelo destino;
- a conexão cortada pelo firewall guarda o número para o dono: a ordem
  continua a mesma — o gate decide, e o firewall barra depois —, e o que
  muda é só o código que o dono ouve, o do firewall;
- a revogação continua a do 4a1/L6: o NSF a recomenda, e quem tem a prova a
  executa.
- o tempo: o serviço de hora é outro serviço, com o balde dele, e o NSF só
  lê o que a auditoria conta dele — não move, não confirma, não corta
  fonte; as regras de tempo registram e recomendam, e o lógico parado
  suspende a contenção por taxa, sem suspender a detecção.

Um ponto pediu cuidado e ficou dentro da regra: **observar é acessar**. Um
gancho no funil da auditoria daria ao NSF a cadeia inteira sem permissão
nenhuma escrita — acesso por ser componente de segurança. Por isso a
observação é pelo gate, e o custo dela (um registro por leitura) é aceito e
contido pelo despertador.

## Limitações deliberadas

- **O NSF não vê um canal pelo estado do processador.** Um valor que um
  processo deixasse num registrador para o seguinte no mesmo núcleo não
  passa pelo gate nem pela auditoria, e o NSF, que lê a auditoria, não o
  veria. Quem fecha esses canais é o kernel, e não o NSF: o ponto
  flutuante e o SIMD presos (o lote B3 do #448); o `TPIDR_EL0` do ARM e os
  seletores de dados do x86 guardados por fio, os registradores zerados na
  entrada, o UMIP e o canal do depurador do EL0 presos, e as flags de um
  processo novo na troca de imagem, e não as da imagem que saiu (o lote
  B4).
- **O estado do NSF é volátil.** Incidentes, perfis e o cofre moram na
  memória; o que sobrevive a um boot é a auditoria, de onde o NSF os
  refaz pela janela que o journal repõe. A captura e as regras do firewall
  não voltam.
- **As regras do firewall não vão ao journal.** Uma contenção é medida de
  incidente; depois de um boot, o gate continua decidindo tudo, e o NSF
  vê o incidente de novo, sem repetir a contenção sozinho.
- **Contenção só de rede e de processo.** O NSF bloqueia um destino e, com
  a confiança alta, isola o processo dono do fluxo (`process.isolate`, que
  o papel `seguranca` tem sobre `observador` e `operador` na política
  padrão — ver [`USABILIDADE.md`](USABILIDADE.md#a-contenção-reversível)).
  Suspender um agente ou uma credencial, encerrar um agente e revogar uma
  credencial são recomendações: o papel não tem `agent.suspend` nem
  `credential.suspend`, e comandos definitivos dariam ao NSF uma
  autoridade que hoje só a prova de um administrador tem.
- **Captura só de UDP**, e só de destinos que um papel tem em
  `net.observe`.
- **Lê a cada segundo, no máximo.** A latência entre o evento e a
  contenção é a do despertador.
- **A taxa do papel vale para o NSF.** Uma volta lê até oito lotes de 64
  registros, e o papel `seguranca` tem dez pedidos por segundo, com rajada
  de vinte: sob uma carga que passe disso por muito tempo, a leitura fica
  para trás, uma recusa por taxa faz o NSF recuar (até um minuto), e o
  que sair do anel de 1024 registros antes da leitura vira a detecção da
  lacuna. O NSF não ganha taxa por ser de segurança. Com o plano de dados,
  uma transferência grande deixa de ser limitada pela taxa do papel, e a
  auditoria pode crescer mais depressa do que ele lê; a contrapressão do
  caminho da auditoria é a do journal, e não a dele — o gate não sabe que
  o NSF existe. O NSF que fica para trás se declara degradado
  (`audit-gap`); o que ele não leu está no journal, e não foi perdido.
- **O NSF não vê dentro do TLS.** Nem o nome pedido no aperto, nem a
  recusa do certificado: esses são do programa. Ele vê as decisões do
  gate sobre a conexão, como as de qualquer outra; um programa que
  insiste num servidor que não prova o nome aparece como conexões
  curtas e repetidas ao mesmo destino, e não como "certificado recusado".
- **Sem revogação de certificado, por ora.** Nem lista (CRL), nem OCSP — o
  cliente pede a resposta grampeada e não a confere —, nem transparência
  (CT): um certificado vale até vencer. O freio de agora é o destino, que o
  `policy.write` tira e o `net.block` corta; se fica assim é a
  [R12-CERT](DECISOES.md#r12-cert), aberta.
- **O canal TCP nomeia o par inteiro.** Uma regra do `net.block` sobre
  uma conexão do canal nomeia o par com a porta efêmera dele — o alcance
  do `net.block` é enumerado, sem curinga —, e não barra a conexão
  seguinte do mesmo endereço. Para tirar um agente da rede, a revogação e
  a suspensão da credencial valem em qualquer conexão.
- **Os apertos pela rede gastam a janela da vaga.** A janela de apertos
  é por sessão, e uma enxurrada de conexões sem chave a esgota: os
  agentes de verdade esperam a janela, e cada um, o prazo de quem não fez
  o aperto. O canal limita quanto tempo e quantas vagas um estranho
  segura, e não que ele tente.
- **O NSF não interpreta HTTP.** Nem o método, nem o caminho, nem o
  status, nem a codificação do corpo, nem os cookies, nem as correntes do
  HTTP/2: só as decisões do gate sobre a conexão, e o nome que o DNS deu.
  Uma sessão roubada de um servidor é problema daquele servidor; aqui, ela
  não abre nada.
  Um programa que insiste num caminho que o servidor recusa aparece como
  pedidos `ALLOW` ao mesmo destino, e não como "404 repetido".
- **O relógio dos registros é de um segundo.** As janelas e as taxas das
  regras e do perfil contam com essa resolução; a ordem entre a captura e
  a auditoria é a dos números dos registros, que é exata.
- **O lógico parado junta as janelas, e só uma rodada o diz.** Depois de
  um salto do civil para trás, o lógico fica no piso, e os carimbos param
  com ele: as janelas das regras juntam o que no relógio de verdade está
  separado. Na bancada de tempo, um operador recusado em três métodos, um a
  cada 35 s, com o lógico parado: os três registros saem com o mesmo
  carimbo, e dão uma detecção e um incidente; a saída dele depois disso fica
  na recomendação, e o NSF não pede nada. A suspensão depende de um
  registro que mostre a parada — o fechamento de uma rodada, ou uma
  confirmação —: sem fontes no registro, ou antes da primeira rodada de um
  boot que sobe com o RTC atrás do piso, o NSF não sabe que o lógico está
  parado, e a janela conta como sempre.

## Como se confere

- **No hospedeiro** (`cargo test -p seguranca`): o modelo de evento, a
  cadeia, o grafo, o perfil, as regras, o incidente, o cofre, a resposta e
  o firewall puro; e o motor de ponta a ponta sobre uma auditoria escrita
  com os elos de verdade — da sondagem à contenção, a recusa que encerra o
  objetivo, a história que não pede, a ação sem plano, a adulteração e a
  lacuna, o desfecho do maior quórum — o identificador acima do teto de
  um campo —, o registro que não se lê, que vira a lacuna sem parar a
  leitura — também um lote inteiro deles, por onde a leitura passa pelo
  número; o primeiro que o motor alcança, que vira a lacuna pelo número,
  no monitor e no motor; e o que não diz o número, que não anda a
  leitura —, a proveniência, o DNS nas duas ordens, pessoa e agente pela
  mesma conta, e só o incidente alto levando à contenção; a descrição
  acima do teto do detalhe — o código adulterado, a recusa do manifesto, a
  bifurcação e o teto de nome longo, a decisão do `pelo` acima do teto, a
  troca que morre no mapeamento e o firewall casado pelo fio —; e as regras de
  tempo sobre uma rodada escrita como o kernel a escreve, a confirmação que
  para o lógico, a contenção por taxa suspensa com ele parado e com a
  janela contada parada, o contorno que contém parado, e a janela que volta
  a conter com ele andando.
- **Na suíte**, com o motor de verdade e sem o fio — cada volta é o caso
  que dá, e cada caso começa com o NSF sem história, sem espera e com o
  balde da taxa do papel cheio, porque as voltas vêm uma atrás da outra,
  sem a cadência do fio: o NSF lendo pelo gate com o papel dele, cego sem
  `audit.read` e sem papel sem a linha `servico`; o NSF não sendo o
  sistema; a contenção de um agente e de uma pessoa pelo mesmo caminho; a
  recusa que encerra o objetivo; a proveniência pelo `user.run` e pelo
  `fork`, com o nascimento antes do primeiro pedido do filho; a credencial
  revogada; o NSF num fio dele lendo junto com quatro fios que pedem — até
  ele dar três voltas com eles; a lacuna do anel; o desfecho do maior
  quórum, lido pelo gate com o que vem depois; o registro que não se
  lê, que vira a lacuna e não para a leitura, e mais de um lote deles —
  sem nenhum lido antes —, que também não para a leitura, respeita o teto
  da volta e vira uma lacuna só; o firewall só
  restringindo, depois do gate; os quadros sem fluxo, o ICMP e o aviso da
  conexão derrubada; o `resolvedor` contra a bancada; e a resposta que não
  dá acesso — religada, forjada, muda, malformada, de um servidor fora do
  alcance; e o processo de descrição longa: o código adulterado, a recusa
  do manifesto, a bifurcação e a decisão acima do teto.
- **Na fumaça**, o kernel de produção com o fio do NSF de verdade: a
  leitura pelo gate, a sondagem que abre o incidente sem ação, a saída
  contida pelo gate em poucos segundos, o firewall barrando só o operador,
  o incidente dizendo a decisão e quem autorizou, e a auditoria quieta
  depois — entre duas rodadas do serviço de hora, que escreve as dele.
- **Na bancada de tempo**, a imagem de produção com o fio do NSF, pela rede
  de verdade: a fonte divergente, o `adiantado` e o `vencido` no
  `security.status`; a sondagem lenta com o lógico parado, que vira
  detecção e incidente, e a saída depois dela, que fica na recomendação —
  parado, e depois andando, pela janela contada parada —; o lógico parado
  num boot com o RTC atrás do piso, e no RTC além dos certificados.

## Incrementos e estado

| | O que entra |
|---|---|
| NSF-0 | este desenho |
| NSF-1 | o pacote `seguranca`: evento, correlação, grafo, UEBA, risco, regras, invariantes, incidente, evidência, resposta, firewall puro — testados no hospedeiro |
| NSF-2 | o kernel: o serviço na política, o titular, a autoridade, o fio do NSF lendo pelo gate, as consultas, os registros novos de processo |
| NSF-3 | o firewall na pilha, `net.block`/`net.unblock`/`net.rules`, a resposta pelo gate |
| 9.4 | `protocolo::dns`, o resolvedor como programa, a captura e `net.observe`, a bancada determinística de DNS |
| NSF-4 | exercício: suíte, concorrência, contorno, revogação, proveniência, DNS, firewall, falhas; mutações; matriz; CI; relatório |
| 9.5 | o TLS como programa: o pacote `tls`, `random.read` e o `net.send` que espera espaço pelo gate, a bancada com o OpenSSL; a sessão interrompida pela política, pelo firewall e pela contenção |
| 9.6 | o canal do agente por TCP: as vagas, a escuta do firewall, a chave confirmada, a contrapressão; a revogação, a contenção, a regra e o administrador pela rede; o NSF lendo os apertos recusados |
| T7.3 | o relógio civil e o serviço de hora: o NSF lê o tempo nos registros de `time.sync` e `time.confirm` (`seguranca::tempo`, o `time` do `security.status`), sem regra nem resposta de tempo |
| T7.4 | a bancada de tempo: o Roughtime pela rede de verdade, e o NSF lendo dela as rodadas, as marcas e o estado — o divergente, o adiantado, o holdover, o vencido —, sem regra nem resposta de tempo; a sondagem lenta com o lógico parado, que vira detecção |
| T7.5 | os consumidores da hora: o TLS e os cookies pela hora do `system.info`, por uma regra só — o civil autenticado, o lógico sem ele, nunca o RTC cru —; as sete regras de tempo, que registram e recomendam; e a contenção por taxa suspensa com o lógico parado, com as detecções registradas |
| ICP-1 | a declaração (`audit.declare`) lida como alegação, ao lado da âncora do kernel na conexão; `declared-verification-failed`, que só observa |
| ICP-3 | a âncora da declaração numa decisão de quem declarou — a assinatura de um `key.sign` —, no grafo e na proveniência; `dead-key-used`, a assinatura pedida com uma chave morta, que só observa |
