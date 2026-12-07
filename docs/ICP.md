# O Internet Computer (ICP-1, ICP-3, ICP-4a, ICP-4b, ICP-4c, ICP-4d, ICP-4e e ICP-5)

O Duke fala com o Internet Computer (IC) de dentro de um programa: a
consulta (*query*) anônima a um canister — o ICP-1 —, e a chamada de
atualização (*update*), do anônimo ou assinada pela chave de uma
identidade do Duke — o ICP-3, em [A chamada assinada](#a-chamada-assinada-icp-3).
Nos dois, a resposta é **verificada** contra a raiz da rede antes de ser
entregue. O ICP-4a dá ao TLS do programa as cadeias das autoridades
públicas, que a rede principal usa — em [O TLS público](#o-tls-público-icp-4a).
O ICP-4b liga a rede principal, só para ler — em [A rede
principal](#a-rede-principal-icp-4b). O ICP-4c dá à consulta a chave do
ICP-3 — a consulta assinada — e o caminho do consenso — a replicada —, em
[A consulta assinada e a
replicada](#a-consulta-assinada-e-a-replicada-icp-4c). O ICP-4d move valor
com a chave, na bancada — o saldo, a transferência do ICRC-1 e ICP em
cycles pelo CMC —, em [O valor na
bancada](#o-valor-na-bancada-o-icrc-1-e-o-cmc-icp-4d). O ICP-4e implanta e
gerencia um canister com a chave, na bancada — a criação, a instalação, o
estado, o upgrade em pedaços e a carga de cycles —, em [A gestão de
canister](#a-gestão-de-canister-na-bancada-icp-4e). O ICP-5 sela no TPM
da máquina a semente das chaves — a custódia continua do kernel —, com a
destruição presa a um índice de geração, em [A semente selada no
TPM](#a-semente-selada-no-tpm-icp-5). O que ainda não existe está em *O
que não existe ainda*.

Nada do IC é do kernel. O kernel não sabe o que é um canister, um
Principal, um método, o Candid ou o id de um pedido, e a política não tem
uma palavra do IC: o gateway da bancada é um destino do alcance, como os
outros, e a chave com que um programa assina é uma chave de assinatura
genérica — `chave:<nome>`, num domínio do registro de domínios da imagem
—, que o kernel guarda para a identidade dona dela e usa sobre um resumo
de 32 bytes, sem saber o que ele resume. O gate decide o que sempre
decidiu — se esta identidade, por este processo, fala com este destino,
ou assina com esta chave, agora. O IC é um protocolo de programa, como o
TLS e o HTTP.

## O caminho de uma consulta

```
programa icp ──► /dados/icp/redes ──► DNS ──► net.connect ──► TLS 1.3 ──► HTTP/1.1 ──► IC
   (fs.read, pelo gate)      (udp, pelo gate)   (pelo gate)    (âncoras do    (POST cbor)
                                                               programa)
```

1. **As redes.** O programa lê `/dados/icp/redes` por `fs.read` — o nome
   de cada rede, o endpoint HTTPS e a **chave da raiz** dela
   ([`web3::icp::registro`](../web3/src/icp/registro.rs)). A chave nunca
   se aprende da rede: um endpoint que mente não troca a raiz em que se
   confia.
2. **A conexão.** O host do endpoint pelo DNS do programa, ou o endereço
   fixo do arquivo; o destino pelo gate (`net.connect`), como qualquer
   outro: o alcance do papel, o manifesto, o firewall, a contenção; o TLS
   1.3 com as âncoras do programa; o HTTP/1.1 por cima — a conexão de
   [`programas::http`](../programas/src/http.rs).
3. **Os pedidos.** Um `POST application/cbor` para o `read_state` (o
   certificado da sub-rede do canister) e outro para o `query`. Cada
   `net.send` e cada `net.recv` são decididos de novo pelo gate: a
   revogação, a contenção e o firewall valem no meio de uma consulta.
4. **A verificação**, no processo ([`web3::icp`](../web3/src/icp.rs)):
   - o certificado da sub-rede: a delegação da raiz — de um nível só; uma
     aninhada é recusada —, a assinatura BLS de cada nível, o canister nas
     faixas da sub-rede, e o tempo do certificado a no máximo cinco
     minutos da hora de quem confere;
   - a resposta: a assinatura Ed25519 (ZIP215) de um nó **da sub-rede do
     certificado** sobre a resposta **deste pedido** — o id do pedido, com
     o nonce do `random.read`, entra no que o nó assina —, e o carimbo
     dela na mesma janela de tempo;
   - o Candid da resposta, lido com tetos: o truncado, o que sobra e o que
     não é Candid são recusados.

   A hora de conferir é a regra de `protocolo::usuario::hora`: o civil
   quando autenticado, o lógico quando não — a mesma das validades do TLS.
   Nada é entregue antes da verificação.
5. **A declaração.** O programa declara o desfecho à auditoria por
   `audit.declare`, ancorado na conexão em que a consulta foi — ver *A
   declaração*.

## Três coisas que não se confundem

| | O que prova | O que não é |
|---|---|---|
| o TLS | que o endpoint tem o nome pedido, pelas âncoras do programa | não é a resposta do IC, nem autorização |
| a verificação do IC | que os nós da sub-rede do canister responderam isto a este pedido | não é `ALLOW` do Duke |
| o gate do Duke | que esta identidade pode falar com este destino, agora | não diz nada sobre o canister |

E, pelas regras do ICP-1:

- **um Principal do IC nunca é identidade do Duke.** A consulta do ICP-1 é
  anônima, e a assinada do ICP-4c vai com o Principal da chave, que
  também não é identidade de ninguém aqui; quem pede ao gate é o
  processo, com a autoridade de quem o lançou;
- **um certificado TLS nunca é autorização**, e **um certificado do IC
  também não**: o que se prova não abre destino, papel nem recurso;
- **uma verificação nunca concede permissão.** Uma resposta verificada não
  muda nada que o gate decida depois — a suíte confere isso com a política
  que tira o gateway do alcance e com a que tira `audit.declare` do papel.

## O desfecho, numa palavra

O que o programa conclui de cada consulta
([`programas::icp::desfecho`](../programas/src/icp.rs)):

| desfecho | quando |
|---|---|
| `verified` | os nós responderam isto a este pedido |
| `verified_reject` | os nós provaram que o canister recusou — a recusa assinada também é verificada |
| `verified_malformed` | a prova fechou, e o Candid da resposta não se lê (o programa `icp`) |
| `unverified_certificate` | o certificado da sub-rede não vale: a raiz, a assinatura BLS, a delegação, as faixas, o tempo |
| `unverified_read_state` | a resposta do `read_state` fora da forma |
| `unverified_response` | a resposta da consulta não vale: sem assinatura, nó de fora da sub-rede, assinatura que não confere |
| `failed_connect` | a conexão: o DNS, o gate, o firewall, o TLS |
| `failed_transport` | a conversa caiu no meio: a recusa do gate, a contenção, o firewall, o par |
| `failed_http` | um status que não é 200 |
| `failed_request` | o pedido não se monta |
| `failed_clock` / `failed_entropy` | a hora ou o nonce, pelo gate |

`unverified` e `unverified_<motivo>` são a convenção que o NSF observa;
`failed_*` não são verificação que falhou — não houve o que verificar.

## A declaração

`audit.declare` é genérico (D1, variante C): um fato de aplicação que um
programa deixa na auditoria, como **alegação**. O programa `icp` declara

```
event   icp.query
subject <canister>/<método>          (só o canister, se o método não cabe na forma)
outcome <desfecho>
connection <número da conexão>       (opcional: a âncora)
```

e o kernel grava, no registro de execução da decisão do gate:

- no **recurso**, a alegação como veio — `icp.query
  pi33i-pt777-77776-aaaaa-cai/ola verified`;
- no **detalhe**, só o que o kernel sabe: o processo e o programa, a
  conexão e o **destino real** dela pela tabela da pilha — ou `sem
  conexao` —, e o número da decisão.

A decisão do gate é a de qualquer comando: a permissão `audit.declare` do
papel, atenuada pelo manifesto, **sem recurso** — nenhum campo da
declaração chega a ela. A declaração gasta a taxa de quem lançou o
programa, é recusada a um processo contido e a uma sessão que acabou, e
nenhuma decisão a lê: nem o gate, nem o firewall, nem as cotas, nem a
contenção. A âncora que não é do processo — de outro titular, ou que não
existe — é `INVALID_ARGUMENT`, e o programa declara de novo sem âncora: a
alegação fica, e o kernel diz que não havia conexão.

O NSF lê a declaração como alegação, ao lado da âncora do kernel, e
observa o desfecho `unverified*` com a regra `declared-verification-failed`
— confiança baixa, sem incidente, sem contenção, sem regra no firewall
(ver [SEGURANCA.md](SEGURANCA.md), *A declaração*).

## As bibliotecas

- **Reutilizadas direto**, `no_std` e conferidas nos dois alvos dos
  programas: `ic-verify-bls-signature` (e o `ic_bls12_381` que ela traz) —
  o emparelhamento BLS12-381 da DFINITY, sem reescrever. O SHA-256 dela,
  em software: o kernel não salva os registradores de SIMD de um processo,
  e os prende — o processo que os usasse morreria na primeira instrução
  (o lote B3 do #448).
- **Oráculos**, só nos testes do hospedeiro: `ic-transport-types`,
  `ic-certification`, `ic-certificate-verification`, `ic_principal`,
  `candid` e `ic-ed25519` — cada peça do `web3` conferida contra a
  oficial, nos dois sentidos. Nenhuma vai para um programa.
- **Referência**, lida e não dependência: o `ic-agent`, de onde vem a
  ordem da verificação. Portado, ele traria o `tokio`, o `reqwest`,
  sockets e DNS próprios e um repositório de raízes paralelo — tudo o que
  o caminho do Duke já é, por fora do gate.

## A bancada

`cargo xtask test`, `cargo xtask fumaca` e, no ARM, `cargo xtask iniciador`
— que roda a suíte inteira pela UEFI — sobem a bancada do IC
([`xtask/src/icp.rs`](../xtask/src/icp.rs)) antes da máquina:

- **a PocketIC 16.1.0**, o binário da release oficial da DFINITY, baixado
  uma vez para `target/pocketic/` e **conferido pelo SHA-256** antes de
  rodar. Ela escuta em `127.0.0.1`; nada de fora a alcança;
- **a instância**: a NNS e duas sub-redes de aplicação, com o canister da
  bancada na primeira — um módulo WebAssembly que o próprio script monta
  byte a byte ([`xtask/bancada/icp.py`](../xtask/bancada/icp.py)), sem
  toolchain: `ola`, `eco`, `recusa` e três métodos que respondem Candid
  fora da forma — e, desde o ICP-3, as atualizações `quem`, `contar` e
  `lento`. A PocketIC deriva as chaves de sementes fixas: a raiz, o
  canister e a sub-rede são os mesmos a cada instância desta versão, e a
  bancada confere os três — uma PocketIC que mudou é um erro da bancada, e
  não um caso falhando sem dizer por quê;
- **o proxy**, sem porta no hospedeiro: um `guestfwd` do emulador roda, a
  cada conexão para `10.0.2.100:4943`, o script em modo `proxy` — o TLS
  1.3 com o certificado de `icp.duke` e `*.icp.duke` da raiz da bancada —,
  e o nome que o cliente pediu escolhe o que o proxy faz com a resposta:

| rede (nome no TLS) | o que o proxy faz | o que o programa tem de dizer |
|---|---|---|
| `bancada` (`icp.duke`, pelo DNS) | nada | `verified` |
| `lenta` | segura o `read_state` oito segundos | — (a suíte age no meio) |
| `raiz-errada` | nada; a chave do arquivo é a da rede principal | `unverified_certificate`: a delegação não confere com a raiz |
| `bls-invalida` | um bit trocado na assinatura do certificado | `unverified_certificate`: a assinatura BLS não confere |
| `sem-assinatura` | a resposta sem as assinaturas dos nós | `unverified_response` |
| `no-de-fora` | as assinaturas atribuídas a um nó de fora da sub-rede | `unverified_response` |
| `assinatura-errada` | um bit trocado na assinatura de cada nó | `unverified_response` |
| `pedido-trocado` | o nonce trocado no caminho: os nós assinam outro pedido | `unverified_response` |
| `aninhada` | uma delegação dentro da delegação | `unverified_certificate` |
| `faixa-errada` | o certificado de um canister da outra sub-rede | `unverified_certificate`: o canister não está nas faixas |
| `velho` | o `read_state` de quinze minutos atrás, guardado | `unverified_certificate`: certificado velho |
| `direta` (o endereço fixo, sem DNS) | nada | `verified` — a rede da fumaça, na imagem de produção, que não tem o DNS da suíte |

O gate decide um destino só, `tcp:10.0.2.100:4943`, para as doze — e para a
`assincrona`, a décima terceira, do ICP-3: os nomes são do TLS e do
programa, e não autorizam nada.

## Os casos

Na suíte do kernel (`icp:`), com o programa
[`icp`](../programas/src/bin/icp.rs) lançado por uma pessoa operadora:

- **a consulta verificada pelo gate** — as seis respostas da bancada
  verificadas (o texto, o eco, a recusa, o Candid fora da forma recusado
  na leitura); uma conexão por consulta, decidida em nome da pessoa, pelo
  processo, para o gateway; a semente e a hora de cada consulta e do TLS,
  as âncoras e as redes lidas uma vez; cada passo declarado com a âncora
  do kernel; os dois canisters que não são Principal — o texto fora da
  base32 e o da bancada com um caractere trocado, que só a soma recusa —
  não saem do processo, cada um com o seu motivo; e nada do IC em
  registro nenhum fora da alegação;
- **cada prova adulterada é recusada** — as nove mentiras da tabela, cada
  uma com o motivo dela; o gate decidiu cada conexão como as honestas; o
  NSF observa as verificações declaradas que falharam, com confiança
  baixa, e só observa;
- **a revogação no meio da consulta** — a política que tira o gateway do
  alcance enquanto o programa espera a resposta lenta: a leitura acordada
  é `DENY_RESOURCE`, nada se entrega, o fecho é recusado e o kernel
  recolhe a conexão quando o processo sai; com a política de volta, a
  mesma consulta lenta verifica; a sessão da pessoa que acaba no meio:
  `DENY_NOT_AUTHENTICATED` na leitura **e** na declaração;
- **a contenção no meio da consulta** — a conexão cai na hora, a leitura é
  `DENY_CONTAINED`, a declaração também, e nem a hora de uma consulta
  nova; solto pelo sistema, verifica;
- **o firewall no meio da consulta** — `FIREWALL_BLOCKED`, gravado como
  execução da decisão `ALLOW` da leitura; a declaração ancorada no número
  cortado; a conexão nova barrada; sem a regra, verifica;
- **o alcance e a permissão são do gate** — sem o gateway no alcance,
  `DENY_RESOURCE` e nada enviado; sem `audit.declare`, a consulta verifica
  do mesmo jeito e a declaração é `DENY_PERMISSION`;
- **duas consultas ao mesmo tempo** — enquanto um processo dorme esperando
  a resposta lenta, o de outra pessoa consulta e verifica; cada
  declaração ancorada na conexão do seu processo.

No hospedeiro, `cargo test -p web3` confere cada peça contra os oráculos
— e o agente contra um IC de mentira, com os mesmos modos adversários.

## A fumaça

Na imagem de produção, com a política padrão (`cargo xtask fumaca`, a sonda
*o IC, pelo operador*), o agente da porta 2, do papel `operador`, lança o
[`verificado`](../programas/src/bin/verificado.rs):

- o `ola` e o `eco` (`duke`) verificados pela rede `direta` — o endereço
  fixo, porque a imagem de produção não tem o DNS da suíte;
- o `ola` pela `bls-invalida`: `unverified_certificate`, nada entregue;
- cinco consultas `ola` seguidas, cada uma numa conexão nova, medidas por
  parte — a conexão (o TCP e o aperto do TLS), os dois pedidos, e o resto,
  que é a verificação, com a hora e o nonce pelo gate.

Cada consulta é declarada, ancorada na conexão dela, antes do fecho. Do
lado de fora, a fumaça lê a auditoria desde antes do lançamento, de 128 em
128 registros:

- as oito declarações — `icp.query pi33i-pt777-77776-aaaaa-cai/<método>
  <desfecho>`, na ordem das consultas —, cada uma com a âncora do kernel:
  `conexao N tcp:10.0.2.100:4943` e a decisão;
- as decisões do processo, todas `ALLOW` e só do que a consulta pede —
  `net.connect`, `net.send`, `net.recv`, `net.close`, `random.read`,
  `system.info`, `system.uptime`, `fs.read` e `audit.declare` —, com oito
  conexões para oito consultas;
- nada do IC — `pi33i`, `icp.query`, `icp.duke`, `read_state`, `/api/v3/`
  — em registro nenhum fora das declarações, de ninguém;
- nenhuma recusa por taxa e nenhum registro perdido.

## As medidas

Na imagem de produção, a mediana das cinco consultas do `verificado`, em ms
(o emulador sem aceleração, quatro núcleos):

| kernel de produção | x86 | ARM |
|---|---|---|
| depuração | conexão 120, pedidos 100, verificação 130 — **430** (340 a 610) | conexão 210, pedidos 100, verificação 110 — **380** (340 a 620) |
| release | conexão 90, pedidos 70, verificação 80 — **260** (220 a 440) | conexão 80, pedidos 70, verificação 90 — **230** (220 a 240) |

O programa é sempre o mesmo, compilado com otimização; o que muda entre as
linhas é o kernel. Rodadas diferentes variam: a mediana do x86 em depuração
deu 360, 420 e 430 ms em três fumaças.

No hospedeiro, nativo (`cargo test -p web3 --release -- --ignored
--nocapture medida`): a mesma leitura e verificação, sobre as respostas
gravadas de uma consulta ao IC de mentira — o certificado com a delegação
(duas assinaturas BLS), duas assinaturas de nó e o Candid —, em **5,5 ms**
de mediana (5,0 a 9,2 ms em 50). A verificação no emulador, de 80 a 130 ms,
é o mesmo código traduzido instrução a instrução.

Na suíte (o kernel de teste, o x86 em depuração), do pedido do `read_state`
à linha do desfecho — sem a conexão, com a declaração —, uma consulta
verificada leva de 660 a 810 ms (mediana 730); a prova recusada no
certificado, de 290 a 490 ms, porque a consulta nem sai.

## As mutações

Uma de cada vez, com o que a pega: os testes do hospedeiro (`cargo test -p
web3`), quando a mutação é do `web3`, e a suíte do x86 só com os casos
`icp:`, sempre. As dezessete morrem nas duas:

| mutação | onde | o que a suíte viu |
|---|---|---|
| a assinatura BLS do certificado não é conferida | `certificado.rs` | a `bls-invalida` verificou |
| a delegação não é conferida contra a raiz do arquivo | `certificado.rs` | a `raiz-errada` verificou |
| a delegação aninhada é aceita | `certificado.rs` | a `aninhada` verificou |
| as faixas da sub-rede delegada não são conferidas | `certificado.rs` | a `faixa-errada` caiu na conferência seguinte, com o motivo errado |
| o certificado velho é aceito | `certificado.rs` | a `velho` verificou |
| a assinatura do nó não é conferida | `consulta.rs` | a `assinatura-errada` verificou |
| o nó de fora da sub-rede é pulado, e não recusado | `consulta.rs` | a `no-de-fora` verificou |
| a resposta sem assinatura é aceita | `consulta.rs` | a `sem-assinatura` verificou |
| o Candid com bytes depois dos valores é aceito | `candid.rs` | o `candid_sobra` foi lido |
| o Candid sem a mágica é aceito | `candid.rs` | o `candid_magica` foi lido |
| o Candid truncado é lido até onde der | `candid.rs` | o `candid_truncado` entregou `ab` |
| o programa lê a falha do certificado como verificada | `programas::icp` | a `raiz-errada` declarada `verified` |
| o programa declara sem a âncora | `programas::icp` | seis casos: a declaração sem o destino do kernel |
| a contenção não alcança a declaração | kernel | contido, o `icp` declarou |
| o programa não pede o nonce ao gate | `programas::icp` | um `random.read` a menos por consulta |
| o Principal com o CRC32 errado passa da soma | `principal.rs` | o segundo canister recusado pela forma, e não pela soma |
| o Principal fora da soma e da forma é aceito | `principal.rs` | o segundo canister aceito |

As duas últimas passavam pela suíte na primeira rodada: o texto do passo do
Principal inválido era recusado pela base32, antes da soma e da forma. O
passo ganhou o canister da bancada com o vigésimo caractere trocado — um bit
dos bytes, e não do CRC nem da sobra da base32 —, que só a soma recusa, e a
suíte passou a conferir o motivo de cada recusa.

## A chamada assinada (ICP-3)

O ICP-3 dá ao programa a chamada de atualização, e a uma identidade do
Duke — uma pessoa, um agente — uma chave com que assinar. A cadeia
inteira, sem uma segunda autoridade em lugar nenhum:

```
pessoa / agente ─► identidade do Duke ─► sessão ─► processo ─► manifesto + papel
  ─► gate ─► chave:<nome> ─► reconfirmação ─► auditoria (e journal) ─► assinatura
  ─► programa icp ─► Principal do IC ─► chamada ─► certificado verificado
  ─► audit.declare ─► NSF
```

Até a assinatura, tudo é do Duke e genérico: uma chave, um dono, um
domínio, um resumo. Dali em diante, tudo é do programa: a pública vira o
Principal, o resumo é o id do pedido, e a resposta é conferida pela
verificação do ICP-1, sem mudar a arquitetura dela.

### A chave é da identidade

- **Ed25519 em software**, custódia `kernel`: a privada nasce do gerador
  do kernel, mora na memória dele e não sai dele. Em repouso, desde o
  ICP-5, a semente está selada no TPM da máquina — `"seal":"tpm"` —, e o
  TPM não assina nem guarda a chave de assinatura: ver [A semente selada
  no TPM](#a-semente-selada-no-tpm-icp-5).
- **O dono é a identidade durável** — `pessoa:<id>`, `agente:<hex>`,
  `servico:<nome>` —, nunca a sessão, o processo ou a credencial: a pessoa
  que troca a senha, ou abre outra sessão, continua com as chaves dela.
  Pessoa e agente seguem o mesmo caminho: o dono é o que
  `autorizacao::dono_duravel` diz, e nada em `chaves.rs` pergunta qual dos
  dois ele é.
- **O nome é do dono.** O recurso `chave:<nome>` se resolve sempre no
  espaço de quem pede, e não há parâmetro de dono: o nome da chave de
  outro responde o mesmo que um nome que ninguém tem. A política enumera
  os nomes — `chave:*` é recusada.
- **Nada sai.** Nenhum comando devolve a privada, nem a recebe: não há
  exportação nem importação. A privada não aparece em resposta, erro,
  auditoria ou log — a suíte procura a semente em todos.
- **Sem chave do sistema.** O sistema não tem nenhuma permissão de chave,
  e a política de emergência também não; uma identidade do sistema com
  chave terá de ser enumerada pela política.
- **Limites:** 8 vivas por identidade, 64 vivas ao todo e 1024 entradas
  com as lápides; com a tabela cheia, nada se cria — o nome de uma lápide
  esquecida poderia voltar.

### Os comandos

| Comando | O que faz |
|---|---|
| `key.create` | Cria `chave:<nome>` no espaço de quem pede, num domínio que o papel usa; grava a semente no journal antes de responder |
| `key.read` | O que é público: a pública, a impressão, o algoritmo, o domínio, a custódia e o estado |
| `key.sign` | Assina um resumo de exatamente 32 bytes no domínio da chave |
| `key.destroy` | Destrói a chave de quem pede: a privada some, e o nome fica marcado para sempre |
| `key.revoke` | Só em `admin.execute`, com prova: anula a chave de outra identidade, e não dá o uso dela a ninguém |

O administrador anula; não assina com a chave de outro, não a assume, não
a muda de dono e não a exporta — nenhum comando de chave tem dono no
pedido, e o papel do administrador é um teto, que não se exerce. Ver o
README, *A política*, para os parâmetros.

### A assinatura, passo a passo

1. **O gate**: a identidade, a sessão, o papel, a permissão `key.sign`, o
   recurso `chave:<nome>` enumerado, o manifesto do programa, a contenção
   e a taxa. Uma decisão por assinatura.
2. **O pedido**: o nome no espaço de quem pede; o resumo com exatamente
   32 bytes, em 64 dígitos hexadecimais minúsculos — uma grafia só.
3. **O commit**, com a ordem das gravações na mão: tudo de novo — a
   autoridade, a sessão, o manifesto, a contenção (a reconfirmação passou
   a conferir a contenção também), o papel e o recurso —, a persistência
   disponível, o papel que usa o domínio, a chave viva e do domínio.
4. **A auditoria**: o registro da execução — a chave, o domínio, o resumo
   e a impressão, nunca a privada nem a assinatura — vai para a auditoria
   e para o journal. Sem o journal, nada se assina.
5. **A assinatura**: Ed25519 sobre o prefixo do domínio seguido do
   resumo, e nada mais.
6. **A resposta**: a assinatura, a pública, o registro e a decisão.

Uma revogação, uma destruição, uma contenção ou uma política nova gravam
com a mesma ordem: ou a assinatura as vê e é recusada, ou elas vêm depois
dela inteira. O registro correlaciona a identidade, a sessão, o papel, o
processo, o programa, a chave, o domínio, o algoritmo e a impressão com o
resumo assinado.

### O domínio

O registro de domínios da imagem (`/etc/duke/dominios`, ver
`sigilo::chaves`) dá a cada nome os bytes do prefixo; o xtask o escreve
com o nome e o separador que o `web3` usa, e só há um: `ic-request`, o
separador de domínio do pedido do IC. Quem assina diz o nome, nunca os
bytes; o domínio fora do registro é `INVALID_ARGUMENT`, e o do registro
que o papel não usa, `DENY_POLICY`. A linha `dominios <papel> <dominio>...`
da política diz que papéis usam que domínios. Não há domínio de
delegação.

### O que o kernel sabe

A chave, o dono, o algoritmo, o domínio registrado, o estado, o resumo de
32 bytes e a assinatura. Não sabe o Principal, o canister, o método, o
Candid, o id do pedido como conceito do IC, o endpoint nem o protocolo: o
xtask confere que o kernel e a política não têm uma palavra do IC. A
derivação pública → DER → Principal fica no `web3`.

### A chamada de atualização

No programa — [`web3::icp::atualizacao`](../web3/src/icp/atualizacao.rs)
e [`programas::icp`](../programas/src/icp.rs) —, a lógica do *update* do
`ic-agent`, síncrona e sem rede própria, em três pedidos:

1. **as faixas**: o `read_state` de `["subnet"]`, do anônimo — o
   certificado que prova de que sub-rede o canister é, até a raiz. Para
   um canister da sub-rede raiz, o certificado da chamada não traz
   delegação nem faixas, e elas só vêm desta leitura;
2. **a chamada**: `POST /api/v4/canister/<canister>/call`, com o envelope.
   Assinada, o remetente é o Principal auto-autenticado da pública — lida
   por `key.read` —, e a assinatura do id do pedido sai de um `key.sign`
   no domínio `ic-request`; do anônimo, nada disso. HTTP 200 traz o
   certificado do desfecho, ou a recusa que não passou pelo consenso;
   HTTP 202, nada ainda;
3. **a situação**, enquanto pendente: o `read_state` de
   `["request_status", <id>]`, **cada leitura outro pedido, assinado de
   novo** — outra decisão do gate —, até vinte vezes, com uma espera de
   500 ms entre elas que também é do gate: um `net.recv` da própria
   conexão que não lê nada. `received` e `processing` continuam
   esperando; `replied`, `rejected` e `done` acabam. A leitura vai sem
   nonce — como a do `ic-agent`, que nem tem o campo —, e a hora do
   programa conta em segundos; por isso a validade de cada leitura vai
   além da da anterior, um nanossegundo se a hora não andou, e duas
   leituras no mesmo segundo são dois pedidos, e duas assinaturas.

Cada certificado — o do corpo da chamada e o de cada leitura — é
conferido na sub-rede que o primeiro passo provou, e só então a situação
dele é lida. A recusa sem consenso (`non_replicated_rejection`) não é
verificação nenhuma: é dita à parte.

### O desfecho da chamada

| desfecho | quando |
|---|---|
| `verified` | o certificado provou a resposta |
| `verified_reject` | o certificado provou que o canister recusou |
| `verified_done` | o certificado provou que a chamada acabou, e a resposta já saiu do estado |
| `uncertified_reject` | a recusa antes do consenso, sem prova nenhuma — não é verificação que falhou |
| `pending` | nada provado depois das leituras |
| `unverified_certificate` | o certificado não vale: o das faixas, o da chamada ou o de uma leitura |
| `unverified_request_status` | a situação fora da forma no certificado |
| `unverified_read_state` / `unverified_response` | a resposta do `read_state` ou da chamada fora da forma |
| `failed_signature` | o kernel recusou uma assinatura — a chave anulada no meio, por exemplo |
| `failed_key` | sem a chave: o gate recusou o `key.read`, não há, está morta, ou é de outro domínio — e a chamada nem sai |
| `failed_connect`, `failed_transport`, `failed_http`, `failed_request`, `failed_clock`, `failed_entropy` | como na consulta; a espera recusada entre duas leituras é `failed_transport` da leitura, com o código de quem recusou |

### A declaração ancorada na assinatura

`audit.declare` ganhou uma âncora genérica, `decision`: uma decisão `ALLOW`
do mesmo processo de quem declara. O programa `icp` declara

```
event   icp.update
subject <canister>/<método>
outcome <desfecho>
decision <a decisão da assinatura da chamada>   (do anônimo: connection)
```

e o kernel escreve, no detalhe, `ancorada em <decisão> <método>`. A
decisão de outro processo, de outra identidade, recusada, de outra
declaração, que não está no anel, ou as duas âncoras juntas são
`INVALID_ARGUMENT`. A declaração continua alegação — nenhuma decisão a
lê —, e a decisão do gate continua o fato: não há `icp.audit`.

O NSF lê a âncora da decisão, liga a declaração à decisão no grafo
causal e a diz na proveniência (`"anchor":{"decision":N,"method":"key.sign"}`);
a verificação declarada que falhou explica a âncora — `pela decisao N
(key.sign)`. E a regra nova `dead-key-used` observa a assinatura pedida
com uma chave destruída ou anulada, que o kernel recusou: baixa na
primeira — a corrida de quem assinava quando a chave morreu —, média na
terceira da janela; só observa (ver [SEGURANCA.md](SEGURANCA.md)).

### O journal das chaves

A etapa A guardava as chaves só em memória; a etapa B as pôs no journal
de estado que já existia — o mesmo registro cifrado, a mesma âncora do
TPM, a mesma compactação, sem um segundo armazenamento:

- `key.create` grava a semente (`CHAVE_CRIADA`) com a decisão, no mesmo
  registro, antes de responder; sem persistência nenhuma chave nasce, e a
  gravação que falha desfaz a criação sem lápide;
- `key.destroy`, `key.revoke` e a revogação do dono gravam a lápide
  (`CHAVE_MORTA`, sem a semente); na operação administrativa, a lápide
  vai antes da revogação, no mesmo registro;
- a compactação leva a viva com a semente e a morta só como lápide;
- uma fotografia velha do disco é recusada pela âncora, e com o journal
  recusado nenhuma credencial entra: a chave destruída não assina por
  ela.

Ver [PERSISTENCIA.md](PERSISTENCIA.md), *As chaves de assinatura*. Desde
o ICP-5, a entrada da criação leva o objeto selado no TPM, e não a
semente; a compactação também — ver [A semente selada no
TPM](#a-semente-selada-no-tpm-icp-5).

### A bancada, de novo

- o canister ganhou três atualizações: `quem` responde o Principal de
  quem chamou, `contar` soma um ao contador dele — o estado muda — e
  `lento` roda trezentos milhões de voltas de um laço antes de responder;
- o mesmo módulo foi para um canister da NNS, a sub-rede raiz
  (`xp3jw-ot777-77777-aaaaa-cai`), que a bancada confere como os outros;
- a rede `assincrona`: o proxy responde 202 à chamada na hora, e só a
  entrega à PocketIC (pela via assíncrona, `/api/v2`) 1,5 s depois — as
  primeiras leituras acham a situação desconhecida;
- a `sem-assinatura` tira o certificado da resposta da chamada, e a
  `assinatura-errada` troca um byte da assinatura dele.

O arquivo das redes passou de 4 KiB com as treze, e se lê em duas
leituras — duas decisões do gate.

### Os casos

Na suíte do kernel, as chaves (`chaves:`), sem o IC:

- o caminho inteiro — criar, ler, assinar, destruir — pelo gate e pela
  auditoria, com a assinatura conferida na pública, no domínio e só nele,
  e a semente procurada na auditoria, no log e em cada resposta;
- o nome é do dono: duas pessoas e um agente com o mesmo nome têm três
  chaves, e a assinatura de uma não confere com a pública de outra;
- o alcance, o domínio, o resumo e o limite; o papel sem permissão, nas
  cinco operações; o sistema, que não alcança a chave de uma pessoa;
- a revogação do dono, o agente registrado de novo que não recupera nada,
  e `key.revoke` com prova, sem dar o uso;
- o que muda entre a decisão e o commit — a dona revogada, a chave
  destruída, o processo isolado, a política sem `key.sign` ou sem o
  domínio, a sessão revogada, a credencial e o agente suspensos, o papel
  do agente trocado — recusa a assinatura; e a chave não é da sessão: a
  pessoa assina com ela numa sessão nova;
- dois processos assinando ao mesmo tempo, e duas criações do mesmo nome;
- a declaração ancorada só na decisão de quem declara;
- o journal: a viva volta com a mesma privada, as lápides voltam, a
  compactação larga a semente da destruída, a revogação reposta não anula
  de novo, e sem o journal nada nasce nem se assina.

E com o IC (`icp:`), o programa lançado por uma pessoa operadora: a
chamada assinada e verificada, do anônimo também; cada chave um
Principal — duas da mesma pessoa, a de outra pessoa e a de um agente —; a
chamada pendente acompanhada, uma assinatura por leitura; o canister da
sub-rede raiz; as recusas da chamada; a chave anulada e a pessoa revogada
no meio do acompanhamento; sem chave ou sem a permissão; a prova
adulterada da chamada em cada lugar; e a contenção e o firewall no meio
do acompanhamento.

Na bancada de persistência: as chaves sobrevivem ao corte — a viva assina
igual, a destruída não assina —, a fotografia de antes da destruição é
recusada, e a queda em cada fronteira da criação e da destruição vale
exatamente quando o registro está no disco.

### A fumaça

Na sonda *o IC, pelo operador*, o agente da porta 2 cria a chave dele —
`chave:bancada`, no domínio `ic-request` — antes de lançar o
`verificado`, que, depois das consultas do ICP-1:

- chama o `quem` assinado pela chave do operador — o canister responde o
  Principal dela, e o programa confere que é o da pública que o
  `key.read` lhe deu — e do anônimo, que responde o Principal anônimo;
- mede cinco `contar` assinados, cinco do anônimo e cinco assinaturas
  sozinhas pelo `key.sign`.

Do lado de fora, além do que a sonda já conferia:

- cada execução de `key.sign` — `chave:bancada ic-request <resumo>` —
  cita a decisão dela, gravada antes;
- cada chamada assinada — o `quem` e os cinco `contar` — é declarada
  ancorada pelo kernel na decisão de uma assinatura do mesmo processo; a
  do anônimo, na conexão;
- onze assinaturas e onze decisões — seis chamadas e cinco sozinhas —,
  seis declarações ancoradas nelas, e vinte conexões para as oito
  consultas e as doze chamadas;
- as decisões do processo, todas `ALLOW` e só do que a consulta e a
  chamada pedem: as de antes, mais `key.read` e `key.sign`;
- nada do IC — além do que já se procurava, `icp.update`,
  `request_status` e `/api/v4/` — fora das declarações.

### As medidas

Na imagem de produção, a mediana dos cinco `contar` do `verificado`, em
ms: a chamada inteira — a hora e o nonce pelo gate, a conexão, a leitura
das faixas, a chamada pela `/api/v4` e a verificação do certificado da
resposta; a assinada, mais o `key.read` e o `key.sign` do id do pedido. E
o `key.sign` sozinho, cinco vezes, do pedido à resposta — a decisão, a
reconfirmação, o registro no journal e a assinatura:

| kernel de produção | x86 | ARM |
|---|---|---|
| depuração | assinada **700**, do anônimo 630; `key.sign` 20 (20 a 70) | assinada **630**, do anônimo 570; `key.sign` 30 (20 a 70) |
| release | assinada **530**, do anônimo 460; `key.sign` 10 (0 a 10) | assinada **430**, do anônimo 420; `key.sign` 10 (0 a 20) |

O relógio do programa é o `system.uptime`, que anda de 10 em 10 ms: o
`key.sign` sozinho é do tamanho da régua. A assinatura custa à chamada de
10 a 70 ms; o resto é o que a chamada do anônimo também faz. Na mesma
fumaça, as consultas do ICP-1 deram 470, 340, 230 e 240 ms, na ordem da
tabela.

### As mutações

Uma de cada vez, com o que a pega: a suíte do x86 só com os casos
`chaves:` — ou os `icp:` da chamada, quando a mutação é dela —, e os testes
do hospedeiro do pacote, quando ela é do `web3` ou da `politica`. As
dezessete pedidas morrem, e mais duas — a reconfirmação sem a contenção e
a compactação sem as lápides:

| mutação | onde | o que a pegou |
|---|---|---|
| sem o gate de `key.sign`: a permissão de ler basta | kernel | o programa assinou sem declarar `key.sign` |
| sem a conferência do dono: a chave de mesmo nome de qualquer dono assina | `chaves.rs` | a chave de outra identidade assinou; a revogação de um dono tocou as de outro; uma lápide reposta assinou |
| domínio arbitrário: o papel não precisa usar o domínio | kernel | a assinatura num domínio que o papel não usa passou |
| sem a reconfirmação no commit | kernel | o que mudou entre a decisão e o commit não recusou a assinatura |
| a reconfirmação sem a contenção | `autorizacao.rs` | idem: o processo isolado, o agente e a credencial suspensos assinaram |
| assinar antes da auditoria | kernel | a assinatura saiu sem o registro dela no journal |
| a privada na auditoria da assinatura | kernel | a assinatura não foi gravada com a chave, o domínio, o resumo e a impressão |
| sem lápide: a destruída sai da tabela | `chaves.rs` | seis casos: a destruição, a anulação e a revogação não deixaram nada |
| sem lápide no journal: a compactação esquece as mortas | `persistencia.rs` | as chaves repostas não são as de antes |
| o resumo de mais de 32 bytes aceito | kernel | um resumo fora da forma não foi recusado |
| a sessão como dono | `autorizacao.rs` | sete casos — entre eles, revogada a sessão, a chave não ficou com a pessoa |
| o administrador com a chave alheia: `owner` no pedido | kernel | a chave de outra identidade assinou para quem pediu |
| o sistema com `key.*` | `politica` | o sistema alcançou a chave de uma pessoa; e quatro testes da política (a emergência sem chave, o sistema enumerado) |
| exportar: `key.read` devolve a semente | kernel | a privada apareceu numa resposta |
| a declaração ancorada na decisão de outro | `autorizacao.rs` | uma âncora que não é de quem declara foi aceita |
| o 202 como resposta final | `web3` | `a_202_acompanhada_ate_a_resposta`; a chamada pendente não foi acompanhada |
| sem `request_status`: qualquer certificado é a resposta | `web3` | idem |
| sem a verificação do certificado da chamada | `web3` | `o_certificado_de_outra_sub_rede`; a chamada adulterada não foi recusada |
| o certificado adulterado aceito: a BLS não é conferida | `web3` | `a_assinatura_errada_e_recusada`; idem |

A da sessão como dono parecia morta na primeira rodada, em dois segundos:
era a mutação que não compilava, e a campanha contava a falha da
compilação como morte. A campanha passou a separar as duas, e a mutação,
escrita de novo, morreu em sete casos.

## O TLS público (ICP-4a)

A rede principal do IC fala por `icp-api.io`, atrás do certificado de uma
autoridade pública — e o perfil do TLS do Duke recusava toda cadeia
pública: só conferia ECDSA P-256 e Ed25519, e as raízes e os
intermediários das autoridades que importam são P-384 ou RSA — na Let's
Encrypt, as raízes X1 (RSA de 4096 bits) e X2 (P-384), os intermediários
ECDSA P-384 e os RSA de 2048 bits; na Google Trust Services, as raízes
R1 (RSA) e R4 (P-384). O ICP-4a dá ao programa a verificação dessas
cadeias, e só isso: a rede principal continua desligada, e nada mais do
Duke muda.

### O que mudou

Só o perfil de assinaturas do pacote [`tls`](../tls/src/assinatura.rs), que
é do programa:

| Algoritmo | Na cadeia | No `CertificateVerify` |
|---|---|---|
| ECDSA P-256 com SHA-256 | sim (já era) | `ecdsa_secp256r1_sha256` (já era) |
| ECDSA P-384 com SHA-384 | **sim** | **`ecdsa_secp384r1_sha384`** |
| Ed25519 | sim (já era) | `ed25519` (já era) |
| RSA PKCS#1 v1.5 com SHA-256, SHA-384 ou SHA-512 | **sim** | não: o TLS 1.3 não o aceita no aperto |
| RSA-PSS com SHA-256, SHA-384 ou SHA-512, chave `rsaEncryption` | não | **`rsa_pss_rsae_sha256`, `_sha384`, `_sha512`** |

As contas são do RustCrypto, como as de antes: o `p384` 0.14 e o `rsa`
0.10 (a candidata 19, fixa: a linha estável, a 0.9, está nas versões
antigas do `digest` e do `signature`), só na **verificação** — não há
chave privada RSA no Duke, nem cifra RSA, nem geração de chave fora dos
testes e da bancada. O `rsa` vem sem o `encoding`: a chave pública do
certificado é lida aqui, pelo `der` que o `ecdsa` já trazia.

A chave também tem perfil, e uma fora dele não confere assinatura nenhuma:

- **RSA:** o `RSAPublicKey` em DER estrito — nada depois da sequência,
  cada inteiro na forma mínima e positivo —; o módulo de 2048 a 4096 bits
  e múltiplo de 8 (a regra da CA/Browser Forum; 4096 é o das raízes
  públicas); o expoente ímpar, de 2^16 + 1 a 2^33 − 1. A assinatura tem o
  tamanho exato do módulo: o `rsa` aceitaria uma com o zero da frente
  cortado, e o RFC 8017 não. O PSS tem o sal do tamanho do hash (RFC 8446,
  4.2.3);
- **ECDSA:** só o ponto sem compressão — como o *ring* e o `webpki`
  exigem —, também na P-256, que antes aceitava o comprimido.

Fora do perfil, de propósito: SHA-1, P-521, a curva com o hash da outra
(P-256 com SHA-384, P-384 com SHA-256 — a regra da CA/Browser Forum, que
o *ring* não segue), o certificado assinado com RSA-PSS (que a CA/Browser
Forum permite e nenhuma das cadeias públicas encontradas usa), e o RSA
acima de 4096 bits. Um servidor com um deles é recusado no aperto com
`TLS_UNTRUSTED`, e não aceito com menos verificação.

**O que não mudou.** O código do kernel, a política, o gate, as
permissões, as identidades, o NSF e o `net.connect` — nenhuma linha
deles: os casos da suíte que mudaram contam as conexões novas do
programa e os pedaços do disco, que ficou menor (ver *O tamanho*). O TLS continua
no programa, e o resto da verificação é o de antes, do `webpki`: a cadeia
até uma âncora dada, a validade de cada certificado — da folha e de cada
intermediário; a da raiz não se confere — pela hora de quem conecta, o
nome, o uso `serverAuth`, quando a folha declara os usos, as restrições de
base e as de nome, o teto de seis intermediários. A âncora continua sendo a
configuração da imagem: o programa não aprende raiz pela rede, nem a que o
servidor manda junto; e, dela, o verificador guarda o nome, a chave e as
restrições de nome — uma raiz vencida ainda fecha cadeias (ver *Os casos*,
a linha 19). Os códigos `TLS_*` continuam do programa, e nenhum vira
decisão do gate.

### A bancada

O eco TLS da bancada ([`xtask/src/tls.rs`](../xtask/src/tls.rs)) ganhou as
cadeias com a forma das públicas — um intermediário entre a folha e a
raiz —, servidas pelo OpenSSL do hospedeiro, outra implementação inteira:

| nome | cadeia | o que o programa tem de dizer |
|---|---|---|
| `p384.duke` | raiz P-384 → intermediário P-384 → folha P-384 | aceita: a P-384 na cadeia e no aperto |
| `rsa.duke` | raiz RSA de 4096 → intermediário RSA de 2048 → folha RSA de 2048 | aceita: o PKCS#1 v1.5 na cadeia, o PSS no aperto |
| `misto.duke` | raiz RSA → intermediário P-384 → folha P-256 | aceita: a forma da cadeia ECDSA da Let's Encrypt pela X1 |
| `intruso.duke` | uma raiz RSA que o programa não tem, mandada junto | `TLS_UNTRUSTED` |
| `falso-p384.duke` | a de `misto.duke`, com um bit da assinatura da folha trocado | `TLS_UNTRUSTED` |
| `falso-rsa.duke` | a de `rsa.duke` até o intermediário, folha P-256 com um bit da assinatura trocado | `TLS_UNTRUSTED` |

As chaves RSA vêm do `rsa`, de um ChaCha20 semeado pelo sistema — o *ring*,
que o `rcgen` usa, não gera chave RSA —, em `target/bancada-tls`, fora do
repositório. A imagem tem as três raízes da bancada em
`/dados/tls/bancada.pem`: a P-256 de antes, a RSA e a P-384.

### Os casos

No hospedeiro (`cargo test -p tls`), o cliente conversa com o servidor do
`rustls` sobre o *ring*, e o que o perfil recusa é conferido contra o
cliente do `rustls` sobre o *ring*, que aceita a mesma cadeia — a recusa é
pelo algoritmo ou pela chave, e não por outro defeito dela. Na suíte, o
programa [`cifrado`](../programas/src/bin/cifrado.rs) fecha as três cadeias
e recusa as três falsas; o [`pausado`](../programas/src/bin/pausado.rs), que
os casos da política, do firewall e da contenção interrompem no meio,
conversa agora pela cadeia mista.

| | o que se confere | onde |
|---|---|---|
| 1 | P-256 continua | `o_aperto_fecha_e_o_eco_volta` e os de antes; `bancada.duke` na suíte |
| 2 | Ed25519 continua | `a_cadeia_ed25519_vale`, `ed25519_recusa_a_chave_de_ordem_pequena` |
| 3 | P-384 | `a_cadeia_p384_vale`, `p384_confere_e_recusa_a_outra_mensagem_e_o_outro_hash`; `p384.duke` |
| 4 | RSA | `cada_rsa_do_perfil_vale` (cada SHA-2, no PKCS#1 v1.5 e no PSS), `rsa_confere_cada_hash_e_cada_preenchimento`; `rsa.duke` |
| 5 | cadeia com intermediário | `a_cadeia_mista_das_autoridades_publicas_vale` — e sem o intermediário ela não fecha; `misto.duke` |
| 6 | cadeia inválida | `a_cadeia_quebrada_e_recusada`: o intermediário de outra raiz, uma folha no lugar de um intermediário |
| 7 | assinatura inválida | `a_assinatura_que_nao_confere_nas_cadeias_novas_e_recusada`, `rsa_recusa_a_assinatura_de_outro_tamanho_ou_trocada`, `pss_recusa_o_sal_de_outro_tamanho`; `falso-p384.duke` e `falso-rsa.duke` |
| 8 | vencido | `a_validade_nas_cadeias_novas` — a folha e o intermediário —; `vencido.duke` |
| 9 | ainda não válido | `a_validade_nas_cadeias_novas`; `futuro.duke`, no `validade` |
| 10 | nome errado | `o_nome_errado_nas_cadeias_novas_e_recusado`; `outro.duke` |
| 11 | autoridade não confiável | `a_raiz_que_o_servidor_manda_nao_vira_ancora`; `estranho.duke` e `intruso.duke` |
| 12 | algoritmo fora do perfil | `a_curva_com_o_hash_da_outra_e_recusada` (o *ring* aceita), `a_lista_do_perfil_e_exatamente_esta` |
| 13 | chave pública inválida | `a_chave_publica_fora_do_perfil_e_recusada` (o RSA de 1024 bits, o expoente 3 — que o *ring* aceita —, o módulo fora da forma mínima, o ponto comprimido), `a_chave_rsa_so_se_le_no_perfil`, `rsa_recusa_a_chave_curta_e_o_expoente_pequeno` |
| 14 | certificado malformado ou cortado | `o_certificado_torto_e_recusado` |
| 15 | cadeia longa demais | `a_cadeia_longa_demais_e_recusada`: seis intermediários fecham, sete não |
| 16 | a política, o firewall e a contenção no meio da sessão | `tls: a politica que tira o destino derruba a sessao`, `tls: o firewall barra a conexao nova com o codigo dele`, `tls: o processo isolado perde a sessao` — pela cadeia mista —; `a_recusa_do_transporte_vale_igual_nas_cadeias_novas` |
| 17 | o `net.connect` como era | `tls: o programa cifrado conversa pelo gate`: dez nomes, dez decisões `ALLOW` iguais do mesmo destino; a porta ao lado, `DENY_RESOURCE` antes do TLS |
| 18 | nenhum desvio pelo TLS | o mesmo caso, `tls: sem random.read nada sai`, `os_codigos_do_tls_nao_sao_do_gate`, e o `xtask invariantes` — nenhum verificador próprio, nenhum `dangerous()` |

Depois, a gestão das âncoras (a CERT-B, em
[`DECISOES.md`](DECISOES.md#cert-b)) prendeu em casos o que o `webpki`
faz e nada no Duke dizia — se uma versão nova dele mudar, um caso reprova
—, as âncoras que se leem pela metade, que o `Ancoras::de_pem` já
recusava, e as com um bloco de outro tipo, que ele passou a recusar:

| | o que se confere | onde |
|---|---|---|
| 19 | a raiz vencida — e a que ainda não vale — ainda é âncora: da âncora, o verificador guarda o nome, a chave e as restrições de nome, e não as datas; vencem a folha e os intermediários (o 8). Vira se a [R12-CERT](DECISOES.md#r12-cert) decidir recusá-la | `a_raiz_vencida_ainda_e_ancora` |
| 20 | os usos da folha: o `serverAuth` só se exige quando ela declara os usos — a só de `clientAuth` é recusada; a sem usos, aceita | `o_uso_da_folha_e_o_de_servidor` |
| 21 | as restrições de base: o certificado do meio sem o `cA`, ou com o `cA` falso escrito, não assina; a folha com o `cA` é recusada; o `pathLen` 0 deixa assinar a folha, e não outro intermediário, que o 1 deixa | `as_restricoes_de_base_valem` |
| 22 | as restrições de nome, do intermediário e da âncora: a que exclui o nome, ou só permite outro, recusa; a que o permite, não | `as_restricoes_de_nome_valem` |
| 23 | as âncoras só de certificados: um bloco que não se lê — o que o base64 lê e não é certificado, e o que nem é base64 — ao lado de uma raiz boa, antes ou depois; um bloco de outro tipo — a chave, a lista, o `TRUSTED CERTIFICATE` —, e o que não começa a linha: o arquivo inteiro recusado (`TLS_ANCHORS_INVALID`) — e também o texto fora dos blocos que diz a abertura, como o comentário que a cita ou o BOM antes da primeira: a conta o toma por um bloco | `ancoras_que_nao_se_leem_sao_recusadas`, `ancoras_com_outro_bloco_sao_recusadas` |

E o lote HIGIENE-1 (a I3 do adversário da rodada 12) prendeu numa
conferência que as âncoras de cada programa são as da imagem: o
`cargo xtask invariantes` (`ancoras_dos_programas`, na conferência do TLS)
recusa, com o arquivo e a linha, o programa que lê as âncoras de um
argumento, de uma variável, de outra expressão ou de uma constante de outro
módulo ou de fora de `/dados/tls` — a constante vale declarada uma vez, no
nível do arquivo, e usada só na leitura —, e os outros caminhos até elas que
a leitura do texto vê: o `tls::ancoras` como valor, por outro caminho ou num
`use`, outra função `ancoras` e o `Ancoras::de_pem` fora do `tls::ancoras`
da biblioteca. A exceção é a do `gestor`, que lê as do pedido: ela vale
porque o leitor do pedido só as aceita de `/dados/tls`, e a conferência roda
o leitor de verdade para confirmar. Os casos estão em
`testes_das_ancoras_dos_programas`, no `xtask`.

O lote HIGIENE-2 (o adversário da rodada 14) pôs a regra também em
execução, onde a leitura do texto não alcança: o `tls::ancoras` da
biblioteca dos programas recusa, antes de qualquer `fs.read`, o caminho que
não é um arquivo direto de `/dados/tls`, na forma normal
(`TLS_ANCHORS_OUTSIDE_IMAGE`; no `gestor`, `failed_anchors`), pela regra do
leitor do pedido — uma só, `web3::icp::gestor::ancoras_da_imagem`, que a
conferência também usa —, e a conferência prende a guarda no começo dele. E
fechou o que a leitura do texto não via: a exceção do `gestor` só vale para
o pedido que o leitor devolveu, sem mudança até a leitura — um `let mut
pedido` com as âncoras do armazém passava —; nas fontes dos programas, são
recusados o shebang, o código de outro arquivo — o `include!`, também de um
`.inc` —, um recurso instável — o `${concat(…)}` —, um caractere que não é
ASCII no código — dois textos, um nome só para o `rustc` —, a palavra
`ancoras` nos tokens de uma macro que não é de formatação — um fragmento
`ident` fazia dela a função chamada —, um método `ancoras`, outra função
`ancoras` na biblioteca e o nome de uma constante lida noutra fonte — uma
macro da biblioteca a definia —; e, pelo grafo do cargo, o alvo dos
programas com o `path` de outro arquivo. O leitor que as conferências
compartilham tira o shebang como o `rustc`, e o `Ancoras` do pacote `tls`
só se monta pelo `de_pem`. Fica de fora o que nenhuma leitura do texto vê —
uma macro de outro pacote —: a regra em execução cobre o que ela levar ao
`tls::ancoras`, e não um `Ancoras::de_pem` chamado por ela, por fora dele.

O lote HIGIENE-3 (o adversário e o revisor da rodada 15) escreveu o que a
conferência promete: ela é uma guarda contra o engano nos programas do
produto — o programa que, sem querer, leria as âncoras de um argumento, de
uma variável ou do armazém —, e não contra o código escrito para se
esconder dela; a guarda em execução vale para o que passa pelo
`tls::ancoras`, e o `Ancoras::de_pem`, público no pacote `tls`, chamado
por fora — de propósito — não passa por ela. O limite de verdade é o do
processo: o que um programa lê, o gate decide. E fechou as formas baratas
e estruturais que o adversário achou: a leitura come o sufixo de um
literal e tira o frontmatter, como o `rustc`, e todo alvo dos programas é
da edição 2024; o nome de uma macro dado por um fragmento, o `pedido` do
`gestor` ligado de novo por uma macro e a raiz de outro programa trazida
como módulo são recusados; os pacotes do repositório de que os programas
dependem — a lista, conferida pelo grafo do cargo — não chamam o
`Ancoras::de_pem`, não exportam macro, não ligam recurso instável nem
trazem outro arquivo, cada um com a biblioteca no `src/lib.rs`, e os
outros pacotes do grafo vêm só do crates.io, travados pelo `Cargo.lock`;
e nenhum código monta outro verificador nem outra configuração das
raízes.

O lote HIGIENE-4 (o adversário e o revisor da rodada 16) fechou o que
ficava aberto na conferência, [B]: o `Ancoras` com o campo privado e nada
que o mude depois do `de_pem` — um programa não monta nem troca as
âncoras fora do pacote `tls`, e a raiz lida do armazém ao lado das da
imagem deixa de compilar —; a biblioteca de cada pacote do repositório de
que o kernel depende em `src/lib.rs`; o `[patch]` e o `[replace]` no
`programas/Cargo.toml`, recusados; e os falsos positivos que reprovavam a
manutenção normal — o comentário que cita a API do `rustls`, os idiomas
comuns de macro e o `de_pem` de outra coisa nos pacotes dos programas, a
captura precisa `use<>`. O que o programa e o gate fazem não muda.

### O tamanho

O P-384 e o RSA puseram uns 100 KB em cada programa com TLS — a maior
parte, a aritmética do RSA —, e o `icp` e o `verificado` passaram do teto
de leitura do kernel, 1 MiB (1 107 432 e 1 108 944 bytes no x86): o
código não se lia, e os casos do IC caíam com "o arquivo nao cabe no teto
de leitura". O teto ficou como está — ele protege o heap, por onde cada
lançamento passa inteiro. Os programas perderam a tabela de símbolos
(`strip = "symbols"` no perfil de release de `programas/`), que nada lia:
o kernel carrega pelos cabeçalhos e pelo manifesto, `.note.duke`, que
fica, e o `xtask simbolo` é do kernel. Ela era um sexto de cada programa:

| programa | antes do ICP-4a | com o P-384 e o RSA | sem a tabela de símbolos |
|---|---|---|---|
| `icp`, x86 | 1 011 032 | 1 107 432 | 924 520 |
| `icp`, ARM | 997 056 | 1 095 104 | 819 728 |
| `cifrado`, x86 | 642 336 | 738 696 | 592 552 |
| todos, x86 | 11,6 MB | 12,9 MB | 10,6 MB |
| todos, ARM | 12,1 MB | 13,4 MB | 9,6 MB |

O crescimento também achou um defeito da bancada: com os dados maiores, o
`mkfs.btrfs --rootdir` aumentou o arquivo da raiz para 133 MiB, calado, e
o `xtask` o copiou por cima do começo da partição seguinte — o caso do
superbloco pegou, longe da causa. O `xtask` agora recusa a partição maior
que o lugar dela. Com os programas menores, a raiz voltou a quatro
pedaços de dados.

### As medidas

O aperto de cada cadeia, como o `cifrado` o diz — do `net.connect` ao
servidor provado, com a régua de 10 ms do `system.uptime` —, numa
rodada de cada:

| cadeia | x86, suíte | x86, fumaça | ARM, fumaça |
|---|---|---|---|
| `bancada.duke` — P-256 | 150 ms | 170 ms | 120 ms |
| `p384.duke` — P-384 na cadeia e no aperto | 170 ms | 130 ms | 120 ms |
| `rsa.duke` — RSA de 4096 e de 2048, o PSS no aperto | 110 ms | 130 ms | 100 ms |
| `misto.duke` — RSA, P-384 e P-256 | 100 ms | 120 ms | 100 ms |
| o `cifrado` inteiro — doze conexões, quatro conversas | 3,6 s | 5,9 s | 4,7 s |

As cadeias novas custam o que a P-256 custa: o RSA verifica com o
expoente 65537 — dezessete multiplicações —, e a P-384 é uma conta por
elo. O que domina o aperto é o resto dele, igual nas quatro. Os três
`cifrado` ao mesmo tempo da suíte levam uns 12 s no x86, de um teto de
60.

### As mutações

Uma de cada vez, com o que a pega: os testes do pacote `tls` no
hospedeiro (`cargo test -p tls`), e a suíte do x86 só com os casos `tls:`
quando a mutação chega ao programa ou ao kernel. As sete pedidas — em
onze formas, as onze primeiras da tabela — e dez do perfil novo: vinte e
uma, todas reprovadas.

| mutação | onde | no hospedeiro | na suíte |
|---|---|---|---|
| **o nome não é conferido** | `sessao.rs`: um verificador que engole `NotValidForName` | `o_nome_errado_e_recusado`, `o_nome_errado_nas_cadeias_novas_e_recusado` | `outro.duke` aceito |
| **a autoridade desconhecida é aceita** | `sessao.rs`: engole `UnknownIssuer` | `a_raiz_desconhecida_e_recusada`, `a_raiz_que_o_servidor_manda_nao_vira_ancora`, `a_cadeia_quebrada_e_recusada`, `a_cadeia_mista_das_autoridades_publicas_vale` (sem o intermediário) | `estranho.duke` aceito |
| **o vencido é aceito** | `sessao.rs`: engole `Expired` | `a_validade_nas_cadeias_novas`, `o_vencido_e_o_que_ainda_nao_vale_sao_recusados`, `o_relogio_de_quem_conecta_decide_a_validade` | `vencido.duke` aceito, e o caso da validade pela hora autenticada |
| **a assinatura P-384 não é conferida** | `assinatura.rs` | `p384_confere_e_recusa_a_outra_mensagem_e_o_outro_hash`, `a_assinatura_que_nao_confere_nas_cadeias_novas_e_recusada` | `falso-p384.duke` aceito |
| **a assinatura RSA PKCS#1 v1.5 não é conferida** | `assinatura.rs` | `rsa_confere_cada_hash_e_cada_preenchimento`, `rsa_recusa_a_assinatura_de_outro_tamanho_ou_trocada`, `a_assinatura_que_nao_confere_nas_cadeias_novas_e_recusada` | `falso-rsa.duke` aceito |
| **a assinatura RSA-PSS não é conferida** | `assinatura.rs` | `pss_recusa_o_sal_de_outro_tamanho`, `rsa_confere_cada_hash_e_cada_preenchimento`, `a_assinatura_que_nao_confere_nas_cadeias_novas_e_recusada` | — |
| **a curva com o hash da outra é aceita** — a P-384 com o SHA-256 na cadeia | `assinatura.rs`: mais um algoritmo na lista | `a_curva_com_o_hash_da_outra_e_recusada`, `a_lista_do_perfil_e_exatamente_esta` | — |
| **o gate deixa o `net.connect` fora do alcance** | kernel, `autorizacao.rs` | — | a porta ao lado, que nenhum papel alcança, foi conectada — `NETWORK_TIMEOUT`, e não `DENY_RESOURCE` —; e, tirado o destino da política no meio da sessão, o `pausado` mandou |
| **a recusa do gate no meio da sessão é engolida pelo TLS** | `sessao.rs` | `a_recusa_do_transporte_passa_adiante_sem_traducao`, `a_recusa_do_transporte_vale_igual_nas_cadeias_novas`, `a_sessao_que_falhou_nao_volta` | — |
| **a recusa do TLS vira sessão aceita** | `sessao.rs` | vinte casos: toda recusa da conversa | `outro.duke` aceito, e o caso da validade |
| **`TLS_UNTRUSTED` vira `ALLOW`** | `falha.rs` | `os_codigos_do_tls_nao_sao_do_gate` | na fumaça: "o cifrado nao disse `estranho.duke -> TLS_UNTRUSTED`" |
| o PSS também na cadeia | `assinatura.rs` | `a_lista_do_perfil_e_exatamente_esta` | — |
| o módulo RSA de 1024 bits | `assinatura.rs` | `a_chave_rsa_so_se_le_no_perfil`, `rsa_recusa_a_chave_curta_e_o_expoente_pequeno`, `a_chave_publica_fora_do_perfil_e_recusada` | — |
| o módulo RSA de 8192 bits | `assinatura.rs` | `a_chave_rsa_so_se_le_no_perfil` | — |
| o módulo fora do múltiplo de 8 | `assinatura.rs` | `a_chave_rsa_so_se_le_no_perfil` | — |
| o expoente 3 | `assinatura.rs` | `a_chave_rsa_so_se_le_no_perfil`, `rsa_recusa_a_chave_curta_e_o_expoente_pequeno`, `a_chave_publica_fora_do_perfil_e_recusada` | — |
| a assinatura RSA de outro tamanho | `assinatura.rs` | `rsa_recusa_a_assinatura_de_outro_tamanho_ou_trocada` | — |
| o PSS com qualquer sal | `assinatura.rs` | `pss_recusa_o_sal_de_outro_tamanho` | — |
| o ponto ECDSA comprimido | `assinatura.rs` | `ecdsa_recusa_o_ponto_comprimido_e_o_fora_da_curva`, `a_chave_publica_fora_do_perfil_e_recusada` | — |
| o DER da chave RSA com sobra | `assinatura.rs` | `a_chave_rsa_so_se_le_no_perfil` | — |
| o SHA-384 do PKCS#1 conferido como SHA-256 | `assinatura.rs` | `rsa_confere_cada_hash_e_cada_preenchimento`, `cada_rsa_do_perfil_vale` | — |

As três primeiras são o atalho que o `xtask invariantes` procura — um
verificador próprio, pela API `dangerous()` do `rustls` —, e ele as recusa
antes de qualquer teste, nas três linhas: "um atalho na verificação do
TLS". Os testes as pegam também: sem a conferência estática, o nome, a
autoridade e a validade continuam conferidos por casos que reprovam.

As que não chegam à suíte não chegam de propósito. O OpenSSL da bancada
não assina o aperto com uma chave que não é a do certificado — ele confere
o par ao carregar —, e a bancada só serve cadeias do perfil e as recusadas
pela confiança, pelo nome, pela validade e pela assinatura da cadeia; a do
TLS que engole a recusa do gate no meio da sessão é vista pelo `pausado`
na leitura seguinte, que o gate também recusa. Todas morrem no
hospedeiro, onde o servidor e as cadeias são feitos sob medida.

Depois, a CERT-B pôs mais quatro, uma de cada vez, no hospedeiro
(`cargo test -p tls --test conversa`): o bloco de âncoras que não se lê
pulado — um `continue` no lugar do `?` — e o erro do `RootCertStore::add`
ignorado, que só os casos novos de `ancoras_que_nao_se_leem_sao_recusadas`
pegam — a raiz boa ao lado de um bloco quebrado; as asserções de antes do
mesmo caso passam com as duas —; o bloco de outro tipo aceito, que só
`ancoras_com_outro_bloco_sao_recusadas` pega; e o braço geral do
certificado de `Falha::do_rustls` com outro código, que catorze casos
pegam, os três dos usos e das restrições entre eles. A raiz vencida, os
usos e as restrições não têm mutação no Duke: o que eles prendem é do
`webpki`, e a falha deles é o aviso de uma troca de versão.

## A rede principal (ICP-4b)

O ICP-4b é a primeira leitura da rede principal do IC: uma consulta
anônima, só de leitura, ao livro-razão do ICP — o canister
`ryjl3-tyaaa-aaaaa-aaaba-cai`, na sub-rede raiz, o método `icrc1_symbol`
—, pelo caminho que já existia: DNS → `net.connect` → TLS 1.3 → HTTP/1.1
→ IC, e a resposta verificada pelo programa antes de chegar a ele. O
código de produção do kernel, a política padrão, o gate, o `key.sign`, as
identidades e as permissões não mudaram uma linha. O que mudou é
configuração da imagem, um programa, a medida do caminho, casos da suíte
e a fumaça real, que é à mão e fora da CI.

### A configuração da imagem

- **A rede.** `/dados/icp/redes` ganhou a linha

  ```
  rede mainnet https://icp-api.io dns bls:308182301d…0baaae
  ```

  O endpoint é o dos *API boundary nodes*, na porta do HTTPS, pelo DNS.
  A chave é a da raiz da rede principal, em DER: a `IC_ROOT_KEY` do
  `ic-agent`, num arquivo só,
  [`web3/dados/rede_principal/raiz.hex`](../web3/dados/rede_principal/raiz.hex),
  o mesmo com que os testes do hospedeiro conferem as respostas gravadas.
  O Principal dela é o da sub-rede raiz,
  `tdb26-jop6k-aogll-7ltgs-eruif-6kk7m-qpktf-gdiqx-mxtrf-vb5e6-eqe`. A raiz
  **nunca se aprende da rede**: o programa não pede `/api/v2/status`, e a
  raiz que um endpoint anuncia não muda nada. A mutação M02, abaixo, é
  exatamente esse pedido, e a suíte a pega.
- **As âncoras públicas.** `/dados/tls/publicas.pem` tem as raízes ISRG
  Root X1 (RSA de 4096 bits) e X2 (P-384) da Let's Encrypt, de
  [`xtask/ancoras/`](../xtask/ancoras), conferidas pela impressão SHA-256
  ao montar o disco (`PUBLICAS`, em [`xtask/src/tls.rs`](../xtask/src/tls.rs)):
  um PEM trocado no repositório não entra na imagem. As recusas da fixação
  têm caso no hospedeiro, desde a CERT-B
  (`a_fixacao_recusa_o_que_nao_e_a_raiz_fixada`): a outra raiz com a
  impressão da X1, dois blocos num arquivo, uma chave no lugar do
  certificado, o certificado com os cabeçalhos do RFC 1421 — que o `pem`
  lê e escreveria de volta, e o leitor do programa recusaria —, o arquivo
  que falta e o que não tem bloco — cada uma recusa tudo, e a imagem nem
  é gerada. As três mutações da fixação — a
  impressão sem comparar, só o primeiro bloco, a etiqueta sem conferir —
  reprovam nele, e passam pelos outros testes do `xtask` que rodaram —
  394; os dois que ligam um socket Unix ficaram de fora, pelo diretório
  temporário da rodada, e não leem as âncoras. A quarta, a dos cabeçalhos
  sem conferir, da rodada 12, também reprova nele. São as âncoras do
  `livro`, do passo da rede principal do `icp` e do `gestor` sem
  `ancoras` no pedido. As da bancada continuam em `/dados/tls/bancada.pem`,
  e nenhuma conexão mistura as duas. Nada que o servidor mande vira âncora.
- **A política.** Nenhum destino da rede principal na política padrão. Um
  destino é um IPv4 concreto, `tcp:<ipv4>:443`, enumerado como todos: sem
  nome, sem faixa, sem uma política com o nome da rede. O teto do
  administrador não muda em execução, então a imagem que vai falar com a
  rede principal traz os endereços no teto — o `net.connect` e o
  `net.block` do `sistema` e do `administrador`, e o `net.block` do
  `seguranca`. Quem os dá a um papel de trabalho é o administrador, pelo
  `policy.write` com prova, gravado na auditoria: o mecanismo de sempre. A
  fumaça real faz exatamente isso (ver *A fumaça real*).

### O DNS só resolve

O nome `icp-api.io` vira endereço pelo DNS do programa — uma associação
`udp:<servidor>:53` que o gate decide como qualquer outra —, e o endereço é
um destino como os outros: fora da política, `DENY_RESOURCE` antes de
qualquer byte. Nenhuma resposta do DNS autoriza nada, e o kernel nem sabe
que houve um nome. Um DNS que mente leva, no máximo, a uma conexão que o
gate, o TLS ou a verificação recusam — negação de serviço, nunca uma
resposta aceita:

| o DNS diz | o que acontece | o desfecho |
|---|---|---|
| um endereço fora da política | o gate recusa o `net.connect`, e nada é enviado | `denied DENY_RESOURCE` |
| um endereço da política, de outro servidor | o gate deixa; a cadeia não sobe às âncoras públicas | `tls TLS_UNTRUSTED` |
| o endereço de antes, com a política sem ele | o gate recusa | `denied DENY_RESOURCE` |
| que o nome não existe | nenhuma conexão TCP | `dns DNS_NAME_NOT_FOUND` |
| nada (mudo), ou lixo | nenhuma conexão TCP | `dns DNS_UNAVAILABLE` |

O outro lado é o mesmo: um endpoint com HTTPS válido e resposta do IC
inválida é recusado pela verificação. As nove mentiras da bancada são
isso, todas por um TLS que fecha.

### O programa `livro` e a consulta medida

O [`livro`](../programas/src/bin/livro.rs) pergunta `icrc1_symbol` ao
livro-razão pela rede `mainnet`, com as âncoras públicas e o DNS do
emulador (`udp:10.0.2.3:53`, que repassa ao resolvedor do hospedeiro), e
sai com 85 quando o símbolo verificado é `ICP`. O manifesto tem
`net.connect`, `random.read`, `system.read`, `fs.read` e `audit.declare`,
nada além do que uma consulta pede. Ele diz cada parte numa linha:

```text
livro: rede mainnet https://icp-api.io:443 dns; raiz da sub-rede tdb26-…; 2 ancoras
livro: destino tcp:<ipv4>:443
livro: tls <a suíte>
livro: medida preparo … dns … tcp … tls … http … verificacao … total …
livro: prova sub-rede tdb26-… da raiz; certificado <s> s; assinaturas <a>/<n>; pedido <id>
livro: icrc1_symbol: verified; declarada <n>; hora <estado>; texto ICP
livro: o simbolo verificado e ICP
```

A medida é a de
[`programas::icp::consultar_medindo`](../programas/src/icp.rs) e
[`programas::http::conectar_medindo`](../programas/src/http.rs): o mesmo
caminho de `consultar` e `conectar`, com um `system.uptime` em cada
fronteira. As partes são o preparo (a hora e o nonce, a semente e o
relógio do TLS), o DNS, o TCP com a decisão do `net.connect`, o aperto, os
dois `POST` e a verificação, que é o resto. Cada `system.uptime` é uma
decisão do gate, como qualquer pedido, e só quem mede o pede: os outros
caminhos não mudaram, e as contas da suíte também não. A régua anda de 10
em 10 ms. A declaração vai antes do fecho, ancorada na conexão, com o
desfecho numa palavra, como sempre.

O `icp` da suíte ganhou o mesmo passo, `SIMBOLO`, pela rede `mainnet` da
imagem e com o DNS da bancada, que nunca chega à rede principal.

### Os casos

No hospedeiro (`cargo test -p web3`),
[`certificado/rede_principal.rs`](../web3/src/icp/certificado/rede_principal.rs)
confere quatro corpos de `read_state` que a **rede principal de verdade**
respondeu. Foram gravados pelo `ic-agent` 0.49.2 nos testes dele e estão em
[`web3/dados/rede_principal/`](../web3/dados/rede_principal), com a
procedência em `THIRD_PARTY.md`. Cada um é conferido pela raiz da rede
principal, na hora em que foi assinado, e contra o oráculo do
`ic-certificate-verification`. Nenhum byte deles veio pela rede desta
máquina: a prova de que são da rede principal é a verificação — a
assinatura BLS da raiz sobre a delegação, e a da sub-rede sobre a árvore.

Na suíte (`icp: a rede principal: o dns nao abre nada`), o `icp` pede o
símbolo pela rede `mainnet` com o DNS da bancada dizendo cada mentira da
tabela de cima. O caso confere:

- a família e o código de cada falha;
- a decisão do gate de cada `net.connect`, e que nada foi mandado ao
  destino recusado;
- nenhuma conexão TCP sem endereço;
- as âncoras públicas lidas uma vez pelo gate;
- a declaração ancorada de cada passo, e nenhuma palavra do IC fora das
  alegações.

Três casos de fora do IC mudaram com o disco, porque a imagem ficou
maior: o `livro` — uns 900 KB no x86 e 800 KB no ARM — e as âncoras
públicas levaram os dados além do quarto pedaço de 8 MiB, e o `mkfs` pôs
o quinto. Os dois casos do btrfs que contam os pedaços passaram a contar
oito itens e sete pedaços, e a listagem de `/dados/tls` tem agora as duas
âncoras.

O que foi pedido, e onde está:

| pedido | onde |
|---|---|
| **DNS**: resolução válida | `dns: o resolvedor pela bancada`, `http: o nome pelo dns e o destino pelo gate`; o endereço da política no caso da rede principal |
| DNS errado | o caso da rede principal: o endereço fora da política, e o de outro servidor |
| DNS indisponível | o caso da rede principal: o mudo e o que responde lixo (`DNS_UNAVAILABLE`), e o nome que não existe (`DNS_NAME_NOT_FOUND`) |
| endereço resolvido fora da política | o caso da rede principal (`DENY_RESOURCE`, nada enviado); `dns: a resposta nao da acesso` |
| **Gate**: destino permitido | o caso da rede principal: o `ALLOW` do destino da política |
| destino não permitido | o caso da rede principal; `icp: o alcance e a permissao sao do gate` |
| revogação antes da conexão | o caso da rede principal: a política sem o destino, o mesmo nome, `DENY_RESOURCE` — e, de volta, `ALLOW` |
| política removida durante a sessão | `icp: a revogacao no meio da consulta`, `tls: a politica que tira o destino derruba a sessao` |
| **TLS**: cadeia válida | as cadeias com a forma das públicas (ICP-4a): `misto.duke`, `p384.duke`, `rsa.duke`. A cadeia real é a da fumaça real |
| hostname correto | `o_nome_errado_nas_cadeias_novas_e_recusado`; `outro.duke` |
| expirado | `a_validade_nas_cadeias_novas`; `vencido.duke` |
| CA desconhecida | o caso da rede principal: o servidor da bancada pelas âncoras públicas (`TLS_UNTRUSTED`); `estranho.duke`, `intruso.duke` |
| assinatura inválida | `falso-p384.duke`, `falso-rsa.duke`; os testes do `tls` |
| cadeia inválida | `a_cadeia_quebrada_e_recusada`, `a_raiz_que_o_servidor_manda_nao_vira_ancora` |
| **ICP**: certificado válido | `a_rede_principal_verifica_pela_raiz_dela`, `a_leitura_da_sub_rede_traz_os_nos_dela` — a rede principal de verdade —; `icp: a consulta verificada pelo gate` |
| certificado inválido | `a_raiz_de_outra_rede_recusa_a_rede_principal`, `a_rede_principal_fora_da_hora_e_recusada`, `a_delegacao_aninhada_na_rede_principal_e_recusada`; a `raiz-errada`, a `velho` e a `aninhada` |
| assinatura inválida | `um_bit_trocado_na_rede_principal_e_recusado` (a assinatura da sub-rede e a da raiz sobre a delegação); a `bls-invalida` e a `assinatura-errada` |
| hash tree alterada | `um_bit_trocado_na_rede_principal_e_recusado` (o tempo e a chave de um nó, folhas da árvore), `as_faixas_podadas_e_a_forma_antiga_sao_recusadas`, `o_canister_de_outra_sub_rede_e_recusado` (o livro-razão contra as faixas de outra sub-rede) |
| resposta alterada | a `pedido-trocado` (o nonce trocado no caminho), a `assinatura-errada`, a `no-de-fora` |
| resposta incompleta ou malformada | a `sem-assinatura`; o Candid truncado, com sobra e sem a mágica; os testes de `consulta` e de `candid` |
| DNS falso → no máximo DoS | o caso da rede principal, inteiro |
| HTTPS válido + resposta ICP inválida → recusada | `icp: cada prova adulterada e recusada`: as nove mentiras, todas por um TLS que fecha |

### A fumaça real

`cargo xtask mainnet [--arch A] [--release]`
([`xtask/src/rede_principal.rs`](../xtask/src/rede_principal.rs)) roda à
mão, fora da CI. Precisa de uma máquina com a rede de verdade: DNS por
UDP e TCP na porta 443, sem proxy que reabra o TLS. O TLS do programa
recusaria a cadeia de um proxy, como deve.

O `livro` pergunta o nome ao DNS do emulador (`10.0.2.3`), que repassa a
pergunta ao primeiro `nameserver` IPv4 do `/etc/resolv.conf` do
hospedeiro, e conecta ao primeiro endereço da resposta; a política só tem
os que o pré-voo leu. Duas coisas aproximam as duas respostas, sem
garantir que sejam as mesmas (ver *O que fica de fora*):

- **A mesma pergunta.** O pré-voo faz, do hospedeiro, a pergunta que a
  máquina vai fazer — os mesmos bytes, de `protocolo::dns`, ao mesmo
  servidor —, além da do resolvedor do sistema, e a política leva as duas
  respostas. Elas não são iguais: na primeira fumaça num runner do GitHub,
  o resolvedor do sistema deu um nó, e a máquina, nas três rodadas e nos
  dois runners, sempre outro (ver *O resultado*).
- **A mesma hora.** A máquina é compilada antes do pré-voo. Compilada
  depois, a frio — num runner, são minutos —, a resposta que o pré-voo leu
  já teria saído do cache do resolvedor quando a máquina perguntasse.

Um endereço que o pré-voo não leu continua recusado pelo gate
(`DENY_RESOURCE`): falha fechada, com o destino recusado na auditoria do
relatório.

1. **O pré-voo, no hospedeiro.** Os IPv4 de `icp-api.io` vêm dos dois
   caminhos, ou de `--enderecos a,b`, e o relatório diz de onde veio cada
   um. O `openssl s_client` fecha o aperto com cada um **no perfil do
   programa**: só o TLS 1.3, as três suítes, o
   X25519 e o P-256, e as assinaturas do aperto. A cadeia é lida como
   dado: cada certificado com a chave e o algoritmo da assinatura, contra
   o perfil e as âncoras da imagem. Fora do perfil, a fumaça para com
   `TLS_PROFILE_GAP` e diz o que o servidor fecha sem ele; com uma raiz
   que não é âncora, para com `TLS_ANCHOR_GAP`. Nenhum dos dois amplia
   nada: são o relatório do que a regra das raízes manda decidir — a
   [R12-CERT-RAIZ](DECISOES.md#r12-cert-raiz-fechada): uma autoridade nova
   é [C]; a Root YE já foi aprovada (7/12/2026) e entra só quando a cadeia
   de hoje deixar de fechar. O pré-voo não verifica; quem verifica é o
   programa.
2. **A máquina.** O disco de testes — que leva também as âncoras e as
   redes da bancada, que a fumaça não usa; a imagem de produção leva só
   as públicas — com a política padrão e os IPv4 no teto, sobre o estado
   zerado e sem servidor de hora. A hora do programa é a do tempo lógico,
   que vem do RTC do emulador — o relógio do hospedeiro —, e o programa
   diz `hora rtc`.
3. **O gate antes do transporte.** O agente da porta 2, do papel
   `operador`, lança o `livro`: o nome resolve, e o `net.connect` é
   `DENY_RESOURCE`. Nenhum byte vai à rede principal. Depois o operador
   cria pelo gate a chave `chave:bancada`, grava no armazém o pedido
   `acao saldo` da rede `mainnet` e lança o `gestor`: recusado do mesmo
   jeito, com 95 e sem assinatura nenhuma.
4. **A política.** O `policy.write` da linha do operador com os IPv4, com
   a prova do administrador da imagem.
5. **A consulta.** O `livro` de novo: o caminho inteiro, e o símbolo
   `ICP`, verificado.
6. **A auditoria**, lida de fora:
   - as decisões do processo, todas `ALLOW`, só do DNS e dos IPv4;
   - a declaração `icp.query ryjl3-tyaaa-aaaaa-aaaba-cai/icrc1_symbol
     verified`, ancorada na conexão, com o destino real que o kernel viu;
   - nada do IC fora dela.
7. **O saldo do gestor.** O `gestor` de novo, com o mesmo pedido: as
   duas consultas assinadas — o `icrc1_balance_of` da chave nova no
   ledger de ICP e no de cycles —, cada uma com a leitura das faixas,
   verificadas pela raiz da rede principal. Na auditoria do processo,
   lida de fora: as duas assinaturas (`key.sign`), uma declaração
   ancorada em cada, nenhuma recusa, só o DNS e os IPv4, e nada do IC
   fora das alegações. Só leitura: a chave nasceu na máquina zerada e
   não tem fundos.
8. **A revogação.** A linha do operador volta ao que era, e o `livro` roda
   de novo: `DENY_RESOURCE`. O `gestor` também: 95, sem assinatura.
9. **O relatório**, em `target/mainnet/relatorio-<data>.md`: o endpoint, a
   data, os IPv4, o aperto e a cadeia, o destino, a suíte, a medida de
   cada parte, a prova, a resposta, a auditoria e o que o programa
   confere.

`--ensaio` pula o pré-voo e não espera a rede principal. Confere a
máquina, a política, o programa e a auditoria onde a rede não chega, e o
título do relatório diz que não é a fumaça real. O fluxo
[`rede-principal.yml`](../.github/workflows/rede-principal.yml) roda o
comando num runner do GitHub quando alguém o pede (`workflow_dispatch`),
com o relatório como artefato. Antes da fumaça, ele esvazia
`target/mainnet/`: o cache traz o `target/` de execuções anteriores, e o
artefato leva só o relatório da execução. O GitHub só oferece o botão
para um fluxo que já está no ramo padrão; enquanto ele não está, as
execuções de 23 de outubro de 2026 vieram de um gatilho `push`
temporário, só no ramo do ICP-4b, tirado depois. A CI não o roda, e não
depende da rede principal.

O estado da fumaça é dela, em `target/mainnet/`: o disco, montado de novo
a cada fumaça; a imagem do kernel do ARM; o TPM e o signatário, zerados no
começo e no fim; as variáveis da UEFI e os sockets da máquina. O kernel
dela se compila num diretório do cargo só dela, `kernel/target/fumaca`, e
nada vai para onde a suíte procura — nem a ESP do disco de testes, nem
`target/imagens/`, nem o ELF de `kernel/target`. Assim ela roda ao lado de
uma suíte da mesma árvore, das duas arquiteturas.

Até o ciclo de uso real não era assim. A fumaça zerava o disco de testes —
no começo e no fim, sem usá-lo —, e uma suíte do ARM rodando ao lado viu
blocos de arquivos pequenos do armazém voltarem zerados com a versão ainda
valendo. O rastro das escritas da suíte provou: cada um tinha uma escrita
só, do kernel, e veio de volta com o resumo de 4 KiB de zeros. Corrigido
isso, a primeira tentativa de rodar as duas juntas achou outra corrida: as
duas compilavam o kernel no mesmo `kernel/target`, com features diferentes,
e o cargo troca o ELF final na hora — a suíte pôs na ESP o kernel de
produção da fumaça. Daí o diretório próprio. Os comandos da bancada, por
sua vez, são um de cada vez: cada um trava `target/bancada.trava` antes de
compilar, e o segundo recusa dizendo o processo do primeiro; e nenhum
escreve no disco de testes com o emulador de outra execução sobre ele.

#### O resultado

**A execução que fecha o ICP-4b.** O fluxo `rede-principal.yml` rodou
`cargo xtask mainnet --release` num runner do GitHub, em 23 de outubro de
2026, às 03:03:56 UTC: o x86_64, o kernel de produção em release, o mesmo
QEMU e as mesmas ferramentas da CI (execução 39892893235 do Actions,
commit `aa71843`). Os destinos da política foram só os que o DNS do
hospedeiro deu ao pré-voo, nenhum acrescentado à mão. O relatório,
`target/mainnet/relatorio-2026-10-23T030356.md`, ficou como o artefato
`relatorio-mainnet-x86_64` da execução.

| o quê | o que se viu |
|---|---|
| endpoint | `https://icp-api.io:443`, a rede `mainnet` de `/dados/icp/redes`, pelo DNS |
| destinos na política | `38.96.31.203` e `209.34.235.18`: os mesmos pelos dois caminhos do hospedeiro |
| destino usado | `tcp:209.34.235.18:443`, a conexão 5, a decisão 120 do gate |
| a cadeia TLS | a folha `CN = ic0.app` (P-384, de 28/08 a 26/11/2026) ← a YE2 da Let's Encrypt (P-384) ← a ISRG Root YE, com a assinatura cruzada da X2 ← a X2, com a da X1. Conferida pelo programa contra as âncoras da imagem — fecha na X2 —, com o nome e a validade pela hora dele: o aperto fechou, `TLS13_AES_128_GCM_SHA256`. Nenhum `TLS_UNTRUSTED`, `TLS_PROFILE_GAP` ou `TLS_ANCHOR_GAP` |
| o certificado do IC | o `read_state` de `["subnet"]`, **da raiz**, sem delegação: a assinatura BLS pela chave da raiz de `/dados/icp/redes`; o tempo, 1 792 724 786 s, dentro dos cinco minutos da hora do programa; o livro-razão nas faixas da sub-rede raiz, `tdb26-…` |
| o hash tree | a assinatura BLS é conferida sobre a raiz recalculada da árvore do certificado (`ic-state-root` e o hash dela); o tempo, as faixas e as chaves dos nós saem dessa árvore |
| a assinatura do nó | uma, de 40 nós da sub-rede: Ed25519, pela chave do nó no certificado, sobre a resposta deste pedido (`466f873312c…`, com o nonce do `random.read`) |
| o Candid | a resposta, com tetos: um valor só, um texto, `ICP` |
| o resultado | `icrc1_symbol: verified; … texto ICP` e "o simbolo verificado e ICP"; o `livro` saiu com 85 |
| o gate | antes da política, `DENY_RESOURCE` (`209.34.235.18`); depois da revogação, `DENY_RESOURCE` (`38.96.31.203`); nenhum byte para fora nas duas |
| a auditoria | 52 registros do processo, nenhuma recusa; só o DNS (`udp:10.0.2.3:53`) e o destino da política; a declaração `icp.query ryjl3-tyaaa-aaaaa-aaaba-cai/icrc1_symbol verified`, ancorada na conexão 5, `tcp:209.34.235.18:443`, decisão 120; nada do IC fora dela |

Cada verificação é uma etapa de `web3::icp::agente::consultar` — o
certificado (`certificado::verificar`), a árvore
(`Certificado::assinado_por`), os nós (`consulta::verificar`) — ou do
`livro` (`candid::decodificar`): o `verified` só sai se todas passarem, e o
símbolo só é dito depois.

**As execuções antes dela**, que não fecham o ICP-4b. Os relatórios estão
nos artefatos de cada uma:

| execução | máquina | a política | o DNS da máquina | o desfecho |
|---|---|---|---|---|
| 39886513968 | x86 e ARM | `23.142.184.129`, do resolvedor do sistema | `63.251.162.11` | `DENY_RESOURCE`, nas duas |
| 39889242601 | x86 | `23.142.184.129`, pelos dois caminhos | `63.251.162.11` | `DENY_RESOURCE` |
| 39889242601 | ARM | `23.142.184.129`, pelos dois caminhos | `23.142.184.129` | verificado, `ICP` |
| 39891593000 | ARM | `23.142.184.129` e `63.251.162.11`, por `--enderecos` | `209.34.235.18` | `DENY_RESOURCE` |
| 39891593000 | x86 | os mesmos, por `--enderecos` | `63.251.162.11` | verificado, `ICP` — fora do critério: a política teve nós acrescentados à mão |

Em todas, o pré-voo fechou, com a mesma cadeia, dentro do perfil. Depois
da primeira, o `xtask` passou a compilar a máquina antes do pré-voo e a
fazer, no pré-voo, a pergunta da máquina; na execução que fecha, os dois
caminhos deram os mesmos dois nós, e o resultado não depende disso.

**O gestor na rede principal.** O passo do gestor (itens 3, 7 e 8) entrou
na fumaça com o ciclo de uso real e rodou pelo fluxo em 25 de outubro de
2026, com o kernel de produção em release — no x86 e, depois que a fumaça
passou a ter estado e kernel próprios, também no ARM:

| execução | commit | o desfecho |
|---|---|---|
| 40212402682 | `c6491a2` | não fechou. O `livro` e os dois saldos verificaram, e o gate recusou os dois programas antes da política e depois da revogação; a auditoria do saldo contou duas recusas — os `fs.mkdir` dos diretórios do registro, que já existiam: o gestor os pedia a cada execução, e cada um virava uma recusa na auditoria, que o tecido lê. O gestor passou a consultar antes de criar, e o caso do ciclo de vida da suíte, a conferir que uma execução que anda não deixa recusa |
| 40213186798 | `ee7ec6e` | **fechou** |
| 40222917485 | `cc2f3a7` | **fechou**, no x86, com o estado em `target/mainnet/` e o kernel compilado em `kernel/target/fumaca`: o `livro` por `23.142.184.129`, saiu com 85 em 1 665 ms; o saldo, 90 em 2 689 ms, com 95 registros do processo e nenhuma recusa |
| 40222919118 | `cc2f3a7` | **fechou**, no ARM — o primeiro gestor do ARM na rede principal: o `livro` por `38.96.31.203`, saiu com 85 em 965 ms; o saldo, 90 em 1 885 ms, com 88 registros do processo e nenhuma recusa |

A que fecha, com o relatório `relatorio-2026-10-25T165018.md` no artefato
`relatorio-mainnet-x86_64`:

| o quê | o que se viu |
|---|---|
| destinos na política | `38.96.31.203` e `209.34.235.18`, os mesmos pelos dois caminhos do hospedeiro |
| o `livro` | `tcp:38.96.31.203:443`; o aperto fechou em `TLS13_CHACHA20_POLY1305_SHA256` — a preferência dos programas desde o ciclo de uso real —; o `read_state` da raiz, com a assinatura de um nó de 40; `ICP`, verificado; saiu com 85 em 1 464 ms |
| a chave | `chave:bancada`, criada pelo operador pelo gate na máquina zerada, impressão `4a644d7dc65d4971` |
| o `gestor`, antes da política | 95 em 734 ms: `saldo icp: failed_connect denied DENY_RESOURCE`, `desfecho failed_query`; nenhuma assinatura |
| o `gestor`, com os destinos | 90 em 3 084 ms: o `icrc1_balance_of` no ledger de ICP (`ryjl3-…`) e no de cycles (`um5iw-…`), cada um com a leitura das faixas e a consulta, assinadas pela chave nova e verificadas pela raiz; `saldo icp 0`, `saldo ciclos 0`, `desfecho verified`; a resposta e o registro no armazém |
| o `gestor`, revogados os destinos | 95 em 750 ms; nenhuma assinatura |
| a auditoria do saldo | 88 registros do processo, nenhuma recusa; só o DNS e os dois IPv4; duas assinaturas, e uma declaração `icp.query …/icrc1_balance_of verified` ancorada em cada (`key.sign` 258 → decisão 268; 297 → 306); nada do IC fora delas |
| a auditoria do `livro` | 45 registros, nenhuma recusa; a declaração ancorada no destino real; nada do IC fora dela |

Na rede principal, nada além disso: nenhuma chamada de atualização,
nenhum canister, nenhum valor. Criar e instalar lá pede uma chave com
cycles — um pagamento de verdade, que não volta atrás —, e fica fora da
CI e deste ciclo (ver *O que não existe ainda*).

### As medidas

Na suíte (o kernel de teste, o x86 em depuração, a bancada), o passo da
rede principal mede as partes da conexão que chegam a acontecer:

| o DNS disse | DNS | TCP | TLS | o desfecho |
|---|---|---|---|---|
| um endereço fora da política | 50 ms | 10 ms, a recusa do gate | — | `denied DENY_RESOURCE` |
| um endereço da política, de outro servidor | 30 a 40 ms | 20 a 40 ms | 90 a 110 ms, até a recusa | `tls TLS_UNTRUSTED` |
| que o nome não existe | 30 ms | — | — | `dns DNS_NAME_NOT_FOUND` |
| nada | 3030 ms, o prazo do DNS | — | — | `dns DNS_UNAVAILABLE` |
| lixo | 30 ms | — | — | `dns DNS_UNAVAILABLE` |

O caminho verificado inteiro, com os dois `POST` e a verificação, é o das
medidas do ICP-1 (README, *As medidas do IC*): na bancada, uma consulta
leva uns 260 ms com o kernel de release e 430 ms com o de depuração, no
x86. Na rede principal, as partes da consulta verificada, medidas pelo
próprio `livro` no emulador sem aceleração do runner, foram:

| execução | máquina | preparo | DNS | TCP | TLS | HTTP | verificação | total | do lançamento à saída |
|---|---|---|---|---|---|---|---|---|---|
| a que fecha | x86 | 0 ms | 0 ms | 70 ms | 160 ms | 510 ms | 80 ms | 840 ms | 1 468 ms |
| 39889242601 | ARM | 10 ms | 0 ms | 50 ms | 120 ms | 630 ms | 60 ms | 870 ms | 1 182 ms |
| 39891593000, fora do critério | x86 | 0 ms | 10 ms | 50 ms | 100 ms | 640 ms | 60 ms | 860 ms | 1 294 ms |
| 40213186798, com o ChaCha20 | x86 | 10 ms | 0 ms | 20 ms | 120 ms | 370 ms | 80 ms | 600 ms | 1 464 ms |
| 40222917485, com o ChaCha20 | x86 | 0 ms | 0 ms | 60 ms | 130 ms | 710 ms | 80 ms | 990 ms | 1 665 ms |
| 40222919118, com o ChaCha20 | ARM | 10 ms | 0 ms | 20 ms | 90 ms | 330 ms | 70 ms | 520 ms | 965 ms |

O HTTP — os dois `POST`, o `read_state` e o `query`, até a rede principal
e de volta — é a maior parte. O DNS da consulta veio do cache do
resolvedor: na rodada antes da política, a mesma pergunta levou de 40 a
60 ms. O saldo do `gestor`, na execução 40213186798 — as duas consultas
assinadas, cada uma com a leitura das faixas, e o pedido, a resposta e o
registro no armazém —, levou 3 084 ms do lançamento à saída; nas de
`cc2f3a7`, 2 689 ms no x86 e 1 885 ms no ARM.

O que dá para medir sem a rede é a verificação dos certificados de
verdade, no hospedeiro, nativa (`cargo test -p web3 --release -- --ignored
--nocapture medida`, 50 voltas):

| certificado | bytes | mediana | de / a |
|---|---|---|---|
| a leitura da sub-rede do `224od` — delegado: duas assinaturas BLS, 47 chaves de sub-rede e 13 nós | 13 055 | 5,8 ms | 5,6 a 9,7 ms |
| o `/time` do `ivg37` — delegado: duas assinaturas BLS | 1 181 | 5,2 ms | 5,2 a 10,4 ms |

Quase tudo é o emparelhamento das duas assinaturas BLS; o tamanho da
árvore quase não pesa. O certificado do livro-razão é assinado direto pela
raiz, com uma assinatura BLS só. No emulador, o mesmo código anda umas
vinte vezes mais devagar (ICP-1).

### As mutações

Uma de cada vez, com o que a pega:

- os testes do hospedeiro do pacote mutado (`cargo test -p web3` ou `-p
  tls`);
- a suíte do x86 só com os casos `icp:`, `dns:`, `tls:` e `http:` — 37
  casos, que passam todos sem mutação (o controle).

As dezessete pedidas, em dezenove formas: todas reprovadas, nenhuma equivalente.

| | mutação | onde | no hospedeiro | na suíte |
|---|---|---|---|---|
| M01 | **qualquer root key**: a delegação não é conferida contra a raiz do arquivo | `web3`, `certificado.rs` | `a_raiz_de_outra_rede_recusa_a_rede_principal` e `um_bit_trocado_na_rede_principal_e_recusado` — a rede principal de verdade —, `outra_raiz_e_recusada`, `os_modos_adversarios` | a `raiz-errada` verificou |
| M02 | **a root key da própria rede**: o programa pede `/api/v2/status` e usa a raiz que a rede anuncia | `programas/src/icp.rs` e o `icp` | — o `web3` não pede nada à rede: a raiz é sempre um parâmetro | a `raiz-errada` verificou: a PocketIC anuncia a raiz dela, e o programa acreditou |
| M03 | **ignorar o hostname**: o TLS engole `NotValidForName` | `tls`, `sessao.rs` | `o_nome_errado_e_recusado`, `o_nome_errado_nas_cadeias_novas_e_recusado` | `outro.duke` aceito; a página de `outro.duke` deu 200 |
| M04 | **ignorar a validade**: o TLS engole `Expired` | `tls`, `sessao.rs` | `a_validade_nas_cadeias_novas`, `o_vencido_e_o_que_ainda_nao_vale_sao_recusados`, `o_relogio_de_quem_conecta_decide_a_validade` | `vencido.duke` aceito, e a validade pela hora autenticada |
| M05 | **ignorar a assinatura do TLS**: P-256, P-384 e RSA (PKCS#1 v1.5 e PSS) sempre conferem | `tls`, `assinatura.rs` | oito, entre eles `o_certificate_verify_de_outra_chave_e_recusado` e `a_assinatura_que_nao_confere_nas_cadeias_novas_e_recusada` | `falso-p384.duke` aceito |
| M06 | **ignorar o certificado do IC**: a consulta não confere o `read_state` | `web3`, `agente.rs` | `os_modos_adversarios`, `a_hora_errada_de_quem_verifica` | a `raiz-errada` verificou |
| M07 | **ignorar a assinatura do IC**: a resposta não é conferida pela chave do nó | `web3`, `consulta.rs` | `a_assinatura_presa_ao_pedido_e_a_resposta`, `o_reply_inteiro_entra_no_que_se_assina`, `a_assinatura_de_um_no_de_fora`, `os_modos_adversarios` | a `assinatura-errada` verificou |
| M08 | **aceitar a hash tree alterada**: o valor de uma folha fica fora da raiz da árvore | `web3`, `arvore.rs` | 42, entre eles `o_exemplo_da_especificacao` e `a_rede_principal_verifica_pela_raiz_dela`: nenhum certificado de verdade fecha | quinze casos `icp:`: nenhuma consulta verifica |
| M09 | **aceitar a resposta não certificada**: sem assinatura de nó, aceita | `web3`, `consulta.rs` | `sem_assinatura_ou_com_assinaturas_demais`, `os_modos_adversarios` | a `sem-assinatura` verificou, com 0 de 13 assinaturas |
| M10 | **o erro do IC vira sucesso**: o desfecho diz `verified` | `programas/src/icp.rs` | — | a `raiz-errada` declarada `verified`, com a delegação que não confere no detalhe |
| M11 | **contornar o `net.connect`**: a conexão abre sem decisão do gate e sem registro | o kernel, `autorizacao.rs` | — | catorze casos: o endereço fora da política conectou, e as conexões não foram gravadas — entre eles o da rede principal |
| M12 | **contornar o gate**: a decisão da política é sempre `ALLOW` | o kernel, `autorizacao.rs` | — | quinze casos: sem o gateway no alcance o `icp` conectou, o `random.read` sem permissão saiu, e o nome da rede principal abriu mais do que devia |
| M13 | **entregar antes da verificação**: a resposta sai mesmo com a prova recusada | `web3`, `agente.rs` | `os_modos_adversarios`, `a_hora_errada_de_quem_verifica` | a `raiz-errada` entregou o texto `ola`, com uma prova vazia (`0/0`) |
| M14 | **aceitar destino fora da política**: o gate deixa o `net.connect` fora do alcance (gravado como `ALLOW`) | o kernel, `autorizacao.rs` | — | onze casos, entre eles o da rede principal: o endereço que o DNS forjou conectou |
| M15 | **DNS como autorização**: o endereço que uma resposta do DNS trouxe vira destino deixado | o kernel: `commands.rs` guarda os endereços das respostas de `:53`, e `autorizacao.rs` os deixa | — | sete casos: no da rede principal, o endereço forjado conectou e esperou 15 s até `NETWORK_TIMEOUT`, em vez de `DENY_RESOURCE` antes de qualquer byte; e em `dns: a resposta nao da acesso`, o nome religado abriu um destino fora do alcance |
| M16 | **remover a auditoria obrigatória**, em duas formas: (a) o programa não declara a consulta; (b) o gate deixa as decisões de rede sem gravá-las | (a) `programas/src/icp.rs`; (b) o kernel, `autorizacao.rs` | — | (a) oito casos `icp:`: a declaração não está no anel, inclusive no da rede principal; (b) dezoito casos: as conexões, o DNS e o corte do firewall sem a decisão na auditoria |
| M17 | **aceitar a resposta de outro endpoint**, em duas formas: (a) a de outra sub-rede — as faixas do canister não são conferidas; (b) a de um nó de fora da sub-rede, cuja assinatura é pulada | `web3`: (a) `certificado.rs`; (b) `consulta.rs` | (a) `o_canister_de_outra_sub_rede_e_recusado` — a rede principal de verdade —, `as_faixas_da_delegacao`, `a_delegacao_sem_faixas_ou_so_na_forma_antiga`, `o_certificado_da_raiz_vale_com_as_faixas_da_raiz`; (b) `a_assinatura_de_um_no_de_fora` | (a) a `faixa-errada` passou das faixas e só caiu na conferência seguinte — os nós não são da sub-rede do certificado —, com o motivo errado; (b) a `no-de-fora` verificou |

**A M08 não tem forma silenciosa.** Para aceitar uma árvore alterada, a
raiz que o programa calcula teria de deixar de depender de uma parte da
árvore, e a assinatura da sub-rede é sobre a raiz que o IC calculou com
tudo. Uma árvore que esquece um valor perde a assinatura de todos os
certificados de verdade, e não só a dos alterados. É por isso que ela cai
pelos testes que verificam, e não pelos que adulteram: o
`um_bit_trocado_na_rede_principal_e_recusado` recusa o tempo e a chave do
nó alterados com ela também, porque já recusava o certificado inteiro.

### O que fica de fora

- **Os nós giram.** `icp-api.io` é servido por *API boundary nodes*, e o
  DNS deu quatro diferentes em pouco mais de uma hora: `23.142.184.129`,
  `63.251.162.11`, `209.34.235.18` e `38.96.31.203`. Os IPv4 que a fumaça
  põe na política são os que o DNS do hospedeiro dá ao pré-voo; quando a
  máquina recebe outro, o gate recusa (`DENY_RESOURCE`), e aconteceu em
  quatro das sete máquinas das execuções de 23 de outubro. A fumaça real,
  então, nem sempre fecha; quando não fecha, falha fechada, sem um byte
  para fora, e a auditoria do relatório diz o destino recusado. Escrever o
  nó novo é do administrador, pelo `policy.write`, dentro do teto da
  imagem. Descobrir os nós pela árvore de estado (`api_boundary_nodes`),
  com a ferramenta achando e o administrador escrevendo na política, é
  [B] e entra no roteiro quando houver um consumidor; só pôr na política
  uma fonte nova de destino seria uma decisão nova (ver a R12-IC-NOS em
  [`DECISOES.md`](DECISOES.md#r12-ic-nos)).
- **As âncoras são duas.** Só as raízes da Let's Encrypt; a cadeia real de
  `icp-api.io` sobe à X2 (YE2 ← Root YE, cruzada pela X2). Se `icp-api.io`
  mudar de autoridade, o TLS recusa (`TLS_UNTRUSTED`) e o pré-voo diz
  `TLS_ANCHOR_GAP`: falha fechada. Outra âncora é outra configuração da
  imagem, pela regra das raízes
  ([R12-CERT-RAIZ](DECISOES.md#r12-cert-raiz-fechada)); a Root YE está
  aprovada, só para quando a cadeia de hoje deixar de fechar
  ([as decididas em 7/12/2026](DECISOES.md#r12-cert-a-root-ye-e-a-revoga)).
- **Só IPv4 e HTTP/1.1.** O Duke conecta IPv4; o HTTP/3 está fora, de
  propósito.
- **A hora sem fontes públicas.** O registro de hora da imagem só tem as
  fontes da bancada. Sem elas, o programa confere a validade do TLS e o
  tempo do certificado do IC (a janela de cinco minutos) pelo tempo
  lógico, que vem do RTC, e diz `hora rtc`.
- **Uma consulta anônima.** Nada de chamada de atualização, consulta
  autenticada, *replicated query*, *Management Canister*, ledger ou
  *cycles* na rede principal.
- **O tamanho.** O `icp` (940 920 bytes no x86) e o `livro` (899 512)
  ficam a uns 10% do teto de leitura do kernel, 1 MiB. Mais código de TLS
  ou do IC num deles pede outra rodada de redução, como a do ICP-4a.

## A consulta assinada e a replicada (ICP-4c)

O ICP-4c dá à consulta o que o ICP-3 deu à chamada: uma identidade do
Duke — uma pessoa, um agente — consulta um canister **com a própria
chave**, e consulta com a resposta **provada pelo consenso**. Nos dois
casos, a resposta é verificada antes de chegar ao programa. É tudo
programa e bancada: o kernel, a política, o gate, o `key.sign`, as
identidades, as permissões e o TLS não mudaram uma linha, e nenhuma
decisão de arquitetura é nova — a consulta assinada usa a chave, o
domínio e a decisão por assinatura do ICP-3, e a verificação do ICP-1.

```
pessoa / agente ─► identidade do Duke ─► sessão ─► processo ─► manifesto + papel
  ─► gate ─► chave:<nome> ─► reconfirmação ─► auditoria (e journal) ─► assinatura
  ─► programa icp ─► Principal do IC ─► consulta assinada ─► assinaturas dos nós
  ─► audit.declare (ancorada na decisão) ─► NSF
```

### A consulta assinada

O pedido é o da consulta do ICP-1 com o remetente da chave, e vai como a
chamada do ICP-3 vai:

1. **as faixas**, pelo anônimo: o `read_state` de `["subnet"]`, o
   certificado conferido até a raiz do arquivo. O caminho é público, e a
   chave assina uma vez só por consulta;
2. **a consulta**, assinada: o remetente é o Principal auto-autenticado
   da pública que o `key.read` deu; o id do pedido — que leva o remetente
   e o nonce do `random.read` — vai ao `key.sign`, no domínio
   `ic-request`, por uma decisão do gate; o envelope leva a pública em DER
   e a assinatura;
3. **a resposta**, conferida como a do anônimo: as assinaturas dos nós da
   sub-rede, pelas chaves deles no certificado, sobre a resposta **deste
   pedido**. O id leva o remetente: a resposta de outra consulta — do
   anônimo, ou de outra chave, na mesma hora e com o mesmo nonce — não
   confere.

No `web3`, é `agente::consultar_assinada`, ao lado da `consultar`, que
não mudou; o pedido dela é `Consulta::id_assinada` e
`Consulta::envelope_assinado`, com a regra da chamada: um remetente que
não é o Principal da chave não tem id assinado nem envelope, e nada se
assina por ele. No programa, `programas::icp::consultar_assinada`, com a
`ChaveDoKernel` do ICP-3.

**Sem a chave, nada vai do anônimo no lugar.** A chave que não se lê
para tudo antes da conexão (`failed_key`); a assinatura recusada — pelo
gate, ou pelo kernel depois dele — para a consulta antes de ela sair
(`failed_signature`): as faixas, do anônimo, já foram, e a consulta não
vai, nem sem assinatura.

### A consulta replicada

É o método de consulta pelo caminho da chamada: `POST
/api/v4/canister/<id>/call`. O IC a executa no consenso, e a resposta vem
no certificado, como a de uma chamada — `atualizacao::chamar`, do ICP-3,
sem mudança. Do anônimo ou assinada, ela é, para o protocolo, uma
chamada, e é declarada como uma: `icp.update`. Custa *cycles* ao canister
na rede de verdade; na bancada, não.

### O desfecho e a declaração

A consulta assinada tem os desfechos da consulta ([O desfecho, numa
palavra](#o-desfecho-numa-palavra)), e mais dois:
`programas::icp::desfecho_da_consulta_assinada`.

| desfecho | o que quer dizer |
|---|---|
| `failed_key` | a chave não se leu — não há, ou o gate recusou o `key.read`; nada conectou |
| `failed_signature` | a chave não assinou — o gate recusou o `key.sign`, ou o kernel, depois dele; a consulta não saiu |

A declaração é a da consulta — `icp.query <canister>/<método>
<desfecho>` —, ancorada na **decisão da assinatura** dela, como a da
chamada (`programas::icp::declarar_consulta`); a que não chegou a ser
assinada vai ancorada na conexão, e a que nem conectou, sem âncora. O NSF
lê a âncora da decisão como lê a da chamada: a explicação de uma
verificação declarada que falhou diz a decisão e o método.

### A bancada

O canister ganhou a consulta `quem_consulta`: o corpo do `quem`,
exportado como consulta — responde o Principal de quem consultou.
Chamada pelo `/call`, é a replicada. O programa `icp` ganhou dois passos:
`quem_consulta` (13), do anônimo ou assinada pela chave do `c`, e
`replicada` (14), a mesma pelo caminho da chamada; os dois também no
canister da sub-rede raiz, com `c` de 10 em diante.

### Os casos

No hospedeiro (`cargo test -p web3`):

- o id e o envelope da consulta assinada pelo `ic-transport-types`, e a
  assinatura pelo `ic-ed25519`, em trezentos pedidos sorteados;
- o remetente é o da chave: outra chave, ou o anônimo, não tem id
  assinado; sem assinatura, a consulta continua só do anônimo; três
  remetentes, três pedidos;
- o IC de mentira do agente confere a assinatura como o IC — a de outro id
  ouve 403 — e diz quem pediu; os modos adversários da consulta anônima
  valem os mesmos na assinada, e a chave só assina depois do certificado
  conferido; a resposta gravada de outro remetente não confere; a
  assinatura recusada não manda nada; o nonce longo não se assina.

Na suíte (`icp:`), o programa lançado por uma pessoa operadora:

- **a consulta assinada e verificada**: o Principal da chave, dois
  pedidos — as faixas e a consulta —, uma assinatura do kernel, e a
  declaração ancorada nela; a do anônimo responde o anônimo, sem
  assinatura, ancorada na conexão; e no canister da sub-rede raiz, pela
  raiz, sem delegação;
- **a consulta replicada e certificada**: pelo `/call`, sem `query`,
  certificada, do anônimo e assinada, na sub-rede de aplicação e na raiz,
  declarada como chamada; a prova adulterada dela — o certificado com a
  assinatura trocada, a resposta sem o certificado — recusada como a da
  chamada; e o mesmo Principal pela consulta assinada, pela replicada e
  pela chamada `quem`, e outro pela outra chave;
- **sem `key.sign` a consulta não se assina**: sem a chave e sem
  `key.read`, nada conecta; com `key.read` e sem `key.sign`, e com
  `key.sign` só sobre a outra chave, o gate recusa a assinatura e a
  consulta não sai — nenhum `query`, de ninguém —; a outra chave assina;
- **a consulta assinada adulterada e recusada**, em cada modo da bancada —
  o certificado das faixas (nada se assina), a resposta (assinada uma
  vez, e recusada), e o pedido trocado no caminho, que desfaz a assinatura
  de quem pede: o IC responde `400`, e nada é entregue —; cada uma
  declarada com a âncora certa, e observada pelo NSF com a decisão;
- **duas consultas assinadas ao mesmo tempo**, com a mesma chave, por dois
  processos: nenhuma espera a outra, o mesmo Principal, e duas assinaturas
  de dois pedidos, cada declaração na sua decisão;
- **a chave anulada no meio da consulta**: a assinatura pedida depois da
  anulação é recusada pelo kernel, e a consulta não sai; e a pessoa
  revogada no meio de outra: nada se assina depois, e as chaves dela
  ficam anuladas.

### O tamanho e as medidas

O `icp` cresceu 4 136 bytes no x86 e 8 192 no ARM: de 940 920 para
945 056 — 90,1% do teto de leitura do kernel, 1 MiB — e de 832 016 para
840 208. O `livro` do ICP-4b ficou com o mesmo tamanho nos dois — 899 512
e 799 248 —, mas não com os mesmos bytes: o `Display` do `Falha`, que ele
usa para dizer uma falha, ganhou o caso da assinatura, e o código depois
dele mudou de lugar. O fonte do caminho dele não mudou, e o build é
reprodutível — o mesmo commit dá o mesmo binário.

Na suíte (o kernel de teste em depuração, o x86, a bancada), do pedido das
faixas ao desfecho dito — sem a leitura da chave, a hora, o nonce e a
conexão, que vêm antes —, em três rodadas:

| passo | amostras | de / a | mediana |
|---|---|---|---|
| a consulta do anônimo (`ola`, `quem_consulta`) | 12 | 590 a 940 ms | 655 ms |
| a consulta assinada | 12 | 610 a 990 ms | 750 ms |
| a assinatura recusada, sem a consulta | 4 | 340 a 500 ms | 385 ms |
| a replicada do anônimo | 3 | 830 a 1000 ms | 910 ms |
| a replicada assinada | 3 | 1020 a 1090 ms | 1060 ms |
| a chamada `quem` assinada (ICP-3) | 17 | 830 a 1190 ms | 1030 ms |

A assinatura soma à consulta o `key.sign` — de 10 a 30 ms na imagem de
produção (ICP-3) — e o resto é da régua de 10 ms e da rodada. A replicada
custa o que custa a chamada: passa pelo consenso.

### As mutações

Uma de cada vez, numa *worktree* à parte, com o que a pega: os testes do
hospedeiro (`cargo test -p web3`), quando a mutação é do `web3`, e a suíte
do x86 só com os casos `icp:` — 23 casos, que passam todos sem mutação
(o controle). As oito pedidas na inspeção, em doze formas: todas
reprovadas.

| | mutação | onde | no hospedeiro | na suíte |
|---|---|---|---|---|
| M01 | **o envelope sem conferir o remetente**: qualquer Principal assina pela chave | `pedido.rs` | `o_remetente_da_consulta_assinada_e_o_da_chave` | — o agente sempre usa o Principal da chave |
| M02 | **o id sem o remetente**: o que se assina é o id da consulta do anônimo | `pedido.rs` | sete, entre eles `a_consulta_assinada_tem_o_id_e_o_envelope_do_oraculo` e `a_consulta_assinada_verificada_ponta_a_ponta` — o IC de mentira ouve a assinatura de outro id, e responde 403 | cinco casos: a PocketIC recusa a assinatura (`400`) |
| M03 | **a resposta assinada sem conferir os nós** | `agente.rs` | `os_modos_adversarios_na_assinada`, `a_resposta_de_outro_remetente_nao_confere` | a consulta assinada adulterada verificou |
| M04 | **a resposta entregue apesar da verificação**: a falha dela não para nada | `agente.rs` | os mesmos | idem |
| M05 | **a chave recusada caindo para o anônimo**, em duas formas: (a) a assinatura recusada manda a consulta do anônimo; (b) a chave que não se lê também | (a) `agente.rs`; (b) o `icp` | (a) `a_assinatura_recusada_nao_manda_a_consulta`; (b) — | (a) sem `key.sign` e com a chave anulada, a consulta saiu e verificou; (b) sem a chave, a consulta saiu |
| M06 | **a declaração sem a âncora da decisão**: sempre a conexão | o `icp` | — | três casos: a declaração da consulta assinada sem a decisão da assinatura |
| M07 | **a replicada sem o certificado**, em duas formas: (a) o passo vai pela consulta; (b) o certificado da chamada não é conferido | (a) o `icp`; (b) `atualizacao.rs` | (a) —; (b) `o_certificado_de_outra_sub_rede` | (a) a replicada sem `call` e sem leituras; (b) a replicada adulterada verificou, e a chamada adulterada do ICP-3 também |
| M08 | **o `key.sign` sem o gate dele**: a permissão de ler basta | o kernel, `commands.rs` | — | sem `key.sign`, e com ela fora do alcance, a consulta foi assinada. Só o caso novo a pega entre os `icp:`: o do ICP-3 tira `key.read` e `key.sign` juntos |
| M09 | **as faixas assinadas**: duas assinaturas por consulta | `agente.rs` | oito: o IC de mentira não aceita as faixas assinadas | cinco casos: duas assinaturas por consulta, e uma antes das faixas |
| M10 | **a consulta assinada sem nonce** | `agente.rs` | seis: o IC de mentira exige o nonce em toda consulta | — passa: a PocketIC aceita a consulta sem nonce, como a rede de verdade, e nenhum caso lê o pedido por dentro |

A M10 é a única que a suíte não vê. O nonce prende a assinatura dos nós a
um pedido só — sem ele, duas consultas iguais no mesmo segundo seriam o
mesmo id —, e quem o confere são os testes do hospedeiro: o IC de mentira
recusa a consulta sem ele, e o id é conferido contra o do
`ic-transport-types` com o nonce.

## O valor na bancada: o ICRC-1 e o CMC (ICP-4d)

O ICP-4d move valor no IC com a chave de uma identidade do Duke — uma
pessoa, um agente —, na bancada: o saldo de uma conta, a transferência de
ICP pelo ICRC-1, a repetição que não executa duas vezes, e ICP convertido
em cycles pelo CMC. Cada resposta é verificada antes de chegar ao
programa. É tudo `web3`, programa e bancada: o kernel, a política, o gate,
o `key.sign`, o domínio `ic-request`, as identidades, as permissões, o TLS
e o DNS não mudaram uma linha, e nenhuma decisão de arquitetura é nova —
a transferência é uma chamada do ICP-3, o saldo é uma consulta do ICP-1,
e o kernel não sabe o que assina.

```
pessoa / agente ─► identidade do Duke ─► sessão ─► processo ─► manifesto + papel
  ─► gate ─► chave:<nome> ─► reconfirmação ─► auditoria (e journal) ─► assinatura
  ─► programa carteira ─► Principal do IC ─► icrc1_transfer ─► certificado verificado
  ─► o bloco, ou a recusa do ledger ─► audit.declare (ancorada na decisão) ─► NSF
```

### O valor não é recurso do Duke

O kernel não distingue uma transferência de uma consulta, e não deve: a
permissão `key.sign` sobre `chave:<nome>` já cobria, desde o ICP-3,
qualquer pedido do IC que um programa monte — uma transferência inclusive.
O ICP-4d não amplia a autoridade de ninguém. O controle do valor é por
separação, como o roteiro decidiu:

- **as chaves**: a política diz que chaves cada papel usa
  (`recurso <papel> key.sign chave:<nome>`); uma chave com fundos é uma
  chave com finalidade;
- **os programas**: o manifesto diz que ações cada programa exerce; o
  código de fora da imagem só roda com o selo de um editor confiado;
- **os papéis**: quem tem a chave.

Um limite de valor ou de destino no Duke obrigaria o kernel a interpretar o
IC, e não existe. A auditoria guarda a decisão de cada assinatura — a
chave, o domínio e o resumo, que é o id do pedido — e a alegação do
programa; o valor e o destino estão no pedido assinado e no bloco do
ledger.

### O Candid composto

O argumento de um ledger é um `record` com `opt`, `vec` e outros
`record`: o `web3` já lia tudo isso (ICP-1), e agora escreve, com o tipo
dado — `candid::codificar_com_tipos`, ao lado da `codificar`, que não
mudou. Um `Tipo` em árvore diz o que não se escreve sozinho — um `opt`
vazio, um `vec` vazio, o caso de um `variant` —; os campos vão pelo id do
nome (`id_do_campo`, o `idl_hash` da especificação), em ordem crescente;
cada composto entra uma vez na tabela; e o que a leitura daqui recusaria —
a profundidade, os argumentos, a tabela, os campos e os valores além dos
tetos dela — também não se escreve. Na leitura, `Valor::campo` e
`Valor::caso` acham um campo ou um caso pelo nome.

### O ICRC-1 e o CMC

`web3::icp::icrc1` escreve o argumento de `icrc1_transfer` (`TransferArg`)
e de `icrc1_balance_of` (`Account`), e lê a resposta pelo nome dos campos:
o bloco, ou a recusa do ledger pelo nome do padrão — `Duplicate`,
`InsufficientFunds`, `TooOld`, `CreatedInFuture`, `BadFee`, `BadBurn`,
`TemporarilyUnavailable`, `GenericError`. O que não tem a forma do ICRC-1
— outro tipo, um caso que o padrão não tem — é recusado, e nunca vira
bloco nem saldo. O `memo` de mais de 32 bytes não se escreve.

`web3::icp::cmc` faz a cunhagem: a conta de depósito de quem cunha no CMC
— o dono é o CMC, e a subconta é a do Principal de quem cunha: o tamanho,
os bytes e zeros —, o memo `MINT`, e o `notify_mint_cycles`, o argumento e
o resultado — os cycles cunhados, o saldo e o bloco no ledger de cycles,
ou a recusa pelo nome da interface.

### A repetição

O ledger deduplica a transferência pelo `created_at_time`: a mesma — a
mesma origem, o mesmo destino, a mesma quantia, a mesma taxa, o mesmo
`memo` e o mesmo `created_at_time` —, dentro da janela dele (24 horas),
volta `Duplicate` com o bloco da primeira, e não executa; **sem**
`created_at_time`, executa de novo. Por isso a `carteira` sempre o põe — a
hora do Duke, a mesma que confere os certificados —, com um `memo` de
bytes do gerador que faz de cada transferência uma só; e repete com os
mesmos argumentos, assinados de novo: cada repetição é um pedido novo, com
uma decisão do gate nova, como toda assinatura. O CMC lembra cada bloco: a
mesma notificação devolve o mesmo resultado.

Não se guarda nem se reenvia o envelope: o IC só deduplicaria o mesmo
envelope durante a validade dele, uns minutos, e o ledger deduplica por
24 horas. Uma resposta perdida — uma prova adulterada, uma conexão
cortada — pode esconder uma transferência que executou: a `carteira` não
diz bloco nenhum sem verificar, e a repetição mostra o bloco.

### O programa `carteira`

Como o `icp`: lê as âncoras do TLS da bancada e as redes, espera os passos
no canal `teste-carteira` — ou, com outra viva, no `teste-carteira-2` —,
cada pedido por uma conexão nova, pelo caminho inteiro, e cada passo
declarado antes do fecho. O `c` de um passo é a conta: o anônimo, ou as
chaves `chave:bancada` e `chave:bancada-2`, de quem lançou o processo.

| passo | o que faz |
|---|---|
| `saldo` (1), `saldo_de_ciclos` (2) | o saldo da conta no ledger de ICP, ou no de cycles: a consulta do anônimo, verificada pelas assinaturas dos nós — o saldo é público |
| `fundos` (3) | o anônimo transfere 10 ICP para a chave: só na bancada, onde o anônimo começa com um bilhão de ICP |
| `transferir` (4) | a chave transfere 1 ICP para a outra, assinado, com o `created_at_time` e um `memo` do gerador, e a guarda |
| `repetir` (5) | a última transferência de novo, com os mesmos argumentos, assinada de novo |
| `fixar_hora` (9), `transferir_em` (6) | a hora dada fica; a transferência sai com ela e um `memo` fixo: duas carteiras com a mesma hora fazem a mesma transferência |
| `ciclos` (7) | 1 ICP para a conta de depósito da chave no CMC, com o memo `MINT`, e o `notify_mint_cycles` — as duas chamadas assinadas |
| `notificar` (8) | a última notificação de novo, assinada pela chave do `c` |

O desfecho e a declaração são os da chamada e os da consulta: `icp.update
<canister>/<método> <desfecho>`, ancorada na decisão da assinatura — ou na
conexão, do anônimo —; e `icp.query`, para o saldo. O desfecho é o do
protocolo: `verified` quando o certificado provou a resposta, seja o bloco
ou a recusa do ledger, que a linha da resposta diz pelo nome
(`erro Duplicate duplicate_of 4`); e `verified_malformed` quando a prova
fechou e a resposta não tem a forma do ICRC-1 ou do CMC. A `carteira` só
anda nas redes da bancada: a rede principal não está na lista dela, e a
política da imagem não alcança destino nenhum da rede principal.

### A bancada

A instância da PocketIC ganhou a sub-rede II e três `IcpFeatures` —
`icp_token`, `cycles_minting` e `cycles_token` —: o ledger de ICP
(`ryjl3-tyaaa-aaaaa-aaaba-cai`) e o CMC (`rkp4c-7iaaa-aaaaa-aaaca-cai`) na
NNS, e o ledger de cycles (`um5iw-rqaaa-aaaaq-qaaba-cai`) na II, nos ids
da rede principal. O `preparar` confere que os três respondem — o símbolo
de cada ledger, a taxa de conversão do CMC —, e o xtask, que estão nos ids
fixados. A raiz, a NNS, a primeira sub-rede de aplicação e os canisters da
bancada continuam os mesmos; só a segunda de aplicação muda, e a bancada a
lê da topologia. Criar a instância leva uns cinco segundos.

### Os casos

No hospedeiro (`cargo test -p web3`), contra os oráculos, nos dois
sentidos:

- **o Candid composto contra o `candid`**: o id do campo é o `idl_hash`
  dele; estruturas com `record`, `variant`, `opt`, `vec` e `blob`
  aninhados, escritas aqui e lidas pelo oficial como o valor dele, e
  escritas pelo oficial e lidas aqui; três mil tipos e valores sorteados,
  nos dois sentidos — o oficial escreve nos tipos sorteados, e este lado
  lê —; cada composto uma vez na tabela; o que não é do tipo, recusado sem
  escrever nada; e os tetos da leitura, que a escrita não passa;
- **o ICRC-1 contra o `icrc-ledger-types`**: quinhentas transferências e
  duzentas contas sorteadas, escritas aqui e lidas pelo oficial, campo a
  campo; o resultado e cada recusa escritos pelo oficial e lidos aqui pelo
  nome; o saldo de até 128 bits, e o que passa disso recusado; o que não
  tem a forma do padrão, recusado — nunca bloco —; e o `memo` além de 32
  bytes, que não se escreve;
- **o CMC contra a interface dele**, declarada no teste com o `candid`: a
  subconta de um Principal de cada tamanho, o memo `MINT`, a notificação e
  cada resultado e recusa.

Na suíte (`icp:`), a `carteira` lançada por uma pessoa operadora com as
duas chaves dela:

- **o saldo e a transferência assinada**: as duas chaves começam sem
  saldo, verificado pela NNS; o anônimo põe fundos na primeira, sem
  assinatura, ancorado na conexão; a primeira transfere para a segunda —
  uma execução de `key.sign`, a decisão do gate sobre `chave:bancada` em
  nome da pessoa, a declaração ancorada nela, o bloco —, e os saldos
  mostram a quantia e a taxa;
- **a repetição não executa duas vezes**: a mesma transferência, assinada
  de novo, volta `Duplicate` com o bloco da primeira, pela rede honesta e
  pela que responde 202 — acompanhada, cada leitura assinada de novo —, e
  os saldos mostram uma transferência só;
- **a prova adulterada não vira transferência**: com o certificado das
  faixas adulterado, nada se assina e nada sai, e a repetição executa
  agora; com o da resposta adulterado, ou sem ele, a chamada sai e o
  ledger executa, mas a `carteira` não diz bloco nenhum — a repetição volta
  `Duplicate` com o bloco que a verificação não deixou dizer —; e o saldo,
  pelas redes que mentem para a consulta, não é dito;
- **sem `key.sign` nada se transfere**: sem a chave, sem `key.read`, com o
  `key.read` só sobre a outra chave (o destino se lê e a origem não), sem
  `key.sign`, e com o `key.sign` só sobre a outra chave — nenhuma chamada
  sai, de ninguém, e os saldos, o do anônimo inclusive, não mudam; a outra
  chave, no alcance, assina, e o ledger a recusa por falta de fundos;
- **as recusas do ledger**: sem fundos, o `created_at_time` de 25 horas
  atrás e o de 10 minutos à frente — respostas verificadas, ditas pelo
  nome, ancoradas na decisão da assinatura, sem bloco e sem mudar saldo;
- **ICP em cycles pelo CMC**: a transferência ao CMC e a notificação, duas
  assinaturas e duas declarações; os cycles cunhados, menos a taxa, no
  saldo do ledger de cycles; a mesma notificação de novo, o mesmo
  resultado; pela outra chave, recusada; e o saldo de cycles do anônimo,
  acima de 64 bits, lido inteiro;
- **a mesma transferência por dois processos** — a mesma hora fixada, o
  mesmo `memo`, cada um pela sua rede honesta —: uma executa, e a outra
  volta `Duplicate` com o bloco dela; duas assinaturas de dois pedidos,
  cada declaração na sua decisão;
- **a chave anulada no meio da transferência**: a assinatura pedida depois
  da anulação é recusada pelo kernel, nenhuma chamada sai, nem do anônimo,
  e nenhum saldo muda.

Em todos, nada do IC nem do valor — o ledger, o CMC, o ledger de cycles,
os métodos — aparece em registro nenhum do kernel fora da alegação.

### O tamanho e as medidas

O `carteira` tem 957 688 bytes no x86 — 91,3% do teto de leitura do
kernel, 1 MiB — e 848 400 no ARM: o maior programa da imagem, 12 632
bytes acima do `icp` no x86. O `icp` e o `livro` ficaram com o tamanho do
ICP-4c nos dois — 945 056 e 840 208, 899 512 e 799 248 —, mas não com os
mesmos bytes: o fonte deles não mudou, e o `web3` ganhou linhas antes das
que eles usam — o parágrafo novo no começo do `candid.rs` —; o lugar de
cada pânico, que vai no binário, é o arquivo e a linha. Pelo mesmo motivo,
o binário depende do caminho do checkout: o caminho de cada crate vai no
lugar do pânico, e o mesmo commit noutro diretório dá outros bytes — no
ARM, o `carteira` de uma *worktree* com o nome quatro letras mais longo
passou uma página, para 852 496. No mesmo caminho, o build é reprodutível:
os seis — o `carteira`, o `icp` e o `livro`, nas duas máquinas —,
recompilados do zero, deram os mesmos bytes.

Na suíte (o kernel de teste em depuração, o x86, a bancada), do pedido das
faixas ao desfecho dito — sem a leitura da chave, a hora, o nonce e a
conexão, que vêm antes —, em três rodadas:

| passo | amostras | de / a | mediana |
|---|---|---|---|
| o saldo no ledger de ICP — a consulta do anônimo | 63 | 430 a 650 ms | 500 ms |
| o saldo no ledger de cycles, pela delegação da II | 12 | 480 a 700 ms | 535 ms |
| os fundos — a chamada do anônimo | 24 | 550 a 820 ms | 645 ms |
| **a transferência assinada, com o bloco** | 9 | 630 a 860 ms | **720 ms** |
| **a repetição: `Duplicate`** | 9 | 600 a 760 ms | **680 ms** |
| a recusa do ledger (`InsufficientFunds`, `TooOld`, `CreatedInFuture`) | 12 | 640 a 900 ms | 795 ms |
| a repetição pela rede que responde 202, acompanhada | 3 | 2430 a 2610 ms | 2570 ms |
| a transferência ao CMC, e a notificação | 3 e 3 | 660 a 700 ms, e 740 a 810 | 690 ms, e 780 |
| a notificação de novo — o mesmo resultado, ou a recusa pela outra chave | 6 | 640 a 830 ms | 705 ms |
| a assinatura recusada, sem a chamada | 6 | 240 a 350 ms | 270 ms |
| a mesma transferência por dois processos ao mesmo tempo | 6 | 830 a 1520 ms | 1420 ms |

A transferência é uma chamada do ICP-3 — a assinatura, o consenso, a
leitura do certificado —, e a repetição também: o `Duplicate` volta pelo
mesmo caminho, e custa quase o mesmo. A rede que responde 202 soma a
espera da situação, cada leitura assinada. Os dois processos dividem a
bancada, e em cada rodada um executou e o outro voltou `Duplicate` — duas
vezes o da rede honesta, uma o da `direta`. No ARM, numa rodada, os mesmos
passos deram menos — o saldo com mediana de 360 ms, a transferência com o
bloco de 530, a repetição de 560.

### As mutações

Uma de cada vez, numa *worktree* à parte, com o que a pega: os testes do
hospedeiro (`cargo test -p web3`), quando a mutação é do `web3`, e a suíte
do x86 só com os casos `icp:` — 31 casos, que passam todos sem mutação (o
controle). As catorze da inspeção, em quinze formas — a M12 em duas —:
todas reprovadas.

| | mutação | onde | no hospedeiro | na suíte |
|---|---|---|---|---|
| M01 | **os campos de um `record` fora da ordem do hash** | `candid.rs` | cinco: o oficial não lê o `record` fora de ordem — entre eles `a_escrita_com_tipos_e_a_leitura_do_oraculo` e `a_transferencia_e_a_do_oficial` | os oito casos novos: o ledger recusa o argumento — o canister para na leitura (`IC0503`) — já nos fundos |
| M02 | **o hash do nome do campo errado** | `candid.rs` | nove, entre eles `o_id_do_campo_e_o_do_oraculo` | os oito: até a consulta do saldo volta recusada (`IC0503`) |
| M03 | **o `opt` vazio escrito como presente** | `candid.rs` | sete, entre eles `cada_composto_uma_vez_na_tabela` | os oito: a conta sem subconta não se lê, e o saldo volta recusado |
| M04 | **o `nat` do saldo cortado em 64 bits** | `icrc1.rs` | `o_saldo_e_o_do_oficial`, `o_resultado_escrito_pelo_oficial` | ICP em cycles: o saldo de cycles do anônimo, 2^127 − 1, lido como 2^64 − 1 |
| M05 | **a recusa `Duplicate` lida como bloco** | `icrc1.rs` | `o_resultado_escrito_pelo_oficial`, `os_campos_a_mais_de_um_ledger_novo_nao_atrapalham` | três casos — a repetição, a prova adulterada e os dois processos —: a repetição disse um bloco |
| M06 | **a transferência sem `created_at_time`** | a `carteira` | — | a repetição e a prova adulterada: a repetição executou de novo |
| M07 | **a repetição com um `created_at_time` novo** | a `carteira` | — | os mesmos dois |
| M08 | **o certificado da chamada sem conferir** | `atualizacao.rs` | `o_certificado_de_outra_sub_rede` | três casos: a transferência adulterada disse um bloco, e a chamada adulterada do ICP-3 e a replicada adulterada do 4c verificaram |
| M09 | **o saldo sem conferir os nós** | `agente.rs` | `os_modos_adversarios`, `a_resposta_de_outro_remetente_nao_confere` | o saldo pela prova adulterada foi dito, e a consulta adulterada do ICP-1 verificou |
| M10 | **a subconta do CMC sem o byte do tamanho** | `cmc.rs` | `a_subconta_de_um_principal` | ICP em cycles: a transferência executou, para uma subconta do CMC que não é a de quem cunha, e o CMC recusou a notificação (`InvalidTransaction`, a conta de destino) |
| M11 | **o memo de top-up no lugar do `MINT`** | `cmc.rs` | `o_memo_da_cunhagem` | ICP em cycles: o CMC recusou a notificação (`InvalidTransaction`, o memo) |
| M12 | **a chave recusada caindo para o anônimo**, em duas formas: (a) a chave que não se lê; (b) a assinatura recusada | a `carteira` | — | (a) sem `key.sign`: com o `key.read` só sobre a outra chave, a transferência saiu do anônimo; (b) sem `key.sign` e com a chave anulada no meio, a transferência saiu do anônimo |
| M13 | **o `key.sign` sem o gate dele**: a permissão de ler basta | o kernel, `commands.rs` | — | sem `key.sign`, a transferência foi assinada — e a consulta do 4c também |
| M14 | **a declaração sem a âncora da decisão**: sempre a conexão | a `carteira` | — | seis casos: a declaração da chamada assinada sem a decisão da assinatura |

**A M12a, só um cenário a pega.** Sem a chave e sem `key.read`, a
`carteira` para antes, na conta do destino, que também não se lê; só com
o `key.read` sobre a outra chave — o destino se lê, e a origem não — a
chave que não se lê chega à chamada, e a mutação aparece. O cenário entrou
no caso por isso.

**A M10 mostra o custo de uma conta errada.** A transferência executou, e
a notificação foi recusada: na rede de verdade, o ICP ficaria numa
subconta do CMC que ninguém notifica. Quem a pega antes de qualquer
transferência é o teste do hospedeiro, contra a interface.

## A gestão de canister, na bancada (ICP-4e)

O ICP-4e implanta e gerencia um canister no IC com a chave de uma
identidade do Duke, na bancada: cria o canister pelo ledger de cycles,
pagando com os cycles dela; instala nele um módulo do armazém; lê o estado
dele; troca o módulo em pedaços, guardando o estado do canister; e carrega
cycles nele. Cada resposta é verificada antes de chegar ao programa. É
tudo `web3`, programa e bancada: o kernel, a política, o gate, o
`key.sign`, o domínio `ic-request`, as identidades, as permissões, o TLS
e o DNS não mudaram uma linha, e nenhuma decisão de arquitetura é nova —
a gestão é uma chamada do ICP-3 ao canister de gerenciamento, e o kernel
não sabe o que assina.

```
pessoa / agente ─► identidade do Duke ─► sessão ─► processo ─► manifesto + papel
  ─► gate ─► chave:<nome> ─► reconfirmação ─► auditoria (e journal) ─► assinatura
  ─► programa implantacao ─► Principal do IC ─► aaaaa-aa, pelo canister efetivo
  ─► certificado verificado ─► o canister, o módulo, o estado ─► audit.declare ─► NSF
```

### O canister não é recurso do Duke

Quem controla um canister é um fato do IC — os controladores dele —, e
quem assina com uma chave é uma decisão do gate. São duas decisões em duas
camadas, e nenhuma lê a outra: o kernel não sabe que um pedido instala um
módulo, e o IC não sabe que a chave é de uma pessoa do Duke. O ICP-4e não
amplia a autoridade de ninguém: a permissão `key.sign` sobre
`chave:<nome>` já cobria, desde o ICP-3, qualquer pedido que um programa
monte. O controle é o do roteiro — as chaves por finalidade, os programas
pelo manifesto, os papéis —, e o programa não tem os passos que mais
custam: nenhum `reinstall`, que apaga o estado do canister, e nenhuma troca
de controladores, que pode trancar o dono fora.

O código implantado no IC não passa pelo selo de código do Duke: o selo é
da execução local, e fazê-lo valer para a implantação exigiria o kernel
interpretar o pedido.

### A chamada ao canister de gerenciamento

O canister de gerenciamento (`aaaaa-aa`) não mora numa sub-rede: o método
roda na sub-rede do canister que ele gerencia, o **canister efetivo** — o
`canister_id` do argumento. `atualizacao::chamar_ao_gerenciamento`, ao lado
da `chamar`, que não mudou, separa os dois: o pedido vai com `canister_id =
aaaaa-aa` — é o id dele que se assina —, e o caminho
(`/api/v4/canister/<efetivo>/call`), as faixas, a conferência do
certificado e a leitura da situação vão pelo efetivo. A `Atualizacao` volta
com o efetivo, e a `acompanhar` de hoje lê a situação no lugar certo.

### O gerenciamento e o ledger de cycles

`web3::icp::gerenciamento` escreve o argumento de `install_code` (o modo
`install`, `reinstall` ou `upgrade`, o canister, o módulo e o argumento
dele), de `upload_chunk` (um pedaço de até 1 MiB), de
`install_chunked_code` (os hashes dos pedaços, em ordem, e o do módulo
inteiro) e de `canister_status`; e lê o hash que o `upload_chunk` devolve e
o estado, pelo nome: a situação, o hash do módulo instalado, os
controladores, os cycles e a memória. O que não tem a forma da interface é
recusado.

`web3::icp::ciclos` faz a criação (`create_canister`: a quantia, o
`created_at_time` e os controladores do canister novo) e a carga
(`withdraw`: o canister que recebe, a quantia e o `created_at_time`), e lê
o canister e o bloco, o bloco, ou a recusa pelo nome da interface —
`Duplicate` (na criação, com o canister da primeira, se já se sabe),
`InsufficientFunds`, `TooOld`, `CreatedInFuture`, `FailedToCreate`,
`InvalidReceiver`, `GenericError`…

### A repetição

O ledger de cycles deduplica a criação e a carga pelo `created_at_time`,
como o ICRC-1 do ICP-4d: a mesma, dentro da janela dele, volta `Duplicate`
com o bloco da primeira, e não executa. Na criação, o ledger debita antes
de pedir o canister ao CMC: a repetição que chega com a primeira ainda em
andamento volta `Duplicate` **sem** o canister, e a de depois, com ele. A
`implantacao` fica com o canister que a criação deu, ou que a repetição
disse; uma resposta perdida — uma prova adulterada, uma conexão cortada —
pode esconder uma criação que aconteceu, e a repetição a esclarece.

### Os módulos e o upgrade

Dois módulos de 324 bytes, escritos à mão pelo `xtask`
(`xtask/src/icp.rs`) e postos no disco de testes, em
`/dados/icp/modulos/`: o A e o B. Cada um responde a versão dele (`versao`,
uma consulta) e conta numa memória estável (`contar`, uma chamada). O
upgrade guarda a memória estável, e o reinstall a apaga: depois de um
upgrade, o contador continua de onde estava — é o que mostra, na suíte,
que o modo foi o certo e que o estado do canister ficou.

O programa lê o módulo pelo `fs.read`, em pedaços de 4 KiB — cada um uma
decisão do gate e uma ficha do papel —, até 256 KiB, e diz o SHA-256 dos
bytes que leu antes de mandá-los: é o hash que o `canister_status` diz do
módulo instalado. No upgrade, os hashes dos pedaços e o do módulo inteiro
são os dos bytes daqui, e um pedaço que voltou com o hash de outros bytes
para tudo antes da instalação.

### O programa `implantacao`

Como a `carteira`: lê as âncoras do TLS da bancada e as redes, espera os
passos no canal `teste-implantacao` — ou, com outra viva, no
`teste-implantacao-2` —, cada pedido por uma conexão nova, pelo caminho
inteiro, e cada passo declarado antes do fecho. O `c` de um passo é a
chave: `chave:bancada` ou `chave:bancada-2`, de quem lançou o processo. O
canister da execução fica na memória do programa, e nada se guarda.

| passo | o que faz |
|---|---|
| `criar` (1) | a chave cria um canister pelo ledger de cycles, com 1 T dos cycles dela e o `created_at_time` da hora do Duke |
| `repetir_criacao` (2) | a última criação de novo, com os mesmos argumentos, assinada de novo |
| `fixar_hora` (9), `criar_em` (3) | a hora dada fica; a criação sai com ela: duas implantações com a mesma hora fazem a mesma criação |
| `instalar` (4) | o módulo A, do armazém, pelo `install_code` em modo `install` |
| `fixar_pedaco` (12), `atualizar` (5) | o tamanho dos pedaços fica; o módulo B, um `upload_chunk` por pedaço e o `install_chunked_code` em modo `upgrade` |
| `estado` (6) | o `canister_status`: a situação, o hash do módulo, os controladores, os cycles e a memória |
| `carregar` (7) | 0,5 T da conta da chave no canister, pelo `withdraw` |
| `repetir_carga` (8) | a última carga de novo |
| `versao` (10) | a versão do módulo, pela consulta do anônimo |
| `contar` (11) | o contador do módulo, pela chave ou pelo anônimo |

A declaração é a da chamada do ICP-3, `icp.update`, ancorada na decisão
da assinatura; a do gerenciamento diz o canister alvo —
`icp.update aaaaa-aa/install_code@<canister> verified` —: com
`aaaaa-aa/<método>` só, a auditoria não diria qual canister foi mexido. O
upgrade em N pedaços são N + 1 chamadas: N + 1 assinaturas, N + 1 decisões
do gate e N + 1 declarações. A `implantacao` só anda nas redes da bancada:
a rede principal não está na lista dela, e a política da imagem não
alcança destino nenhum da rede principal.

### A bancada

A mesma PocketIC, sem mudança: o CMC cria o canister numa das duas
sub-redes de aplicação — ele escolhe, e a suíte viu as duas —, e a
bancada já conhece as duas. Na bancada, a criação custa 500 B cycles, e o
ledger cobra 100 M de taxa por criação e por carga. O primeiro canister
novo da primeira sub-rede leva o id que um caso do ICP-3 usa como o
canister que não existe: os casos do 4e rodam depois dele, e a bancada é
nova a cada suíte.

O disco de testes ganhou os dois módulos, e a raiz dele cresceu de 128
para 160 MiB (o disco, de 272 para 304): o `mkfs.btrfs --rootdir` não
formata pelo que o conteúdo ocupa — uns 26 MB —, ele estima, com folga
para os metadados em dobro e em degraus de 8 MiB de dados, e aumenta o
arquivo, calado, quando a estimativa não cabe. Passados 24 MiB de
conteúdo, a estimativa da versão 6.6.3 é de 133 MiB, e o `implantacao` já
não cabia. O kernel acha as partições pela GPT, e não mudou; a suíte, que
confere o lugar e o tamanho de cada partição, ganhou os números novos.

### Os casos

No hospedeiro (`cargo test -p web3`), contra os oráculos:

- **a chamada ao gerenciamento**, contra um IC de mentira: o id do pedido
  com `canister_id = aaaaa-aa`, contra o `ic-transport-types` — e outro
  que o do mesmo pedido mandado ao canister alvo —; o caminho da chamada,
  o das faixas e o da situação pelo canister efetivo, e nunca por
  `aaaaa-aa`; o efetivo na sub-rede raiz; o certificado de outra sub-rede,
  recusado; a situação pela `acompanhar`; a recusa não replicada de quem
  não controla, dita como tal; e a assinatura recusada, que não manda
  nada;
- **o gerenciamento contra o `ic-management-canister-types` 0.11.0**, nos
  dois sentidos: os argumentos de `install_code` nos três modos, de
  `upload_chunk` — e o pedaço de mais de 1 MiB, que não se escreve —, de
  `install_chunked_code` e de `canister_status`, escritos aqui e lidos
  pelo oficial, campo a campo; o estado e o hash de um pedaço escritos pelo
  oficial e lidos aqui; os campos de uma versão mais nova da interface,
  que não atrapalham, e o que falta ou não tem a forma dela, recusado; e
  os pedaços de um módulo, do tamanho pedido e na ordem dele;
- **o ledger de cycles contra a interface dele**, declarada no teste com o
  `candid`: a criação e a carga, o argumento, o resultado e cada recusa
  pelo nome — o `Duplicate` com e sem o canister —; mais de dez
  controladores, que não se escrevem; e o que não tem a forma da
  interface, que nunca vira canister nem bloco.

E no `xtask`: os dois módulos são os bytes que a PocketIC da bancada rodou
na inspeção, pelo SHA-256, e diferem só na versão.

Na suíte (`icp:`), a `implantacao` e a `carteira` lançadas por uma pessoa
operadora com as duas chaves dela — a `carteira` põe cycles na conta da
chave, 1 ICP pelo CMC:

- **o canister criado, instalado e conferido**: a criação assinada pela
  chave — uma execução de `key.sign`, a decisão do gate sobre
  `chave:bancada` em nome da pessoa, a declaração ancorada nela —, o
  canister e o bloco, e a conta da chave sem a quantia e a taxa; o estado:
  `running`, sem módulo, a chave como controladora, os cycles que sobraram
  da criação, e a prova da sub-rede do canister, delegada pela raiz; a
  instalação do A, com o SHA-256 dos bytes lidos igual ao hash que o
  estado diz do módulo; a versão `A`, e o contador de um em um;
- **o upgrade em pedaços guarda o estado**: o canister contou até três, e
  o B sobe em três pedaços — quatro assinaturas, cada uma a decisão de uma
  chamada, quatro declarações, cada uma ancorada na sua e dizendo o
  canister alvo —; o estado diz o hash do B, a versão é `B`, e o contador
  continua: quatro;
- **quem não controla não gerencia**: a outra chave, que o gate deixa
  assinar, lê o estado, instala e manda um pedaço; o IC recusa as três na
  entrada, sem certificado — `IC0542` no estado, `IC0512` na instalação —,
  cada uma assinada e declarada `uncertified_reject`; o upgrade para no
  primeiro pedaço, e o canister não muda;
- **a prova adulterada não vira instalação**: com o certificado das faixas
  adulterado, nada se assina e nada sai, e o canister continua vazio; com
  o da resposta adulterado, a instalação sai, assinada, e o IC instala —
  a `implantacao` não diz `instalado`, o estado e a versão, pela rede
  honesta, mostram o que houve, e a mesma instalação de novo é a recusa
  verificada do canister cheio (`IC0514`) —; o primeiro pedaço sem prova
  para o upgrade; e a versão, pelas redes que mentem para a consulta, não é
  dita;
- **sem `key.sign` nada se implanta**: sem a chave, sem `key.read`, com o
  `key.read` só sobre a outra chave, sem `key.sign`, e com o `key.sign` só
  sobre a outra chave — nenhuma chamada sai, de ninguém, nenhum canister
  nasce, e os cycles, os do anônimo inclusive, não mudam; a outra chave,
  no alcance, assina, e o ledger a recusa por falta de cycles;
- **a criação e a carga repetidas não executam duas vezes**: a mesma
  criação volta `Duplicate` com o bloco e o canister da primeira, pela
  rede honesta e pela que responde 202; a carga põe os cycles no canister,
  e a mesma de novo volta `Duplicate`, sem pôr mais nada; os cycles da
  chave mostram uma criação e uma carga, cada uma com a taxa;
- **a mesma criação por dois processos** — a mesma hora fixada, cada um
  pela sua rede honesta —: uma cria, e a outra volta `Duplicate` com o
  bloco dela; a que chegou com a primeira em andamento não sabe o
  canister, e a repetição dela, depois, diz; duas assinaturas de dois
  pedidos, e os cycles da chave mostram uma criação só;
- **a chave anulada no meio do upgrade**: os dois pedaços sobem, pela rede
  lenta; a `implantacao` dorme esperando as faixas da instalação, e o
  administrador anula a chave: a assinatura é recusada, nenhuma chamada
  sai, nem do anônimo no lugar, e o canister continua no A — a versão,
  pela consulta do anônimo, e o contador, do anônimo.

Em todos, nada do IC nem da gestão — o ledger de cycles, o canister de
gerenciamento, os métodos, o canister mexido, o hash dos módulos —
aparece em registro nenhum do kernel fora da alegação. O arquivo do
módulo está nas decisões do `fs.read`: um arquivo é do gate. Os 31 casos
`icp:` de antes passam sem mudança, nas duas máquinas.

### O tamanho e as medidas

O `implantacao` tem 974 104 bytes no x86 — 92,9% do teto de leitura do
kernel, 1 MiB — e 864 784 no ARM: o maior programa da imagem, 16 416
bytes acima da `carteira` no x86. O `icp`, o `livro` e a `carteira`
ficaram com o tamanho de antes no x86 — 945 056, 899 512 e 957 688 —, mas
não com os mesmos bytes, e o fonte deles não mudou: a leitura pública de
um arquivo, no fim do `programas::icp`, chama a privada que a leitura das
redes já chamava, e o `web3` ganhou outras chamadas às peças da chamada;
com elas, o compilador arranja o código de outro jeito. Sem a leitura
pública, o `icp` difere do de antes em 3 KB, e não em 790. No ARM, o `icp`
e o `livro` também ficaram com o tamanho — 840 208 e 799 248 —, e a
`carteira` passou uma página, de 848 400 para 852 496, pelo mesmo motivo.
O ensaio da rede principal, com o `livro` novo, fechou como os de antes.

Na suíte (o kernel de teste em depuração, o x86, a bancada), do pedido das
faixas ao desfecho dito — sem a leitura da chave, a hora, o nonce e a
conexão, que vêm antes —, em três rodadas:

| passo | amostras | de / a | mediana |
|---|---|---|---|
| a versão — a consulta do anônimo | 18 | 400 a 480 ms | 425 ms |
| o estado (`canister_status`) | 33 | 600 a 850 ms | 720 ms |
| **a criação, com o canister e o bloco** | 18 | 1040 a 1310 ms | **1180 ms** |
| **a repetição da criação: `Duplicate`** | 6 | 590 a 650 ms | **600 ms** |
| a criação recusada pelo ledger (`InsufficientFunds`) | 3 | 770 a 780 ms | 770 ms |
| a repetição da criação pela rede que responde 202, acompanhada | 3 | 2310 a 2390 ms | 2340 ms |
| **a instalação do A** (`install_code`) | 12 | 540 a 810 ms | **670 ms** |
| a instalação num canister cheio: a recusa verificada (`IC0514`) | 3 | 620 a 710 ms | 620 ms |
| um pedaço do upgrade (`upload_chunk`) | 9 | 670 a 780 ms | 740 ms |
| **a instalação em pedaços** (`install_chunked_code`) | 3 | 740 a 760 ms | **760 ms** |
| a carga (`withdraw`) | 3 | 710 a 720 ms | 720 ms |
| a repetição da carga: `Duplicate` | 3 | 650 a 700 ms | 680 ms |
| o contador — a chamada `contar` | 27 | 550 a 820 ms | 730 ms |
| a recusa de quem não controla, sem prova (`IC0542`, `IC0512`) | 9 | 470 a 550 ms | 500 ms |
| a assinatura recusada, sem a chamada | 6 | 250 a 350 ms | 295 ms |
| a mesma criação por dois processos ao mesmo tempo | 6 | 860 a 1480 ms | 1150 ms |

A criação é a mais lenta: o ledger de cycles debita e pede o canister ao
CMC, noutra sub-rede, e o CMC o cria numa sub-rede de aplicação — são
mensagens entre sub-redes, cada uma com o seu consenso, antes da resposta.
A repetição volta na metade do tempo: o ledger responde da memória dele,
sem o CMC. A instalação e cada pedaço custam o de uma chamada do ICP-3 — o
módulo de 324 bytes não pesa —, e o upgrade em três pedaços são quatro
dessas chamadas. A recusa de quem não controla volta antes: o IC recusa na
entrada, sem consenso e sem certificado, e sobram as faixas e o pedido; a
assinatura recusada custa só as faixas. A rede que responde 202 soma a
espera da situação, cada leitura assinada. Os dois processos dividem a
bancada: em cada rodada, um criou e o outro voltou `Duplicate` sem o
canister — a primeira ainda em andamento —, e a repetição dele, depois,
disse o canister; duas vezes criou o da rede honesta, uma o da `direta`.
No ARM, numa rodada, os mesmos passos deram menos — o estado com mediana
de 610 ms, a instalação de 600, a criação de 1085 —, e a criação foi a do
processo da `direta`.

### As mutações

Uma de cada vez, numa *worktree* à parte, com o que a pega: os testes do
hospedeiro (`cargo test -p web3`), quando a mutação é do `web3`, e a suíte
do x86 com os oito casos da gestão. O controle — a suíte com os 39 casos
`icp:`, sem mutação — passou inteiro. As catorze da inspeção, em dezesseis
formas — a M08 e a M12 em duas —: todas reprovadas, cada uma pela suíte.

| | mutação | onde | no hospedeiro | na suíte |
|---|---|---|---|---|
| M01 | **a chamada pelo caminho do canister de gerenciamento**, e não do efetivo | `atualizacao.rs` | cinco, entre eles `a_chamada_ao_gerenciamento_vai_pelo_efetivo` | seis casos: o gateway responde HTTP 400 (`canister_not_found`) |
| M02 | **o pedido com o canister alvo** no lugar de `aaaaa-aa` | `atualizacao.rs` | os mesmos cinco | seis casos: o IC recusa sem prova (`IC0537`) |
| M03 | **as faixas e a conferência pelo canister de gerenciamento** | `atualizacao.rs` | seis, entre eles `a_assinatura_recusada_nao_manda_nada_ao_gerenciamento` | seis casos: as faixas voltam HTTP 400, e nada se assina |
| M04 | **o upgrade em modo `reinstall`** | a `implantacao` | — | o upgrade: o contador voltou a 1 — a memória estável foi apagada |
| M05 | **o upgrade em modo `install`** | a `implantacao` | — | o upgrade: a recusa verificada do canister cheio (`IC0514`) |
| M06 | **os hashes dos pedaços fora de ordem** | `gerenciamento.rs` | `a_instalacao_em_pedacos_e_a_do_oficial` | o upgrade: o IC recusa a instalação (`IC0504`) |
| M07 | **o hash do módulo inteiro errado** | a `implantacao` | — | o upgrade: a mesma recusa (`IC0504`) |
| M08 | **sem `created_at_time`**, em duas formas: (a) na criação; (b) na carga | a `implantacao` | — | (a) a repetição criou outro canister, e os dois processos criaram dois; (b) a carga repetida carregou de novo |
| M09 | **o certificado da chamada ao gerenciamento sem conferir** | `atualizacao.rs` | `o_gerenciamento_conferido_na_sub_rede_do_efetivo` | a prova adulterada: a instalação com a resposta adulterada disse `instalado` |
| M10 | **os cycles do estado lidos do campo da memória** | `gerenciamento.rs` | `o_estado_escrito_pelo_oficial`, `o_estado_de_outra_versao_da_interface` | a carga: o canister não recebeu os cycles — o estado disse a memória, 12 510, antes e depois |
| M11 | **o módulo errado**: o passo do A lê o B | a `implantacao` | — | cinco casos: o hash dos bytes lidos, que a `implantacao` diz antes de instalar, foi o do B |
| M12 | **a chave recusada caindo para o anônimo**, em duas formas: (a) a chave que não se lê; (b) a assinatura recusada | a `implantacao` | — | sem `key.sign`: (a) já no primeiro cenário, sem a chave, o anônimo criou um canister, com os cycles dele; (b) sem a permissão de assinar, a criação saiu do anônimo |
| M13 | **o `key.sign` sem o gate dele**: a permissão de ler basta | o kernel, `commands.rs` | — | sem `key.sign`, a criação foi assinada, e o canister nasceu |
| M14 | **a declaração sem a âncora da decisão**: sempre a conexão | a `implantacao` | — | seis casos: a declaração da chamada assinada sem a decisão da assinatura |

**A M10, só a carga a pega na suíte.** O caso da criação confere que o
canister tem menos cycles que a quantia dada — e os 12 510 bytes da
memória passam por isso —; é a carga, que espera a quantia a mais no
estado, que a vê. O hospedeiro a pega antes, contra o oficial.

**A M11 aparece antes da versão.** A `implantacao` diz o SHA-256 dos bytes
que leu antes de instalá-los, e a suíte o confere com o do A: reprova sem
precisar da versão, que a inspeção esperava que a pegasse.

**A M12a, aqui, o primeiro cenário pega.** A `carteira` do 4d lia a conta
do destino antes de chegar à chamada, e só com o `key.read` sobre a outra
chave a chave que não se lê chegava lá; a `implantacao` não lê outra conta
antes da criação, e, sem a chave, a criação mutada saiu do anônimo,
pagando com os cycles dele.

## A semente selada no TPM (ICP-5)

O ICP-5 tira do disco a semente das chaves de assinatura. Até ele, o
journal levava a semente, cifrada com o registro pela chave do journal —
que deriva da chave do Duke, no disco. Agora ele leva um objeto **selado
no TPM da máquina**: só esse TPM o abre, e só enquanto a chave vive. A
custódia continua do kernel, e o TPM é mecanismo de custódia em repouso,
e não autoridade:

| | antes (ICP-3) | agora (ICP-5) |
|---|---|---|
| onde a semente nasce | o gerador do kernel | o mesmo |
| onde a privada mora | a memória do kernel | a mesma |
| quem assina, e quem decide | o kernel, depois do gate e da política | os mesmos |
| no disco | a semente, cifrada pela chave do journal | o objeto selado no TPM |
| uma cópia velha do disco | recusada pela âncora | recusada pela âncora, e o selado da morta não abre mais |
| `key.read` | `"custody":"kernel"` | `"custody":"kernel"`, `"seal":"tpm"` |

O Ed25519, o mesmo Principal, o `key.sign`, o domínio `ic-request`, a
política, o gate, a auditoria e a proveniência não mudaram, nem o `web3`
e os programas: o `icp`, a `carteira` e a `implantacao` assinam pela
mesma chave, e o Principal dela é o mesmo antes e depois de o cofre a
fechar e abrir de novo — e depois de a morte de outra chave a selar na
geração seguinte. Os programas têm exatamente o tamanho do ICP-4e, e
nenhum fonte deles mudou.

O desenho inteiro está em [PERSISTENCIA.md](PERSISTENCIA.md), *O cofre
das chaves no TPM*: o primário que todo boot recria, o selado preso ao
índice de geração pelo `TPM2_PolicyNV`, a semente que nunca anda em claro
no barramento, a morte de uma chave em três passos — os selados novos no
journal antes de o índice andar —, a conciliação no boot, a migração das
chaves antigas, os testes, as vinte mutações e as medidas. Do lado do
IC, o caso novo da suíte é "o principal da chave selada é o mesmo depois
do cofre", ao lado dos 39 `icp:` de antes, que passam sem mudança.

## O gestor de canisters (uso real)

Depois do ICP-5, o ciclo de uso real juntou o que os incrementos
anteriores provaram em peças separadas num programa que se usa: o
`gestor` opera os canisters de uma chave de uma identidade do Duke — cria,
instala módulos de até 8 MiB, lê o estado, para, inicia, troca os
controladores e o limiar de congelamento, desinstala, apaga, carrega
cycles e recarrega ICP em cycles pelo CMC — por um **pedido** no armazém,
e guarda num **registro**, também no armazém, os canisters da chave e o
último pedido. Nenhuma decisão de arquitetura é nova: é o `key.sign` do
ICP-3, o caminho da chamada do ICP-4c, o valor do ICP-4d, o gerenciamento
do ICP-4e e o armazém de antes; o kernel não sabe o que assina, e nem o
canister, nem o registro, nem o pedido são recurso do Duke.

```
pessoa / agente ─► fs.write do pedido (o dono é a identidade dela)
  ─► user.run do gestor ─► fs.claim do pedido ─► o dono do pedido é o de quem lançou?
  ─► o pedido lido, conferido, pela versão ─► o registro da chave na rede, do mesmo dono
  ─► o plano: feito, retoma, bloqueado ou executa ─► o pedido em andamento, no registro
  ─► cada chamada: DNS, gate, TLS, key.sign (uma decisão por assinatura), verificação,
     audit.declare ancorado na decisão ─► o registro e a resposta no armazém
```

### O pedido e a resposta

`user.run` não passa argumentos: o pedido é um arquivo,
`/armazem/compartilhado/gestor/pedido`, uma linha por campo — a ação, a
rede, a chave e o que a ação pede (ver `web3::icp::gestor`) —, e a
resposta outro, `.../resposta`: o pedido, a ação, o desfecho e as linhas
do que se fez, com o caminho do registro. O que falta, sobra, se repete
ou está fora da forma recusa o pedido inteiro, com a linha.

### As proteções

- **o pedido é de quem lança**: o armazém compartilhado deixa outra
  pessoa gravar o pedido — e ela não escolhe o que a chave de quem lança
  assina. O gestor grava a resposta ao começar e confere que o dono que o
  armazém deu a ela é o dono do pedido; o registro de outro dono também
  para tudo, sem sobrescrever;
- **o módulo é o do pedido**: a instalação diz o SHA-256 do módulo, e o
  gestor mede o arquivo e soma o resumo numa primeira leitura, antes de
  qualquer pedaço subir; a segunda, que manda, confere de novo. O arquivo
  pode estar onde outra pessoa grava;
- **as âncoras são da imagem**: o pedido só aponta um arquivo direto de
  `/dados/tls`, na forma normal — sem `.` nem `..`, sem barra repetida nem
  barra no fim, sem subdiretório —, que ninguém escreve em execução; outro
  caminho — o armazém, onde outra pessoa grava e trocaria as raízes em que
  o gestor confia — recusa o pedido, com a linha:
  `ancoras fora da imagem (/dados/tls)`. Sem `ancoras`, valem as públicas,
  `/dados/tls/publicas.pem`. O pedido em andamento de antes da CERT-B, com
  `ancoras` fora de `/dados/tls`, não se retoma: repetido, é recusado na
  leitura, e outro texto que muda alguma coisa fica bloqueado por ele
  (`o_pendente_com_ancoras_de_fora_nao_se_retoma`). Ou ele termina antes
  de a versão nova entrar, ou a titular reescreve a linha `ultimo` do
  registro dela com o mesmo pedido, as âncoras da imagem no lugar — o
  texto e o resumo dele, com a mesma versão e a mesma hora —, e o repete:
  o plano o retoma com a hora de antes — o caso o prova pelo `planejar`,
  que o programa chama; o programa inteiro, com o pedido de antes, não
  rodou. E o pedido que aponta um arquivo de `/dados/tls` que não existe
  para nas âncoras, recusado — `failed_anchors`, com
  `ancoras: TLS_ANCHORS_INVALID` —, antes de qualquer conexão e da chave:
  nada vai ao IC, nada se assina, e o registro da titular não muda (o caso
  da suíte é do lote HIGIENE-1);
- **o que não volta atrás pede `confirmar`** com o que vai ser mexido —
  o canister do `reinstall`, da troca de controladores, do `desinstalar`
  e do `apagar`, e a quantia da criação, da carga e da recarga —; os
  controladores novos têm de incluir a própria chave; e o canister só se
  apaga parado, o que o gestor confere pelo estado antes;
- **um gestor por vez**: o arrendamento do pedido é da titular, e não do
  processo; o gestor só anda com um arrendamento novo — o que já existia
  é de outro gestor dela, ou de um que caiu há menos que o prazo —, e
  renova antes de cada chamada. Dois que o pedissem no mesmo tique do
  relógio o veriam novo, os dois: a resposta, que cada um grava ao começar
  pela versão, é o que os separa — antes de cada pedido que sai, o gestor
  confere que ela ainda é a dele, e com a de outro não manda nada, não
  grava a resposta e não solta o arrendamento (ver *A corrida do
  arrendamento*, abaixo);
- **o que não executa duas vezes**: o pedido feito não repete; o que ficou
  em andamento — uma chamada que muda alguma coisa foi assinada, e o
  desfecho não se provou — retoma só com o mesmo texto, e com a mesma
  hora: o ledger responde `Duplicate` à criação, à carga e à transferência
  da recarga; outro pedido por cima dele não anda, e a resposta diz o
  texto do pendente — que o registro guarda, conferido pelo SHA-256 —
  para quem for repeti-lo. O que nada assinou que muda o canister — o
  estado só lê, e os pedaços só enchem o depósito — não fica em
  andamento. A criação repetida que o ledger diz duplicada **sem** o
  canister — a primeira ainda no CMC — continua em andamento;
- **o registro não é autoridade**: quem controla um canister é um fato do
  IC, e o gestor age pelo canister do pedido, nunca pelo do registro. O
  registro é lido inteiro, ou nada.

### Os módulos grandes

Até 8 MiB: o que cabe em 1 MiB vai inteiro (`install_code`), e o maior em
pedaços de 1 MiB — `upload_chunk` por pedaço, com o hash que volta
conferido, `install_chunked_code` e o `clear_chunk_store` no fim. O
`fs.read` não serve para módulos: ele traz o arquivo inteiro para o kernel
e recusa o que passa de 1 MiB; o gestor lê pelo `abrir` e de 4 KiB em
4 KiB — o teto de um `ler` —, uma decisão do gate por abertura.

Os módulos de teste nas bordas do tamanho — exatamente 1 MiB, 1 MiB + 1 e
8 MiB — vão para a imagem montados pelo `xtask`; os três instalaram na
PocketIC 16.1.0 antes da suíte. Eles acharam dois limites do disco da
imagem: o mapa de pedaços do leitor Btrfs comportava oito, e a imagem
passou a precisar de nove (o teto foi a dezesseis); e o leitor lia só a
primeira extensão de um arquivo — o `mkfs.btrfs --rootdir` grava em
extensões de 1 MiB, e o módulo de 1 MiB + 1 saía truncado no primeiro MiB.
O SHA-256 do pedido recusou o módulo truncado antes de qualquer pedaço
subir; o leitor agora escolhe a extensão pelo deslocamento.

### A corrida do arrendamento

O `fs.claim` diz o começo e o vencimento do arrendamento, e não se ele é
novo: um pedido da mesma titular sobre o arrendamento que ela já tem o
renova. O gestor só anda com um novo — o começo mais o prazo é o
vencimento —, e o renovado sai com `ARRENDADO`, código 94, sem tocar em
nada; a suíte confere isso com o segundo gestor da mesma pessoa lançado
enquanto o primeiro espera a leitura da rede lenta. O relógio do kernel
conta em tiques de 10 ms, e dois gestores da mesma titular que pedissem
o arrendamento no mesmo tique o veriam novo, os dois. O kernel não
distingue os dois processos — o arrendamento é da titular —, e mudar
isso seria mudar o armazém; o gestor fecha a corrida do lado dele:

- cada um grava a resposta ao começar, pela versão que leu: o que perde
  a gravação sai com 94;
- o que ganhou, mas viu outro gravar depois, para: o `Narrado`, o
  transporte do gestor, confere a versão da resposta antes de cada pedido
  que sai — a leitura das faixas, a chamada, as leituras da situação, a
  consulta —, e com a de outro não manda nada. A assinatura que já se
  fez fica no processo, e a declaração diz `failed_lease`;
- o que parou não grava a resposta por cima da do outro, e não solta o
  arrendamento — ele é do outro também. A resposta que não se lê (o
  processo contido, a pessoa revogada) não é de outro: o pedido segue, e
  o gate diz por que não sai.

O registro, gravado também pela versão, decide o resto: o que o outro lê
— o pedido em andamento deste, com o mesmo texto — o faz retomar com a
mesma hora, e o ledger deduplica. O que sobra da corrida é um pedido que
já tinha saído quando o outro gravou a resposta: ele chega ao IC, e o
outro o retoma como o mesmo.

### Os testes

No hospedeiro, os catorze de `web3::icp::gestor`: cada ação com o que ela
pede; o que falta, sobra, se repete ou está fora da forma, recusado com
a linha; as âncoras só de `/dados/tls`, também recusadas com a linha, e
o pendente de antes, com as de fora, que não se retoma;
onze controladores; a confirmação que tem de ser o que a ação mexe; os
controladores novos com a própria chave; o registro sorteado
que vai e volta, e o que não se entende recusado — o texto pendente
conferido pelo SHA-256 —; o teto dos canisters; e o plano de cada pedido:
feito, retomado com a hora de antes, bloqueado, executado.

Na suíte, onze casos, nas duas arquiteturas:

| caso | o que confere |
|---|---|
| o gestor do saldo ao apagado | o saldo pelas duas consultas assinadas; criar, instalar, o estado, o congelamento, os controladores, apagar rodando recusado, parar, iniciar, desinstalar, apagar; o mesmo pedido de novo sem assinatura; cada declaração ancorada na assinatura dela; e nenhuma recusa na auditoria de uma execução que anda — a fumaça real achou as duas dos `fs.mkdir` de diretórios que já existiam —; e o controle das conferências do IC só na alegação: a cópia dos registros do último gestor tem o `fs.claim` do pedido, e a conferência o vê — uma cópia vazia passaria em todas |
| o gestor nas bordas do tamanho | 1 MiB inteiro; 1 MiB + 1 em dois pedaços; 8 MiB em oito, em `reinstall`; 8 MiB + 1 no armazém recusado antes de qualquer assinatura, e a cota de volta ao apagá-lo; o SHA-256 de outro módulo, inteiro e em pedaços, recusado na primeira leitura |
| o gestor retoma o que ficou em andamento | a criação contida no meio do acompanhamento fica em andamento; outro pedido por cima bloqueado, com o texto do pendente; o pendente regravado retoma com a mesma hora e o ledger diz a criação de antes; o firewall no meio de outra; o pedido que nada assinou não fica em andamento. A retomada que chega antes de a primeira criação acabar no CMC ouve do ledger a duplicada sem o canister — `pending_duplicate`, o pedido ainda em andamento —, e o caso repete como a pessoa repetiria (a CI do ARM em release retomou depressa assim) |
| o gestor só faz o pedido de quem o lançou | o pedido e o registro gravados por outra pessoa recusados sem assinatura e sem sobrescrever; o pedido arrendado por outra pessoa; o pedido fora da forma, a chave que não existe e os controladores sem a própria chave; e o pedido da dona, que anda |
| dois gestores ao mesmo tempo | a mesma pessoa, dois gestores, o mesmo pedido: 90 e 94, uma criação paga uma vez; a outra pessoa com o pedido arrendado; o segundo gestor da mesma pessoa com o primeiro no meio |
| o gestor para quando outro grava a resposta | a resposta regravada com o primeiro pedaço esperando a leitura: o pedido assinado não sai, nada mais se assina, o arrendamento fica, o registro volta ao de antes — o da bancada e o da rede lenta, por onde o pedido foi, sem ele em andamento; solto o arrendamento, o mesmo pedido instala |
| a chave anulada no meio do gestor | o pedaço que já ia assinado chega; o segundo não se assina; nada se instala; o pedido não fica em andamento no registro da rede lenta — o pedaço só encheu o depósito —; o canister continua no módulo de antes pela segunda chave |
| o gestor carrega e recarrega | a carga pelo ledger de cycles e a recarga pelo CMC, cada uma uma vez |
| o gestor sem as âncoras do pedido não vai ao IC | o pedido de parar o canister com `ancoras /dados/tls/nao-existe.pem` — a forma da imagem, que o leitor aceita —: recusado, `failed_anchors`, com `ancoras: TLS_ANCHORS_INVALID`; o `fs.read` do arquivo decidido `ALLOW` pelo gate — quem não acha é o sistema de arquivos —; nenhum registro de rede do processo, nenhuma assinatura, nenhuma declaração; o registro da titular com a mesma versão, o mesmo dono e o mesmo texto, sem o pedido em andamento (desde o lote HIGIENE-1) |
| as conferências do IC não veem o Principal do registro | o caminho do registro de uma chave — `<rede>/<Principal da chave>` — é um arquivo que o gate decidiu, e não o que se alegou: o Principal de uma chave sorteada que começa com `ola` ou `call`, ou tem um grupo igual ao começo de um canister, numa rede da regra do arquivo de redes — minúsculas, dígitos e `-`, até 32 —, não casa com os termos das conferências do IC só na alegação — um em cada 32 768 Principais começa com `ola`, e a CI 469 reprovou por um desses casamentos, no registro da segunda chave de *o gestor do saldo ao apagado*: o log dela só disse os números, e o `ola` é de longe o mais provável —; o IC de verdade no mesmo evento, e o que não tem a forma do registro de uma chave — um canister no lugar do Principal, o caminho que continua depois dele, a rede fora da regra, o mesmo nome fora do diretório do gestor —, sim |
| btrfs: lê arquivo de várias extensões | os módulos do gestor lidos inteiros, com bytes conferidos em cada borda de extensão |

### As mutações

Uma de cada vez, na worktree, com o controle verde antes de cada lote:

- as `H` e a `T`: os testes do hospedeiro do pacote;
- as `S` e as `K`: a suíte do x86 só com os casos que deviam pegá-las.

Vinte e seis mutações, em vinte e oito rodadas. Na primeira campanha,
vinte e uma de vinte e três morreram; as duas que ficaram, a S6 e a K2,
rodaram de novo depois, como S6b e K2b, e morreram, como a S13, a K4 e a
K5.

| | a mutação | onde | o que a pegou |
|---|---|---|---|
| H1 | o texto pendente sem conferir o SHA-256 | `web3::icp::gestor` | `o_registro_que_nao_se_entende_e_recusado` |
| H2 | o plano executa por cima do pendente | idem | `o_plano_de_cada_pedido` |
| H3 | a retomada com a hora nova | idem | `o_plano_de_cada_pedido` |
| H4 | a instalação sem `sha256` | idem | `o_que_falta_recusa` |
| H5 | os controladores sem a própria chave | idem | `os_controladores_novos_incluem_a_chave` |
| H6 | o que não volta atrás sem `confirmar` | idem | `a_confirmacao_e_o_que_a_acao_mexe` |
| H7 | a confirmação de outra coisa | idem | idem |
| T1 | o AES-128-GCM de volta na frente | `tls::provedor` | `a_preferencia_do_cliente_e_o_chacha20` |
| S1 | o pedido gravado por outra pessoa vale | o programa | o gestor só faz o pedido de quem o lançou |
| S2 | o registro gravado por outra pessoa vale | o programa | idem |
| S3 | a primeira leitura sem conferir o SHA-256 | o programa | as bordas do tamanho |
| S4 | a primeira leitura sem o teto | o programa | idem |
| S5 | o que nada assinou fica em andamento | o programa | idem |
| S6 | os pedaços contam como mudança | o programa | **sobreviveu** (ver abaixo); a S6b, depois da correção, morreu nos dois casos da rede lenta |
| S7 | o arrendamento renovado vale como novo | o programa | dois gestores ao mesmo tempo |
| S8 | o pedido sai com a resposta de outro | o programa | o gestor para quando outro grava a resposta |
| S9 | solta o arrendamento com a resposta de outro | o programa | idem |
| S10 | a retomada com a hora nova | `web3::icp::gestor` | o gestor retoma o que ficou em andamento |
| S11 | o Btrfs lê só a primeira extensão | o kernel | `btrfs: le arquivo de varias extensoes`; as bordas |
| S12 | o mapa de pedaços volta a oito | o kernel | dezesseis casos `btrfs:` |
| S13 | o gestor pede de novo o diretório que existe | o programa | o do saldo ao apagado: as recusas na auditoria |
| K1 | a gravação ignora o arrendamento de outro titular | o kernel | dois gestores ao mesmo tempo |
| K2 | a chave anulada continua assinando | o kernel | não pelo gestor (ver abaixo); a K2b, os dois casos `chaves:` que assinam pelo `key.sign` direto |
| K3 | o dono que o `fs.stat` diz é o de quem pergunta | o kernel | o gestor só faz o pedido de quem o lançou |
| K4 | o lote solta os blocos do conteúdo novo | o kernel | a conferência do mapa no primeiro lote, e vinte e um casos `armazem:`, o último deles o das perdas |
| K5 | o `key.sign` sem a decisão de novo no ponto de commit | o kernel | os dois casos `chaves:` que mudam a autoridade antes do commit — a sessão, a credencial, o agente, o papel, a política; o caso do gestor anula a chave, e a anulação não depende da reconfirmação |

**A S6** pegou um defeito do caso, e não do programa. Os dois casos que
mandam o pedido pela rede lenta conferiam o registro da bancada: o
pedido parado nunca esteve nele, e "o registro volta ao de antes" era
verdade por vacuidade. Agora eles conferem o registro da rede lenta, sem
o pedido em andamento, e a resposta da chave anulada diz "nada que muda o
canister foi assinado".

**A K2** tirou do kernel as duas barreiras da chave anulada: o estado,
na hora de assinar, e a privada, apagada na anulação. O gestor não chega a
pedir a assinatura: ele lê o estado da chave antes de cada uma e para
(`chave: annulled`). É a defesa em profundidade fazendo o papel dela. O
que confere o kernel sozinho é o `key.sign` direto, e a K2b, a mesma
mutação contra os casos `chaves:`, morreu nos dois.

**As âncoras só da imagem**, da CERT-B, têm as suas, no hospedeiro
(`cargo test -p web3 --lib icp::gestor`): a conferência tirada — o
caminho absoluto bastando, como antes —; o diretório sem a barra do fim,
nas duas formas — a que estraga os caminhos bons e a que só deixa passar
os vizinhos de nome parecido, `/dados/tls.pem` e `/dados/tlsx` —; e o nome
`..`, o `.`, o vazio e o com outra barra aceitos. As sete reprovam em
`as_ancoras_sao_as_da_imagem`, e a que estraga os caminhos bons também em
`cada_acao_com_o_que_ela_pede`. A suíte só veria essa: todo pedido dela
com `ancoras` aponta um arquivo de `/dados/tls` — o `bancada.pem` e, no
caso do `failed_anchors`, o `nao-existe.pem` —, que as outras seis aceitam
como antes. Desde o lote HIGIENE-1, a primeira, o leitor que aceita
âncoras de qualquer caminho absoluto (a M1 da CERT-B), reprova também a
conferência das âncoras dos programas, do `cargo xtask invariantes`, que
roda o leitor para confirmar a exceção do `gestor`: o próprio
`invariantes` e, no `cargo test -p xtask`,
`os_programas_de_verdade_passam` — a conferência na árvore de verdade —,
`a_excecao_e_so_a_do_gestor` e
`a_leitura_fora_da_imagem_reprova_pelo_caminho`.

**O desfecho `failed_anchors`** tem a sua na suíte do x86, filtrada ao caso
novo, com a cauda (7 de 8): o `gestor` que não acha as âncoras do pedido e
lê as da bancada no lugar delas foi ao IC e parou o canister (`desfecho
verified`, 90), e o caso reprova no desfecho, que esperava o 92 com o
`failed_anchors`.

### As medidas

Na suíte em depuração, no emulador sem aceleração (x86), com a PocketIC
da bancada:

- **o teto**: o módulo de 8 MiB em oito pedaços, em `reinstall`, de 44 a
  51 s do pedido à resposta — cada pedaço uns 3,9 s, a leitura das faixas,
  a chamada assinada e a verificação —; a memória do canister depois dele,
  16 855 870 bytes;
- **a primeira leitura**: medir e somar o SHA-256 de 8 MiB leva uns 12 s
  do disco da imagem e uns 36 s do armazém — no armazém, cada `ler` de
  4 KiB abre dois blocos cifrados (XChaCha20-Poly1305); a segunda leitura
  custa o mesmo, e a instalação de um módulo do armazém paga as duas;
- **os casos do gestor**: os nove somam uns 8 minutos de tempo do kernel
  por suíte, e o do `failed_anchors`, do lote HIGIENE-1, mais uns 13 s no
  x86 — o gestor dele, que para nas âncoras, menos de 1 s; o resto é a
  carteira e a criação do canister que ele pede para parar —; a CI roda a
  suíte em depuração, em release e em virtio-gpu, nas duas arquiteturas;
- **o programa**: o `gestor` tinha 988 504 bytes no x86, em release, na
  prontidão (`7a81916`, 26/10) — 94,3% do maior executável que o kernel
  lança (`protocolo::usuario::MAIOR_EXECUTAVEL`, 1 MiB). Tinha 1 023 784
  (97,6%) até os pacotes de protocolo — o rustls, a
  PKI, o `web3` e o DER — irem para `opt-level = "z"`
  (`programas/Cargo.toml`), sem mudar a vazão cifrada medida pelo caso
  `dados:` (233 e 237 KiB/s, antes e depois). O `xtask` confere cada
  programa contra o teto ao montar o disco: acima dele, recusa; acima de
  90%, avisa com a folga. Em `69cadac`, antes da CERT-B, ele tinha
  987 048 bytes no x86 (94,1%) e 856 592 no ARM; as âncoras só da imagem
  e a recusa dos blocos de outro tipo couberam na folga do alinhamento no
  x86 — o mesmo tamanho, com outros bytes — e puseram uma página no ARM,
  860 688 (82,1%).

### Na rede principal

Só o saldo, que só lê: a fumaça real roda o `gestor` com uma chave nova,
sem fundos, e confere as duas consultas assinadas pela raiz da rede
principal, a recusa do gate antes da política e depois da revogação, e a
auditoria do processo — duas assinaturas, duas declarações ancoradas,
nenhuma recusa (ver *O gestor na rede principal*, em *A rede principal*).
Criar, instalar e carregar lá move valor e não volta atrás: fica para
quando houver uma chave com cycles e a decisão de gastá-los — e nunca na
CI.

## O que não existe ainda

De propósito, e cada um é uma decisão nova quando vier: delegações — e,
com elas, chaves de sessão e o domínio de delegação —; a chave de
assinatura dentro do TPM, assinando lá — o ICP-5 só sela a semente em
repouso, e a custódia continua do kernel —; o boot medido, com os PCRs na
política do selado; o compartilhamento de chaves; exportar ou importar uma privada; na
rede principal, qualquer coisa além das consultas — a anônima do `livro`
e as assinadas do saldo do `gestor` —: a chamada de atualização, o
*Management Canister*, o ledger e os *cycles* com valor de verdade; o ICRC-2 e o ICRC-3; descobrir os
*API boundary nodes* pela árvore de estado; o selo de código do Duke
valendo para o módulo implantado no IC; o `icp-cli` dentro do Duke; o
CDK; a EVM; o HTTP/3. Guardar os canisters criados, para gerenciá-los
noutra execução, e os outros métodos do canister de gerenciamento —
trocar os controladores, parar, iniciar, desinstalar, apagar — vieram com
o gestor de canisters (ver acima). Nem mudança no DNS, no TCP ou no
HTTP: o ICP-1, o ICP-3, o ICP-4b, o ICP-4c, o ICP-4d e o ICP-4e rodam
sobre a infraestrutura que já existia, e o gate decide as chaves e os
destinos como decide tudo. O TLS mudou uma vez, no ICP-4a — o perfil de
assinaturas do programa, para as cadeias públicas. O ICP-4b ligou a rede
principal pela configuração da imagem — a raiz, as âncoras públicas, a
rede `mainnet` —, sem destino dela na política padrão, e fechou com a
fumaça real de 23 de outubro de 2026 (ver *O resultado*). O ICP-4c fez a
consulta assinada e a replicada na bancada; na rede principal, a
assinada rodou com o saldo do `gestor` (ver *O gestor na rede
principal*), e a replicada fica para quando houver lá um canister do
projeto. O ICP-4d moveu valor na
bancada — o ICRC-1, a repetição que o ledger deduplica e o CMC —, e o
ICP-4e implantou e gerenciou um canister na bancada — a criação pelo
ledger de cycles, a instalação, o estado, o upgrade em pedaços e a carga
—; na rede principal, nenhum valor se move e nenhum canister nasce: a
política padrão não alcança destino nenhum dela, e a `carteira` e a
`implantacao` só andam nas redes da bancada.
