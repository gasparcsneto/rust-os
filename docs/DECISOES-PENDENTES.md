# As cinco decisões [C] pendentes (14/12/2026)

Este documento junta, para o dono do projeto, as cinco decisões [C] que
esperam a palavra dele (`CLAUDE.md`, [1.6](../CLAUDE.md#16-as-decisões-a-b-c)
e [5.3](../CLAUDE.md#53-as-decisões-c)). Ele consolida as propostas já
escritas pelo desenvolvimento — os relatórios dos adversários e as propostas
de 7/12, 10/12 e 13/12 —, sem auditoria nova. As linhas citadas são as da
ponta `f29aa6f`.

> **Decididas em 14/12/2026.** O dono aprovou as cinco, com condições: a
> C-CANCEL7 (2), a C-JANELA (a), a C-ORIGEM (o1)+(o4), a C-PEDIR (a)+(b) e a
> direção (ii) da C-COMPACTA-ORDEM. O registro, com as condições, a
> implementação e o que se demonstrou de cada uma, está nas [decididas em
> 14/12/2026](DECISOES.md#as-decididas-em-14122026). O texto abaixo é o da
> proposta, mantido como registro.
>
> **Cinco novas, de 15/12/2026,** achadas na implementação das cinco e do
> handoff — ver [as novas
> pendentes](#as-novas-pendentes-achadas-na-implementação-de-14122026). O
> dono decidiu as cinco em 15/12/2026:
> - a C-PEDIR-REMOTO (r1)+(r2);
> - a C-PEDIR-PAPEL (p1);
> - a C-M1 (m1);
> - a C-ACEITE-CONSOLE (B);
> - a C-ORIGEM-TRANSICAO: C1 (t1), C2 recusar, P1 (i) e a (t3) só como
>   estudo.
>
> As condições estão em [as decididas em
> 15/12/2026](DECISOES.md#as-decididas-em-15122026). **Nenhuma [C] deste
> documento espera mais o dono.**

**Recomendar não é aprovar.** Nada daqui está implementado, e nada se
implementa antes da aprovação explícita. Até lá vale o que está escrito
como limitação em [ATUALIZACAO](ATUALIZACAO.md), [OPERACAO](OPERACAO.md) e
[PLATAFORMAS](PLATAFORMAS.md), e o trabalho que não depende delas continua.

| # | Decisão | O que toca | A recomendação |
|---|---|---|---|
| 1 | [C-CANCEL7](#1-c-cancel7--o-cancel-sob-a-c_c-que-muda-o-pcr-7) — o `cancel` sob a `C_c` que muda o PCR 7 | a revogação de uma configuração; a vivacidade da identidade | (2), a recusa no kernel |
| 2 | [C-JANELA](#2-c-janela--o-policywrite-e-o-policyassign-com-a-c_c-armada) — o `policy.write` e o `policy.assign` com a `C_c` armada | a autorização durante a janela da configuração | (a), a recusa dos dois |
| 3 | [C-ORIGEM](#3-c-origem--a-origem-da-identidade-selada) — a origem da identidade selada | a identidade própria do dispositivo; uma primitiva nova do TPM | (o1) + (o4) |
| 4 | [C-PEDIR](#4-c-pedir--as-recusas-do-pedido-nativo-antes-da-taxa) — as recusas do pedido nativo antes da taxa | a ordem das decisões no Gate; a auditoria sob inundação | (a) + (b) |
| 5 | [C-COMPACTA-ORDEM](#5-c-compacta-ordem--a-ordem-do-configure-na-base-compactada) — a ordem do `configure` na base compactada | a ordem da persistência | manter a recusa de hoje e decidir a ordem com a P-HISTORIA |

As duas primeiras se decidem juntas: as duas tratam da mesma janela, entre
o `configure` e a confirmação, e cada uma fecha uma das duas trancas que
deixam a máquina sem saída. A seção seguinte descreve essa janela uma vez,
para as duas.

---

## A janela da configuração, comum às decisões 1 e 2

### Os estados

A configuração de confiança é o `/etc/duke` medido no PCR 8 (menos `rede`
e `imagem`). A plataforma é o iniciador (o PCR 4) e as variáveis do Secure
Boot `PK`, `KEK`, `db` e `dbx` (o PCR 7). A `C_a` é a configuração ativa e
a `C_c`, a candidata. Os selos S1 e S2 da identidade pedem os PCR
{0, 2, 4, 7, 8} de um membro do **conjunto vivo** (`selo::PCRS_DOS_SELOS`).

| Estado | Como se chega | O journal | O que abre a identidade | Quem sai dali |
|---|---|---|---|---|
| **E0 — estável** | — | `C_a`, sem candidata | só `{M_a} × {C_a}`, com o PCR 4 e o PCR 7 da `C_a` | `configuration.stage` |
| **E1 — encenada** | `configuration.stage` (um administrador, pelo Gate, `system.update`) | nada muda: o encenado fica **só em memória** | o mesmo de E0 | `clear`, um reinício ou uma queda (volta a E0); o `configure` (E2) |
| **E2 — armada** | `configure` pelo quórum `system.update` (`configuracao_nova::configurar`) | o estado da atualização com `C_a` e `C_c`, e a plataforma candidata (o PCR 4 e o PCR 7 previstos) | `{M_a} × {C_a, C_c}`: as duas | o operador escreve a raiz (E3); o `cancel` (E5b) |
| **E3 — escrita, fora do sistema** | `cargo xtask configuracao escrever` (a raiz, guardando a `C_a` em `<dir>.antes-<C_a>`); `cargo xtask plataforma escrever` (a ESP, guardando o `.efi` de antes); as variáveis pelo firmware ou pela ferramenta do fabricante | o mesmo de E2 | a raiz meio escrita não abre nada; as duas inteiras abrem | o reinício (E4) ou a volta (E2, sob a `C_a`) |
| **E4 — boot sob a `C_c`** | o reinício com a raiz, o iniciador e as variáveis novas | o mesmo de E2 | a `C_c`, com o PCR 4 e o PCR 7 previstos | `confirm-configuration` (E5a); `cancel` (E5b) |
| **E5a — confirmada** | `confirm-configuration` pelo quórum, **só num boot sob a `C_c`** | `C_a := C_c`, sem candidata; a geração avança | só a configuração nova; a raiz e as variáveis de antes não abrem mais, nem com uma cópia da área | (E0 de novo) |
| **E5b — cancelada** | `cancel` pelo quórum, sob a `C_a` ou sob a `C_c` | `C_c` sai; a geração avança | só a `C_a`, com o PCR 4 e o PCR 7 **de antes** | sob a `C_a`: E0; sob a `C_c`: o reinício força o boot seguinte, que para fora do conjunto vivo e diz `escreva C = <C_a>` |

O avanço da geração é a sequência A1 a A6 (o registro, o controle, a área,
o índice do TPM, a confirmação, a limpeza; [ATUALIZACAO, as
quedas](ATUALIZACAO.md#quedas-de-energia-passo-a-passo)). Depois dele, o S2
da configuração que saiu é de uma geração passada e não abre mais.

### O cancelamento, o firmware, os PCRs e os selos

- O `cancel` muda **o journal e os selos**, nunca o firmware: o Duke não
  grava as variáveis do Secure Boot (a C-e), nem o `.efi` da ESP fora do
  `xtask`. Depois do `cancel`, o único membro vivo é a `C_a`, selada para o
  PCR 4 e o PCR 7 **de antes**.
- O iniciador volta: `plataforma escrever` guarda o `.efi` de antes, e a
  raiz de antes fica em `<dir>.antes-<C_a>`.
- **A variável nem sempre volta.** O `dbx` de um fabricante só cresce, por
  acréscimo assinado pela KEK dele; voltar ao de antes pede a chave privada
  da KEK ou do PK, que o dono da máquina em geral não tem, e o modo de
  configuração do firmware apaga o PK, o que também muda o PCR 7.
- Por isso, um `cancel` sob a `C_c` que mudou o PCR 7, com as variáveis
  novas gravadas e sem volta, sela a identidade para um PCR 7 que nenhum
  boot terá mais: **a identidade não abre nunca mais**, e o quórum, que
  precisa dela, não conserta (a decisão 1).
- A confirmação que não passa deixa a `C_c` armada para sempre: nenhuma
  versão nova se instala e nenhum `configure` novo arma. A única saída é o
  `cancel`, que tranca da mesma forma (a decisão 2 fecha um dos gatilhos).

### As quedas de energia

| Onde a energia cai | O que fica |
|---|---|
| no `configuration.stage` | nada: o encenado é só memória |
| no `configure`, antes do registro no disco | nada armado (E0/E1) |
| no `configure`, com o registro no disco | armada (E2), escrito, descarregado, com o contador avançado ou não; o boot seguinte completa o crescimento do conjunto vivo (G1 o registro, G2 a área, G3 o controle) |
| na escrita da raiz | a raiz meio escrita não abre nada: termine a escrita ou escreva de volta a `C_a` guardada; as duas continuam seladas até a confirmação |
| na escrita da ESP | o FAT não troca de forma atômica: um `.efi` estragado faz o firmware não bootar, e a recuperação é por mídia externa. O `escrever` grava num nome temporário, confere e só então renomeia, o que encurta a janela mas não a fecha |
| na escrita das variáveis | é do firmware, fora do Duke; o que o firmware guarda decide o PCR 7 |
| na confirmação, antes do registro | E4 continua; confirme de novo |
| na confirmação, depois do registro | o boot seguinte completa o avanço pelo passo R |
| no `cancel`, antes do avanço | o boot seguinte sob a `C_c` completa o avanço **sem abrir as sementes** e **para**, com o `C` a escrever no log, na auditoria (`system.update.refuse`) e no `system.info` (`identity.write_configuration`) |

Nenhuma queda abre o que o quórum não aprovou, e nenhuma deixa uma
configuração revogada com as sementes: ela só abre no boot em que o passo R
completa o avanço, sem subir nada. As bancadas cortam a energia em cada
passo do `configure`, da confirmação e do `cancel` da `C_c` (`cargo xtask
atualizacao`), e "o dbx previsto com a energia caindo" corta no meio da
troca das variáveis, nas duas arquiteturas.

### As operações de emergência

Os comandos de administração (`kernel/src/agent/administracao.rs:166-300`)
se dividem assim:

- **De um administrador, pelo Gate e pela Policy**: `agent.revoke`,
  `person.revoke`, `session.revoke`, `key.revoke`, `lease.revoke` e a
  contenção `process.isolate`, `process.terminate` e `process.release`.
- **Do quórum**: o `admin.revoke` (a lápide permanente da R1), a
  instalação, a confirmação e o `cancel`.

Nenhuma das duas propostas toca esses caminhos. As revogações de um
administrador e a contenção continuam disponíveis em todos os estados. O
risco está no quórum: o M-2 da decisão 2 tira **todas** as operações de
quórum no boot sob a `C_c`, o `admin.revoke` inclusive.

---

## 1. C-CANCEL7 — o `cancel` sob a `C_c` que muda o PCR 7

Proposta de 13/12/2026, do A1 do adversário final da I6.6, sobre o
`f857d5a`.

### O problema

A (p) do PCR 7 (a I6.4) prevê as variáveis do Secure Boot que o quórum
declara (`plataforma/variaveis/`). O desenho supõe que um erro só nega a
`C_c`, porque a `C_a` continua viva. Isso vale para o PCR 4, porque o
`.efi` de antes volta. Não vale para uma variável sem volta.

O `cancel` num boot sob a `C_c` — que o kernel aceita
(`kernel/src/configuracao_nova.rs:1408-1441`) e que a documentação oferecia
como volta — deixa vivo só a `C_a`, selada para o PCR 7 de antes, que
nenhum boot tem mais. A identidade, e tudo o que se sela nela, não abre
nunca mais.

É perda de vivacidade, não de autorização: nada abre que o quórum não
aprovou.

### As evidências

- O cenário "o dbx cancelado num boot sob ele (A4 (c))" da bancada
  (`xtask/src/atualizar.rs`), nas duas arquiteturas: depois do `cancel`, só
  as variáveis de antes abrem.
- A bancada só "volta" porque sobe com o `OVMF_VARS`/`AAVMF_VARS` de
  fábrica. Uma máquina com as chaves do fabricante não faz isso.
- O precedente no próprio `cancelar`: a recusa B-4 já recusa o `cancel` sob
  a `C_c` com uma versão nova armada, porque o reinício que ele força
  bootaria a tentativa sem identidade.

### As alternativas

1. **Só a documentação** — feita, como [B], no `4d368d0`: no OPERACAO,
   trocar uma variável só onde a de antes volte, não cancelar sob a `C_c`
   sem as de antes na mão, e confirmar no primeiro boot sob ela.
2. **A recusa no kernel.** O `cancel` num boot sob a `C_c` recusa quando
   ela muda o PCR 7 (`candidata.pcr7 != ativa.pcr7`), ao lado da B-4, com o
   motivo: "o PCR 7 deste boot é o das variáveis novas, e o kernel não as
   volta: volte as de antes e cancele num boot sob a `C_a`, ou confirme".
3. **A recusa com uma exceção assinada** pelo quórum, que declara "as de
   antes voltam".
4. **A ferramenta de previsão** (`plataforma calcular --variavel`) — feita,
   como [B], na I6.7. Ataca o erro da declaração, não o `cancel`, e
   independe desta decisão.

### Os riscos

- **(1) sozinha** deixa a tranca a um comando do operador.
- **(2)**: o quórum não revoga a `C_c` de dentro dela. Ela fica viva até a
  volta das variáveis de antes (e o `cancel` sob a `C_a`) ou até a
  confirmação. Ela só abre com o PCR 4 e o PCR 7 que o próprio quórum
  aprovou, e não dá autoridade nova. Se a confirmação também não passar, a
  máquina fica na `C_c`, com a identidade viva e sem atualização, até as
  variáveis de antes voltarem; no pior caso, a reinstalação. Ainda assim é
  melhor do que hoje, em que o `cancel` perde a identidade de vez.
- **(3)** devolve a revogação imediata, mas cria uma declaração a mais que,
  errada, tranca do mesmo jeito: mais superfície por pouco ganho.

### O impacto arquitetural

- **O kernel**: uma condição em `cancelar`, com o motivo, ao lado da B-4.
  Nenhum formato novo, nenhuma autoridade nova; o Gate e a Policy não
  mudam.
- **A recusa não grava nada.** O journal, a área e o índice ficam como
  estavam, então uma queda durante a recusa não muda nada.
- **A suíte e as bancadas**: o cenário "o dbx cancelado num boot sob ele"
  passa a esperar a recusa, e o cancelamento sob a `C_a`, com as variáveis
  de antes, continua coberto.
- A tranca pela confirmação que não passa continua dependendo da decisão 2.

### A recuperação segura

- **Para cancelar**: as variáveis de antes de volta no firmware, a raiz de
  antes (`<dir>.antes-<C_a>`) e o `.efi` de antes; reiniciar sob a `C_a`; o
  `cancel` pelo quórum ali.
- **Para seguir em frente**: confirmar no primeiro boot sob a `C_c`, com o
  registro de eventos presente, na produção a (g) válida, sem versão nova
  armada, sem citação no journal, depois do `configure`, do que a `C_c`
  traz (a decisão 2), e sem compactação depois do `configure` (a decisão
  5).

### A recomendação

**(2)**, com (1) e (4) já feitas. (2) fecha a tranca sem tirar capacidade:
quem tem as variáveis de antes as volta e cancela sob a `C_a`, com o mesmo
fim.

### O plano de validação

1. Um caso na suíte: o `cancel` sob a `C_c` que muda o PCR 7 recusa, o
   journal não muda, e a `C_c` continua abrindo. Um controle: sob a `C_c`
   que só muda o PCR 4 ou só o PCR 8, o `cancel` continua aceito.
2. O cenário da bancada ajustado nas duas arquiteturas, com o `cancel` sob
   a `C_a`, depois da volta das variáveis, coberto.
3. As mutações da condição: tirá-la; comparar o PCR 4 no lugar do 7;
   inverter.
4. Um adversário sobre a revogação.
5. As duas suítes inteiras e a CI completa.

---

## 2. C-JANELA — o `policy.write` e o `policy.assign` com a `C_c` armada

Proposta de 10/12/2026, do M-1 e do M-2 do adversário do lote da troca.

### O problema

Entre o `configure` e o `confirm-configuration`, o journal continua
aceitando o que pode desfazer a mudança aprovada. A confirmação recusa —
corretamente — quando o journal citou, depois do `configure`, algo que a
`C_c` traz. Mas:

- **M-2.** Um único administrador faz um `policy.write` rotineiro num boot
  sob a `C_a`, depois do `configure`. Se a `C_c` muda o grupo de
  administradores (de 3 para 4, `quorum system.update 2 4`), no boot sob a
  `C_c` vigora a `POLITICA` do journal (`2 3`) com o grupo de 4, e **toda**
  operação de quórum recusa ali: a confirmação, o `cancel`, a instalação e
  o `admin.revoke`. A saída é escrever de volta os bytes exatos da `C_a` e
  bootar nela. (`kernel/src/configuracao_nova.rs`, a conferência sobre o
  efetivo; `kernel/src/agent/administracao.rs`, o quórum; o teto em
  `kernel/src/autorizacao.rs`.)
- **M-1, a parte que fica.** A troca de senha de uma pessoa da `C_c` num
  boot sob a `C_a`, depois do `configure`, recusa a confirmação para
  sempre — e precisa recusar, porque desfaz uma troca de credencial
  aprovada. Com a `C_c` armada, nenhuma versão nova se instala, e a saída é
  o `cancel` e a `C_a` exata. A parte sob a `C_c`, que não desfaz nada, se
  corrigiu como [B]: a confirmação confere contra a fotografia do journal no
  fim do replay (`persistencia::sobreposicao_do_replay`).

Os dois falham fechado: nada se concede a mais, e nenhuma garantia de
segurança cai. O custo é a disponibilidade, e no M-2 o `admin.revoke` fica
indisponível no boot sob a `C_c` até a volta para a `C_a`.

### O bloqueio administrativo

- **Pelo M-2, hoje.** No boot sob a `C_c`, nenhum quórum passa. Se a `C_c`
  também muda o PCR 7 com variáveis sem volta, a `C_a` não abre mais, e a
  máquina fica com a identidade viva e **nenhuma** operação de quórum: nem
  confirmar, nem cancelar, nem revogar um administrador, nem instalar.
  Restam as operações de um administrador.
- **Pela proposta (a).** Não há bloqueio novo: o `cancel` e a confirmação
  continuam livres, e a recusa tira só a escrita da política durante a
  janela. O administrador que precisa apertar a política com urgência tem
  as revogações de um administrador e a contenção na hora, ou cancela a
  `C_c` pelo quórum e escreve a política depois.

### As alternativas

- **(a)** Com uma `C_c` armada, o `policy.write` e o `policy.assign` da
  serial recusam: "confirme ou cancele a configuração nova antes". Fecha o
  M-2 e o gatilho de política do M-1. Risco: um aperto de política urgente
  espera a configuração; o `cancel` continua livre.
- **(b)** O `configure` grava no estado da atualização os caminhos trocados,
  e a confirmação recusa só a citação do que a `C_c` troca. É mais
  precisa, mas muda o que o journal guarda (a semântica da persistência) e
  não fecha o M-2: a política trocada pela `C_c` continua a recusar.
- **(c)** O mesmo de (a), também para o `credential.change_self`, o
  `credential.rotate`, o `person.*` e o `agent.*`. Fecha o M-1 inteiro, mas
  tira das pessoas a troca da própria senha durante a janela.
- **(d)** Só a operação: a [B] do M-1, a ferramenta que guarda a `C_a`
  (`cargo xtask configuracao escrever`) e o texto ("confirme logo no boot
  sob a `C_c`; guarde a `C_a`; não grave política na janela"). É o que vale
  hoje.

### Os riscos

- **(a)**: a escrita da política fica indisponível por toda a janela, que
  dura o que o operador levar para escrever, reiniciar e confirmar. A
  recusa usa o Gate e a Policy de sempre, sem um caminho novo de
  autorização.
- **(b)**: muda a persistência (o que o estado da atualização guarda) e
  deixa o M-2.
- **(c)**: a disponibilidade da credencial da Pessoa na janela.
- **(d)**: depende do operador e deixa o M-2 a um `policy.write`.

### O impacto arquitetural

- **(a)**: uma condição na entrada do `policy.write` e do `policy.assign`,
  com o motivo, consultando o estado da atualização que o journal já tem.
  Nenhuma autoridade nova, nenhum formato novo, um Gate e uma Policy só.
- As revogações e a contenção (acima) não mudam.

### A recuperação segura

- **Hoje, no M-2**: escrever a `C_a` exata (`<dir>.antes-<C_a>`), voltar o
  iniciador e as variáveis de antes, reiniciar sob a `C_a`, e então o
  quórum cancela ou o administrador escreve a política de volta. Sem as
  variáveis de antes, não há recuperação: é a combinação com a decisão 1.
- **Com (a)**, a situação não se forma. A recuperação de sempre — a volta
  antes da confirmação, ou o `cancel` — continua.

### A recomendação

**(a)**, com o que já entrou como [B]: a fotografia do replay no M-1, a
`C_a` guardada pela ferramenta e o texto de operação. Até a decisão, vale
(d), escrita em [ATUALIZACAO](ATUALIZACAO.md#a-configuração-nova-pelo-quórum)
e [OPERACAO](OPERACAO.md).

### O plano de validação

1. Um caso da suíte por comando: o `policy.write` e o `policy.assign` com a
   `C_c` armada recusam, pelo Gate e pela Policy de sempre; o `cancel` e a
   confirmação passam; depois da confirmação ou do cancelamento, o
   `policy.write` volta.
2. Os controles: `agent.revoke`, `person.revoke`, `session.revoke`,
   `key.revoke`, `admin.revoke` e `process.isolate` passam com a `C_c`
   armada.
3. O M-2 refeito: com (a), o boot sob a `C_c` mantém o quórum.
4. A mutação que tira a recusa morre.
5. A bancada da configuração, com a `C_a` guardada e escrita de volta.
6. As duas arquiteturas e um adversário sobre a mudança.

---

## 3. C-ORIGEM — a origem da identidade selada

Proposta de 7/12/2026, do A2 (d) do adversário do desenho R13-I4.

### O problema

O kernel confere que a identidade **abre na medição certa**, mas não que
ela **nasceu nesta máquina, num boot legítimo**. Quem consegue bootar outro
sistema na máquina fala com o TPM com a senha do dono, que é vazia. Ele
pode:

1. apagar os índices do Duke e defini-los de novo, com os mesmos nomes e
   atributos — o nome de um índice não inclui a senha;
2. criar S1 e S2 com uma identidade `I'` escolhida por ele, seladas para a
   medição **legítima**, que é pública;
3. zerar a partição de estado.

O dono boota a imagem legítima, e o kernel abre `I'`. Para quem vê de fora,
parece uma reinstalação. Mas `I'` existe fora do TPM: o atacante pode
pô-la em várias máquinas, passar-se pelo dispositivo e decifrar o journal
novo. É, na substância, uma identidade migrada sem boot medido — contra a
invariante "a identidade própria de cada dispositivo" e contra a C-4 (f1).

### As evidências

- `ancora/src/lib.rs:670`: o `TPM2_NV_UndefineSpace` pela hierarquia do
  dono, numa sessão de senha.
- `docs/PERSISTENCIA.md`: "a senha da hierarquia do dono continua vazia".
- `ancora/src/medida.rs:778-780`, o próprio código: "um selado com um
  segredo escolhido por outro, posto no disco no lugar deste, passa aqui e
  abre na medição".
- [PLATAFORMAS](PLATAFORMAS.md#a-identidade-injetada-por-quem-tem-o-dono-do-tpm-a2-d):
  aberto em todas as classes.
- A variante barata — a chave num arquivo numa imagem de produção — não
  depende desta decisão: a C-4 (f1) já a fecha, como [B].

### As alternativas

- **(o1) O bilhete de criação.** Na criação, o S2 nasce com `creationPCR`
  igual aos PCRs da medição; o TPM devolve os dados da criação e um bilhete
  (um HMAC com o segredo da hierarquia). Na abertura, o kernel faz
  `TPM2_CertifyCreation`, que só aceita um bilhete deste TPM e desta
  hierarquia, e confere que o resumo dos PCRs da criação é o de uma medição
  aprovada (o `L` da (b1)). O atacante cria o S2 no boot dele, com os PCRs
  dele, e não forja o resumo — desde que a (g) e o fecho valham. Um
  `TPM2_Clear` troca o segredo, e os bilhetes antigos deixam de valer, o
  que é coerente: depois de um Clear, tudo renasce.
- **(o2) Um pai que exige a medição.** Conflita com a (b1): a versão que
  roda cria o S2 pendente para a medição de outra versão. Também muda o
  cofre do ICP-5.
- **(o3) A senha do dono posta pelo kernel.** Pede uma custódia nova, e não
  resolve: um `TPM2_Clear` pela plataforma zera a senha, e o atacante
  injeta em seguida.
- **(o4) Só detectar.** A abertura sem estado anterior vai à auditoria e ao
  `system.info` como "aberta sem estado anterior: reinstalação ou
  injeção". O resíduo fica escrito por classe.
- **(o5) Atestação a um verificador de fora.** É uma raiz de confiança
  nova, excluída pela aprovação de 30/11.

### Os riscos

- **(o1)** é uma primitiva do TPM nova no Duke (`CertifyCreation`, os dados
  e o bilhete de criação), e por isso é [C].
  - A área guarda, por estágio, umas centenas de bytes a mais.
  - Exige confirmar, no `swtpm` e no TPM de referência, que o
    `CertifyCreation` com `signHandle = TPM_RH_NULL` valida o bilhete sem
    uma chave de assinatura.
  - Não protege contra um firmware que não mede: é o limite da (g), escrito
    por classe.
- **(o4)** deixa a invariante da identidade própria valendo só por
  detecção.

### O impacto arquitetural

- **(o1)**: a criação e a abertura do S2 em `ancora`, a área, e a
  conferência contra o `L` do journal (o ponto 8.1, já [B]). Sem raiz nova,
  sem chave exportada, sem mudar o nome nem os atributos do índice do
  ICP-5.
- **(o4)**: a auditoria e o `system.info`; nenhum formato do TPM.

### A recomendação

**(o1) + (o4).** A (o4) sempre, porque a detecção é [B]. A (o1) fecha a
injeção pelo TPM, ligada à (b1) e ao `L` do journal. A (o2) e a (o3) não
são recomendadas, e a (o5) está fora da aprovação.

### O plano de validação

1. Uma sonda no `swtpm`: o `CertifyCreation` com `TPM_RH_NULL` aceita o
   bilhete verdadeiro e recusa o de outra hierarquia, o de antes de um
   `Clear` e o com os dados da criação trocados.
2. A bancada `medicao`, com o cenário A2 inteiro pelo `tpm2-tools` contra o
   `swtpm`: hoje o boot adota `I'`; com a (o1), ele recusa, e a auditoria
   diz o porquê.
3. A atualização legítima, com o S2 `k+1` criado pela versão que roda, abre
   na versão nova, e a medição fora de `L` é recusada.
4. O corte de energia entre a criação do S2 e a gravação do bilhete.
5. As mutações: o bilhete não conferido; o resumo da criação não conferido
   contra `L`; o `L` tirado de um journal devolvido antigo.
6. Nenhuma garantia de hardware físico afirmada só pelo QEMU e pelo
   `swtpm`.

**O que ela bloqueia**: só a afirmação da garantia sem o resíduo, na
produção (a I4.3 sob a C-4 (f1)). Sem a decisão, a produção segue com o
resíduo escrito por classe.

---

## 4. C-PEDIR — as recusas do pedido nativo antes da taxa

Proposta de 7/12/2026, do A1 do adversário da AUD-INUNDA.

### O problema

A AUD-INUNDA põe a contrapressão (o processo, o titular, o global e a marca
do anel) nas chamadas de sistema que o Gate decide. O **pedido nativo** de
um processo (o PEDIR, que o executor atende) segue outro caminho, e nele
três recusas se gravam na auditoria **antes** da taxa do papel e fora da
contrapressão:

1. o comando que o manifesto do programa não declara;
2. o comando que só um canal do agente pede;
3. o pedido do processo que ficou sem papel — o da Pessoa que saiu, o do
   agente revogado —, com o processo ainda vivo.

Qualquer programa, sem privilégio, pede em laço um comando que não
declarou. Cada pedido grava uma recusa, a uns 300 registros/s em
depuração, acima do teto global da AUD-INUNDA (256/s).

- Sem parada do journal, nada se perde: a drenagem leva uns 1 300/s.
- Numa parada do journal (uma selagem longa, a restauração de uma cópia),
  o anel transborda, e os registros dos **outros** principais se perdem —
  o dano que a AUD-INUNDA existe para impedir.
- A inundação também segura a marca do anel, e a marca segura as chamadas
  de sistema de todos os outros processos.

O problema é anterior à AUD-INUNDA; o lote só o tornou visível.

### As evidências

- `kernel/src/autorizacao.rs:3245-3271`: as recusas 1 e 2, gravadas e
  devolvidas antes da taxa.
- `kernel/src/autorizacao.rs:1765-1767`: `passar_pela_taxa` — "Sem papel
  não há taxa a aplicar: a decisão vai recusar".
- O precedente aprovado, `kernel/src/autorizacao.rs:3432`: o processo
  **contido** paga a taxa antes de a contenção gravar a recusa.
- A regra escrita do Gate, `kernel/src/autorizacao.rs:3580`: "a insistência
  de quem perdeu a autoridade não enche a auditoria".

### As alternativas

- **(a) A taxa antes das recusas 1 e 2**, como no processo contido. O
  programa que insiste esgota a ficha do papel de quem o lançou e passa a
  receber a recusa da taxa, que a auditoria já registra de forma agregada.
- **(b) Um teto para quem não tem papel** (a recusa 3): o balde do processo
  da AUD-INUNDA, 32/s com rajada de 64, por processo e pela identidade de
  nascimento do titular (a da COTA-SOMA). Acima dele, a mesma recusa, com
  um registro agregado por série.
- **(c) A contrapressão também no PEDIR**: todo pedido nativo limitado a
  32/s, a rede inclusive. O executor teria de esperar sem segurar a fila
  dos outros; pede medição antes.
- **(d) Encerrar os processos na revogação do titular**: fecha a recusa 3
  na raiz, mas muda a vida dos processos — uma semântica nova maior.

### Os riscos

- **(a)** muda a ordem de duas decisões no Gate, seguindo um precedente.
  Nenhuma autorização nova; nenhum registro some sem um agregado no lugar.
  O programa que insiste gasta a taxa do próprio titular — o que já
  acontece com qualquer pedido dele.
- **(b)** traz um valor que não vem da Policy: um limite do kernel, só de
  volume, como os da AUD-INUNDA.
- **O que fica com (a)+(b)**: os chamadores `Sessao` sem aperto ou com a
  chave revogada, e o `Remoto` inativo, também gravam antes de toda taxa
  (`kernel/src/autorizacao.rs:3274-3330`, os braços `Remoto` e `Sessao` do mesmo `match`). O adversário os marcou como
  suspeitos, sem investigar; entram na validação.

### O impacto arquitetural

- Um Gate só, uma Policy só: a decisão continua da Policy. Muda a ordem em
  que o Gate consulta a taxa e registra a recusa, no caminho do PEDIR.
- A auditoria: as recusas repetidas viram agregados, como as da taxa. A
  cadeia, o journal e a AUD-JUNTO não mudam.

### A recomendação

**(a) + (b)**. A (c) e a (d) não agora.

### O plano de validação

1. As sondas do adversário viram casos: o programa que insiste num comando
   não declarado, e a Pessoa que sai com o processo pedindo. Os registros
   ficam abaixo do teto, e nenhum registro de outro principal se perde com
   o journal parado.
2. O controle: o processo contido continua como está.
3. Os casos da AUD-ANEL, da AUD-JUNTO, da AUD-FALHA, da AUD-INUNDA e da
   cota continuam verdes.
4. As mutações: a taxa de volta para depois da recusa; o teto de quem não
   tem papel tirado; o teto contado por principal e não por processo.
5. A investigação dos chamadores `Sessao` e `Remoto`.

**O que ela bloqueia**: nada em andamento. A prioridade é logo depois da
AUD-INUNDA, porque é o mesmo requisito: que nenhum caminho contorne os
limites.

---

## 5. C-COMPACTA-ORDEM — a ordem do `configure` na base compactada

Proposta de 10/12/2026, do M-1 do adversário da R13-I5.2. Vai junto da
P-HISTORIA (3) e do estudo da C-COMPACTA (c), decididos em 7/12: "o estudo
não autoriza uma ordem nova de persistência sem a validação e a decisão
correspondentes".

### O problema

A compactação escreve a base com as entradas de autoridade na ordem da
história e o estado da atualização (`ATUALIZACAO_ESTADO`) **no fim**. A
confirmação da configuração confere o que o journal citou **depois** do
`configure`. Depois de uma compactação entre os dois, a leitura da base põe
essas citações na posição do `configure` ou antes dela, e o "depois" se
perde.

O ataque que o adversário mostrou: o quórum aprova uma política mais
estrita; um administrador grava a política de novo; a compactação roda; e a
confirmação passaria com a política velha vigorando.

### As evidências

- A base e a ordem dela: [PERSISTENCIA, a base](PERSISTENCIA.md#a-base) e
  [a ordem](PERSISTENCIA.md#a-ordem). Cada parte leva as entradas de
  autoridade de um registro **com as decisões que as autorizaram**
  (`AUDITORIA_HISTORICA`). As revogações nunca saem, e só a política se
  deduplica.
- A recusa de hoje, só de leitura: a sobreposição marca o `configure` que
  veio de uma parte de base, e a confirmação recusa com "o journal foi
  compactado depois do configure ... cancele e configure de novo"
  ([ATUALIZACAO](ATUALIZACAO.md#a-configuração-nova-pelo-quórum), passo 4).
- O patch da alternativa, validado pelo adversário e não integrado:
  `02-M1-compactacao-guarda-a-ordem-do-configure.patch`, na entrega da
  revisão da I5.2.

### As duas garantias a preservar

- **A atomicidade da AUD-JUNTO.** Cada mudança decidida pelo Gate grava,
  no mesmo registro, a execução que cita a decisão
  (`persistencia::gravar_sozinho`). Na base, cada parte de autoridade leva
  as decisões que a autorizaram: nenhuma mudança fica numa parte sem a
  decisão dela.
- **Nenhuma autoridade ou chave revogada volta.** As lápides (R1) nunca se
  apagam nem se compactam, e vencem a imagem. A base copia a história
  inteira da autoridade. Uma queda no meio deixa valendo uma região
  inteira, e a antiga nunca volta depois do avanço do contador.

### As alternativas e como cada uma preserva as duas

**(i) Manter a recusa só de leitura — a de hoje.** A compactação e a ordem
da base não mudam.

- *A AUD-JUNTO*: intocada. Nenhuma parte nova, nenhuma ordem nova; cada
  registro e cada parte continuam com a execução e a decisão juntas.
- *As revogações*: intocadas. A confirmação nunca passa depois de uma
  compactação, então nenhuma citação perdida pode reativar uma entrada que
  a `C_c` tirou ou trocou. As lápides seguem na base como sempre.
- *O custo*: o operador refaz o `configure` se o journal compactou na
  janela. Com uma `C_c` que muda o PCR 7 e variáveis sem volta, refazer
  pede o `cancel`, que hoje tranca (a decisão 1). Com a (2) aprovada, o
  `cancel` sob a `C_c` recusa, e o operador fica na `C_c` sem confirmar:
  a máquina fica viva, mas sem atualizar até a volta das variáveis.

**(ii) A ordem nova — o patch.** A base grava o estado da atualização logo
depois do registro do `configure`, numa parte só dele, e não no fim. A
confirmação funciona depois de uma compactação.

- *A AUD-JUNTO*: preservada. O estado vai numa parte **selada à parte**
  (`escrita.selar()` antes e depois), entre dois grupos. Nenhum grupo de
  autoridade se parte, e cada entrada de autoridade continua na parte das
  decisões dela. O estado da atualização não é uma entrada de autoridade da
  história: é o estado final, um só na base, como hoje — só muda a
  posição.
- *As revogações*: preservadas. Nenhuma entrada de autoridade muda de lugar
  nem sai; as lápides continuam todas na base. A confirmação vê as citações
  depois do `configure` na ordem verdadeira, e recusa, como antes da
  compactação, a entrada que a `C_c` tirou e que o journal repôs. A
  escrita continua com uma descarga e um avanço do contador, então a queda
  no meio não muda.
- *Os riscos*:
  - a base deixa de ter o estado da atualização sempre no fim; a leitura,
    a recuperação e a queda no meio da compactação pedem casos novos;
  - uma versão do Duke de antes da mudança — a volta A/B — tem de ler a
    base nova; a ordem nova respeita o piso da atualização só se a leitura
    de antes aceitar o estado no meio, o que se demonstra antes;
  - a interação com os checkpoints da P-HISTORIA (3).
- *O impacto*: `kernel/src/persistencia.rs` (a escrita da base e a
  sobreposição), os 18 casos da compactação e os das quedas.

**(iii) Adiar a compactação do coletor com uma `C_c` armada.** Com a
recusa de (i) como rede: a compactação de boot e a da região cheia
continuam.

- *A AUD-JUNTO e as revogações*: preservadas, porque a ordem da base não
  muda.
- *O risco*: a região enche mais na janela. Uma operação que não cabe
  falha, e a persistência fica indisponível até o boot seguinte compactar
  — e então a recusa de (i) vale de novo. Muda quando a compactação roda,
  o que também é persistência.

### A recomendação

**(i), mantida até a P-HISTORIA.** A ordem da base se decide junto dos
checkpoints verificáveis e do estudo da C-COMPACTA (c), com uma formatação
só. A (ii) é a que melhor preserva a operação, e o patch está pronto, mas
uma ordem nova de persistência decidida antes da P-HISTORIA pode ter de
mudar de novo nela. A (iii) é o paliativo, se o custo de (i) aparecer na
operação antes disso.

### O plano de validação (da (ii), se aprovada)

1. Os 18 casos da compactação.
2. O caso do M-1 voltando a "a confirmação passa depois da compactação", e
   o controle "a citação depois do `configure` continua recusando depois da
   compactação".
3. As quedas no meio da escrita da base com a parte nova.
4. A leitura da base nova pela versão anterior (a volta A/B).
5. A mutação que põe o estado no fim de novo morre.
6. Os casos da AUD-JUNTO: nenhuma parte da base com uma mudança sem a
   decisão.
7. As lápides: a contagem antes e depois da compactação é a mesma.
8. As duas arquiteturas e a série completa.

### O resíduo B-1 (registrado, sem proposta)

Uma entrada que a `C_c` tirou e que o journal registra de novo depois do
`configure` passa na confirmação. Quem o faz tem a permissão, e o mesmo
estado se alcança depois da confirmação. A recusa precisaria da primeira
posição de cada citação, e a saída barata travaria a confirmação a cada
troca de senha.

---

## As perguntas ao dono

1. **C-CANCEL7**: aprova que o kernel recuse o `cancel` num boot sob uma
   configuração pendente que muda as variáveis do Secure Boot (o PCR 7)?
2. **C-JANELA**: aprova recusar o `policy.write` e o `policy.assign`
   enquanto uma configuração nova espera a confirmação, com o `cancel`, a
   confirmação, as revogações e a contenção livres?
3. **C-ORIGEM**: aprova a prova de origem pelo bilhete de criação do TPM
   (o1), com a detecção (o4)?
4. **C-PEDIR**: aprova a taxa antes das recusas do pedido nativo (a) e o
   teto de quem não tem papel (b)?
5. **C-COMPACTA-ORDEM**: aprova manter a recusa de hoje (i) e decidir a
   ordem da base com a P-HISTORIA — ou prefere a ordem nova (ii) já?

---

## As novas pendentes, achadas na implementação de 14/12/2026

Cinco decisões [C] apareceram enquanto as cinco de 14/12 e o handoff se
implementavam.
Nenhuma está implementada; até a palavra do dono, vale o comportamento de
hoje, escrito como residual nas [decididas em 14/12/2026](DECISOES.md#as-decididas-em-14122026).

| # | Decisão | O que toca | A recomendação |
|---|---|---|---|
| 6 | [C-PEDIR-REMOTO](#6-c-pedir-remoto--o-dispositivo-pareado-sem-relação-válida) — o dispositivo pareado sem relação válida | um limite novo para quem pede de fora; o protocolo do enlace | (r1) + (r2) |
| 7 | [C-PEDIR-PAPEL](#7-c-pedir-papel--as-recusas-de-quem-tem-papel-antes-da-taxa) — as recusas de quem tem papel antes da taxa | a ordem das decisões no Gate para a `Sessao` e o `Remoto` | (p1) |
| 8 | [C-M1](#8-c-m1--a-troca-de-senha-de-quem-a-c_c-muda-na-janela) — a troca de senha de quem a `C_c` muda, na janela | uma recusa nova na janela da configuração | (m1) |
| 9 | [C-ACEITE-CONSOLE](#9-c-aceite-console--de-qual-console-veio-a-entrega-do-aceite) — de qual console veio a entrega do aceite | a proveniência da entrega da Fabric; o aceite do handoff pela I-1 | (B) |
| 10 | [C-ORIGEM-TRANSICAO](#10-c-origem-transicao--o-que-a-prova-de-origem-aceita-numa-transição) — o que a prova de origem aceita numa transição | a âncora dos criadores aceitos; a abertura sem journal; onde o journal os guarda | C1 (t1), C2 recusar, P1 (i) |

### 6. C-PEDIR-REMOTO — o dispositivo pareado sem relação válida

**O problema.** Um dispositivo pareado, com o enlace de pé, diz no pedido a
`relation` em nome da qual pede. Quando ela não é do par, ou é de uma
pessoa inativa (`quem_do_dispositivo`), o Gate grava um
`DENY_NOT_AUTHENTICATED` a cada pedido, antes de toda taxa: o principal não
tem papel, e a (b) aprovada — o teto de quem não tem papel — não se aplica,
porque não há processo nem titular de nascimento a cobrar. O mesmo vale para
o pedido malformado, que `auditar_invalido` grava sem taxa. E o mesmo vale
para o dispositivo com uma relação ativa cujo papel a política não tem:
`passar_pela_taxa` o deixa passar, e a recusa da decisão grava sem taxa e sem
teto. Um dispositivo pareado pode assim encher a auditoria com recusas.

**As evidências.** A investigação do lote PEDIR (14/12): a entrada do enlace
(`enlace.rs`, a entrega do pedido remoto), `quem_do_dispositivo`, e a
ausência de `passar_pela_taxa` nesse caminho. A `Sessao` foi investigada
junto e **não** é inundável sem privilégio: o canal só entrega texto depois
do aperto com uma chave do registro, e a revogação fecha a sessão.

**As alternativas.**
- **(r1)** O teto da (b) também para o `Remoto` sem relação válida, com o
  titular dado pela **chave provada do dispositivo** — não pela relação, que
  ele escolhe —, mais o balde de todos.
- **(r2)** A relação que não é do par vira erro de protocolo do enlace: a
  sessão de enlace cai, com um registro por sessão.
- **(r3)** Um balde por sessão de enlace.
- **(r4)** Nada: o dispositivo pareado é semi-confiável, e o pareamento se
  revoga.

**Os riscos.** (r1): um limite novo para quem pede de fora; o balde de todos
dividido com as chamadas de sistema locais — um par barulhento atrasa a
auditoria local dentro da parte dele. (r2): muda o protocolo e a vida da
sessão do enlace (D1–D10 continuam: é o que acontece depois de uma recusa,
não o aperto); um par com uma relação que acabou de ser revogada perde a
sessão inteira. (r3): contornável abrindo sessões novas. (r4): a auditoria
fica à mercê de qualquer par.

**O impacto arquitetural.** Nenhuma autoridade nova: o teto só decide se a
recusa se grava sozinha ou contada no registro seguinte; o Gate recusa do
mesmo jeito. A identidade do dispositivo (a chave provada no aperto) passa a
ser também a chave da conta da contrapressão — uso novo de uma identidade
existente, sem clonagem nem migração. A Fabric continua sem conceder nada.

**A recomendação.** (r1) com a chave do dispositivo como titular, mais (r2)
só para a relação que não é do par (não para a de uma pessoa inativa, que é
um estado legítimo de transição).

**O plano de validação.** Um caso com o enlace de teste nomeando relações
aleatórias: o número de registros fica no teto, o agregado diz quantos
contou, e o coletor continua disponível; um par legítimo, na mesma hora,
passa; as mutações do teto e da chave do titular; o mesmo nas duas
arquiteturas; um adversário contra a troca de chave e a abertura de sessões
em série.

### 7. C-PEDIR-PAPEL — as recusas de quem tem papel antes da taxa

**O problema.** A (a) aprovada pôs a taxa antes das recusas 1 e 2 do
**pedido nativo de um processo** (o manifesto e o canal do agente). Quatro
recusas de quem **tem** papel ainda se gravam antes da taxa:
- para um agente com chave (`Sessao`) e um dispositivo com relação ativa
  (`Remoto`): o conjunto fechado do domínio remoto, o
  `malha::so_de_processo` e o `fluxo::so_de_processo` (`decidir_o_pedido`,
  antes do orçamento);
- para o chamador com credencial **e taxa** — o agente, o dispositivo e o
  processo com papel; a pessoa no console não tem taxa, e a (p1) não a
  alcança —: o journal recusado (`persistencia::revogacoes_desconhecidas`),
  que dura o boot inteiro quando acontece.

As três primeiras excluem o `Chamador::Processo`; só o journal recusado
alcança um processo. Quem tem papel pode, repetindo um desses pedidos,
gravar acima da taxa do papel. No journal recusado, a (b) já cobre o
processo **sem** papel (o teto); a pergunta aqui é só a de quem tem papel.

**As evidências.** A investigação do lote PEDIR; o código citado. O agente
precisa de uma chave registrada e o dispositivo de uma relação ativa: não é
um caminho sem privilégio, mas o papel deles tem taxa, e ela não se aplica
aqui.

**As alternativas.**
- **(p1)** O mesmo mecanismo da (a): `passar_pela_taxa` antes de gravar
  cada uma dessas quatro recusas, para todo chamador com a taxa de um
  papel.
- **(p2)** Só para o `Remoto` e o journal recusado (o agente local já é de
  confiança do dono).
- **(p3)** Nada: o papel tem dono, e a revogação resolve.

**Os riscos.** (p1): uma recusa legítima, acima da taxa, vira `RATE_LIMIT`
em vez do motivo próprio (o registro agregado da taxa diz quantas). (p2):
deixa o agente com o mesmo buraco. (p3): a taxa do papel é contornável por
esses quatro pedidos.

**O impacto arquitetural.** Só a ordem de duas perguntas do mesmo Gate,
como na (a): nenhuma autorização nova, nenhuma recusa a menos — a recusa
sai pela taxa em vez de pelo motivo.

**A recomendação.** (p1), estendendo a (a) a todo chamador com a taxa de um
papel.

**O plano de validação.** Um caso por recusa e por chamador (`Sessao`,
`Remoto`, e o processo com papel no journal recusado): acima da taxa, `RATE_LIMIT` e nenhum registro a mais; abaixo, o
motivo de sempre; as mutações que tiram cada `passar_pela_taxa`; as duas
arquiteturas.

### 8. C-M1 — a troca de senha de quem a `C_c` muda, na janela

**O problema.** A troca da própria senha de uma pessoa que a `C_c` muda,
num boot da `C_a` depois do `configure`, tranca a confirmação — e precisa
trancar, porque a `C_c` desfaria uma troca de credencial aprovada. Com a
C-CANCEL7, sob uma `C_c` que muda o PCR 7 de forma irreversível, a máquina
fica sem confirmar e sem cancelar: o impasse que o dono apontou.

**As evidências.** A investigação do M-1 no lote JANELA (as [decididas em
14/12/2026](DECISOES.md#as-decididas-em-14122026), C-JANELA); o M-1 do
adversário do lote da troca (a seção 2 acima).

**As alternativas.**
- **(m1)** Com uma `C_c` armada, recusar o `credential.change_self` e o
  `credential.rotate` **só das pessoas que a `C_c` muda** ("confirme ou
  cancele a configuração nova antes"), e também o `credential.change_other`
  que mira uma delas; as outras pessoas trocam à vontade, e a revogação
  (`person.revoke`), a suspensão (`credential.suspend`) e a contenção não
  mudam.
- **(m2)** A (c) da seção 2, que o dono não aprovou: recusar as trocas de
  todos.
- **(m3)** Só a operação, como hoje: o texto manda não trocar a senha dessas
  pessoas na janela, e a saída é o `cancel` sob a `C_a`.

**Os riscos.** (m1): uma pessoa da `C_c` com a senha comprometida não a
troca durante a janela — mas a revogação e a suspensão dela continuam livres
(`person.revoke`, `credential.suspend`), e são a resposta de emergência.
(m3): o impasse continua possível, e só a regra de produção (nenhuma troca
irreversível do PCR 7) o evita.

**O impacto arquitetural.** Uma recusa nova na janela, pelo mesmo mecanismo
da C-JANELA (a conferência atômica com o `configure`, sob a ordem das
gravações); nenhuma autoridade nova.

**A recomendação.** (m1). Ela não bloqueia de forma indiscriminada (a
condição do dono na C-JANELA) e fecha o gatilho de credencial do impasse.

**O plano de validação.** Na suíte: a troca de uma pessoa da `C_c` recusa
na janela, também com o desafio tirado antes do `configure`; a de outra
pessoa passa; a revogação e a suspensão da pessoa da `C_c` passam; depois do
`cancel` ou da confirmação, a troca passa; as mutações da condição (todas as
pessoas, nenhuma, sem a janela); as duas arquiteturas; um adversário contra a
identificação de "as pessoas que a `C_c` muda".

### 9. C-ACEITE-CONSOLE — de qual console veio a entrega do aceite

**O problema.** A DH-4 (b), decidida em 7/12, manda o aceite do primeiro
marco do handoff vir **pelo console seguro** que já existe, e a I-1 proíbe
que ele venha da árvore de acessibilidade ou de agentes não autorizados. O
procedimento sem kernel novo é o `fabric.send` da Pessoa, no console, à
intenção `handoff.continuar` do acolhedor dela. Mas a entrega que o
acolhedor lê não diz **de qual console** ela veio:

- o filtro possível hoje — `from` vazio (não é um programa) e `device`
  vazio (não é outro Duke) — também deixa passar a sessão da Pessoa numa
  janela do Terminal (`Console::Terminal(n)`) e no console físico **sem** o
  console por cima;
- nesses dois, um agente compõe a linha pela árvore (`set_value`): a regra
  só fecha a linha no físico com o console por cima
  (`interpretador::do_console_por_cima`, `pode_editar_pela_arvore`); o Enter
  da Pessoa executa a linha como a sessão dela, e a entrega chega com `from`
  vazio — o aceite montado pela árvore, contra a I-1.

O kernel sabe os dois fatos — o console da sessão e se o console está por
cima —, mas a malha não os leva à entrega.

**As evidências.** A conferência do especialista do lote DH-4 (15/12/2026),
com as linhas: o ator `Pedinte::Pessoa` (`kernel/src/malha.rs`, o
`Canal::Pessoa`), as sessões do Terminal (`kernel/src/pessoas.rs`), a regra
da linha (`kernel/src/interpretador.rs`, `do_console_por_cima`). O agente e
a serial, outro titular, não alcançam o endpoint da Pessoa; o
`fabric.discover` dela só acha os endpoints dela.

**As alternativas.**
- **(A)** O filtro de hoje, com o resíduo escrito: o aceite vale de
  qualquer console da Pessoa, e um agente pode compor a linha que ela
  confirma (ele ainda precisa do código da tela de A e do Enter dela).
  Só programa; contraria "pelo console seguro" e a I-1.
- **(B)** O kernel marca a entrega de uma sessão de pessoa com a
  proveniência que já conhece — o console (`físico` ou `terminal:n`) e se
  foi executada no físico com o console por cima —, como já marca o `from`
  e o `device`; o acolhedor exige as duas. É proveniência atestada pelo
  kernel, não autoridade: o Gate e a Policy não mudam. Pequena
  (`politica::malha::Origem`, o ator do comando e a escrita do
  `fabric.recv`). Pode também limpar a linha na sequência segura, contra o
  que um agente deixou nela antes do Ctrl+Alt+Del.
- **(C)** Antecipar a direção da DH-4 (c): uma pergunta do próprio kernel
  no console, compartilhada com a R13-CONSENT. A forma certa a prazo, e
  maior.

**Os riscos.** (A): o aceite deixa de ser o do console seguro, e a I-1 fica
violável por um agente com a ajuda involuntária da Pessoa. (B): um campo
novo na entrega da malha (a Fabric continua infraestrutura: o campo diz de
onde veio, não concede nada); a limpeza da linha na sequência muda o que a
Pessoa vê ao chamar o console. (C): o prazo.

**O impacto arquitetural.** (B) acrescenta proveniência à entrega da
malha, do mesmo tipo do `from` e do `device`; nenhuma autoridade nova,
nenhum Gate novo, a Policy intacta. (C) cria a pergunta do kernel, que a
R13-CONSENT também usaria.

**A recomendação.** (B), com a limpeza da linha na sequência. Mantém a
(b) decidida, com o mínimo no kernel. Uma questão à parte do mesmo [C]: o
`nonce` da linha do console só cresce no canal da sessão, e a Pessoa teria
de escolher um maior que o último — com o campo da (B), o kernel pode pôr
o nonce, e a Pessoa digita só o código.

**O plano de validação.** Casos: o físico com o console por cima, aceito;
o físico por baixo das janelas, o Terminal, um programa (`from`), um agente
(outro titular) e outro Duke (`device`), recusados; a linha deixada por um
agente antes da sequência, limpa. Mutações: aceitar `from` preenchido;
aceitar `device` preenchido; outra intenção; sem pergunta aberta; ignorar a
marca do console por cima. As duas arquiteturas. Um adversário contra a
marca (pode um programa ou um agente produzi-la?).

**O que espera.** O código do aceite inteiro (a leitura das entregas no
acolhedor, o fim do código de hoje, a janela, o manual) depende do filtro,
e espera. Os outros itens do handoff (HO-A3, HO-B3, I-4a, HO-D1 e
HO-RELOGIO, HO-I1) continuam.

### 10. C-ORIGEM-TRANSICAO — o que a prova de origem aceita numa transição

O desenho da C-ORIGEM aprovada — (o1)+(o4), o `TPM2_CertifyCreation` —
achou um limite e três pontos que pedem a palavra do dono. Nada disto
está implementado.

**O problema.** A (o1) classifica quem criou o objeto selado da identidade
pelo `pcrDigest` atestado no bilhete de criação:
- **O1**, criado na medição de agora: aceito sem o journal — a garantia
  forte;
- **O2**, criado noutra medição (uma atualização, um `configure`, um
  `cancel`): só vale se o criador estiver no conjunto aceito que o journal
  desta identidade diz.

Isso fecha a injeção de uma identidade com a partição zerada (sem journal,
o conjunto aceito é vazio). **Não** fecha a injeção com um journal forjado:
o journal é cifrado e autenticado por chaves derivadas da própria
identidade, e a âncora contra retrocesso fica sob o dono do TPM. Quem
injeta `I'` conhece `I'` e escreve um journal completo dela, declarando uma
transição a partir da medição dele. Dentro do kernel nada separa esse caso
de uma transição legítima: o iniciador não confere o kernel que carrega, e
o resto está sob `I'` ou sob o dono. A proposta de 7/12 supunha um journal
confiável. A barra do atacante sobe de "selar e zerar" para "forjar o
journal de um Duke" — mas não fecha.

**C1 — a âncora dos criadores aceitos numa transição.**
- **(t1)** O conjunto do journal, com o resíduo escrito por classe, a
  detecção O2 da (o4) e a re-selagem na medição de agora. Sem modelo novo;
  o resíduo fica aberto.
- **(t2)** Só a O1. Fecha, mas a atualização e o `configure` deixam de
  abrir a identidade sem uma nova cerimônia.
- **(t3)** Uma âncora nova no TPM, que o dono não apaga: um índice NV com
  `POLICY_DELETE`, escrito só sob uma política de PCR das medições Duke,
  com os criadores aprovados. Fecha sem raiz externa, mas é custódia e
  semântica novas (o apagamento pela plataforma, o `TPM2_Clear` que apaga
  tudo, a política para as versões futuras). Não toca o índice do ICP-5.
- **(t4)** Só a detecção remota, pelos pares no aperto.

**C2 — a abertura legítima sem journal depois de uma transição.** Com a
(o1), uma identidade O2 sem journal recusa; hoje abre com aviso. O dono
confirma a recusa — ou a O2 sem journal fica como aviso, e a injeção com a
partição zerada volta a abrir.

**C3 — só se a sonda P12 falhar.** Se o `CertifyCreation` com
`TPM_RH_NULL` não puder ser autenticado por uma sessão salgada com a EK
fixada, a resposta precisaria de uma chave de atestação nova (restrita, sob
o cofre ou no endosso) ou de uma sessão de auditoria com senha. A sonda
decide se a C3 existe.

**P1 — onde o journal guarda os criadores aceitos.** A forma literal
"criador nas medições aprovadas `L`" tranca a identidade legítima depois de
um `cancel` feito na própria candidata ou de uma re-selagem num boot fora
de `L₁`. As saídas mexem na persistência (5.3):
- **(i)** `CRIADORES(k)` gravado no registro de cada escrita da área do
  selo; exato, e não depende da história que a compactação perde;
- **(ii)** o `L` anterior guardado, com a compactação esperando a
  re-selagem.

**Os riscos.** C1 (t1): a injeção com journal forjado continua possível;
(t2): a atualização fica mais cara; (t3): custódia nova e o comportamento
do índice sob o `TPM2_Clear` e o apagamento pela plataforma; (t4): só
detecta, e só com pares. C2 recusar: uma máquina cujo journal se perdeu
depois de uma atualização deixa de abrir a identidade (o caminho é uma nova
cerimônia). P1 (i): um registro novo do journal; (ii): a compactação
depende da re-selagem.

**O impacto arquitetural.** Nenhuma raiz de confiança externa em
nenhuma opção. (t3) cria um índice NV novo do Duke; as outras não. P1 muda
o que o journal guarda.

**A recomendação.** C1: **(t1)** agora, com o resíduo escrito e a detecção,
e a **(t3)** estudada como evolução, com uma sonda do índice no `swtpm` e
num TPM físico. C2: **recusar** (é o que dá à (o1) a garantia contra a
partição zerada). P1: **(i)**.

**O plano de validação.** A sonda no `swtpm` antes de tudo (doze casos,
entre eles o bilhete da hierarquia nula, a hierarquia exigida, o reinício,
o `TPM2_Clear` e a P12). Depois, por incremento: a primitiva e a área nova
com os testes do hospedeiro e as mutações; no kernel, a O1, a O2 com e sem
journal, a evidência trocada; nas bancadas da atualização e da identidade,
as transições, a re-selagem e um ponto de queda novo entre a criação e a
gravação; a bancada da medição, com a injeção sem journal recusada e a com
journal forjado escrita como resíduo. As garantias do `swtpm` separadas das
de um TPM físico.

**O que continua sem a decisão.** A primitiva do `CertifyCreation` e a
área nova do selo (os incrementos 1 e 2), depois da sonda. A abertura (o
incremento 3) entra com a O1 e a detecção, e a O2 sem journal continua
como hoje (com aviso) até a C2. As transições (o incremento 4) esperam a
C1 e a P1.

### As perguntas ao dono

6. **C-PEDIR-REMOTO**: aprova o teto do dispositivo pareado sem relação
   válida, contado pela chave dele (r1), e a queda da sessão de enlace
   quando a relação não é do par (r2)?
7. **C-PEDIR-PAPEL**: aprova estender a (a) — a taxa antes da recusa — às
   quatro recusas de quem tem papel (p1)?
8. **C-M1**: aprova recusar, na janela, a troca de senha só das pessoas que
   a `C_c` muda (m1)?
9. **C-ACEITE-CONSOLE**: aprova que o kernel marque a entrega de uma
   sessão de pessoa com o console de onde ela veio e se foi executada no
   físico com o console por cima, que o acolhedor exija as duas para o
   aceite, e que a sequência segura limpe a linha e o kernel ponha o
   `nonce` (B)?
10. **C-ORIGEM-TRANSICAO**: aprova, numa transição, o conjunto de criadores
    aceitos do journal, com o resíduo do journal forjado escrito, a
    detecção e a re-selagem na medição de agora (C1 (t1)), deixando a
    âncora nova no TPM (t3) para estudo; a recusa da abertura sem journal
    de uma identidade criada noutra medição (C2); e os criadores aceitos
    gravados em cada escrita da área do selo (P1 (i))?

## As previsíveis (15/12/2026)

As [C] que os próximos marcos vão pedir, levantadas antes de chegar a
elas (`CLAUDE.md` 5.9). **Nenhuma está aprovada.** Cada uma vem ao dono,
com a proposta completa, antes do macro-lote que a usa.

Os marcos:
- **o M1**, o handoff fechado;
- **o segundo marco**, que depende da D-1 do
  [diagnóstico](DIAGNOSTICO-ESTRATEGICO-DUKE.md#o-próximo-marco-depois-do-handoff-as-d-1-e-d-2):
  - **(a)** o M2, o metal;
  - **(b)** a consolidação da identidade e da configuração.

| # | Decisão previsível | O marco | A classe | Por que será [C] | O que já se sabe |
|---|---|---|---|---|---|
| P-1 | **C-ACEITE-CONSOLE** (9) | M1 | — | — | **decidida em 15/12/2026**, a (B) |
| P-2 | **C-ACEITE-FLUXO**: o `stream.accept` exigir o `fabric.accepted` | M1 | adiável | a semântica da autorização de um fluxo | o resíduo 6 do adversário do HANDOFF-2; a HO-I1 já separa *usar* de *abrir*, e não há exposição nova |
| P-3 | **A resolução do relógio dos programas** (HO-RELOGIO) | M1 | possível; estratégica | se a validação dos canais laterais pedir um relógio mais grosso ou com ruído, é semântica de operação nova | a HO-RELOGIO (r2), decidida, pede validar os canais laterais; até lá, nada a decidir |
| P-4 | **C-ORIGEM-TRANSICAO** (10) | (b) | — | — | **decidida em 15/12/2026**: C1 (t1), C2 recusar, P1 (i), (t3) só estudo |
| P-5 | **C-ORIGEM C3** (a atestação) | (b) | urgente se a sonda P12 falhar | uma chave ou um segredo novo de custódia | só a sonda decide se existe |
| P-6 | **O estudo da C-COMPACTA (c)**: os checkpoints verificáveis da P-HISTORIA mudando a compactação | (b) | estratégica | a semântica da persistência | a P-HISTORIA (3) e a C-COMPACTA (a) estão decididas; o estudo da (c) pode virar proposta |
| P-7 | **A forma concreta da R13-CONSENT**: que operações pedem consentimento, quem consente, o prazo e a recusa, e a pergunta do kernel (a DH-4 (c)) | (b) e a fase 13 | estratégica | um modelo de operação novo | a direção (b)+(c) está decidida; os detalhes semânticos não |
| P-8 | **R13-DESFAZER** | a fase 13 | adiável para os dois marcos | a persistência e a auditoria | já está no índice, aberta |
| P-9 | **O Secure Boot ligado na máquina física**: quem assina o iniciador, com que chave, sob que custódia, e se é PK e KEK próprios ou o caminho do fabricante | (a) M2 | estratégica | uma criptografia e uma custódia novas | o primeiro boot físico **não** depende dela, porque o Secure Boot fica desligado, como no OPERACAO; a produção com o Secure Boot depende |
| P-10 | **Outra classe de máquina** (o fTPM da AMD, sem endereço fixo, com o início pela ACPI) | (a) M2 | adiável | as garantias por classe da C-4 | o PTT da Intel é a referência; outra classe só se a máquina disponível pedir |
| P-11 | **A sonda da (t3) num TPM físico** (o índice NV que o dono não apaga) | (a) M2 | estratégica | custódia nova | é estudo, não implementação; vira proposta se a (t1) não bastar |
| P-12 | **B5-1 a B5-4** (a recuperação) | depois dos dois marcos (M4) | adiável | a custódia, a identidade e a persistência | estão no índice, abertas |
| P-13 | **O armazenamento de usuário** | depois dos dois marcos (M3) | estratégica se o dono escolher o M3 | a semântica da persistência e a relação com o armazém de autoridade | sem desenho ainda |
