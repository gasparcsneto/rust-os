# A atualização A/B

Como o Duke troca o código que decide — o kernel e os programas — sem
perder a máquina: dois slots, um manifesto assinado, a instalação por
quórum, a tentativa contada pelo iniciador, a confirmação no journal e a
volta sozinha quando a versão nova não presta. É o B1, a decisão 15.1 do
relatório de prontidão, aprovada pelo usuário em 26/10 com estas palavras:
"A/B + assinatura criptográfica + anti-rollback protegido pelo TPM".

O código: o crate [`atualizacao/`](../atualizacao) (os formatos e as regras,
testados no hospedeiro, com uma simulação de quedas de energia),
[`iniciador/src/slots.rs`](../iniciador/src/slots.rs) (o lado do firmware),
[`kernel/src/slots.rs`](../kernel/src/slots.rs) (o lado do kernel) e, no
`xtask`, [`slots.rs`](../xtask/src/slots.rs),
[`producao.rs`](../xtask/src/producao.rs) (publicar, provisionar, operar) e
[`atualizar.rs`](../xtask/src/atualizar.rs) (a bancada).

## O que não muda

A atualização não é uma segunda arquitetura de segurança. Ela passa pela
mesma cadeia de toda operação de autoridade —
identidade → autoridade → política → gate → recurso → auditoria →
proveniência → persistência:

- **Identidade**: nenhuma nova. A chave de atualização não é uma
  credencial: não entra por porta nenhuma, não prova operação nenhuma, não
  instala nada. Ela só diz quem publicou uma imagem — como a chave de um
  editor diz quem selou um código.
- **Autoridade**: a operação de quórum `system.update`, pelo mecanismo de
  quórum que já existia (`admin.revoke`): M credenciais administrativas do
  grupo da imagem assinam o mesmo pedido, sobre o mesmo desafio, a mesma
  versão da política e a mesma geração administrativa. Nenhuma credencial
  sozinha instala, e `system`/`root` não ganham `ALLOW(*)`.
- **Política**: a permissão `system.update`, enumerada como qualquer outra
  — sensível e não administrativa, como `system.power`. O papel `sistema`
  a exerce pelo gate para **escrever** a versão nova no slot inativo
  (`update.stage`); o papel de **cada** credencial que assina a instalação
  precisa tê-la; e a linha `quorum system.update M N` da política diz o M e
  o N, com o mesmo piso da revogação (M ≥ 2 e M/N ≥ 2/3). Sem a linha, a
  operação não existe.
- **Gate**: `update.stage` e `update.status` são comandos do agente como
  os outros, decididos pelo gate central, auditados, com a taxa do papel.
- **Persistência**: o estado da atualização mora no journal, ancorado no
  contador do TPM — o mesmo de ICP-5. Nenhum índice de NV novo, nenhuma
  custódia nova.
- **Auditoria**: a cadeia de sempre. Cada passo — a escrita, as
  assinaturas, a instalação, a tentativa, a confirmação, o desfazimento, a
  recusa, a regravação do controle — é um registro dela, no mesmo registro
  do journal que muda o estado quando muda.

## O disco

As partições de antes não mudam de lugar; três entram depois delas:

| partição | setores | o que guarda |
|---|---|---|
| ESP (FAT32) | 2048.. | só o iniciador, `\EFI\BOOT\BOOT{X64,AA64}.EFI` |
| raiz (Btrfs) | 100352.. | a máquina: `/etc/duke` — os registros, a política, a rede, o registro de atualização |
| estado | 428032.. | o journal (ICP-5) e, na reserva do fim, o selo da identidade do Duke (B2) |
| armazém | 460800.. | o volume do armazém |
| controle | 591872.., 1 MiB | as duas cópias do controle de boot |
| slot A | 593920.., 48 MiB | uma imagem: cabeçalho, kernel, pacote |
| slot B | 692224.., 48 MiB | a outra |

O código fica nos slots; o estado, fora deles. Uma versão nova troca o slot
inteiro e não toca a raiz, o journal nem o armazém: a identidade, as
credenciais, a política, as chaves seladas, o estado administrativo, os
arquivos, a auditoria e a proveniência continuam onde estavam. A
identidade de uma máquina de produção nasce no primeiro boot, selada no
TPM, e o selo mora na partição de estado — não num slot —, sem depender
da medição do boot: a versão nova na tentativa, a confirmada e a velha de
volta abrem a mesma (ver "A identidade do Duke" em
[`OPERACAO.md`](OPERACAO.md)). A bancada confere as duas: a versão nova
de uma imagem de produção se confirma com a identidade nascida na velha,
e a que entra em pânico na tentativa volta para a velha com ela.

## A imagem de um slot

```text
      0  cabeçalho, 4 KiB: "DUKESLT1", versão, tamanho do manifesto,
         a assinatura Ed25519 (64), a chave pública que assinou (32), o
         manifesto
   4096  o kernel ELF, sem a tabela de símbolos e sem o DWARF — até
         32 MiB, o teto do iniciador
      …  o pacote, alinhado a 4 KiB
```

O **manifesto** é texto canônico — uma grafia só, conferida pelo leitor:

```text
formato 1
arquitetura x86_64
versao 2026.10.1
geracao 7
estado 1 1
kernel 4728328 <blake2s>
pacote 3100000 <blake2s>
```

- `geracao` é o número do anti-rollback: uma versão nova tem de ter
  geração **maior** que a ativa;
- `estado` são os formatos do estado persistente que a imagem lê e grava;
  a máquina recusa uma imagem que não lê o formato de agora;
- a assinatura é Ed25519 estrita (`verify_strict`) sobre um rótulo próprio
  seguido do BLAKE2s-256 do manifesto — uma assinatura de manifesto não
  vale como selo de código nem como quórum;
- o **resumo do manifesto** (BLAKE2s-256 dos bytes dele) nomeia a imagem:
  é o que o quórum assina, o que o journal guarda e o que o controle diz.

O **pacote** é um índice simples de arquivos só de leitura (`DUKEPAC1`): os
programas do produto e os dados públicos — as âncoras TLS, a rede
principal do IC. Cada diretório do topo é montado em `/<nome>`, por cima da
raiz, como código da imagem. Nada em `etc/`: a configuração e a identidade
da máquina não vêm numa atualização.

## Quem confia em quê

- **Quem publica** tem a chave privada de atualização (`cargo xtask chave
  atualizacao`), fora da máquina, e assina o manifesto (`cargo xtask
  publicar`).
- **A máquina** tem o registro das chaves públicas em que confia,
  `/etc/duke/atualizacao` — na raiz, do provisionamento, no formato do
  registro de editores. Uma atualização não o troca (o pacote não tem
  `etc/`). O nome `desconhecido`, reservado no registro de editores, não
  é reservado aqui (`sigilo::registro::ler_linha_de_atualizacao`): o nome
  de uma chave de atualização não vai à descrição de um programa. O kernel
  acha a chave que assinou pela primeira linha que a tem, e recusa o
  registro inteiro por uma linha errada antes dela
  (`sigilo::registro::chave_de_atualizacao`, a mesma busca no `xtask`) —
  com a reserva, a máquina de antes dela, com uma chave de atualização
  assim, ficaria presa à versão que roda. Na migração, nada muda neste
  registro.
- **O kernel** confere a imagem inteira duas vezes: na instalação — o
  cabeçalho, a assinatura com uma chave do registro, a arquitetura, o
  formato do estado, o tamanho no slot, o kernel e o pacote pelos resumos,
  e a geração acima do piso — e no boot dela, antes de lhe dar autoridade.
- **O iniciador** não lê a raiz nem confere assinatura: confere resumos — o
  do manifesto do slot contra o que o controle guarda para ele, e o do
  kernel contra o do manifesto — e a forma do ELF. O resumo no controle é a
  marca da conferência que o kernel fez ao armar o slot. Conferido o kernel
  que vai rodar — e só então, depois de qualquer volta para o outro slot —,
  ele o **mede** no PCR 8 do TPM: um evento com o M do manifesto (ou, num
  disco sem os slots, com o resumo do ELF da ESP, noutro domínio), e copia o
  registro de eventos para a entrega. Sem TPM, boota e relata. É só um dado:
  nenhum selo o usa ainda — ver [R13-BOOT, I2](DECISOES.md#i2--o-iniciador-mede-o-kernel-e-entrega-o-registro-feito).
- **O controle de boot** não decide nada: é o aviso de que o iniciador
  precisa para bootar sem ler o journal. O kernel o confere contra o journal
  a cada boot e o regrava quando discordam. Quem tem o disco na mão forja um
  controle à vontade — e o kernel que boota dele se recusa, se não é a
  ativa nem a candidata do journal.

## O anti-rollback

O **piso** é a geração da imagem ativa, e mora no journal. O journal é
ancorado no contador NV do TPM (ICP-5): cada registro de estado avança o
contador, e um journal que fica atrás do contador — um disco devolvido a
uma cópia antiga — é recusado. Por isso o piso não volta atrás: voltar o
piso é voltar o journal, e voltar o journal é o que a âncora recusa.

A decisão 15.1 falava em "a versão mínima num índice do TPM" e em
"anti-rollback como o da âncora do journal". As duas leituras dão o mesmo
efeito; esta implementação fica com a segunda, que é a arquitetura já
estabelecida no ICP-5, e não cria um segundo mecanismo de custódia:

- a confirmação — a troca da ativa e o piso novo — entra num **único**
  registro do journal, que avança o contador **uma** vez. Não há uma janela
  em que o TPM diga uma versão mínima e o journal outra, como haveria com
  um índice de NV à parte, escrito antes ou depois do journal;
- o índice de NV de uma versão mínima seria um segundo contador a manter
  coerente com o primeiro, com as suas próprias quedas de energia — e o
  pedido do B1 é não inventar um segundo mecanismo de custódia;
- sem TPM — ou diante de outro, ou de um TPM limpo —, a persistência é
  recusada como em ICP-5, e com ela a autoridade: nenhuma versão se
  confirma, e nenhuma operação de autoridade passa.

Nenhuma imagem abaixo do piso ganha autoridade: o kernel que boota dela se
recusa, regrava o controle pelo journal e reinicia para a ativa.

## O fluxo inteiro

1. **Publicar** (fora da máquina): `cargo xtask publicar <chave> <versão>
   <geração>` monta a imagem — o kernel de produção, o pacote do produto, o
   manifesto — e a assina. A saída diz o resumo do manifesto. O kernel vai
   para a imagem sem a tabela de símbolos; o ELF inteiro dele fica ao lado
   dela, em `<versão>-<arch>.slot.elf`, para traduzir os endereços de uma
   máquina nessa versão (`cargo xtask simbolo --elf`).
2. **Escrever** (`update.stage`, pelo gate, papel com `system.update`): os
   bytes vão para o **slot inativo**, em pedaços, a partir de um
   deslocamento. Nada no journal: escrever não é instalar. Antes de o slot
   mudar, o controle passa a dizer o journal — o inativo, sem manifesto no
   controle, não boota no meio da escrita. Recusado com uma versão armada.
3. **Instalar** (o quórum `system.update`, `{"action":"install",
   "manifest":<resumo>}`): o kernel confere o slot inativo inteiro de novo
   — com a vez no slot presa: nenhuma escrita o muda até a operação acabar
   —, e a geração acima do piso. A candidata entra no journal no registro
   da operação (que avança o contador e a geração administrativa); depois,
   o controle passa a dizer a tentativa: o slot dela, o manifesto, e
   `TENTATIVAS` (3) tentativas.
4. **Desistir**, se se quer (`{"action":"cancel"}`, o mesmo quórum): a
   candidata sai do journal, e o controle volta a dizer só a ativa.
5. **Reiniciar** (`system.reboot`). O iniciador lê o controle, desce a conta
   de tentativas — gravada e descarregada **antes** de bootar —, confere a
   imagem nova e a entrega ao kernel no modo `tentativa`.
6. **Tentar**: o kernel novo confere a si mesmo (a assinatura com o
   registro da máquina, a arquitetura, o formato do estado, o pacote), abre
   a persistência e reconcilia com o journal: é a candidata, numa
   tentativa. Até a confirmação, ele não tem autoridade; um pânico ou uma
   falha fatal reiniciam a máquina em vez de parar.
7. **Confirmar**, no fim do boot — depois dos núcleos e antes dos programas
   e dos canais: a candidata vira a ativa e o piso sobe para a geração
   dela, num registro do journal. **É o ponto de irreversibilidade**: dali
   em diante a versão velha está abaixo do piso e não boota com
   autoridade. O controle passa a dizer a nova, com o manifesto da velha
   zerado. A autoridade volta.
8. **Voltar**, se a nova não presta: a carga recusada pelo iniciador, a
   imagem que recusa a si mesma, o pânico, a máquina que trava (e alguém a
   desliga), a energia que cai — cada boot de tentativa gasta uma. Sem
   tentativas, o iniciador boota a ativa no modo `desfeita`, e o kernel dela
   tira a candidata do journal com o motivo, e regrava o controle.

**Com a identidade do selo** (R13-I4, a I5.1; ver o
[bloco da I5.1](DECISOES.md#i51-a-b1-da-versão-com-a-identidade-feita-9122026-lote-da-troca)):
o passo 3 sela a candidata na área do selo, na geração de agora, depois do
registro e antes de o controle apontar para a tentativa; os passos 4, 7 e 8
encolhem o conjunto vivo e avançam o índice de geração do ICP-5 — o
registro com as vivas seladas para a geração seguinte, o controle de boot
dizendo o estado novo, a área, e só então o índice —: a versão que sai não
abre mais a identidade, nem com uma cópia guardada da área. Um boot na
versão que saiu, com o avanço por completar, o completa sem abrir as
sementes e reinicia na que ficou.

## A configuração nova pelo quórum

A configuração de confiança — o `/etc/duke` medido no PCR 8, menos `rede`
e `imagem` — muda pelo mesmo quórum `system.update` (R13-I4, a I5.2; ver
o [bloco da I5.2](DECISOES.md#i52-a-b1-da-configuração-e-a-atualização-conjunta-feita-10122026-lote-da-troca)).
O kernel não grava a partição de dados: o quórum aprova o **resumo** dos
bytes, e o operador escreve os mesmos bytes na raiz, fora do sistema. Só os
bytes exatos que o quórum aprovou abrem o selo da identidade.

1. **Encenar** (`configuration.stage`, um comando de agente, pelo Gate, com
   `system.update` e sem quórum): cada arquivo que muda — os bytes no
   anexo, em `path` relativo a `/etc/duke`, ou `absent` para tirá-lo —
   fica **só em memória**; `clear` descarta. Recusado com uma versão ou uma
   configuração novas armadas, sem persistência, num caminho fora da forma
   da medida (relativo, sem `.` nem `..`, até 4 níveis), com arquivos
   encenados demais (o teto de entradas da medida), nas exceções da medida
   (`rede`, `imagem`) e em `privado/chave` ou abaixo dele (a origem da
   identidade não se troca por um arquivo; um caminho abaixo faria dela um
   diretório, que a lista da instantânea traz, e a produção recusaria a
   identidade) — `configuracao_nova::encenar`.
2. **Aprovar** (`{"action":"configure","configuration":"<C_c>"}`): o
   kernel calcula o `C_c` da instantânea medida com o encenado por cima —
   pelo resumo de cada arquivo, sem reler o disco e sem os segredos já
   tomados —, confere que é o assinado (e, se o pedido traz `paths`, que é
   a lista das trocas), e confere a configuração **sobre o
   efetivo**: os interpretadores do boot sobre os arquivos trocados, o
   journal por cima. O `C_c` entra no estado da atualização do registro, ao
   lado do `C_a`, e a área do selo passa a selar `{M_a} × {C_a, C_c}`. O
   encenado trocado depois da aprovação dá outro `C`, e o quórum sobre o de
   antes é recusado.
3. **Escrever a raiz e reiniciar**: `cargo xtask configuracao escrever`
   confere o `C` aprovado antes e depois da escrita, e recusa um link em
   `etc` ou em `etc/duke` da raiz montada — a escrita sairia dela, no
   hospedeiro. Antes de trocar, **guarda o `/etc/duke` de antes** — a
   `C_a`, sem as exceções da medida — ao lado do diretório novo, em
   `<diretório>.antes-<16 dígitos do C de antes>`, com `privado/` só para
   o dono, conferido pelo `C`, e diz no fim como voltar (`cargo xtask
   configuracao escrever <diretório>.antes-<…> <raiz> --c <C_a>`); a
   escrita repetida não guarda de novo, e um guardado de outro `C`
   recusa. **O operador mantém esse diretório até a confirmação**: toda
   volta antes dela — a raiz meio escrita, o cancelamento, o boot fora do
   conjunto vivo na dimensão da configuração, a confirmação recusada —
   pede os bytes exatos da `C_a`, e o kernel não os tem. O boot sob a
   `C_c` abre a identidade; uma raiz meio escrita não abre nada — o
   operador termina a escrita, ou volta aos bytes de `C_a`, e os dois
   continuam selados até a confirmação.
   **A janela** (a C-JANELA, decidida pelo dono em 14/12/2026): com a
   `C_c` armada, o `policy.write` e o `policy.assign` recusam (`CONFLICT`,
   "ha uma configuracao nova armada"), conferidos na execução, com a ordem
   das gravações na mão — a do `configure` —: a operação decidida antes do
   `configure` e executada depois recusa também. A confirmação, as
   revogações e a contenção não mudam; o `cancel` segue a C-CANCEL7 (passo
   5). A janela não cobre tudo o que muda a autoridade: um agente revogado e
   registrado de novo, com a mesma chave e outro papel, passa — e cita o
   agente no journal, o que tranca a confirmação como qualquer citação
   (abaixo). O aperto urgente da política na janela vem pelas revogações e
   pela contenção, que passam; ou, sob a `C_a`, pelo `cancel` e então o
   `policy.write`; sob a `C_c` que muda o PCR 7, só depois de confirmar.
4. **Confirmar** (`{"action":"confirm-configuration","configuration":"<C_c>"}`),
   outra execução do quórum, só num boot que roda sob a `C_c` — a
   condição da operação, como a confirmação da versão só roda na tentativa
   dela. A conferência se refaz sobre o efetivo de agora: o que o journal
   gravou depois do `configure` e tocou o que a `C_c` traz recusa, e o
   operador cancela (sob a `C_c` que muda o PCR 7, só num boot sob a `C_a`)
   ou configura de novo. Conta o journal como o replay
   **deste** boot o leu — a fotografia da sobreposição no fim do replay
   (`persistencia::sobreposicao_do_replay`) —, e não o que este boot
   gravou: ele roda sob a `C_c`, e o que cita — a troca da própria senha
   de uma pessoa da `C_c`, um `policy.write` — parte do efetivo dela e não
   desfaz nada. O que um boot da `C_a` citou depois do `configure` conta,
   mesmo citado de novo depois sob a `C_c`; o que um boot anterior sob a
   `C_c` citou também — por isso, confirme no primeiro boot sob ela. Uma
   pessoa que a `C_c` **tira** e que o journal trouxe de volta depois do
   `configure` — a troca da própria senha num boot da `C_a` grava a linha
   inteira, e o replay a repõe ativa por cima do arquivo — também recusa:
   só o journal a manteria. Uma compactação entre o `configure` e a
   confirmação guarda a ordem (a C-COMPACTA-ORDEM): a base leva o estado da
   atualização no lugar do registro do `configure`, numa parte só dele e
   marcada, e o que o journal citou antes e depois dele fica antes e
   depois — a confirmação confere como sem a compactação. A base de uma
   versão de antes, ou a que não achou o registro do `configure`, leva o
   estado no fim, sem a marca: ali a ordem se perdeu, a confirmação recusa,
   e as compactações seguintes não a marcam de novo — o operador cancela e
   configura de novo. Na subida conjunta (a versão e a configuração),
   reinicie antes que o coletor da versão de antes compacte. Então `C_a := C_c`, e a geração
   avança: a raiz de antes não abre mais nada, nem com uma cópia da área.
   Não há confirmação automática: a configuração nova não fica
   irreversível antes de se provar governável.
5. **Cancelar** (`{"action":"cancel","configuration":"<C_c>"}`): o `C_c`
   sai, e a geração avança. Num boot que roda sob a `C_c` que muda o PCR 7,
   o cancelamento **recusa**, antes de qualquer escrita (a C-CANCEL7,
   decidida pelo dono em 14/12/2026): o avanço deixaria viva só a `C_a`,
   selada para as variáveis do Secure Boot de antes, que o kernel não grava
   — o operador confirma, ou volta as variáveis, a raiz e o iniciador de
   antes e cancela sob a `C_a`. Num boot sob a `C_c` que não muda o PCR 7,
   o cancelamento força o reinício, e o boot seguinte — com a raiz ainda nela — não abre
   nada até o operador escrever a `C_a`; antes do reinício, o log diz o que
   volta — a raiz e, se o PCR 4 ou o PCR 7 deste boot não são os que o
   journal guarda para a `C_a`, o iniciador ou as variáveis do Secure Boot
   de antes (o kernel não grava nenhum deles). Com o cancelamento cortado antes
   do avanço, o boot seguinte sob a `C_c` completa o avanço sem abrir as
   sementes e **para**, dizendo o `C` a escrever no log, na auditoria (o
   recurso do `system.update.refuse`) e no `system.info`
   (`identity.write_configuration`); o log diz também, pela mesma
   comparação dos PCR 4 e 7, se o iniciador ou as variáveis de antes
   voltam (`selo::o_que_volta`, só diagnóstico: nada abre nem recusa por
   ele). Num boot sob a `C_c` com uma versão
   nova armada — a tentativa no controle —, o cancelamento recusa: o
   reinício bootaria a tentativa com a raiz na configuração que saiu, sem
   identidade, e a volta desfaria a versão; cancele a versão antes, ou
   escreva a `C_a` e cancele num boot sob ela.

### A troca do iniciador (a C-3 (p) do PCR 4)

O iniciador aprovado mora na configuração medida,
`/etc/duke/plataforma/iniciador` (o Authenticode do `.efi`, em 64 dígitos
hexadecimais minúsculos e uma quebra de linha), e a troca dele é um
`configure` como os outros (R13-I6, I6.3): o mesmo quórum, as mesmas quedas,
a mesma ordem A1–A6, o mesmo passo R e a mesma compactação. O que ela
acrescenta é a **previsão** do PCR 4 da `C_c`:

- **O interpretador de `plataforma/`** (`configuracao_nova`): se trocam
  `plataforma/iniciador`, com a grafia única, e as variáveis do Secure Boot
  (a seção seguinte); o malformado, o iniciador removido e qualquer outro
  arquivo em `plataforma/` — também no pedido conjunto — recusam na
  conferência.
- **O `configure` que não muda a plataforma** — nem o iniciador, nem uma
  variável — copia a plataforma prevista da `C_a` para a `C_c`, sem precisar
  do registro de eventos.
- **O `configure` que troca** (e o pedido conjunto que troca) prevê, pelo
  registro de eventos **deste boot conferido depois do fecho** — nenhuma
  leitura nova, nem antes do fecho: um registro que não reproduz o PCR 4 não
  dá previsão (`configuracao_nova::plataformas_previstas`, com
  `boot_medido::prever_o_pcr4`). O PCR 4
  previsto é o dos mesmos eventos com a imagem trocada pelo Authenticode
  novo (`cadeia_tcg::prever_pcr4`), e o da `C_a`, o PCR 4 lido agora. Recusa,
  antes de gravar: sem o registro conferido; na compilação de produção, com
  a (g) deste boot inválida; com zero ou mais de uma imagem no PCR 4; com o
  registro que não reproduz o PCR 4; e com a imagem do PCR 4 que não é o
  `plataforma/iniciador` da `C_a` — "a plataforma de agora nao e a
  declarada" —, menos quando o novo é a própria imagem deste boot: o
  conserto da declaração herdada, que prevê o PCR 4 de agora e não faz
  selo nenhum aceitar outro iniciador. As duas plataformas vão no campo das
  configurações do registro da operação (o G1; ver
  [PERSISTENCIA](PERSISTENCIA.md#o-conjunto-vivo-e-a-previsão)), só nas
  formas que um caminho grava — o PCR 4 da `C_a` sempre presente nelas —, e
  o que não se lê de volta igual não se grava.
- **A confirmação** de uma troca, no boot sob a `C_c`: a condição de sempre;
  na produção, a (g) deste boot válida; a imagem do PCR 4 igual ao
  `plataforma/iniciador` da `C_c`; e o PCR 4 que o registro reproduz igual
  ao previsto — defesa: o S2 da `C_c` só abriu com ele. Depois, o A1–A6 de
  sempre revoga o iniciador de antes.
- O PCR 0 e o PCR 2 continuam os lidos agora, sempre: nenhuma janela os
  remove. O fluxo do operador está em
  [OPERACAO](OPERACAO.md#a-troca-do-iniciador-a-c-3-p-do-pcr-4).

### As variáveis do Secure Boot (a C-3 (p) do PCR 7)

As variáveis aprovadas moram na configuração medida, em
`/etc/duke/plataforma/variaveis/<PK|KEK|db|dbx>` — os bytes **exatos** de
cada uma, como o firmware as guarda e mede (para o `dbx`, a lista de
assinaturas, sem o cabeçalho de autenticação) —, e a troca delas é o mesmo
`configure` (R13-I6, I6.4). A declaração é declarativa: a variável omitida
fica como a de agora, e remover o arquivo só tira a declaração, sem prever
nada. O Duke **não** escreve as variáveis (a C-e): o operador as muda pelo
setup do firmware ou por uma ferramenta do fabricante, fora do sistema.

- **O interpretador** aceita os quatro arquivos com quaisquer bytes; o que
  se confere é a previsão. Recusa na conferência, também no pedido
  conjunto: `plataforma/variaveis/SecureBoot` — ligar ou desligar o Secure
  Boot muda as autoridades, e prevê-las é a C-c —; outra variável
  (desconhecida, fora de `PK`, `KEK`, `db` e `dbx`); e um arquivo estranho.
- **O `configure` que declara uma variável** prevê o PCR 7 pelo mesmo
  registro conferido depois do fecho (`boot_medido::prever_o_pcr7`, com a
  `cadeia_tcg::prever_pcr7` pura): os eventos do PCR 7 deste boot, com o
  resumo do `DRIVER_CONFIG` de cada variável declarada trocado pelo da
  `UEFI_VARIABLE_DATA` com os bytes novos, **na forma que o evento de agora
  usa** (a estrutura inteira ou só o dado); as `AUTHORITY` e as variáveis
  não declaradas ficam como estão. A `C_a` guarda o PCR 7 lido agora —
  cruzado com o da medição com que a identidade deste boot abriu —, e a
  `C_c`, o previsto. O PCR 4 se prevê junto, sempre: o da `C_a` e o da `C_c`
  são o de agora se o iniciador fica, e a linha de base vale também aqui (a
  imagem do PCR 4 tem de ser o `plataforma/iniciador` da `C_a`). Recusa,
  antes de gravar: sem o registro conferido; na compilação de produção, sem
  a (g) válida; com o PCR 7 que o registro não reproduz, ou fora das regras
  — um evento de variável sem a forma do resumo que se detecta, uma
  variável fora da lista, **sem evento** neste boot ou repetida (a regra
  pura exige o evento de cada uma das quatro) —; com uma variável declarada
  que a configuração nova herda sem trocar e que não é a deste boot — a
  linha de base do PCR 7, como a do iniciador no PCR 4: "a plataforma de
  agora nao e a declarada: uma variavel que a configuracao ativa declara
  ...", que se conserta no mesmo `configure`, declarando a de agora ou
  tirando a declaração —; e com as recusas do PCR 4. Um `PK` declarado que
  esvazia ou enche a chave muda o modo do Secure Boot sem declarar o
  `SecureBoot`: o `configure` o aceita e a `C_c` nunca abre — falha
  fechada, como toda previsão que o firmware não confirma.
  O iniciador e o `dbx` se trocam juntos num `configure` só: cada PCR se
  prevê pelos eventos dele.
- **A forma única** do campo (ver
  [PERSISTENCIA](PERSISTENCIA.md#o-conjunto-vivo-e-a-previsão)): com a
  candidata, as duas plataformas têm o PCR 7, ou nenhuma. O `configure`
  que não declara variável copia o PCR 7 da `C_a` do journal para as duas.
- **A confirmação** de uma `C_c` que muda a plataforma confere, no boot sob
  ela, o PCR 4 (como na troca do iniciador) e o PCR 7 que o registro
  reproduz igual ao previsto — defesa, como a do PCR 4. Depois, o A1–A6 de
  sempre revoga as variáveis de antes.

Os parâmetros assinados que a ação não usa recusam o pedido, com o
motivo, antes de qualquer efeito — `pairs` fora da instalação conjunta,
`configuration` num `cancel` com `manifest`, `paths` fora do `configure`,
e `manifest` no `configure` e no `confirm-configuration`, onde ele seria o
alvo do registro e da auditoria no lugar da configuração: o que se assina
é o que se faz.

**A janela entre o `configure` e a confirmação** — até a decisão do dono
sobre ela (a [C] da janela, em [DECISOES](DECISOES.md#a-revisão-adversarial-do-lote-da-troca-10122026)):
o journal continua aceitando, nessa janela, o que tranca a confirmação
para sempre — a troca de credencial de uma pessoa da `C_c`, ou de uma que
ela tira, ou um agente dela num boot da `C_a` depois do `configure`, e
qualquer `policy.write` ou
`policy.assign` antes da confirmação; com uma `POLITICA` gravada na
janela e uma `C_c` que muda o grupo de administradores, nem o quórum roda
no boot sob ela. Enquanto a `C_c` está armada, nenhuma versão nova se
instala. A saída é o `cancel` e os bytes exatos da `C_a` (o diretório
guardado no passo 3). A regra de operação: **confirme logo, no primeiro
boot sob a `C_c`**; desligue a máquina logo depois do `configure`, sem
gravar política nem trocar credencial de pessoa da `C_c` num boot da
`C_a`; e guarde a `C_a` até a confirmação.

**O que a conferência recusa** — com o motivo, e sempre depois do quórum:
o arquivo trocado que não se interpreta inteiro (nada cai num padrão em
silêncio); a configuração alvo com um estado 2 (ilegível); um caminho que a
versão ativa não lê, fora do pedido conjunto; a mudança que o journal
desfaria — a `politica` com uma `POLITICA` no journal ("mude-a pelo
`policy.write`"), a entrada de agente ou de pessoa que o journal cita, a
chave de administrador com lápide —; a política que vai vigorar — também
a do journal — que, com os papéis do grupo novo, dá o teto de um
administrador à serial, à autoridade local, a um serviço ou ao `remoto`,
ou deixa outro papel alcançá-lo; a política que vai vigorar sem a linha
`quorum system.update`, o grupo sem o N dela, ou menos de M
administradores ativos com `system.update`; e o registro de atualização
que não confere as versões do conjunto vivo.

**A configuração efetiva e a precedência do journal.** A configuração que
vigora é `f(M, C, J)`: os interpretadores da versão (`M`) sobre os bytes
medidos da raiz (`C`), com os padrões da versão para o que falta, e depois
o journal (`J`) por cima, no replay de `persistencia::abrir`. O journal não
se mede: é cifrado com a identidade e ancorado no TPM, e quem só tem o disco
não o escreve nem o devolve antigo. **Nos registros que guarda, ele
prevalece sobre a raiz** — por isso a conferência recusa a mudança que ele
desfaria (`persistencia::Sobreposicao`, a mesma classificação no replay e
na gravação):

| Arquivo | O que o journal sobrepõe | O `configure` |
|---|---|---|
| `politica` | a política inteira, com as linhas `quorum` (`POLITICA`, gravada pelo `policy.write`) | recusa mudar o arquivo enquanto o journal tem uma `POLITICA`: "mude-a pelo `policy.write`"; sem ela, aceita, conferida |
| `agentes` | a entrada, pela chave ou pelo nome; o papel; a remoção (`AGENTE_REGISTRADO`, `AGENTE_REVOGADO`, `PAPEL_ATRIBUIDO`) | recusa mudar, acrescentar ou tirar a entrada que o journal cita; as outras, aceita |
| `administradores` | só as lápides (o R1) | recusa acrescentar uma chave com lápide; trocar e tirar, aceita, sob a conferência do N |
| `privado/pessoas` | a pessoa, pelo id ou pelo nome; a credencial; a revogação (`PESSOA_REGISTRADA`, `CREDENCIAL_ROTACIONADA`, `PESSOA_REVOGADA`) | recusa mudar a entrada que o journal cita; uma pessoa nova, aceita |
| `atualizacao`, `editores`, `dominios`, `tempo` | nada | aceita, conferido |
| `privado/chave` | nada | recusa sempre |
| um caminho que a versão ativa não lê | nada | só no pedido conjunto |

**O limite da (b1)**: depois de uma `POLITICA` no journal, a política em
vigor é a dele, e a linha do quórum não muda mais pela raiz; o N conta o
grupo inteiro, as revogadas também, e então o tamanho do grupo fica fixo —
trocar uma chave por outra passa, crescer ou encolher o grupo, não. A
saída, hoje, é reinstalar.

**A atualização conjunta**: a instalação com `configuration` e `pairs` —
os pares `"<M>:<C>"` que se selam, `{M_a, M_c} × {C_a, C_c}`, assinados —
aprova a versão encenada e a configuração encenada juntas, no mesmo
registro. O kernel recusa se o conjunto que ele calcula é outro, e se o
registro de atualização que vai vigorar não confere as duas versões. Um
caminho que só a versão nova lê entra só aqui; quem o interpreta, na
confirmação da configuração, é a versão nova. A ordem para o operador: o
quórum, escrever a raiz, reiniciar. As confirmações são independentes — a
da versão, automática no fim do boot; a da configuração, pelo quórum. Com
uma configuração armada, a instalação sozinha de uma versão é recusada.

## O estado e a reconciliação

O journal guarda duas coisas: a **ativa** (slot, manifesto, versão,
geração) e, se há, a **candidata**; e, ao lado delas, no quarto campo da
mesma entrada (`ATUALIZACAO_ESTADO`), as configurações aprovadas — o `C_a`
e, se há, o `C_c` (R13-I4) —, que só servem para selar a identidade. O piso
é a geração da ativa. As
transições: linha de base (o primeiro boot de um slot numa máquina sem
estado), armar, cancelar (pelo quórum), confirmar e desfazer (pelo kernel,
no boot). A instalação e a desistência entram no registro da operação de
quórum; a linha de base, a confirmação e o desfazimento, num registro
próprio (`ATUALIZACAO`), que avança o contador e não a geração
administrativa. A base da compactação leva o estado, com as configurações:
com uma candidata armada, no lugar do registro do `configure` e marcado, e
a ordem entre ele e o que o journal gravou depois fica; sem a marca (uma
base de antes), a confirmação recusa (acima).

A cada boot, com a persistência aberta e antes de qualquer serviço, o
kernel confere o que o iniciador contou — o slot, o modo, o resumo do
manifesto — contra a imagem que ele mesmo conferiu, o journal e o controle,
e decide (`atualizacao::estado::reconciliar`):

| o boot | o journal | a decisão |
|---|---|---|
| fora de um slot | com estado | recusa a autoridade |
| a imagem não confere | — | numa tentativa: acaba a tentativa (falha no controle) e reinicia; fora dela: o controle volta a dizer o journal e reinicia — ou, se é a própria ativa, recusa e para |
| tentativa | sem persistência, ou sem estado | acaba a tentativa e reinicia |
| — | sem estado | linha de base |
| a candidata, numa tentativa | — | confirma no fim do boot |
| a candidata, fora de tentativa | — | recusa; o controle volta a dizer o journal |
| a ativa, desfeita ou com as tentativas a zero | candidata armada | desfaz |
| a ativa | — | segue; o controle volta a dizer o journal, se discorda |
| outra imagem — abaixo do piso, ou nem ativa nem candidata | — | recusa a autoridade; o controle volta a dizer o journal e reinicia |

Um boot recusado não decide nada: toda operação de autoridade é recusada
com o motivo (`slots::exigir`, que a persistência consulta), e o que só lê —
`update.status`, os registros, a auditoria — continua respondendo.

## As migrações

O B1 não migra nada: o formato do estado persistente — o journal e o
armazém — é o 1 (`FORMATO_DO_ESTADO`), e o código mora nos slots, longe
dele. A regra para quando um formato mudar já vale: o manifesto diz os
formatos que a imagem lê (`estado <menor> <maior>`), e a instalação e o
boot recusam uma imagem que não lê o formato de agora — a bancada tenta uma
de formato 2. Uma migração entra como uma imagem que lê o formato velho e o
novo, e só passa a gravar o novo depois da confirmação, o ponto sem volta:
antes dele, a velha, numa volta, ainda lê tudo o que a nova deixou.

A identidade também não migra: uma instalação de antes do selo medido (a
área `DUKEIDT1`) é recusada com "reinstale" — a (e2), ver [A instalação de
antes do selo medido](OPERACAO.md#a-instalação-de-antes-do-selo-medido-a-e2).
E trocar o firmware ou o Secure Boot não é uma atualização: tranca a
identidade — o iniciador se troca pela [troca
prevista](#a-troca-do-iniciador-a-c-3-p-do-pcr-4) —; ver [a regra de
operação](OPERACAO.md#trocar-o-firmware-o-iniciador-ou-o-secure-boot).

## Quedas de energia, passo a passo

O journal decide primeiro; o controle segue. Em cada fronteira:

- **na escrita da versão nova**: o slot inativo fica pela metade; o
  controle não tem manifesto para ele, o iniciador não o boota, e a
  instalação da metade é recusada pelos resumos. Escrever de novo resolve;
- **na instalação**, antes do registro: nada armado. Com o registro no
  disco — escrito, descarregado, o contador avançado ou não —: armada; o
  boot seguinte, da ativa, vê o journal armado e o controle não, e regrava
  o controle. Depois do controle: armada, inteira;
- **no boot da tentativa**: o iniciador gravou a conta antes de bootar; o
  boot seguinte tenta de novo, enquanto houver tentativas, e depois volta;
- **na confirmação**, antes do registro: a tentativa continua contando; com
  o registro: a nova é a ativa, e se o iniciador voltar para a velha, ela se
  recusa abaixo do piso e regrava o controle para a nova;
- **no desfazimento**: sem o registro, a velha desfaz de novo no boot
  seguinte; com ele, segue;
- **numa gravação do controle**: as duas cópias — a escrita vai sempre na
  que não vale, com a sequência seguinte; um rasgo estraga só ela. As duas
  estragadas: o iniciador sintetiza um controle pelos cabeçalhos dos slots
  e alterna entre eles, e o kernel o regrava pelo journal.

**Com a identidade do selo**, a instalação e o `configure` crescem o
conjunto vivo (G1 o registro, G2 a área, G3 o controle) e a confirmação, a
volta e o cancelamento o encolhem (A1 o registro, A3 o controle, A2 a área,
A4 o índice, A5 a confirmação, A6 a limpeza). Nenhuma queda tranca: o boot
seguinte completa pelo passo R, e uma versão ou uma configuração revogadas
só abrem no boot em que o passo R completa o avanço, sem as sementes e sem
subir nada. A tabela, ponto a ponto, está em [PERSISTENCIA, as
quedas](PERSISTENCIA.md#as-quedas-em-cada-ponto); a bancada corta em cada
passo da instalação e da confirmação, na confirmação da última tentativa,
no cancelamento da versão e no da `C_c`.

A simulação do crate (`atualizacao/tests/simulacao.rs`) corta a energia em
cada escrita de cada sequência — o journal, as duas cópias do controle, o
slot — e confere, depois de cada corte, que a máquina tem um slot bootável
com autoridade, que o piso não desce e que a versão abaixo dele não ganha
autoridade. A bancada (`cargo xtask atualizacao`) corta de verdade, no
emulador, em cada fronteira acima.

## Concorrência

- O slot inativo tem uma **vez**: a escrita e a instalação a tomam antes de
  ler o estado, e quem chega na vez de outro é recusado (`CONFLICT`). Uma
  instalação que armasse no meio de uma escrita não é possível: a escrita
  que tem a vez já leu o estado com a armada, e se recusa.
- Duas instalações ao mesmo tempo: uma arma; a outra é recusada pela vez,
  pela geração administrativa que mudou desde o desafio dela, ou pela
  candidata que já existe.
- A instalação, a desistência, o reinício e o desligamento passam pela ordem
  das gravações da persistência: um de cada vez. Com um reinício a caminho,
  nada da atualização começa.
- A confirmação acontece uma vez por boot, pelo kernel, no fim dele.
- Com a identidade do selo, quem grava o controle no avanço (A3) toma a vez
  do slot **antes** da ordem das gravações, nunca dentro dela — a
  instalação, o cancelamento pelo quórum, a confirmação da configuração e
  o registro do kernel no boot; a conferência da ordem das travas a vigia
  (`VEZ_DO_SLOT`). Há um avanço pendente por vez.

## O que o operador faz

```sh
# Uma vez: a chave de atualização, e a linha dela no diretório do operador
cargo xtask chave atualizacao ~/chaves/publicador-1 publicador-1 >> op/atualizacao

# Cada versão: a imagem, assinada
cargo xtask publicar ~/chaves/publicador-1 2026.11.0 2 --release

# Uma máquina nova: o disco, com a imagem no slot A
cargo xtask provisionar op --imagem target/atualizacao/2026.11.0-x86_64.slot

# Uma máquina que já roda: escrever, instalar pelo quórum, reiniciar. O
# duke.publica é a pública que a máquina mostrou no console no primeiro boot.
# O --imagem confere antes o teto do iniciador pelo manifesto: a máquina e o
# quórum não olham o tamanho do kernel, e o boot recusaria a versão armada.
cargo xtask operar maquina:7070 update.stage --imagem target/atualizacao/2026.12.0-x86_64.slot \
    --chave sistema-1 --duke duke.publica
cargo xtask operar maquina:7070 system.update '{"action":"install","manifest":"<resumo>"}' \
    --chave sistema-1 --duke duke.publica --assinatura adm-a --assinatura adm-b
cargo xtask operar maquina:7070 system.reboot --chave sistema-1 --duke duke.publica
cargo xtask operar maquina:7070 update.status --chave sistema-1 --duke duke.publica

# A configuração nova: o /etc/duke novo num diretório, encenado pelo que
# difere do que a máquina mediu, aprovado pelo C, escrito na raiz e
# confirmado no boot sob ele.
cargo xtask configuracao c etc-novo
cargo xtask operar maquina:7070 configuration.stage --configuracao etc-novo \
    --chave sistema-1 --duke duke.publica
cargo xtask operar maquina:7070 system.update '{"action":"configure","configuration":"<C>"}' \
    --chave sistema-1 --duke duke.publica --assinatura adm-a --assinatura adm-b
# (a máquina desligada, a raiz montada em /mnt/raiz; a de antes fica em
# etc-novo.antes-<C_a>, a guardar até a confirmação)
cargo xtask configuracao escrever etc-novo /mnt/raiz --c <C>
cargo xtask operar maquina:7070 system.update '{"action":"confirm-configuration","configuration":"<C>"}' \
    --chave sistema-1 --duke duke.publica --assinatura adm-a --assinatura adm-b

# A versão e a configuração juntas: a versão escrita e a configuração
# encenada, e a instalação com os quatro pares {M_a, M_c} x {C_a, C_c}.
cargo xtask operar maquina:7070 system.update \
    '{"action":"install","manifest":"<M_c>","configuration":"<C_c>","pairs":["<M_a>:<C_a>","<M_a>:<C_c>","<M_c>:<C_a>","<M_c>:<C_c>"]}' \
    --chave sistema-1 --duke duke.publica --assinatura adm-a --assinatura adm-b
```

O `update.status` diz o boot (o slot, o modo, a imagem conferida, a
versão, a geração, quem a assinou), a reconciliação, a autoridade, o
journal (o piso, a ativa, a candidata) e o controle (a cópia que vale, a
sequência, o bom, a tentativa, as restantes, a falha).

## A auditoria

| método | quando | recurso | detalhe |
|---|---|---|---|
| `update.stage` | cada pedaço escrito, ou recusado | o slot | os bytes e o intervalo, ou o motivo |
| `system.update` | cada assinatura conferida, e o desfecho do quórum | o manifesto | quem assinou, o desafio, a versão da política; instalar ou cancelar, a imagem, quem a publicou, de que slot |
| `system.update.baseline` | a linha de base | o manifesto | a imagem |
| `system.update.attempt` | a tentativa conferida | o manifesto | a imagem |
| `system.update.confirm` | a confirmação | o manifesto | a imagem |
| `system.update.rollback` | o desfazimento | o manifesto da desfeita | o motivo: a carga recusada, a recusa de si mesma, as tentativas que acabaram |
| `system.update.refuse` | um boot recusado | o manifesto do boot | o motivo, o slot e o modo |
| `system.update.control` | o controle regravado pelo journal | o manifesto do boot | o modo |
| `system.update.configuration` | cada arquivo trocado no `configure` e no pedido conjunto | o caminho | o tamanho e o resumo; sob `privado/`, só "trocado"; o ausente, "ausente" |
| `system.identity` | o nascimento, a abertura sem estado anterior, as candidatas descartadas, o reparo pedido, a recusa, e o passo R — a área reconstruída, o avanço completado, o boot fora do conjunto vivo | a pública da identidade; vazio na recusa | o que aconteceu, ou o motivo |

Os registros do kernel entram no journal no mesmo registro da transição.
A recusa de um boot, que não muda o estado, vai ao journal num registro só
de auditoria antes do reinício: gravar a auditoria pede o journal de pé, e
não a autoridade que o boot recusado acabou de perder.

## Os testes

- `cargo test -p atualizacao`: os formatos, as transições, a reconciliação
  e a simulação de quedas — cada corte de energia em cada escrita, e 3000
  rodadas aleatórias de operações, cortes, reinícios e controles estragados.
- A suíte do kernel (os casos `atualizacao:`): o `update.status`; o
  `update.stage` pelo gate, só para o papel com `system.update`; o quórum
  pelo M da política e pela permissão no papel de cada assinante; a
  compactação levando o estado; a escrita conferindo o pedaço e o slot, e
  nada começando com um reinício a caminho; e o boot recusado gravando o
  porquê no journal antes de reiniciar, sem decidir nada.
- `cargo xtask atualizacao` — a bancada, nas duas arquiteturas, pelo
  firmware (OVMF, AAVMF): a atualização inteira com o estado da máquina
  preservado; a versão velha forjada no controle e reescrita no slot; a
  carga recusada; as recusas da instalação; a desistência; as duas cópias do
  controle estragadas; sem TPM e com outro TPM; o disco que falha no slot
  inativo (o erro de mídia do disco hostil na escrita, na instalação e na
  carga); a concorrência; o caminho do operador numa imagem de produção; o
  kernel fora de um slot (ARM); e, com os pontos de queda, cada fronteira
  da instalação, da confirmação, da escrita e do desfazimento, e o pânico
  em toda tentativa — também com um núcleo secundário com a trava do
  relógio na mão quando o pânico reivindica o fim — no x86, parado pela
  NMI; no ARM, mascarado, sem ouvir a SGI —, a condição do travamento da
  CI 492, recriada por injeção, e, no x86, com a trava da paginação, que o
  reinício toma (ver
  [`PERSISTENCIA.md`](PERSISTENCIA.md#o-pânico-que-parava-na-primeira-linha-ci-492)).
  Na CI, um job por arquitetura: a bancada inteira levou 65 minutos no x86
  e 53 no ARM, antes dos dois cenários do segurador, que na CI 495
  levaram uns quatro minutos no x86 (125 e 124 s) e dois no ARM (127 s; o
  da paginação não se aplica lá).
- `cargo test -p xtask`: a chave de atualização, o registro do operador, a
  imagem conferida pelo registro; a ferramenta da configuração nova (o `C`
  de um diretório igual ao da forma do kernel, as recusas — a exceção, o
  link, o caminho fundo demais —, a escrita que só vai com o `C` aprovado e
  guarda as exceções da raiz, e o que a máquina mediu lido do
  `system.info`); e a invariante da 8.1.
- A versão com a identidade do selo (R13-I4, I4.4 e I5.1): a suíte (os
  casos `geracao:` e `versao:` — a ordem A1–A6 com o controle antes da área,
  o corte em cada passo e o passo R, a instalação que sela a candidata, a
  cópia da área de antes da confirmação, a revogação no corte, o `cancel` na
  versão do boot e a vez do slot antes da ordem) e a bancada: a imagem de
  produção cuja versão nova se confirma e a que entra em pânico e volta, a
  energia caindo em cada passo da instalação (G1–G3) e da confirmação
  (A1–A6), a confirmação na última tentativa, a revogação no corte e a cópia
  da área de antes na versão superada. Nesses cenários a imagem de produção
  leva o kernel de bancada (`imagem-de-bancada`): o de produção só faz
  nascer a identidade com a (g) da C-4, que o QEMU não dá (ele parte da
  localidade 0).
- A configuração nova (R13-I4, I5.2): a suíte (os casos `configuracao nova:`
  — a vista pelos resumos, a encenação e as recusas, a conferência sobre o
  efetivo contra o journal e a governança, o `configure` pelo quórum e o
  encenado trocado, a confirmação no boot sob a `C_c`, os pares do pedido
  conjunto, a sobreposição pela gravação e pelo replay, e a dimensão C do
  boot fora, no `cancel` e no passo R) e a bancada (`cargo xtask
  atualizacao`): a configuração nova pelo quórum na imagem de produção — a
  política de exemplo inteira encenada, a raiz escrita pela ferramenta, a
  confirmação, a raiz de antes que não abre mais —, e o cancelamento da
  `C_c` cortado entre o A1 e o A4 com a raiz nela, que para com o `C_a` a
  escrever, sem laço.

### As mutações

Cada proteção da atualização foi tirada ou enfraquecida, uma de cada vez, e
o detector mais barato que a deve pegar rodou contra ela: os testes do
hospedeiro do crate, os casos `atualizacao:` da suíte, ou cenários da
bancada (x86). A rodada de controle, sem mutação, passou em todos — o
hospedeiro, a suíte (678 de 678) e os quatro cenários dela. As vinte e
uma foram reprovadas:

| | a mutação | quem reprovou |
|---|---|---|
| M01 | o manifesto sem assinatura que confira é aceito | 2 testes do hospedeiro |
| M02 | o kernel não confere a assinatura do manifesto | a bancada: as recusas da instalação |
| M03 | a candidata não precisa de geração acima do piso | 3 testes do hospedeiro; as recusas |
| M04 | a imagem abaixo do piso ganha autoridade | 6 testes do hospedeiro; a versão velha que não volta |
| M05 | a confirmação grava o controle antes do journal | as quedas na confirmação |
| M06 | a confirmação vale para a candidata com outra imagem no boot | 8 testes do hospedeiro |
| M07 | o desfazimento é ignorado | 6 testes do hospedeiro; a carga recusada |
| M08 | a tentativa sem o journal continua | 3 testes do hospedeiro; sem o TPM |
| M09 | o `update.stage` pela permissão de leitura | a suíte: o `update.stage` pelo gate |
| M10 | a escrita responde e não escreve | a atualização inteira |
| M11 | a decisão do boot sem auditoria | o primeiro boot |
| M12 | o quórum sem a permissão no papel de quem assina | a suíte: o quórum pela política |
| M13 | o quórum com menos que o M da política | a suíte: o quórum; as recusas |
| M14 | a escrita por cima da versão armada | as recusas |
| M15 | o iniciador não confere o resumo do kernel | a carga recusada |
| M16 | o iniciador não desce a conta antes da tentativa | 5 testes do hospedeiro; o pânico na tentativa |
| M17 | a imagem de uma chave fora do registro boota e instala | as recusas |
| M18 | a recusa do boot reinicia sem gravar o porquê | a suíte: o boot recusado; a versão cancelada |
| M19 | o pânico com as interrupções como o fio as deixou | o pânico na tentativa com um núcleo parado segurando a trava do relógio (x86 e ARM) |
| M20 | o reinício do pânico sem destravar a paginação | o pânico na tentativa com um núcleo parado segurando a trava da paginação (x86) |
| M21 | a máscara do pânico depois da parada dos outros núcleos | o `cargo xtask invariantes` (a bancada do x86 não a pega) |

A M19 é a da CI 492 — a causa demonstrada pela injeção do segurador, sem
que o travamento natural se repetisse —: o handler de pânico de antes, que
deixava as interrupções ligadas — a tentativa que entra em pânico com um
núcleo parado segurando a trava do relógio não reiniciava, e a máquina
ficava parada até alguém desligá-la (ver
[`PERSISTENCIA.md`](PERSISTENCIA.md#o-pânico-que-parava-na-primeira-linha-ci-492)).
O controle, com as duas correções, passou nos cenários do pânico — os
quatro no x86 e os três que se aplicam no ARM. A M21 é a máscara no lugar
errado: depois da parada dos outros núcleos, a janela dela, no x86, é a
espera da parada, de microssegundos, e o tique que a bancada provoca vem
centenas de milissegundos depois — ela sobreviveu à bancada do x86 (no
ARM, onde a parada espera um quarto de segundo pelo segurador, não
rodou), e o `cargo xtask invariantes` confere que a máscara é a primeira
instrução do handler. A
M20 veio do adversário da correção: o reinício do
x86 acha o registrador de reinício pela ACPI, que traduz endereços pela
tabela de páginas, com a trava dela, e um núcleo parado segurando-a
deixava a tentativa parada depois do relato inteiro; só no x86 — o
reinício do ARM, pela PSCI, não passa pela tabela de páginas.

A M18 é o defeito que a bancada achou de verdade: o B1 tinha posto a
autoridade do boot na `persistencia::exigir`, e a gravação da auditoria
passava por ela — um boot recusado reiniciava sem o porquê no journal, a
não ser que o coletor da auditoria chegasse antes. A gravação da auditoria
agora pede só o journal de pé.

No ARM, quatro delas de novo, contra a bancada pelo AAVMF: a assinatura e
a chave que o kernel confere (M02, M17), o resumo do kernel que o
iniciador confere (M15) e o porquê do boot recusado (M18). O controle
passou nos três cenários e no caso do boot recusado da suíte; a M02, a M15
e a M17 foram reprovadas pelos mesmos cenários do x86. A M18 passou pela
versão cancelada no ARM — o coletor chegou ao journal antes do reinício e
levou o porquê, a corrida que o parágrafo acima descreve —, e o caso da
suíte, que pausa o coletor, a reprovou: é ele o detector dela. E a M19,
depois, nas duas arquiteturas desde o começo: no ARM o segurador,
mascarado, não ouve a SGI de parada e fica com a trava sem parar, e o
tique do núcleo que relata a tomava do mesmo jeito.

### O tamanho

O kernel de produção (release) cresceu 84 904 bytes no x86 (+2,11%) e
88 832 no ARM (+2,61%), pela soma dos segmentos carregáveis — 95 784 e
107 176 bytes no ELF sem as seções de depuração, que era o que ia no slot —
hoje vai sem a tabela de símbolos também, com os mesmos segmentos.
O iniciador foi de 42 496 para 81 920 bytes no x86 e de 34 304 para 67 072
no ARM: o controle, a GPT, o cabeçalho e o manifesto, o BLAKE2s e a forma
do ELF — sem o Ed25519, que ele não usa. Os programas não mudaram, e o teto
de 1 MiB do executável também não. A medição do kernel no PCR 8 (R13-BOOT,
I2) acrescentou 5 120 bytes a cada iniciador de release: 96 768 no x86 e
78 848 no ARM.

## O que fica de fora

- **A política da raiz não se atualiza**: ela mora em `/etc/duke`, fora
  dos slots, e uma versão nova não a toca. Uma versão cujos programas
  exercem uma permissão que a política da raiz não enumera falha fechada
  nela: a política gravada antes da DT-1 (o sub-lote (a)), sem
  `system.listen` no `sistema`, deixa o Terminal e o servidor de janelas
  com `NEGADO` nos nomes do sistema e no foco da abertura — a barra diz que
  o servidor não está no ar —, e o console físico continua. O `policy.write`
  muda a política só em memória, e o teto do administrador numa política
  dessas também não tem a permissão. Quem mantém uma política própria a
  acrescenta na raiz antes de instalar a versão — pela configuração nova,
  aprovada pelo quórum (acima), enquanto o journal não tem uma `POLITICA`.
  O mesmo vale para o `time.read` da HO-RELOGIO (o ML-3), e com uma
  diferença: ele não só falta para uma função nova — ele **tira** do
  `system.read` uma que já existia, o `system.uptime`. Numa raiz gravada
  antes dele, nenhum papel tem `time.read`: o `system.uptime` dá `NEGADO` a
  todos que o liam pelo `system.read` (o observador, o operador, os agentes,
  os processos do `sistema`), e o acolhedor, a conversa e o formulário,
  que trocaram o `system.read` por ele, ficam sem relógio — o acolhedor nem
  sobe ("sem relogio"), e o handoff para. A conferência decidida na
  [POL-RAIZ](DECISOES.md#as-exposições-achadas-no-desenvolvimento-fechadas)
  (1) — dizer, antes de armar uma atualização, as permissões que a política
  aplicável não enumera — ainda não está implementada; até ela estar, quem
  instala esta versão sobre uma raiz antiga acrescenta `time.read` aos
  papéis `sistema`, `administrador` e `observador` da raiz antes, pela
  configuração nova.
- **O iniciador não se atualiza**: ele mora na ESP, e uma versão nova dele
  vai por um provisionamento novo da ESP. Ele é pequeno e muda pouco; um
  iniciador A/B pediria um segundo carregador antes dele.
- **Sem Secure Boot**: o firmware não confere o iniciador. Quem tem o disco
  na mão troca o iniciador e o controle — e um kernel de fora de um slot,
  ou abaixo do piso, continua sem autoridade, porque é o journal ancorado no
  TPM que a dá. O Secure Boot é do firmware, fora deste incremento.
- **Sem watchdog**: uma versão nova que trava sem entrar em pânico fica
  travada até alguém desligar a máquina; o boot seguinte gasta uma
  tentativa e, sem elas, volta.
- **A ativa estragada no disco**: o kernel dela não confere, se recusa e
  para (não há outra versão com autoridade para onde ir). A recuperação é
  reescrever a mesma imagem no slot — um provisionamento do slot, ou um
  `update.stage` de outra máquina —, e o journal, intacto, a aceita de
  volta.
- **O primeiro boot**: um kernel fora de um slot, numa máquina sem estado de
  atualização no journal, não tem o que comparar — é a linha de base de uma
  máquina que nunca bootou de um slot.
