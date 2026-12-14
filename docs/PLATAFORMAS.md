# As garantias por classe de máquina

O que a identidade selada do Duke garante, e o que não garante, em cada
classe de máquina — o documento da C-4 (a) da R13-BOOT, fechada em 7/12/2026
(ver [a fechada](DECISOES.md#r13-boot-a-c-1-a-c-2-a-c-3-e-a-c-4-fechadas)):
"as garantias documentadas por classe de plataforma; a falta da IOMMU e as
limitações físicas como riscos explícitos; nenhuma garantia de hardware
físico declarada só pelo QEMU ou pelo `swtpm`".

O mecanismo — a área v2, os dois estágios, o conjunto vivo, a ordem A1–A6 e
o passo R — está em [PERSISTENCIA, Como ficou
(R13-I4)](PERSISTENCIA.md#como-ficou-r13-i4-o-selo-medido-da-identidade-e-a-geração).
Aqui está só o que ele vale. Cada afirmação diz onde o código a faz, ou que
caso a prova; o que nenhum caso prova está dito como tal.

## Antes de tudo: a produção só nasce com a (g)

A compilação de produção — a que o `cargo xtask publicar` aceita, sem
`modo-teste`, `quedas` nem `imagem-de-bancada` — **só faz nascer uma
identidade com o boot medido válido**, a (g) da C-4 (R13-I6, I6.1;
`boot_medido::conferir_para_nascer`). No nascimento, e só nele, o kernel lê
o registro de eventos antes do fecho e o avalia contra os PCR 0–7 da
leitura autenticada pela regra pura `atualizacao::cadeia_tcg`: a partida
medida em hardware — o `StartupLocality` 3 ou 4 como primeiro evento, e o
PCR 0 que se reproduz a partir dele —, um separador conferido em cada PCR
de 0 a 7, uma imagem só no PCR 4, que é o iniciador declarado em
`/etc/duke/plataforma/iniciador`, nada opaco no PCR 7, o PCR 8 do registro
só com o `ev(M)`, e o registro que reproduz os PCR lidos. Sem ela, a (f1):
"o boot medido nao e valido: a identidade nao nasce", antes de qualquer
escrita no TPM ou na área, com **cada** critério que falhou no detalhe da
auditoria `system.identity` e em `measured_boot.chain_at_birth` do
`system.info`. A chave em arquivo (`/etc/duke/privado/chave`) é recusa na
produção, antes do selo (`identidade::decidir_a_chave`; o cenário "a chave
em arquivo").

Nenhum firmware do QEMU dá a (g): o QEMU parte da localidade 0. A bancada
da identidade (`cargo xtask identidade`) confere o motivo exato — só "o
PCR 0 partiu da localidade 0" pelo OVMF e pelo AAVMF `secboot`; pelo AAVMF
`no-secboot`, "o firmware nao entregou o registro de eventos" (o 2025.11,
sem o TCG2) ou a localidade, a imagem que falta no PCR 4 e o iniciador
declarado que não se acha nele (o 2024.02) — e que nada vai para a área nem
para o TPM. Uma máquina de produção das classes sem partida em localidade 3
ou 4 (abaixo) sobe **sem identidade** — sem persistência e sem agentes. O
que segue vale para as compilações de bancada, que nascem com o mínimo da
I4 e só relatam a (g), e para a produção numa máquina que a dá. O mínimo
das de bancada (`boot_medido::minimo`: o `ev(C)` estendido e os PCR 0, 2, 4
e 7 diferentes de zero) **não** é a (g): um programa EFI que estende esses
PCR com valores quaisquer e encadeia o iniciador o satisfaz. A conferência
de uma máquina antes de instalar é a `cargo xtask plataforma avaliar`.

O relatório (`system.info`, objeto `measured_boot`): `chain`, a cadeia
avaliada **depois do fecho** em todo boot — só informação, sem o iniciador
declarado —, e `chain_at_birth`, a do nascimento, **antes do fecho**, quando
o boot nasceu ou recusou nascer. Cada uma diz `verdict` (`valid`,
`invalid`, `not_evaluated`), `when` (`after_closure`, `before_closure`),
`failures` (o texto de cada critério, em ordem), `startup_locality`,
`secure_boot` (só relatório: `empty`, `off`, `on`, `absent`, `other`),
`pcr4_images`, `pcr4_image` (o Authenticode que o firmware mediu),
`declared_loader` (o Authenticode declarado, `absent` ou `unreadable`; nulo
depois do fecho) e `pcr7_variables`. O detalhe da recusa na auditoria leva
os critérios na forma curta (`boot medido invalido: loc=0; pcr4=sem
imagem`), porque o detalhe tem teto de 96 bytes: os que não cabem viram
`+n` no fim, e a lista inteira fica no log e no `system.info`.

## As classes

| | QEMU com o `swtpm` | TPM discreto (no barramento LPC, SPI ou I2C) | TPM do firmware ou do processador (fTPM, Intel PTT) |
|---|---|---|---|
| Onde se usa | a suíte, as bancadas e a CI — nenhuma é de produção | máquinas de referência com o chip do TPM | máquinas de referência sem chip separado |
| O que o Duke provou nela | o mecanismo, de ponta a ponta | nada de ponta a ponta: nenhum caso roda num TPM físico | idem |
| O disco sozinho (roubado, clonado, devolvido a uma fotografia) | não abre: o selo só abre no TPM em que nasceu, e a EK da área se confere antes de qualquer sessão ("o disco clonado noutra maquina", na bancada da identidade) | o mesmo mecanismo | o mesmo mecanismo |
| A escuta passiva do barramento | o `swtpm` é um processo do hospedeiro: quem tem o hospedeiro tem o estado do TPM, e não há barramento a escutar | fechada pelo mecanismo: `P`, `I` e os blocos privados só andam cifrados pela sessão salgada (abaixo, A1) | não há barramento externo |
| O interpositor **ativo** no barramento (A1) | — | **aberto**: ver abaixo | sem barramento externo; vale o que o firmware garante da partida (não verificado pelo Duke) |
| O firmware que repete as medições (A3 (c)) | **aberto**: o firmware do QEMU é um arquivo do hospedeiro | aberto se o firmware se regrava sem uma raiz de medição em hardware | idem |
| O iniciador que boota sem medir (A16) | o OVMF e o AAVMF `secboot` medem o iniciador no PCR 4; o AAVMF `no-secboot` não (e a suíte do ARM nem passa por ele: sobe pelo `-kernel`) | depende do firmware medir a imagem no PCR 4 | idem |
| A identidade injetada pelo dono do TPM (A2 (d)) | **aberto** | **aberto** | **aberto** |
| A memória (sem IOMMU) | o hospedeiro lê a memória da VM | **aberto**: o Duke não programa a IOMMU | **aberto** |

O QEMU e o `swtpm` **provam o mecanismo, não a garantia de hardware
físico**. A suíte simula os boots no PCR 23
(`kernel/src/testes/boots_simulados.rs`) — a do ARM sobe pelo `-kernel`,
sem firmware —; as bancadas que
sobem pelo firmware usam o OVMF e a variante `secboot` do AAVMF
(`FIRMWARES_ARM`, `xtask/src/main.rs`), com as variáveis sem chaves. O
positivo de ponta a ponta da (g) pede o hardware da classe, fora da CI.

## O que o selo garante, em toda classe

- **Só a versão e a configuração aprovadas abrem.** O S1 e o S2 pedem os
  PCR {0, 2, 4, 7, 8} de um membro do conjunto vivo
  (`selo::PCRS_DOS_SELOS`, `kernel/src/selo.rs`; as políticas, em
  `ancora/src/estagios.rs`); outra versão, outra
  configuração ou uma raiz meio escrita não abrem nada ("identidade: o selo
  medido nasce com o indice definido, o S1 e o S2, e abre pela uniao; outra
  configuracao nao abre"). A recusa diz "a versao ou a configuracao nao sao
  as aprovadas para este selo" (`ancora::area`, `RecusaDasCandidatas`).
- **A versão ou a configuração que saem não abrem mais**, nem com uma cópia
  guardada da área, depois do avanço do índice (o A4): o S2 delas é de uma
  geração que passou ("versao: a copia da area de antes da confirmacao nao
  abre: o S1 velho da so P, e nenhum S2"; o cenário "a copia da area de
  antes da confirmacao, na versao superada" da bancada da atualização).
- **Uma candidata forjada não esconde a verdadeira**, e a forjada com a `P`
  verdadeira e outra identidade não passa: o S2 só vale com a pública da
  área e `HKDF(I') = P'` (`a_candidata_forjada_na_frente_nao_esconde_a_verdadeira`,
  no hospedeiro; "identidade: o selo medido recusa cada coisa pelo que e",
  na suíte).
- **O que sobra de uma versão superada é só negação de serviço.** O S1
  velho, numa versão velha com uma falha explorável, dá `P`; com `P` se
  avança o índice — o que mata a identidade e as sementes, como limpar o
  TPM — e se abre uma semente cujo bloco privado se tenha. O bloco não vaza:
  no disco, o journal é cifrado com `I`; no barramento, o `TPM2_Load` e o
  `TPM2_Create` levam o bloco cifrado (`com_p_o_bloco_de_uma_semente_abre_fora_da_medicao`
  documenta por que o bloco é o que guarda).

## O que não garante

### O interpositor ativo no barramento (A1)

Num TPM discreto, quem está **no** barramento — e não só o escuta —, num
boot legítimo, com os PCR certos, abre as próprias sessões com o TPM e manda
os próprios comandos: abre o S1 e o S2, e não precisa de `P`. A sessão salgada com a EK
fixada fecha a escuta passiva (`a_transcricao_nao_traz_p_i_nem_os_blocos`,
em `ancora/tests/estagios.rs`; "identidade: o selo medido nasce e abre sem
a identidade nem a P em claro no barramento", na suíte), e o `TPM2_Unseal`
que mente não abre nada ("identidade: o unseal que mente no barramento nao
abre o selo medido"). O interpositor ativo, nenhum mecanismo do Duke fecha:
é um resíduo físico da classe. O TPM do firmware ou do processador não tem
esse barramento; o que ele garante da partida é do firmware, e o Duke não o
verificou.

### O firmware que repete as medições, e o limite da abertura (A3 (c))

A medição só vale o que o firmware mede. Num firmware que não mede com o TPM
acessível — o AAVMF `no-secboot`, um firmware regravável sem uma raiz de
medição em hardware, uma opção do setup —, um programa que roda antes do
iniciador estende os PCR 0, 2, 4 e 7 com os valores legítimos e o 8 com o
`ev(M)`, e encadeia o iniciador: o S1 e o S2 abrem. Isso vale para **toda**
abertura, e não só para o nascimento; a (g) da C-4 tratará o nascimento
(o critério do desenho: o PCR 0 começado numa localidade diferente de 0,
que um programa da localidade 0 não reproduz), e o limite da abertura
continua sendo o da classe. Ver o cabeçalho de `kernel/src/boot_medido.rs`
("O mínimo não é a (f1)+(g)").

### O iniciador que boota sem medir (A16)

Sem o `EFI_TCG2_PROTOCOL`, ou com o `HashLogExtendEvent` falhando, o
iniciador **não recusa**: diz na serial e no estado da entrega, e boota
(`iniciador/src/medida.rs`, "Sem TPM, boota e relata"; o caso `sem-tpm` de
`cargo xtask medicao medida` — o do `HashLogExtendEvent` que falha, com o TPM
presente, não tem caso: o `swtpm` não o faz falhar). O kernel também não recusa por isso: a
conferência do registro de eventos é informação (a I3). Num firmware
honesto, o PCR 8 sem o `ev(M)` não é o de membro nenhum, e a identidade não
abre: é negação de serviço. O que fica é que o iniciador não é uma barreira:
quem prova qual iniciador rodou é o firmware, pelo PCR 4 — e o AAVMF
`no-secboot` 2024.02 não mede a imagem que carrega, e o 2025.11 nem publica
o TCG2 (ver a [C-4, um dado novo](DECISOES.md#c-4--r13-raizes-o-que-a-promessa-vale-em-cada-máquina)).

### A identidade injetada por quem tem o dono do TPM (A2 (d))

O Duke define os índices dele pela hierarquia do dono do TPM, com a senha
vazia, e não a muda — a custódia dela é de quem tem a máquina
(`ancora/src/lib.rs`, a senha do dono). Quem boota outro sistema na máquina
apaga os índices do Duke, define de novo o
índice de geração com a senha de uma identidade que ele conhece, e sela o
S1 e o S2 dela para a medição legítima, que é pública. O kernel a abre e
roda com ela. O que a denuncia:

- a abertura diz **"aberta sem estado anterior: reinstalacao ou injecao"**
  na auditoria (`system.identity`) e no `system.info`
  (`identity.previous_state`, `identity.notice`) quando a partição não tem
  journal **desta** identidade (`persistencia::ha_journal_desta_identidade`);
- a pública não é a que os agentes fixaram: o aperto deles recusa.

O caso "identidade: a identidade injetada pelo dono do TPM abre e diz sem
estado anterior: o residuo da C-ORIGEM, documentado e nao fechado" o
documenta. A prova de origem do selado é a C-ORIGEM, **pendente com o
dono**; até a decisão, o resíduo é este, em toda classe.

### A memória, sem IOMMU, e o boot da medição revogada

O Duke não programa a IOMMU: um dispositivo com DMA — uma placa num slot
PCIe — lê a memória, e a identidade mora nela durante o boot. Entre o
registro que revoga uma medição (o A1) e o avanço do índice (o A4), essa
medição ainda abre o S2 da geração de antes; o passo R completa o avanço no
boot em que ela é usada, sem abrir as sementes e sem subir nada ("versao: a
revogacao no corte: o boot fora do conjunto vivo completa o avanco sem
abrir as sementes, e a versao cancelada nao abre mais"). O que sobra é um
boot com a identidade na memória e nada no ar: aproveita-o só quem tem uma
falha alcançável antes do selo (a rede e o USB sobem antes) ou a memória.

## A operação até a C-3

Os selos pedem os PCR 0, 2, 4 e 7 que o firmware mede. O PCR 4 se prevê
numa troca do iniciador aprovada pelo quórum — a C-3 (p) do PCR 4, a I6.3 —,
e o PCR 7 numa troca das variáveis `PK`, `KEK`, `db` e `dbx` aprovada pelo
quórum — a C-3 (p) do PCR 7, a I6.4 —, os dois com o registro de eventos
deste boot conferido depois do fecho (ver
[ATUALIZACAO](ATUALIZACAO.md#a-troca-do-iniciador-a-c-3-p-do-pcr-4)); o
resto, não: **atualizar o firmware, pôr um driver, ligar ou desligar o
Secure Boot, ou mudar as variáveis fora do quórum, tranca a identidade e as
sementes**, e um firmware sem o registro de eventos (o ARM pelo `-kernel`,
o firmware sem TCG2) não troca nem o iniciador nem as variáveis. A regra
para o operador está em
[OPERACAO](OPERACAO.md#trocar-o-firmware-o-iniciador-ou-o-secure-boot);
o estudo da (j), só para o firmware (PCR 0), é trabalho seguinte; o PCR 2
não tem janela, e prever as autoridades de um Secure Boot ligado é a C-c.
Um carregador intermediário — um programa EFI que encadeia o iniciador,
como o `shim` — põe duas imagens no PCR 4: a produção não nasce (a (g),
`pcr4=imagens; pcr4=nao declarado`), e a (p) não prevê nada sobre ele (o
cenário "o iniciador encadeado por outro programa EFI" da bancada da
identidade, nas duas arquiteturas, com o programa EFI de bancada).

## A previsão de um acréscimo: o que falta antes da produção

O `cargo xtask plataforma calcular --variavel` (R13-I6, I6.7, encerrada no
`f29aa6f` com a CI 634 verde) monta a variável que o firmware guarda depois
de um acréscimo ao `KEK`, ao `db` ou ao `dbx`, pela regra do EDK II
([OPERACAO](OPERACAO.md#trocar-o-firmware-o-iniciador-ou-o-secure-boot)). É
uma ferramenta do operador, fora do Duke: não é autoridade, e quem decide
continua sendo o kernel, pelo PCR 7 medido. Uma previsão errada falha
fechado — a `C_c` não abre —, mas, com a variável nova gravada e sem volta,
falha fechado **para sempre** (a tranca das variáveis sem volta, no
OPERACAO, e a C-CANCEL7, com o dono).

**O que se demonstrou.** Contra um firmware, só isto: o `dbx`, com listas
de SHA-256, no AAVMF `secboot` da bancada do ARM, no modo de configuração
(`cargo xtask medicao acrescimo --arch aarch64`) — o resumo repetido, o
mesmo resumo com outro dono, a lista que some e a repetida dentro do
pacote, e o pacote todo repetido, que o AAVMF recusa sem mudar nada.

**O que não se demonstrou** contra firmware nenhum: o `KEK`; o `db`; o
x86_64 (o OVMF da bancada não tem o Secure Boot, e recusa o `SetVariable`
do `dbx`); o modo de usuário, com o PK posto, em que o firmware confere a
assinatura do pacote antes de filtrar; as listas de X.509 e os outros tipos
de resumo; a variável que ainda não existe; outra linhagem de firmware; e
qualquer máquina física. Ali a regra vale só pelos testes do hospedeiro.

**Os requisitos de validação.** Antes de a produção depender da previsão
— antes de um operador trocar, numa máquina de produção, uma variável sem
volta por uma declaração calculada pela ferramenta —, cada item abaixo
passa, com a evidência registrada, para o par variável e firmware em uso:

1. **O `KEK` e o `db`** na bancada do ARM, pelo mesmo caminho do `dbx`: o
   acréscimo pelo `SetVariable`, a leitura de volta e a comparação byte a
   byte com o previsto, com os mesmos casos (o repetido, o outro dono, a
   lista que some, o pacote todo repetido).
2. **O x86_64**, com um OVMF que tenha o Secure Boot (a variante com o SMM),
   no `KEK`, no `db` e no `dbx`, pelo programa EFI de bancada, e não pela
   loja de variáveis.
3. **O modo de usuário**, com o PK e a KEK da bancada postos e o pacote
   assinado por eles: o firmware aceita, guarda o previsto, e recusa o
   pacote de assinatura errada sem mudar a variável.
4. **As listas de X.509** e a variável que não existe, contra o firmware.
5. **A máquina física de cada classe** em que a produção vai rodar (a
   [tabela das classes](#as-classes)): numa máquina igual, fora da
   produção, o acréscimo real do fabricante, a variável lida de volta pelo
   `efivarfs` e comparada com o previsto; e a medida do PCR 7 conferida
   pelo kernel (o `configure` e a confirmação, nessa máquina igual). O
   QEMU e o `swtpm` não bastam aqui, como em toda garantia de hardware
   (C-4).

Até lá, vale a regra de operação do OPERACAO: troque uma variável só numa
máquina em que a de antes volte, ou confira antes, numa máquina igual, os
bytes que o firmware guarda; e confirme no primeiro boot sob a `C_c`.
