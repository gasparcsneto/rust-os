# Diagnóstico estratégico do Duke OS

**Data:** 15/12/2026. **Ponta da linha oficial:** `fedf90b` (C-PEDIR),
publicada, com a CI 637 vermelha em 2 dos 50 jobs — ver
[o estado de hoje](#o-estado-de-hoje-15122026).

**O que este documento é.** Uma auditoria estratégica e documental, pedida
pelo dono em 15/12/2026. Ela não muda código, decisão, prioridade nem
roteiro: tudo o que propõe está marcado como **proposta** e espera a
avaliação do dono. As evidências são as do repositório — o README (o
roteiro), o `CLAUDE.md`, `docs/DECISOES.md`, `docs/DECISOES-PENDENTES.md`,
os documentos de `docs/`, o histórico do git e as CIs —, sem auditoria nova
e sem agentes.

**Como ler a maturidade.** A escala é a do pedido (0 a 8). O que cada nível
exige aqui, para que a nota se confira:

| Nível | Nome | A evidência exigida neste diagnóstico |
|---|---|---|
| 0 | Não iniciado | nada no código nem num desenho |
| 1 | Conceitual | uma linha no roteiro ou uma proposta |
| 2 | Arquitetura especificada | um desenho escrito, com as decisões dele tomadas |
| 3 | Protótipo | código que roda o caminho principal, sem a cobertura das recusas |
| 4 | Implementado | o escopo inteiro no código, com testes, ainda sem a validação completa |
| 5 | Validado | a suíte nas duas arquiteturas, a CI verde, as mutações e o adversário onde a política os pede — **no emulador** |
| 6 | Qualificado | validado no ambiente-alvo declarado: a máquina física da classe, o TPM e o firmware reais, a duração e a carga |
| 7 | Operacional | usado de verdade, por quem não o desenvolve, com o registro do uso |
| 8 | Pronto para produção no escopo | 6 e 7, com a instalação, a atualização, a recuperação e o suporte do escopo |

**A regra que limita as notas.** Nada no Duke passou do nível 5. O
[OPERACAO](OPERACAO.md#a-máquina-física) diz que nenhuma peça da
máquina física "foi exercitada no metal por este repositório", e as
garantias de hardware da C-4 dizem que "o QEMU e o `swtpm` não bastam"
([PLATAFORMAS](PLATAFORMAS.md#a-previsão-de-um-acréscimo-o-que-falta-antes-da-produção)).
Uma CI verde é nível 5, e não prontidão para produção.

---

## 1. O painel executivo

### Onde estamos

- **Um kernel de pesquisa e engenharia, maduro no emulador.** Escrito do
  zero em Rust, nas duas arquiteturas (x86_64 e aarch64). Tem:
  - vários núcleos, processos isolados e drivers;
  - um sistema de arquivos para ler e um armazém próprio, pequeno;
  - rede com TLS, HTTP/1.1 e HTTP/2;
  - uma interface gráfica com servidor de janelas, toolkit e Terminal;
  - um modelo de autoridade único (Pessoa, Gate, Policy, auditoria);
  - persistência ancorada no TPM, atualização A/B e boot medido;
  - uma malha entre dois Dukes, com SDK.
- **Tudo validado só no QEMU**, com o `swtpm` e o OVMF/AAVMF. **Nenhuma
  máquina física** foi exercitada. A maturidade máxima de qualquer frente
  é **5**.
- **O tamanho em 85 dias** (21/09 a 15/12/2026):
  - 1561 commits;
  - kernel com 290 mil linhas, das quais 152 mil de testes;
  - xtask (as ferramentas, a bancada e a CI) com 106 mil linhas;
  - README com 22 mil linhas e `docs/` com 27 mil;
  - suíte com 1341 casos no x86 e 1327 no ARM;
  - CI de 50 jobs, umas 2 h cada.
- **A linha em curso** é a segurança da cadeia de boot e da persistência
  (a R13, as cinco [C] de 14/12) e o handoff (fase 15).
  - **Desde 30/11**, 304 commits: 42 `feat`, 70 `fix`, 75 `test`, 33
    `hardening` e 79 `docs`.
  - **O que isso mostra:** a maior parte do esforço recente é corrigir,
    endurecer e documentar o que já existe. Funcionalidade nova é a menor
    parte.

### O que já alcançamos

- **As fases 0 a 11 estão completas** no roteiro. Somam a base, as
  multitarefas, ring 3, os drivers, a operação por uma pessoa, o sistema de
  arquivos, o iniciador UEFI nas duas máquinas, SMP, a interface nativa, o
  armazenamento nativo, a rede nativa, a GPU, a composição, a árvore
  semântica, o toolkit e o Terminal.
- **A fase 12 está completa no HTTP/1.1.** Dos incrementos de
  infraestrutura, estão feitos os buffers, as taxas, a compressão, os
  cookies, o HTTP/2, o tempo autenticado (Roughtime), as âncoras do TLS e
  as cifras medidas.
- **O modelo de segurança é o diferencial do projeto e está inteiro e
  validado:** um só Gate, uma só Policy, a Pessoa como identidade durável,
  as permissões enumeradas, a auditoria encadeada, o caminho seguro da
  Pessoa (DT-1, SAS-VAL) e a contrapressão (AUD-INUNDA).
- **O boot medido e a custódia** (R13, ICP-5) estão implementados e
  validados no `swtpm`: os selos em dois estágios, a geração presa à
  identidade, a configuração e a plataforma aprovadas pelo quórum.
- **O primeiro marco da fase 15** está feito no emulador: a malha, o
  enlace entre dispositivos, o pareamento, os fluxos e o SDK v2.

### O que falta alcançar

Para um sistema operacional **utilizável por uma pessoa comum**, falta, em
ordem de distância:

1. **Hardware físico.** O sistema nunca bootou numa máquina física.
2. **A instalação.** Não há instalador: a imagem é gravada no disco por
   fora, montada por `cargo xtask provisionar`.
3. **O armazenamento de usuário.** O armazém tem tetos de 16 KiB por
   arquivo, 256 arquivos e 512 KiB no total. O Btrfs é só para ler. Não há
   onde uma pessoa guarde os documentos dela.
4. **As aplicações.** Para uso real há o Terminal, a conversa, o
   formulário e o gestor de canisters. Os outros cerca de 55 programas são
   de teste e de bancada.
5. **O hardware comum.** Uma só placa de rede física (a 82574L), sem
   Wi-Fi, sem áudio, sem armazenamento USB, sem o fTPM da AMD e sem
   aceleração gráfica.
6. **O consentimento e o desfazer** (o título da fase 13). A direção está
   decidida, mas não há implementação.
7. **A distribuição:** os pacotes (R15-PACOTES), o canal de atualização
   publicado e a recuperação depois de perder o disco (B5-1 a B5-4).

### Qual é o próximo objetivo

- **O que está em curso, autorizado:**
  - fechar a integração do handoff-2 (a I-4a e a HO-I1);
  - corrigir a CI 637;
  - a C-ORIGEM (a sonda no `swtpm`);
  - os itens seguintes do handoff.
- **O que este diagnóstico recomenda** (proposta, a decidir): depois do
  marco do handoff, o próximo objetivo estratégico é **a primeira máquina
  física qualificada** (marco M2 da [seção 7](#7-a-proposta-de-roteiro)).
  - É a única coisa que tira o projeto do teto do nível 5.
  - Várias garantias já implementadas pedem esse marco para valer: a C-4,
    os requisitos da I6.7 e o PTT.

### As atividades que contribuem para ele

- **Contribuem diretamente:**
  - a [máquina física](OPERACAO.md#a-máquina-física) já especificada;
  - os drivers do NVMe, da 82574L e do xHCI;
  - o `cargo xtask plataforma avaliar` (I6.2b);
  - os requisitos de validação da I6.7 (o item 5);
  - a bancada de duas máquinas do handoff (o incremento 5), que repetiria
    no metal o que roda no QEMU.
- **Não contribuem para ele, embora autorizadas:** a Web3/IC, o HTTP/3 e a
  presença e a continuidade (fase 15) — ver a
  [rastreabilidade](#5-a-rastreabilidade).

### As decisões que dependem do dono

| # | Decisão | O que destrava |
|---|---|---|
| D-1 | **Avaliar este diagnóstico e o roteiro proposto** ([seção 7](#7-a-proposta-de-roteiro)) | a ordem dos próximos marcos |
| D-2 | **A máquina física**: existe um PC da classe de referência disponível para o projeto? Quem opera o boot e lê o log? | M2, a qualificação (nível 6) |
| D-3 | ~~As cinco [C] de 15/12~~ — **todas decididas em 15/12/2026** ([as decididas](DECISOES.md#as-decididas-em-15122026)) | — |
| D-4 | As 17 [C] abertas do [índice](DECISOES.md#o-índice): R13-DESFAZER, as da fase 12 (SIMD, CERT-REVOGA, mTLS, PROXY, QUIC, IC-TPM, IC-VALOR, IC-OUTROS), as da fase 15 (REMOTOS, PRESENCA, CONTINUIDADE, PACOTES) e as da recuperação (B5-1 a B5-4) | as fases 12 a 15 |
| D-5 | **Um critério de parada das linhas de endurecimento** ([seção 5.3](#53-o-que-consome-sem-progresso-estratégico-demonstrável)) | o orçamento |

---

## 2. Os objetivos recuperados

### 2.1 Explicitamente aprovados pelo dono

Contam aqui só os que têm o registro de uma aprovação do dono, com a data.

| Id | O objetivo | A fonte |
|---|---|---|
| OA-1 | **A política de desenvolvimento**: multiagente, uma linha só, as invariantes, a validação | `CLAUDE.md` §1, 2/11/2026 |
| OA-2 | **O compilador fixado** e o canário | `CLAUDE.md` §4, 16/11/2026 |
| OA-3 | **A autonomia por padrão**, aprovação por exceção | `CLAUDE.md` §5, 17/11/2026 |
| OA-4 | **A eficiência computacional** | `CLAUDE.md` §6, 30/11/2026 |
| OA-5 | **As invariantes permanentes**: nenhuma ABI do Linux, a Pessoa, um Gate, uma Policy, nenhum wildcard, a Fabric sem autoridade, a identidade própria de cada dispositivo, a custódia das chaves | `CLAUDE.md` §1.7 |
| OA-6 | **As decisões fechadas** B1–B5, ICP-5, D1–D10, o Estágio 1, DN-1 e D8, DN-2 (DF-1 a DF-6), DN-3 (DS-1, DS-2) | `CLAUDE.md` §1.7; README; `docs/` |
| OA-7 | **As decididas em 30/11/2026**: M-EXEC, DT-1, COTA-SOMA, R15-HANDOFF (DH-1 a DH-3), R13-BOOT, AUD-ANEL, AUD-JUNTO, AUD-FALHA, AUD-CAMPO, R12-CERT-RAIZ | [DECISOES](DECISOES.md#as-decididas-em-30112026) |
| OA-8 | **As decididas em 7/12/2026**: C-1 a C-4 da R13, DH-4 e o aceite, POL-RAIZ, COTA-ORFAO, AUD-INUNDA, AUD-CAMPO-RESUMO, `process.fault`, os residuais C1 a C5 da DT-1, P-HISTORIA e C-COMPACTA, a Root YE e a REVOGA provisória, a direção da R13-CONSENT e da ALC-TEMP | [DECISOES](DECISOES.md#as-decididas-em-7122026) |
| OA-9 | **As decididas em 14/12/2026**: C-CANCEL7, C-JANELA, C-ORIGEM, C-PEDIR e a direção da C-COMPACTA-ORDEM | [DECISOES](DECISOES.md#as-decididas-em-14122026) |
| OA-10 | **As restrições de escopo**: não começar a portabilidade bare metal para o Raspberry Pi, a Duke Hardware Platform, nem os itens 25 a 40 | as mensagens do dono de 7/12 e 14/12 |

### 2.2 Derivados de requisitos aprovados

- **O roteiro do README (fases 0 a 15)** é, pelo `CLAUDE.md` 5.1 e 5.2, "o
  roteiro autorizado".
- **A origem de cada fase não está registrada.** O texto da fase 15 diz
  "No pedido, a 'Fase 10'", o que mostra que ela veio de um pedido do
  dono. As outras não dizem de onde vieram.
- Este diagnóstico trata o roteiro como autorizado, como o `CLAUDE.md`
  manda. Mas **não** conta cada fase como um objetivo estratégico aprovado
  em separado.

| Id | O objetivo | Derivado de |
|---|---|---|
| OD-1 | **A legibilidade por máquina**: o canal do agente, a auto-descrição, o log estruturado, uma superfície e três portas | a abertura do README ("O que torna o Duke diferente") |
| OD-2 | **Um sistema com userspace real**: ring 3, chamadas de sistema, drivers e sistema de arquivos | a abertura do README |
| OD-3 | **As fases 0 a 11**, completas | o roteiro |
| OD-4 | **A fase 12**: a comunicação de alto nível e os incrementos de infraestrutura | o roteiro |
| OD-5 | **A fase 12, Web3**: o Internet Computer | o roteiro; a ICP-5, fechada |
| OD-6 | **A fase 13**: o consentimento, a auditoria, a assinatura de código, a cadeia de boot confiável e o desfazer | o roteiro; a R13-BOOT |
| OD-7 | **A fase 14**: o hardware real e a distribuição (o instalador, A/B, as imagens assinadas, a ACPI, o NVMe, a placa real) | o roteiro |
| OD-8 | **A fase 15**: o ecossistema (a malha, o enlace, o pareamento, os fluxos, o SDK, o handoff, os remotos, a presença, a continuidade, os pacotes) | o roteiro; DN-1 a DN-3; R15-HANDOFF |
| OD-9 | **A validação das garantias de hardware** antes da produção: as classes da C-4 e os requisitos da I6.7 | a C-4 (7/12); o pedido de 14/12 |

### 2.3 Propostas ainda não aprovadas

As 17 do [índice](DECISOES.md#o-índice) e as cinco de 15/12 (D-3 e
D-4 do painel). Elas **não** são objetivos. Nenhuma está implementada, e o
trabalho que depende delas está isolado.

### 2.4 Funcionalidades sem objetivo estratégico claramente identificado

São trabalhos ligados a um item do roteiro, mas cujo **propósito para o
produto** não está escrito em lugar nenhum: nenhum documento diz que
consumidor ou que marco eles servem.

| O trabalho | O que existe | Por que o objetivo não é claro |
|---|---|---|
| **A Web3: a gestão de canisters** (ICP-4d, ICP-4e, o gestor) | a transferência ICRC-1 e a gestão de canister, só na bancada (PocketIC) | o roteiro diz o quê, não para quem: nenhum caso de uso de uma pessoa no Duke pede um canister. A ICP-5 (a semente no TPM) serve à custódia; o resto não tem consumidor escrito |
| **A ferramenta de proveniência e o canário do compilador** (§4.4) | um registro por artefato, a conferência do compilador em todo comando | justificada como engenharia; o custo (parte das 106 mil linhas do xtask) não tem medida contra o benefício |
| **A previsão das variáveis do Secure Boot** (I6.7) | `plataforma calcular --variavel` | a ferramenta serve a uma máquina física de produção que ainda não existe; o próprio texto diz que só vale depois dos cinco requisitos |
| **O HTTP/2 e os cookies** | completos e validados | nenhum programa do Duke de uso real os consome; servem à fase 12 como capacidade |

---

## 3. O inventário das capacidades

Em todas as linhas: **experimental** quer dizer só no QEMU, com o `swtpm` e
o OVMF/AAVMF; **físico** quer dizer em hardware de verdade. Nenhuma linha
tem evidência física.

| Objetivo | Feito | Parcial | Não iniciado | Validado (evidência) | Bloqueado / adiado | O que falta |
|---|---|---|---|---|---|---|
| **OD-1 a legibilidade por máquina** | o canal JSON-RPC, `agent.describe`, o log estruturado, o post-mortem, a árvore semântica | — | — | a suíte, a fumaça, a CI | — | — |
| **OD-2/OD-3 as fases 0 a 11** | todas | — | — | a suíte nas duas arquiteturas, a CI 636 (50/50) | — | o hardware físico |
| **A GPU** | o framebuffer linear, o virtio-gpu 2D | — | a aceleração | a suíte e o job `Tela virtio-gpu` | — | uma GPU física |
| **O armazenamento** | o armazém log-estruturado (journal no TPM), o Btrfs só para ler, o NVMe e o virtio-blk | o armazém com tetos (512 KiB) | o armazenamento de usuário em escala; escrever no Btrfs (decidido não fazer) | a suíte, a bancada de persistência | — | um sistema de arquivos de usuário |
| **OD-4 a rede** | IP, UDP, TCP, DHCP, DNS, TLS 1.3, HTTP/1.1, HTTP/2, a compressão, os cookies, o Roughtime, as âncoras | — | o mTLS, o *proxy*, o HTTP/3, o SIMD | a suíte, a fumaça, a fumaça real na rede principal do IC | o mTLS, o *proxy*, o QUIC e o SIMD esperam [C]; o QUIC foi adiado, sem consumidor | as quatro [C] |
| **OD-5 a Web3** | ICP-1, ICP-3, ICP-4a a ICP-4e, ICP-5, o gestor | — | as delegações, a chave dentro do TPM, a rede principal com valor | a bancada PocketIC; a rede principal só para ler | IC-TPM, IC-VALOR e IC-OUTROS esperam [C] | as [C]; um consumidor |
| **OD-6 a segurança e a autoridade** | o Gate, a Policy, a Pessoa, a auditoria encadeada, a DT-1, a SAS-VAL, a COTA-SOMA, a M-EXEC, a AUD-JUNTO/ANEL/FALHA/CAMPO/INUNDA, a C-PEDIR, a assinatura de código | — | — | a suíte, as mutações, os adversários, a CI | — | a C-PEDIR-REMOTO e a C-PEDIR-PAPEL ([C]) |
| **OD-6 o boot medido** | as I0 a I6.7, os selos em dois estágios, a geração, a configuração e a plataforma pelo quórum, a C-CANCEL7, a C-JANELA, a C-COMPACTA-ORDEM | a C-ORIGEM (a sonda) | — | o `swtpm`, o AAVMF/OVMF, a CI 634 a 636 | a C-ORIGEM-TRANSICAO e a C-M1 ([C]); as mudanças sem volta do PCR 7 em produção, vedadas pelo dono | os requisitos da I6.7 e a máquina física (OD-9) |
| **OD-6 o consentimento** | — | — | a R13-CONSENT e a ALC-TEMP (só a direção decidida) | — | a R13-DESFAZER espera [C] | o desenho e a implementação |
| **OD-7 o hardware real e a distribuição** | o NVMe, a 82574L, a ACPI (reinício, S5, botão), a PSCI, a atualização A/B com volta, as imagens assinadas, a identidade no primeiro boot, a cópia de segurança | a máquina física especificada, não exercitada | **o instalador** | a suíte e a bancada, no emulador | a recuperação (B5-1 a B5-4) espera [C]; o watchdog, de propósito | o instalador, a máquina física, a recuperação |
| **OD-8 a malha, o enlace, o pareamento, os fluxos, o SDK** | todos, no primeiro marco | — | os pacotes | a suíte, a bancada de duas máquinas do SDK | — | os pacotes ([C]) |
| **OD-8 o handoff** | os incrementos 1, 2, 3 (sem a fonte do código), 4 e 6; a I-4a e a HO-I1 escritas | o aceite em B (a DH-4 (b)) | o 5 (a bancada de duas máquinas) e o 7 (o adversário e a validação) | o 1 a 4 e o 6 na suíte e na CI; a I-4a e a HO-I1 nas mutações, em curso | o aceite espera a C-ACEITE-CONSOLE ([C] 9) | o aceite, o 5 e o 7 |
| **OD-8 os remotos, a presença, a continuidade** | — | — | todos | — | esperam [C] | um desenho cada |
| **OD-9 as garantias de hardware** | as classes da C-4 escritas; `plataforma avaliar` | a I6.7, só no `dbx` do AAVMF | a máquina física, o `KEK`, o `db`, o x86, o modo de usuário, o X.509 | o `dbx` contra o AAVMF | — | os cinco requisitos da I6.7 |

---

## 4. A matriz de maturidade

| Objetivo | Nível | A evidência | O que falta para o nível seguinte |
|---|---|---|---|
| A legibilidade por máquina (OD-1) | **5** | a suíte, a CI | 6: o canal numa máquina física |
| O kernel base: memória, multitarefa, SMP, ring 3 (fases 0, 1, 6) | **5** | a suíte nas duas arquiteturas, as mutações do SMP | 6: o boot físico, a carga longa |
| Os drivers (fase 2, NVMe, 82574L, xHCI) | **5 no modelo emulado; 0 no físico** | a suíte; o OPERACAO ("nenhuma peça foi exercitada no metal") | 6: a máquina física |
| O iniciador UEFI (fase 5) | **5** | o OVMF e o AAVMF | 6: um firmware de fabricante |
| A interface: o compositor, as janelas, o toolkit, o Terminal (fases 10, 11) | **5** | a suíte, a fumaça com o mouse | 6: uma tela física; 7: uso |
| As aplicações de usuário | **3** | o Terminal, a conversa e o formulário funcionam, mas são demonstrações do handoff e da malha | 4: um conjunto de aplicações com um propósito |
| O armazém (fase 8) | **5, no escopo de 512 KiB** | a suíte, a bancada de persistência | 6: o metal; e um escopo de usuário |
| O armazenamento de usuário | **1** | só "o armazém é para os dados de programas e agentes" | 2: um desenho |
| A rede, o TLS, o HTTP (fases 9, 12) | **5** | a suíte, a fumaça, a fumaça real (IC) | 6: a 82574L física |
| A Web3/IC | **5 na bancada; 4 na rede principal (só leitura)** | a PocketIC; a fumaça real | um consumidor; as [C] |
| O Gate, a Policy, a Pessoa, a auditoria | **5** | a suíte, dezenas de rodadas adversariais, as mutações | 6: o metal, a carga longa; 7: uso |
| O boot medido e a custódia (R13, ICP-5) | **5 no `swtpm`** | as CIs 632 a 636, as mutações da I6.6 | 6: o PTT de um PC e os requisitos da I6.7 |
| A atualização A/B | **5** | a suíte, a bancada `troca`, a CI | 6: o metal; 8: um canal de publicação |
| O consentimento e o desfazer (fase 13) | **2** | a direção decidida (R13-CONSENT, ALC-TEMP) | 3: a implementação |
| O instalador | **1** | uma linha no roteiro; o `provisionar` faz as vezes | 2: um desenho |
| A recuperação (B5) | **1** | as quatro propostas, sem decisão | as [C] |
| A malha, o enlace, o pareamento, os fluxos | **5** | a suíte, a bancada do SDK, os adversários | 6: dois dispositivos físicos |
| O SDK v2 | **5** | o job `sdk-fora` | 7: um desenvolvedor de fora |
| O handoff (o primeiro marco) | **4** | 1 a 4 e 6 feitos e validados | 5: o aceite, a bancada (5) e o adversário (7) |
| Os remotos, a presença, a continuidade, os pacotes | **1** | uma linha no roteiro; as [C] | 2: os desenhos |
| A distribuição (canal, pacotes, publicação) | **1** | o manifesto assinado e os slots existem; o canal, não | 2: um desenho |

**As três maturidades, separadas:**

- **De engenharia: alta, nível 5.** A arquitetura é coerente, as
  invariantes são conferidas por ferramenta e a cobertura de testes e
  mutações é excepcional para o tamanho do projeto.
- **Operacional: 0.** Ninguém usou o Duke fora do desenvolvimento, e ele
  nunca rodou numa máquina física.
- **Comercial: 0.** Não há produto, usuário, canal de distribuição nem
  suporte. Também não há registro de que esse seja um objetivo: nenhum
  documento do dono fala de mercado ou de usuários finais.

---

## 5. A rastreabilidade

### 5.1 O trabalho em curso, contra os objetivos

| Atividade (em 15/12) | Objetivo | Contribui para o marco atual? |
|---|---|---|
| O lote HANDOFF-2 (a I-4a, a HO-I1): mutações em curso | OD-8, o handoff | sim, é o marco atual da fase 15 |
| A correção da CI 637 (dois casos instáveis) | OA-1, a CI verde | sim: a linha oficial não fica vermelha |
| A C-ORIGEM: a sonda no `swtpm`, os incrementos 1 a 3 | OA-9; OD-6 | indireto: a identidade do dispositivo; o incremento 4 espera a [C] 10 |
| HO-D1 e HO-RELOGIO | OD-8 | sim |
| A DH-4 (b), o aceite pelo console | OD-8 | sim, mas bloqueado pela [C] 9 |
| A P-HISTORIA e a C-COMPACTA | OA-8; OD-6 | não diretamente: a persistência de longo prazo |
| A POL-RAIZ, a COTA-ORFAO, a AUD-CAMPO-RESUMO, o `process.fault` | OA-8 | não: exposições pequenas, aprovadas |

### 5.2 Os achados

- **Atividades sem objetivo claramente definido:** as da
  [seção 2.4](#24-funcionalidades-sem-objetivo-estratégico-claramente-identificado).
- **Redundantes:**
  - **O texto sobre a mesma coisa em vários lugares.** O roteiro do
    README, o `DECISOES.md`, o `DECISOES-PENDENTES.md` e os `docs/` de
    cada tema repetem o estado. O parágrafo do roteiro (README, "O estado
    das decisões") está **desatualizado**: ainda põe "à frente" a SAS-VAL,
    feita em 7/12, e a integração do lote da troca, feita.
  - **Os números de cada CI** são registrados no README, em parágrafos que
    o tornaram um diário (22 mil linhas).
- **Desproporcionais ao benefício esperado:**
  - **As linhas de endurecimento iterativas.** ICACHE-1 a 12, HIGIENE-1 a
    4, os lotes A9 a A18 do xtask, e as rodadas de revisão 5 a 16: umas 40
    tarefas de revisão e correção de revisão. O `CLAUDE.md` 6.2 manda
    encerrar por escrito "uma linha de rodadas que só acha o que é baixo".
    A HIGIENE foi encerrada assim; a ICACHE não tem o encerramento
    escrito.
  - **A I6.7**, uma ferramenta de previsão do firmware para uma máquina de
    produção que não existe.
  - **A suíte da hora e do SMP com casos que medem tempo** no emulador. Ela
    é cara de manter na CI compartilhada: a CI 637 caiu por isso.
- **Que não contribuem para o marco atual** (o handoff): a Web3/IC, o
  HTTP/2, os incrementos da fase 12 e a I6.7. Todos estão autorizados.
  Nenhum é interrompido por este diagnóstico.

### 5.3 O que consome sem progresso estratégico demonstrável

**As evidências:**

- **A proporção dos commits desde 30/11:** 14% `feat`, contra 86% de
  correção, teste, endurecimento e texto.
- **A cascata de decisões:** cada lote de [C] aprovado gerou [C] novas.
  As cinco de 14/12 deram cinco em 15/12, achadas na implementação. Isso é
  sinal de rigor, mas também de que a frente da R13 e da persistência
  **não converge sozinha**.
- **Uma série local completa leva 7,2 h e a CI, 2 h.** Cada lote, mesmo
  pequeno, paga as duas.

**A leitura:** a fronteira da R13, da persistência e da autorização está
sendo **aprofundada** antes de o sistema ter tocado no metal. Ali se cria
garantia (a qualidade é real), mas pouca capacidade nova de produto.

**A proposta, não decisão (D-5):** um critério escrito de parada para as
linhas de endurecimento:

- uma linha se encerra quando duas rodadas seguidas só acham o que é
  baixo;
- uma [C] nascida da implementação de outra entra na fila do dono, e não
  vira um lote antes de a frente principal fechar o marco dela.

---

## 6. A visão de produto: a distância até um sistema utilizável

| Dimensão | Hoje | Para ser utilizável por uma pessoa | A distância |
|---|---|---|---|
| **A instalação** | a imagem gravada por fora (`provisionar`) | um instalador que particiona, grava e faz nascer a identidade | **grande** |
| **A inicialização** | o UEFI e o iniciador próprio, no emulador | o boot num PC comum, com o Secure Boot do fabricante ou um caminho de assinatura | **grande**: o iniciador não é assinado e o Secure Boot fica desligado na máquina física |
| **A segurança** | o modelo inteiro, validado | o mesmo, qualificado no metal | **média**: falta a qualificação, não o desenho |
| **A estabilidade** | a suíte e as mutações; a CI com casos instáveis de tempo | horas e dias de uso sem pânico | **desconhecida**: não há teste de longa duração nem de uso |
| **O desempenho** | medido no QEMU: a tela cheia em 7 ms, o ChaCha20 a 317 MiB/s | o mesmo no metal | **desconhecida** |
| **A interface gráfica** | o compositor, as janelas, o toolkit, o Terminal | um ambiente com o navegador de arquivos, as configurações e o editor | **grande** |
| **As aplicações** | o Terminal e as demonstrações | as de todo dia | **muito grande** |
| **O armazenamento** | 512 KiB de armazém; o Btrfs só para ler | os documentos da pessoa, GBs | **muito grande** |
| **A rede** | a cabo, virtio ou 82574L; o TLS e o HTTP/2 nos programas | o Wi-Fi e as placas comuns | **grande** |
| **O hardware** | uma classe, especificada e não exercitada | as máquinas comuns | **muito grande** (e as frentes de hardware próprio estão fora, por decisão) |
| **As atualizações** | A/B com volta, o manifesto assinado, o quórum | um canal publicado, a atualização automática | **média** |
| **A recuperação** | a volta da A/B, a cópia de segurança na mesma máquina | perder o disco ou trocar de máquina | **grande** (B5-1 a B5-4) |
| **O ecossistema** | a malha entre dois Dukes, o handoff parcial | os aplicativos de terceiros, os pacotes | **grande** |
| **O SDK** | o v2, publicado, com o modelo de projeto e o job de fora | a documentação, os exemplos, os pacotes | **média** |
| **A distribuição** | nenhuma | as imagens publicadas, o site, o canal | **total** |

**A síntese.** O Duke de hoje é um **kernel de referência** com um modelo
de autoridade de nível de pesquisa, e não um sistema operacional
utilizável. Faltam três saltos:

1. **O metal:** a qualificação física e o instalador.
2. **O uso:** o armazenamento de usuário e as aplicações.
3. **A distribuição:** o canal, os pacotes e a recuperação.

Nenhum deles é bloqueado por uma decisão fechada; dois esperam decisões do
dono: as B5 e os pacotes.

---

## 7. A proposta de roteiro

> **Proposta.** Não é uma prioridade estratégica definitiva: espera a
> avaliação do dono (D-1). Até lá continua o roteiro autorizado.

### 7.1 Os objetivos prioritários propostos

1. **P1 — Fechar o marco do handoff**, o marco atual da fase 15, e
   congelar a fase 15 nele até o M2.
2. **P2 — A primeira máquina física qualificada**, que leva a malha, a
   persistência e o boot medido ao nível 6.
3. **P3 — O uso por uma pessoa**: o armazenamento de usuário e um conjunto
   mínimo de aplicações.
4. **P4 — A instalação e a recuperação**: o instalador e as B5.
5. **P5 — O consentimento e o desfazer** (o título da fase 13).

### 7.2 Os marcos verificáveis

| Marco | O que entrega | Depende de | O critério de conclusão (verificável) | O risco ou bloqueio |
|---|---|---|---|---|
| **M0 — A linha verde** | a CI 637 corrigida; o HANDOFF-2 integrado; o parágrafo do roteiro atualizado | — | a CI verde, 50/50, no commit; o README sem o que já foi feito listado como a fazer | nenhum |
| **M1 — O handoff fechado** | o aceite (DH-4 (b)), a bancada de duas máquinas (incremento 5), o adversário e a validação (7) | a [C] 9 (C-ACEITE-CONSOLE) | o NB07 e o NB07b a NB07d verdes nos quatro pares, em depuração e em release; o adversário sem crítico nem alto; a CI verde | **a [C] 9 bloqueia o aceite** |
| **M2 — O metal** | o boot, o canal, o NVMe, a 82574L, o teclado USB, o TPM (PTT), a persistência e a atualização A/B num PC da classe de referência | **D-2, a máquina** | o log do boot físico registrado; `plataforma avaliar` aprovado; a suíte da operação (os comandos do OPERACAO) no metal; os requisitos 1 a 5 da I6.7 para a classe; 72 h ligado sem pânico | **a máquina física**; o iniciador não assinado; o fTPM da AMD fora |
| **M3 — O uso** | um armazenamento de usuário (um desenho novo; os tetos de hoje são do armazém de autoridade) e duas ou três aplicações de todo dia | M2, para medir no metal; uma decisão de escopo | uma pessoa guarda, abre e edita documentos de MBs; as aplicações com a árvore semântica e a auditoria | é possivelmente uma [C] (persistência) |
| **M4 — A instalação** | o instalador; as B5 decididas | M2; a decisão das B5 | uma instalação do zero num PC da classe, sem o `xtask`; a restauração depois de perder o disco, se a B5-2 for aprovada | as B5 esbarram em fechadas (B2, R1, R6) |
| **M5 — O consentimento** | a R13-CONSENT, a ALC-TEMP, a R13-DESFAZER | a [C] R13-DESFAZER | a fase 13 completa no roteiro | a [C] |

### 7.3 As capacidades que faltam, por marco

- **M2:** a experiência de operar uma máquina física, e o registro dela.
- **M3:** um sistema de arquivos de usuário.
- **M4:** o instalador.
- **M5:** a interface do consentimento.

### 7.4 O caminho crítico

```
M0 ──► M1 ──► M2 ──► M3 ──► M4
        ▲      ▲             ▲
     [C] 9    D-2          B5-1..4
```

M2 é o gargalo: tudo o que é nível 6 ou mais passa por ele, e ele depende
de um recurso **fora do repositório**, a máquina. M5 pode correr em
paralelo a M3 e M4 quando a [C] dele for decidida.

### 7.5 O próximo marco estratégico recomendado

1. **M0 agora**: ele já está em curso e é trabalho autorizado.
2. **Depois, M1 e M2 juntos**:
   - **M1** espera a [C] 9 e termina com pouco trabalho.
   - **M2** espera a máquina (D-2) e é o que mais muda a maturidade do
     projeto por unidade de esforço: um boot físico bem-sucedido, ou mal
     sucedido, ensina mais que outra rodada de endurecimento no emulador.

**Se a máquina não estiver disponível**, a alternativa é **M3** no
emulador:
- o armazenamento de usuário e as aplicações;
- o ganho de uso do sistema, sem tocar a R13 nem a persistência de
  autoridade — com a ressalva de que o desenho do armazenamento pode ser
  uma [C].

---

## 8. O estado de hoje (15/12/2026)

- **A ponta publicada:** `fedf90b`, a C-PEDIR, com a série local inteira
  verde.
- **A CI 637 caiu em 2 dos 50 jobs:**
  - **`Testes (aarch64, suite 1/3)`:** o caso `pedir: a serie que sai da
    vaga...` contou 13 séries perdidas, contra as 16 que ele exige.
    - **A causa:** o balde do titular era secado por pedidos e se encheu
      de novo no meio, num hospedeiro lento.
    - **A correção:** um gancho só da suíte, `secar_teto_de_teste`, que
      deixa a conta sem relógio.
  - **`Tela virtio-gpu (x86_64, 2/2)`:** o caso `smp: o tique do x86 vem
    pela grade comum do TSC...` esperava a interrupção por 200 µs fixos.
    - **A correção:** esperar até a interrupção chegar, ou até 1 ms antes
      do prazo.
  - As duas correções estão no lote ML-0, com o V2 verde nas duas
    arquiteturas.
- **Em curso:**
  - as mutações do HANDOFF-2: as 18 que não são equivalentes, mortas;
  - os commits do lote, e o V3 dele (os lints, as duas suítes e as
    bancadas `enlace`, `pareamento`, `fluxo` e `sdk`) antes da publicação.
- **Esperando o dono:** D-1 a D-5 do painel.
- **Depois do diagnóstico, em 15/12/2026:**
  - o dono aprovou a metodologia dos lotes e dos macro-lotes (`CLAUDE.md`,
    seções 7 e 5.9) — a resposta ao D-5 está nela: 7.6 e 6.2;
  - o dono aprovou as cinco [C] novas e a ordem dos macro-lotes (ML-0 →
    ML-1 → ML-3 → ML-4 → ML-2 → ML-5), para concluir o M1.
  - O roteiro proposto (D-1) e a máquina física (D-2) continuam com ele.

---

## O próximo marco depois do handoff: as D-1 e D-2

**Data:** 15/12/2026.

**O que este documento é.** Uma análise, para o dono decidir o marco
estratégico que vem depois do M1 (o handoff seguro entre dois Dukes).

**Recomendar não é aprovar.** Nada aqui começa uma frente nova, de
hardware físico ou de Raspberry Pi. As fontes são o
este diagnóstico,
o `docs/OPERACAO.md` (a máquina de referência e a máquina física) e o
`docs/PLATAFORMAS.md` (as classes da C-4 e os requisitos da I6.7).

- **A D-1** é a pergunta "qual é o marco depois do M1".
- **A D-2** é a pergunta "há uma máquina física e quem a opera". A
  resposta dela decide se uma das opções da D-1 é possível.

---

### 1. Onde o projeto estará no fim do M1

- **Pela ordem decidida:** ML-0 → ML-1 → ML-3 → ML-4 → ML-2 → ML-5.
- **Ao fim do ML-4:** o handoff fecha no nível 5 (validado no emulador), e
  a fase 15 conclui o primeiro marco.
- **Depois dele ainda vêm o ML-2 (a carga) e o ML-5** (a identidade e a
  configuração). Os dois já estão aprovados e não dependem da D-1.

A D-1 decide o que vem **depois do ML-5**, ou o que se intercala com ele.

---

### 2. A D-1: as opções para o marco seguinte

#### Opção A — M2, o metal: a primeira máquina física qualificada

- **O que entrega.** O Duke bootando, guardando estado, entrando na rede e
  sendo operado num PC da classe de referência, com:
  - o log de cada peça;
  - a persistência e a A/B exercitadas;
  - o TPM real medindo;
  - os requisitos da I6.7 cumpridos para essa classe.

  É a passagem do nível 5 para o 6 nas frentes que a máquina exercita.
- **O que destrava:**
  - toda afirmação de produção;
  - as garantias da C-4 por classe;
  - o item 5 dos requisitos da I6.7;
  - a parte "TPM físico" da C-ORIGEM, que o dono quer separada do
    `swtpm`;
  - os números reais de desempenho e de estabilidade.
- **O que custa no software:** pouco código novo, porque a máquina física
  já está especificada e os drivers existem. O custo está:
  - no ciclo de tentar, ler o log e corrigir num hardware que não é o
    modelo do QEMU;
  - no que aparecer de diferente no firmware de verdade: as tabelas ACPI,
    o PCIe, o xHCI, o TPM e o relógio.
- **O que pede de fora do repositório:** a máquina e alguém que a opere
  (a D-2).
- **As [C] previsíveis (P-9 a P-11 da análise anterior):**
  - **o Secure Boot ligado** (quem assina o iniciador): não bloqueia o
    primeiro boot, que vai com ele desligado, como o OPERACAO manda;
  - **outra classe de máquina:** só se a disponível não for Intel com PTT;
  - **a sonda da (t3) num TPM físico:** estudo.
- **Os riscos:**
  - um firmware que desvie do modelo (a ordem de boot, o VMD, o PIT
    parado);
  - a ausência de porta serial nos PCs de hoje: o canal do agente vai pela
    rede (TCP 7070) e o log pela tela;
  - o tempo de ida e volta: cada tentativa depende de uma pessoa.
- **O critério de conclusão** (do diagnóstico):
  - o log do boot físico registrado;
  - `cargo xtask plataforma avaliar` aprovado;
  - os comandos de operação do OPERACAO funcionando no metal;
  - os requisitos 1 a 5 da I6.7 para a classe;
  - 72 h ligado sem pânico.

#### Opção B — M3, o uso: o armazenamento de usuário e as aplicações

- **O que entrega:**
  - um lugar para os documentos de uma pessoa (o armazém de hoje tem 512
    KiB, e o Btrfs é só para ler);
  - duas ou três aplicações de todo dia, sobre o toolkit e a árvore
    semântica.

  Tudo no emulador.
- **O que destrava:** o primeiro uso do sistema por alguém que não o
  desenvolve, o nível 7 numa máquina virtual.
- **O que custa:** um desenho novo de armazenamento, que é o maior item, e
  as aplicações. É mais código que a A.
- **As [C] previsíveis:** o armazenamento de usuário (a semântica da
  persistência e a relação com o armazém de autoridade; a P-13).
  Provavelmente também os limites e a cota por pessoa.
- **Os riscos:** o tamanho, e um desenho de persistência novo ao lado do
  journal de autoridade.

#### Opção C — a fase 13: o consentimento e o desfazer

- **O que entrega:**
  - a R13-CONSENT (a direção (b)+(c) decidida) e a ALC-TEMP;
  - a R13-DESFAZER, que ainda é uma [C] aberta.

  Fecha o título da fase 13: quem pediu, o que foi feito, e o desfazer.
- **O que destrava:** a promessa central do projeto, um agente com o
  mesmo poder de uma pessoa sob um modelo mais forte. E a forma (C) do
  aceite do handoff.
- **As [C] previsíveis:**
  - a forma concreta do consentimento (a P-7);
  - a R13-DESFAZER (a P-8).
- **Os riscos:** semânticas novas de operação e de persistência, o que
  quer dizer várias [C] no caminho.

#### Opção D — o resto da fase 15: os recursos remotos, a presença e a continuidade

- **O que entrega:** os marcos seguintes do ecossistema, cada um com um
  desenho e uma decisão próprios.
- **A observação:** aprofunda a frente mais avançada (a malha), em vez de
  levar outra ao nível seguinte. Todas são [C] abertas no índice.

#### A comparação

| | A — o metal | B — o uso | C — o consentimento | D — o ecossistema |
|---|---|---|---|---|
| A maturidade que sobe | 5 → 6, em quase todas as frentes | 1 → 4/5 (o armazenamento, as aplicações) | 2 → 4/5 (a fase 13) | 1 → 4/5 (uma frente nova da 15) |
| O código novo | pouco | muito | médio | médio, por marco |
| As [C] no caminho | 0 para o primeiro boot; 1 a 3 para a produção | 1 ou 2 | 2 ou mais | 1 ou mais por marco |
| Depende de fora do repositório | **sim: a máquina e uma pessoa** | não | não | não |
| Quem consome hoje | as garantias já escritas (C-4, I6.7, C-ORIGEM) | ninguém ainda | o aceite (C) e os agentes | ninguém ainda |
| O risco principal | o ciclo de correção no metal | o tamanho | as semânticas novas | a profundidade sem uso |

#### A recomendação para a D-1

**A opção A, o M2, se a D-2 tiver resposta.** As razões:

1. **É a única que tira o projeto do teto do nível 5.** As outras
   acrescentam capacidade num ambiente que nunca encontrou hardware de
   verdade.
2. **Várias garantias já implementadas a esperam:** a C-4 por classe, o
   item 5 da I6.7, a separação `swtpm`/TPM físico da C-ORIGEM, que o dono
   pediu, e as medidas reais.
3. **Pede pouco código e poucas [C],** e nenhuma [C] para o primeiro boot.

**Se a D-2 não tiver resposta** (não há máquina, ou ninguém para
operá-la), a recomendação é a **B**:
- dá ao sistema um uso real no emulador;
- não toca a R13 nem a persistência de autoridade, com a ressalva de que
  o desenho do armazenamento é uma [C] e vem antes, num pacote.

A C e a D ficam para depois, porque cada uma pede mais [C] novas do que
entrega de maturidade.

---

### 3. A D-2: a máquina física

#### O que a máquina precisa ser

É a do OPERACAO, "A máquina física", que já está especificada:

| Peça | O que o Duke espera |
|---|---|
| Processador | x86_64 |
| Firmware | UEFI, sem o CSM, com o **Secure Boot desligado** (o iniciador não é assinado) |
| Disco | **NVMe** no M.2, com o namespace 1 em blocos de 512 bytes (um de 4 KiB é recusado; reformata-se com `nvme format --lbaf=` noutra máquina) |
| TPM 2.0 | o **PTT da Intel** (pela CRB) ou um discreto (pela TIS), no endereço fixo `0xFED4_0000`. O fTPM da AMD **não** é suportado: os buffers dele vêm da tabela `TPM2`, que o Duke não lê |
| Rede | uma **Intel 82574L** numa porta PCIe (a placa avulsa de um gigabit). As do chipset (I217, I219), as Realtek e as Broadcom não têm driver |
| Teclado | USB numa porta da raiz do xHCI (sem hub), ou PS/2 |
| Vídeo | o modo que o firmware deixa |

**No firmware, antes do primeiro boot:**
- o TPM ligado e limpo;
- o NVMe sem o VMD (sem o modo "RAID" ou "RST");
- o boot pelo NVMe;
- onde houver a opção, o *8254 Clock Gating* desligado.

**Um PC de escritório com processador Intel**, desses de mini PC ou de
torre, com um slot PCIe x1 livre para a 82574L, é o perfil mais provável
de servir sem nenhuma mudança.

#### Como ela seria operada

- **A imagem:** a de `cargo xtask provisionar`, a de produção, com as
  chaves do operador. Ela é gravada no NVMe por fora; o instalador ainda
  não existe.
- **O log e o canal:**
  - **o log do boot** sai na tela;
  - **o canal do agente** vai pela rede, TCP 7070, com `cargo xtask
    operar <ip>:7070 ...` a partir de outro computador;
  - **sem porta serial,** que os PCs de hoje quase nunca têm, o que
    acontece antes da rede só se lê na tela.
- **Quem faz o quê:**
  - **o dono, ou alguém dele:** grava a imagem, liga a máquina, fotografa
    ou transcreve a tela quando o boot para antes da rede, e roda os
    comandos de operação (ou deixa o canal TCP alcançável);
  - **o coordenador:** prepara a imagem, o roteiro de cada tentativa, os
    comandos e a leitura dos resultados, e corrige o que aparecer.
- **O ciclo:** cada tentativa é um boot. O número de tentativas é
  desconhecido, e depende de quanto o firmware de verdade se desvia do
  modelo.

#### O que a D-2 precisa responder

1. **Existe uma máquina** com o perfil acima, ou o dono pode obter uma? A
   82574L é barata e avulsa; o processador Intel com PTT é o ponto que
   decide.
2. **Quem a opera,** e com que disponibilidade: quantas tentativas por
   semana?
3. **É uma máquina fora da produção?** O item 5 dos requisitos da I6.7
   pede trocar variáveis do Secure Boot **numa máquina igual, fora da
   produção**. O dono já vedou a troca irreversível do PCR 7 **na
   produção**, e esta seria uma máquina de teste. É preciso confirmar que
   ela pode ter as variáveis mudadas, e até trancar a identidade dela, sem
   perda.
4. **O que o canal pode alcançar.** A rede da máquina e a do computador
   que a opera precisam se ver na porta 7070. Este diagnóstico não propõe
   ligar a sessão de desenvolvimento à máquina; isso seria decidido à
   parte, se fosse útil.

#### Os riscos e as respostas

| Risco | A resposta |
|---|---|
| a máquina não tem PTT (é AMD) | só com um TPM discreto, ou outra classe (a [C] P-10) |
| a placa de rede não é a 82574L | instalar uma 82574L avulsa; escrever o driver da placa da máquina seria frente nova |
| o boot para antes da rede | a leitura é pela tela, e a tentativa seguinte leva mais registro no log da tela |
| o firmware não solta o xHCI, ou o PIT está parado | já previstos no OPERACAO; o log diz qual |
| a primeira tentativa tranca a identidade | é a razão de a máquina ser de teste: um `TPM2_Clear` e uma reinstalação recomeçam |

---

### 4. O que o dono decide

1. **A D-1:** o marco depois do M1. A recomendação é a A (o M2), se a D-2
   tiver resposta, e a B (o M3) se não tiver.
2. **A D-2:** a máquina (o perfil da seção 3), quem a opera e se ela é de
   teste, fora da produção.

**Nada começa antes dessas respostas.** Até o fim do ML-5 o trabalho segue
a ordem já decidida. Se a D-1 for a A, o ML-5 pode se intercalar com o
M2, porque a qualificação física usa as mesmas bancadas da identidade e da
atualização, e a parte "TPM físico" da C-ORIGEM vem dela.

---

## Os macro-lotes (decididos em 15/12/2026)

A ordem é ML-0 → ML-1 → ML-3 → ML-4 → ML-2 → ML-5, para concluir o M1. As
validações são as do `CLAUDE.md` 7: um V3 e um V5 por macro-lote, e, nas
áreas críticas, os sublotes identificáveis, com o V2, o V4 e o V3
intermediário das bancadas da área.

| Macro-lote | As tarefas | O objetivo | A área | O V3 compartilhado | Depende de |
|---|---|---|---|---|---|
| **ML-0 — HANDOFF-2 e a CI 637** (em curso) | a I-4a; a HO-I1; os achados do adversário; as duas correções da CI 637; o texto (as decisões 9 e 10, as decididas de 15/12, o diagnóstico, a eficiência e o `CLAUDE.md` 5.9 e 7) | o M0: a linha verde, e o handoff mais perto do M1 | a malha (crítica: a autorização entre dispositivos) | os lints, as duas suítes, `enlace`, `pareamento`, `fluxo` e `sdk` | — |
| **ML-1 — Ferramentas** | o filtro da suíte pelo `xtask` (`DUKE_CASOS`); a receita da bissecção com ele; a estabilidade dos casos que esperam um tempo fixo (como a CI 637); o reequilíbrio da `Atualização (aarch64)`, medido antes; a redução da repetição no README (o diário das CIs) | a velocidade de todo macro-lote seguinte (a seção 7) | não crítica; mas o veredito da suíte é o que dá validade a tudo, e leva um adversário do `xtask` | os lints, as duas suítes e o `iniciador` do ARM (que roda a suíte pelo firmware) | — |
| **ML-2 — CARGA** (a auditoria e o controle de carga) | sublote A, a C-PEDIR-PAPEL (p1); sublote B, a C-PEDIR-REMOTO (r1)+(r2); sublote C, as exposições aprovadas em 7/12 que faltam: a POL-RAIZ (1), a COTA-ORFAO (1)+(3), a AUD-CAMPO-RESUMO R1 e o `process.fault` (a) | as exposições fechadas, com a auditoria sob carga | crítica (o Gate, a auditoria) | os lints, as duas suítes, `enlace` e `pareamento` (o caminho remoto) | — |
| **ML-3 — HANDOFF-3** (o que não espera a 9) | a HO-D1 e a HO-RELOGIO (os temporizadores do kernel por titular, a permissão de relógio e o `system.read` fora dos manifestos); a HO-A3 (b) | o M1, sem o aceite | crítica pela permissão nova (a Policy); sublote próprio | os lints, as duas suítes, `tempo` (a parte dos relógios), `fluxo` e `sdk` | — |
| **ML-4 — M1 fechado** | o código do aceite (a DH-4 (b) com a 9); a HO-B3 (a); o incremento 5 (a bancada NB07 nos quatro pares); o incremento 7 (o adversário e a validação do marco) | **o M1 concluído**: o handoff no nível 5 | crítica (a autorização entre dispositivos) | os lints, as duas suítes, `sdk`, `fluxo` e `enlace`, depuração e release | **a decisão 9** |
| **ML-5 — Identidade e configuração** | a C-M1 (m1); a sonda da C-ORIGEM e os incrementos 1 a 3; a P-HISTORIA e a C-COMPACTA (a); com a 10, o incremento 4 | a linha R13 consolidada: a origem da identidade e a janela da configuração sem tranca | crítica (o TPM, a persistência, a identidade); cada sublote com um V3 intermediário de `identidade`, `atualizacao` e `persistencia` | no fim: os lints, as duas suítes, `identidade`, `atualizacao`, `persistencia` e `copia` | a 10 (só o incremento 4); a C3, se a sonda falhar |

**A estimativa a conferir.** Os 16 a 18 itens custariam, antes da seção 7,
de 10 a 12 lotes, com 70 a 85 h de série local e 10 a 12 CIs. Com os seis
macro-lotes, a estimativa é de uns 30 h de V3 e seis CIs. A medida real de
cada macro-lote vai para [EFICIENCIA](EFICIENCIA.md).
